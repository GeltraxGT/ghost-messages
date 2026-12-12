"""Tests for ghost_messages.core.

Research toy only — these tests check protocol mechanics and failure
behaviour, not production security. Puzzle parameters are deliberately
tiny (256-bit modulus, tens of iterations) so the suite stays fast in CI.
"""

import base64
import dataclasses
import json
import unittest

from ghost_messages import (
    Envelope,
    GhostError,
    OneTimePrekey,
    calibrate_iterations,
    open_envelope,
    seal_message,
    solve_time_lock,
)
from ghost_messages.core import MAX_ITERATIONS, x25519

NOW = 1_700_000_000


def seal(plaintext=b"meet at dawn", prekey=None, **overrides):
    """Seal with fast test parameters unless overridden."""
    prekey = prekey or OneTimePrekey.generate()
    kwargs = dict(
        recipient_public_key=prekey.public_key,
        recipient_prekey_id=prekey.prekey_id,
        delay_iterations=64,
        ttl_seconds=300,
        associated_data=b"room-7",
        modulus_bits=256,
        now=NOW,
    )
    kwargs.update(overrides)
    return prekey, seal_message(plaintext, **kwargs)


def flip_first_byte(data: bytes) -> bytes:
    return bytes([data[0] ^ 0x01]) + data[1:]


class X25519Tests(unittest.TestCase):
    def test_rfc7748_section_5_2_vector(self):
        # RFC 7748, section 5.2, first X25519 test vector.
        scalar = bytes.fromhex(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
        )
        u_coordinate = bytes.fromhex(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
        )
        expected = bytes.fromhex(
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        )
        self.assertEqual(x25519(scalar, u_coordinate), expected)

    def test_rfc7748_section_6_1_alice_public_key(self):
        # RFC 7748, section 6.1: Alice's private key and public key.
        alice_private = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        )
        alice_public = bytes.fromhex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        )
        base_point = (9).to_bytes(32, "little")
        self.assertEqual(x25519(alice_private, base_point), alice_public)

    def test_rejects_wrong_lengths(self):
        with self.assertRaises(GhostError):
            x25519(b"\x01" * 31, b"\x09" + b"\x00" * 31)
        with self.assertRaises(GhostError):
            x25519(b"\x01" * 32, b"\x09" * 33)

    def test_generated_prekey_public_matches_private(self):
        prekey = OneTimePrekey.generate()
        self.assertEqual(
            x25519(prekey.private_key, (9).to_bytes(32, "little")),
            prekey.public_key,
        )
        self.assertNotIn(prekey.private_key.hex(), repr(prekey))


class TimeLockTests(unittest.TestCase):
    def test_solve_matches_direct_exponentiation(self):
        for modulus, base, iterations in [(55, 7, 0), (55, 7, 1), (55, 7, 10),
                                          (3233, 123, 25), (10**9 + 7, 42, 40)]:
            with self.subTest(modulus=modulus, iterations=iterations):
                self.assertEqual(
                    solve_time_lock(modulus, base, iterations),
                    pow(base, 2**iterations, modulus),
                )

    def test_zero_iterations_returns_base(self):
        self.assertEqual(solve_time_lock(97, 42, 0), 42)

    def test_progress_reports_completion(self):
        calls = []
        solve_time_lock(3233, 123, 250, progress=lambda d, t: calls.append((d, t)))
        self.assertTrue(calls)
        self.assertEqual(calls[-1], (250, 250))
        self.assertTrue(all(d <= 250 for d, _ in calls))
        self.assertEqual([d for d, _ in calls], sorted(d for d, _ in calls))

    def test_invalid_parameters_raise(self):
        for args in [(1, 0, 1), (0, 0, 1), (55, 55, 1), (55, -1, 1),
                     (55, 7, -1), (55, 7, MAX_ITERATIONS + 1),
                     (55, 7, 1.5), (55, 7, True)]:
            with self.subTest(args=args):
                with self.assertRaises(GhostError):
                    solve_time_lock(*args)

    def test_calibrate_is_positive_and_bounded(self):
        estimate = calibrate_iterations(0.5, modulus_bits=256)
        self.assertGreaterEqual(estimate, 1)
        self.assertLessEqual(estimate, MAX_ITERATIONS)
        # A much larger target must not estimate fewer iterations.
        self.assertGreater(
            calibrate_iterations(60, modulus_bits=256),
            calibrate_iterations(0.001, modulus_bits=256),
        )

    def test_calibrate_rejects_bad_input(self):
        for target in (0, -1, float("inf"), float("nan"), "1"):
            with self.subTest(target=target):
                with self.assertRaises(GhostError):
                    calibrate_iterations(target)
        with self.assertRaises(GhostError):
            calibrate_iterations(1.0, modulus_bits=64)
        with self.assertRaises(GhostError):
            calibrate_iterations(1.0, modulus_bits=8192)


class SealOpenTests(unittest.TestCase):
    def test_contract_example_round_trip(self):
        prekey = OneTimePrekey.generate()
        envelope = seal_message(
            b"meet at dawn",
            recipient_public_key=prekey.public_key,
            recipient_prekey_id=prekey.prekey_id,
            delay_iterations=10_000,
            ttl_seconds=300,
            associated_data=b"room-7",
            modulus_bits=256,  # small parameters keep tests fast
        )
        plaintext = open_envelope(
            envelope, recipient_private_key=prekey.private_key
        )
        self.assertEqual(plaintext, b"meet at dawn")

    def test_empty_and_binary_plaintext(self):
        for plaintext in (b"", b"\x00\xff\xfe" * 100, bytes(range(256))):
            with self.subTest(length=len(plaintext)):
                prekey, envelope = seal(plaintext)
                self.assertEqual(
                    open_envelope(
                        envelope, recipient_private_key=prekey.private_key, now=NOW
                    ),
                    plaintext,
                )

    def test_zero_delay_iterations(self):
        prekey, envelope = seal(delay_iterations=0)
        self.assertEqual(
            open_envelope(envelope, recipient_private_key=prekey.private_key, now=NOW),
            b"meet at dawn",
        )

    def test_fresh_ephemeral_per_message(self):
        prekey = OneTimePrekey.generate()
        _, first = seal(prekey=prekey)
        _, second = seal(prekey=prekey)
        self.assertNotEqual(first.message_id, second.message_id)
        self.assertNotEqual(
            first.sender_ephemeral_public_key, second.sender_ephemeral_public_key
        )
        self.assertNotEqual(first.ciphertext, second.ciphertext)
        self.assertNotEqual(first.puzzle_modulus, second.puzzle_modulus)

    def test_open_progress_callback(self):
        prekey, envelope = seal(delay_iterations=500)
        calls = []
        open_envelope(
            envelope,
            recipient_private_key=prekey.private_key,
            now=NOW,
            progress=lambda d, t: calls.append((d, t)),
        )
        self.assertEqual(calls[-1], (500, 500))

    def test_wrong_recipient_key_fails(self):
        _, envelope = seal()
        stranger = OneTimePrekey.generate()
        with self.assertRaises(GhostError):
            open_envelope(
                envelope, recipient_private_key=stranger.private_key, now=NOW
            )

    def test_small_order_recipient_key_rejected_at_seal(self):
        with self.assertRaises(GhostError):
            seal_message(
                b"x",
                recipient_public_key=b"\x00" * 32,
                recipient_prekey_id="prekey-1",
                delay_iterations=1,
                ttl_seconds=60,
                modulus_bits=256,
                now=NOW,
            )

    def test_seal_validation(self):
        prekey = OneTimePrekey.generate()
        base = dict(
            recipient_public_key=prekey.public_key,
            recipient_prekey_id=prekey.prekey_id,
            delay_iterations=1,
            ttl_seconds=60,
            modulus_bits=256,
            now=NOW,
        )
        bad_calls = [
            ("not bytes", {}),
            (b"x", {"recipient_public_key": b"\x01" * 31}),
            (b"x", {"recipient_prekey_id": ""}),
            (b"x", {"delay_iterations": -1}),
            (b"x", {"delay_iterations": MAX_ITERATIONS + 1}),
            (b"x", {"ttl_seconds": 0}),
            (b"x", {"ttl_seconds": -5}),
            (b"x", {"associated_data": "room-7"}),
            (b"x", {"modulus_bits": 64}),
            (b"x", {"modulus_bits": 8192}),
        ]
        for plaintext, overrides in bad_calls:
            with self.subTest(overrides=overrides):
                with self.assertRaises(GhostError):
                    seal_message(plaintext, **{**base, **overrides})


class ExpiryTests(unittest.TestCase):
    def test_expired_envelope_rejected_before_sequential_work(self):
        prekey, envelope = seal(delay_iterations=100_000, ttl_seconds=300)
        calls = []
        with self.assertRaises(GhostError):
            open_envelope(
                envelope,
                recipient_private_key=prekey.private_key,
                now=NOW + 301,
                progress=lambda d, t: calls.append((d, t)),
            )
        self.assertEqual(calls, [], "no squarings may run for an expired envelope")

    def test_expiry_boundary(self):
        prekey, envelope = seal(ttl_seconds=300)
        # Valid one second before expiry, expired exactly at expires_at.
        self.assertEqual(
            open_envelope(
                envelope, recipient_private_key=prekey.private_key, now=NOW + 299
            ),
            b"meet at dawn",
        )
        with self.assertRaises(GhostError):
            open_envelope(
                envelope, recipient_private_key=prekey.private_key, now=NOW + 300
            )


class TamperTests(unittest.TestCase):
    """Every authenticated field must fail closed when tampered with."""

    def setUp(self):
        self.prekey, self.envelope = seal()

    def assert_tamper_fails(self, **changes):
        tampered = dataclasses.replace(self.envelope, **changes)
        with self.assertRaises(GhostError):
            open_envelope(
                tampered, recipient_private_key=self.prekey.private_key, now=NOW
            )

    def test_tampered_ciphertext(self):
        self.assert_tamper_fails(
            ciphertext=flip_first_byte(self.envelope.ciphertext)
        )

    def test_tampered_tag(self):
        self.assert_tamper_fails(tag=flip_first_byte(self.envelope.tag))

    def test_tampered_wrapped_key(self):
        self.assert_tamper_fails(
            wrapped_message_key=flip_first_byte(self.envelope.wrapped_message_key)
        )

    def test_tampered_nonce(self):
        self.assert_tamper_fails(nonce=flip_first_byte(self.envelope.nonce))

    def test_tampered_ephemeral_key(self):
        self.assert_tamper_fails(
            sender_ephemeral_public_key=flip_first_byte(
                self.envelope.sender_ephemeral_public_key
            )
        )

    def test_tampered_puzzle_modulus(self):
        self.assert_tamper_fails(puzzle_modulus=self.envelope.puzzle_modulus + 2)

    def test_tampered_puzzle_base(self):
        self.assert_tamper_fails(puzzle_base=self.envelope.puzzle_base + 1)

    def test_tampered_puzzle_iterations(self):
        self.assert_tamper_fails(
            puzzle_iterations=self.envelope.puzzle_iterations + 1
        )
        self.assert_tamper_fails(
            puzzle_iterations=self.envelope.puzzle_iterations - 1
        )

    def test_tampered_timestamps(self):
        self.assert_tamper_fails(created_at=self.envelope.created_at - 1)
        self.assert_tamper_fails(expires_at=self.envelope.expires_at + 3600)

    def test_tampered_identities(self):
        self.assert_tamper_fails(message_id="0" * 32)
        self.assert_tamper_fails(recipient_prekey_id="someone-elses-prekey")

    def test_tampered_associated_data(self):
        self.assert_tamper_fails(associated_data=b"room-8")
        self.assert_tamper_fails(associated_data=b"")

    def test_truncated_ciphertext(self):
        self.assert_tamper_fails(ciphertext=self.envelope.ciphertext[:-1])


class SerialisationTests(unittest.TestCase):
    def setUp(self):
        self.prekey, self.envelope = seal()

    def test_dict_round_trip(self):
        data = self.envelope.to_dict()
        self.assertEqual(Envelope.from_dict(data), self.envelope)
        # Binary fields are base64 strings in the dict form.
        for field in ("sender_ephemeral_public_key", "wrapped_message_key",
                      "nonce", "ciphertext", "tag", "associated_data"):
            self.assertIsInstance(data[field], str)
            base64.b64decode(data[field], validate=True)
        json.dumps(data)  # must be JSON-serialisable as-is

    def test_json_round_trip_and_open_from_json(self):
        text = self.envelope.to_json()
        self.assertEqual(Envelope.from_json(text), self.envelope)
        self.assertEqual(Envelope.from_json(text.encode("utf-8")), self.envelope)
        self.assertEqual(
            open_envelope(
                text, recipient_private_key=self.prekey.private_key, now=NOW
            ),
            b"meet at dawn",
        )
        self.assertEqual(
            open_envelope(
                self.envelope.to_dict(),
                recipient_private_key=self.prekey.private_key,
                now=NOW,
            ),
            b"meet at dawn",
        )

    def test_envelope_fields_present(self):
        data = self.envelope.to_dict()
        self.assertEqual(
            set(data),
            {
                "version", "message_id", "recipient_prekey_id",
                "sender_ephemeral_public_key", "puzzle_modulus", "puzzle_base",
                "puzzle_iterations", "wrapped_message_key", "nonce",
                "ciphertext", "tag", "created_at", "expires_at",
                "associated_data",
            },
        )

    def test_malformed_json(self):
        for text in ("", "not json", "[1, 2]", '"a string"', "42", "{"):
            with self.subTest(text=text):
                with self.assertRaises(GhostError):
                    Envelope.from_json(text)

    def test_malformed_dicts(self):
        good = self.envelope.to_dict()

        def mutated(**changes):
            data = dict(good)
            for key, value in changes.items():
                if value is ...:
                    del data[key]
                else:
                    data[key] = value
            return data

        bad = [
            mutated(version=2),
            mutated(version="1"),
            mutated(version=True),
            mutated(message_id=...),               # missing field
            mutated(surprise_field="x"),           # unknown field
            mutated(ciphertext="!!!not-base64!!!"),
            mutated(tag=base64.b64encode(b"\x00" * 31).decode()),  # wrong length
            mutated(nonce=12345),
            mutated(puzzle_iterations=-1),
            mutated(puzzle_iterations=MAX_ITERATIONS + 1),
            mutated(puzzle_iterations="64"),
            mutated(puzzle_modulus="not-a-number"),
            mutated(puzzle_modulus=str(self.envelope.puzzle_modulus + 1)),  # even
            mutated(puzzle_base="1"),
            mutated(created_at=self.envelope.expires_at),   # inconsistent
            mutated(expires_at=self.envelope.created_at),   # inconsistent
            mutated(created_at=-1),
            mutated(expires_at=self.envelope.created_at + 10**9),  # absurd TTL
            mutated(recipient_prekey_id=""),
        ]
        for data in bad:
            with self.subTest(data={k: data[k] for k in data if good.get(k) != data[k]}):
                with self.assertRaises(GhostError):
                    Envelope.from_dict(data)

    def test_from_dict_rejects_non_dict(self):
        for data in (None, [], "x", 42):
            with self.assertRaises(GhostError):
                Envelope.from_dict(data)


if __name__ == "__main__":
    unittest.main()
