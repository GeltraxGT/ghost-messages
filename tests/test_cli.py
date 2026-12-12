"""Tests for ghost_messages.cli.

Slice A (the real core) is built in parallel, so these tests inject a
fake core module into ``sys.modules`` -- exactly the seam the CLI's lazy
import provides.  The fake is a test double only: it is NOT cryptography
(a SHA-256-derived keystream and HMAC tag over a public-key-derived
secret) and exists solely to exercise CLI behaviour standalone.  The
same tests should pass unchanged against the real core's contract.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
import stat
import sys
import tempfile
import time
import types
import unittest
import uuid
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ghost_messages import cli  # noqa: E402


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def make_fake_core() -> types.ModuleType:
    """Build a fake ``ghost_messages.core`` honouring the contract shape."""
    core = types.ModuleType("ghost_messages.core")

    class GhostError(Exception):
        pass

    class OneTimePrekey:
        def __init__(self, private_key: bytes, prekey_id: str) -> None:
            self.private_key = private_key
            self.public_key = hashlib.sha256(b"pub" + private_key).digest()
            self.prekey_id = prekey_id

        @classmethod
        def generate(cls) -> "OneTimePrekey":
            return cls(os.urandom(32), uuid.uuid4().hex)

    class Envelope:
        def __init__(self, data: dict) -> None:
            self._data = data

        def to_dict(self) -> dict:
            return dict(self._data)

        def to_json(self) -> str:
            return json.dumps(self._data, indent=2, sort_keys=True)

        @classmethod
        def from_dict(cls, data: dict) -> "Envelope":
            if not isinstance(data, dict) or data.get("version") != 1:
                raise GhostError("invalid envelope version")
            return cls(data)

        @classmethod
        def from_json(cls, text: str) -> "Envelope":
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise GhostError("malformed envelope JSON") from exc
            return cls.from_dict(data)

    def _keystream(public_key: bytes, nonce: bytes, length: int) -> bytes:
        out = b""
        counter = 0
        while len(out) < length:
            out += hashlib.sha256(
                public_key + nonce + counter.to_bytes(4, "big")
            ).digest()
            counter += 1
        return out[:length]

    def _tag(public_key: bytes, data: dict) -> str:
        material = json.dumps(
            {k: v for k, v in sorted(data.items()) if k != "tag"},
            sort_keys=True,
        ).encode("utf-8")
        return _b64(
            hmac.new(
                hashlib.sha256(b"tag" + public_key).digest(),
                material,
                hashlib.sha256,
            ).digest()
        )

    def generate_modulus(modulus_bits: int = 1024) -> int:
        return (1 << (modulus_bits - 1)) | 0xC0FFEE | 1

    def seal_message(
        message: bytes,
        *,
        recipient_public_key: bytes,
        recipient_prekey_id: str,
        delay_iterations: int,
        ttl_seconds: int,
        associated_data: bytes = b"",
        modulus_bits: int = 1024,
    ) -> Envelope:
        if delay_iterations < 0:
            raise GhostError("negative iterations")
        nonce = os.urandom(16)
        stream = _keystream(recipient_public_key, nonce, len(message))
        ciphertext = bytes(a ^ b for a, b in zip(message, stream))
        now = int(time.time())
        data = {
            "version": 1,
            "message_id": uuid.uuid4().hex,
            "recipient_prekey_id": recipient_prekey_id,
            "sender_ephemeral_public_key": _b64(os.urandom(32)),
            "puzzle": {
                "modulus": str(generate_modulus(modulus_bits)),
                "base": "2",
                "iterations": delay_iterations,
            },
            "wrapped_message_key": _b64(os.urandom(48)),
            "nonce": _b64(nonce),
            "ciphertext": _b64(ciphertext),
            "created_at": now,
            "expires_at": now + ttl_seconds,
            "associated_data": _b64(associated_data),
        }
        data["tag"] = _tag(recipient_public_key, data)
        return Envelope(data)

    def open_envelope(
        envelope: Envelope,
        *,
        recipient_private_key: bytes,
        now: float | None = None,
        progress=None,
    ) -> bytes:
        data = envelope.to_dict()
        current = time.time() if now is None else now
        if current >= data["expires_at"]:
            raise GhostError("envelope expired")
        public_key = hashlib.sha256(b"pub" + recipient_private_key).digest()
        if not hmac.compare_digest(_tag(public_key, data), data.get("tag", "")):
            raise GhostError("authentication failed")
        iterations = data["puzzle"]["iterations"]
        solve_time_lock(int(data["puzzle"]["modulus"]), 2, iterations,
                        progress=progress)
        ciphertext = _unb64(data["ciphertext"])
        stream = _keystream(public_key, _unb64(data["nonce"]), len(ciphertext))
        return bytes(a ^ b for a, b in zip(ciphertext, stream))

    def solve_time_lock(modulus: int, base: int, iterations: int,
                        progress=None) -> int:
        value = base % modulus
        for done in range(1, iterations + 1):
            value = (value * value) % modulus
            if progress is not None and (done == iterations or done % 100 == 0):
                progress(done, iterations)
        return value

    core.GhostError = GhostError
    core.OneTimePrekey = OneTimePrekey
    core.Envelope = Envelope
    core.seal_message = seal_message
    core.open_envelope = open_envelope
    core.solve_time_lock = solve_time_lock
    core.generate_modulus = generate_modulus
    return core


class CLITestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.fake_core = make_fake_core()
        self._saved_core = sys.modules.get("ghost_messages.core")
        sys.modules["ghost_messages.core"] = self.fake_core
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.recipient = str(self.dir / "recipient.json")
        self.envelope = str(self.dir / "envelope.json")

    def tearDown(self) -> None:
        if self._saved_core is None:
            sys.modules.pop("ghost_messages.core", None)
        else:
            sys.modules["ghost_messages.core"] = self._saved_core
        self._tmp.cleanup()

    def run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def keygen(self, path: str | None = None) -> dict:
        code, out, err = self.run_cli(["keygen", "--out", path or self.recipient])
        self.assertEqual(code, 0, err)
        return json.loads(Path(path or self.recipient).read_text())

    def seal(self, message: str = "meet at dawn", *extra: str) -> tuple[int, str, str]:
        return self.run_cli(
            [
                "seal",
                "--recipient", self.recipient,
                "--message", message,
                "--delay-iterations", "10",
                "--ttl-seconds", "300",
                "--out", self.envelope,
                *extra,
            ]
        )


class TestHelpAndUsage(CLITestCase):
    def test_top_level_help_warns_research_toy(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("RESEARCH TOY", stdout.getvalue())
        for command in ("keygen", "seal", "inspect", "open", "bench"):
            self.assertIn(command, stdout.getvalue())

    def test_seal_help_documents_optional_flags(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit):
                cli.main(["seal", "--help"])
        text = stdout.getvalue()
        self.assertIn("--associated-data", text)
        self.assertIn("--message-file", text)
        self.assertIn("RESEARCH TOY", text)

    def test_no_command_is_usage_error_2(self) -> None:
        code, _, err = self.run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("keygen", err)

    def test_unknown_command_is_2(self) -> None:
        code, _, _ = self.run_cli(["frobnicate"])
        self.assertEqual(code, 2)

    def test_missing_required_flag_is_2(self) -> None:
        code, _, err = self.run_cli(["keygen"])
        self.assertEqual(code, 2)
        self.assertIn("--out", err)


class TestKeygen(CLITestCase):
    def test_keygen_writes_labelled_private_file_and_never_prints_key(self) -> None:
        code, out, err = self.run_cli(["keygen", "--out", self.recipient])
        self.assertEqual(code, 0, err)
        record = json.loads(Path(self.recipient).read_text())
        self.assertEqual(record["format"], "ghost-messages/recipient-private-key")
        self.assertIn("PRIVATE KEY MATERIAL", record["warning"])
        self.assertIn("private_key", record)
        self.assertIn("public_key", record)
        self.assertIn("prekey_id", record)
        # The private key value must appear in neither stream.
        self.assertNotIn(record["private_key"], out)
        self.assertNotIn(record["private_key"], err)
        self.assertIn(record["prekey_id"], out)
        self.assertIn("PRIVATE", err)
        mode = stat.S_IMODE(os.stat(self.recipient).st_mode)
        self.assertEqual(mode, 0o600)

    def test_keygen_refuses_overwrite_without_force(self) -> None:
        self.keygen()
        code, _, err = self.run_cli(["keygen", "--out", self.recipient])
        self.assertEqual(code, 2)
        self.assertIn("--force", err)
        code, _, err = self.run_cli(["keygen", "--out", self.recipient, "--force"])
        self.assertEqual(code, 0, err)


class TestSealInspectOpen(CLITestCase):
    def test_round_trip(self) -> None:
        record = self.keygen()
        code, out, err = self.seal("meet at dawn", "--associated-data", "room-7")
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertGreater(summary["envelope_bytes"], 0)
        self.assertNotIn(record["private_key"], out + err)

        code, out, err = self.run_cli(["inspect", "--envelope", self.envelope])
        self.assertEqual(code, 0, err)
        info = json.loads(out)
        envelope_data = json.loads(Path(self.envelope).read_text())
        self.assertEqual(info["version"], 1)
        self.assertEqual(info["message_id"], envelope_data["message_id"])
        self.assertEqual(info["recipient_prekey_id"], record["prekey_id"])
        self.assertEqual(info["delay_iterations"], 10)
        self.assertEqual(info["modulus_bits"], 1024)
        self.assertFalse(info["expired"])
        self.assertEqual(info["ciphertext_bytes"], len("meet at dawn"))
        # Safe metadata only: no ciphertext, wrapped key, tag, AD contents,
        # or private key anywhere in inspect output.
        for secret in (
            envelope_data["ciphertext"],
            envelope_data["wrapped_message_key"],
            envelope_data["tag"],
            envelope_data["nonce"],
            "room-7",
            record["private_key"],
        ):
            self.assertNotIn(secret, out)

        code, out, err = self.run_cli(
            ["open", "--recipient", self.recipient, "--envelope", self.envelope]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "meet at dawn")
        self.assertNotIn(record["private_key"], out + err)
        self.assertNotIn(record["public_key"], out)

    def test_seal_reads_only_public_fields(self) -> None:
        record = self.keygen()
        # Corrupt the private key: seal must not even decode it.
        record["private_key"] = "!!!not-base64!!!"
        Path(self.recipient).write_text(json.dumps(record))
        code, _, err = self.seal()
        self.assertEqual(code, 0, err)
        # A public-only recipient file seals fine but cannot open.
        del record["private_key"]
        Path(self.recipient).write_text(json.dumps(record))
        code, _, err = self.run_cli(
            ["seal", "--recipient", self.recipient, "--message", "hi",
             "--delay-iterations", "1", "--ttl-seconds", "60",
             "--out", self.envelope, "--force"]
        )
        self.assertEqual(code, 0, err)
        code, _, err = self.run_cli(
            ["open", "--recipient", self.recipient, "--envelope", self.envelope]
        )
        self.assertEqual(code, 2)
        self.assertIn("private_key", err)

    def test_open_wrong_recipient_fails_2(self) -> None:
        self.keygen()
        other = str(self.dir / "other.json")
        self.keygen(other)
        code, _, err = self.seal()
        self.assertEqual(code, 0, err)
        code, out, err = self.run_cli(
            ["open", "--recipient", other, "--envelope", self.envelope]
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

    def test_open_tampered_envelope_fails_2(self) -> None:
        self.keygen()
        code, _, err = self.seal()
        self.assertEqual(code, 0, err)
        data = json.loads(Path(self.envelope).read_text())
        raw = bytearray(_unb64(data["ciphertext"]))
        raw[0] ^= 0xFF
        data["ciphertext"] = _b64(bytes(raw))
        Path(self.envelope).write_text(json.dumps(data))
        code, out, _ = self.run_cli(
            ["open", "--recipient", self.recipient, "--envelope", self.envelope]
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

    def test_open_expired_envelope_fails_2(self) -> None:
        record = self.keygen()
        envelope = self.fake_core.seal_message(
            b"too late",
            recipient_public_key=_unb64(record["public_key"]),
            recipient_prekey_id=record["prekey_id"],
            delay_iterations=1,
            ttl_seconds=-10,
        )
        Path(self.envelope).write_text(envelope.to_json())
        code, out, err = self.run_cli(
            ["open", "--recipient", self.recipient, "--envelope", self.envelope]
        )
        self.assertEqual(code, 2)
        self.assertIn("expired", err)
        self.assertEqual(out, "")

    def test_message_file_binary_round_trip(self) -> None:
        self.keygen()
        payload = b"\x00\xffbinary\xfe"
        message_file = self.dir / "message.bin"
        message_file.write_bytes(payload)
        code, _, err = self.run_cli(
            ["seal", "--recipient", self.recipient,
             "--message-file", str(message_file),
             "--delay-iterations", "5", "--ttl-seconds", "60",
             "--out", self.envelope]
        )
        self.assertEqual(code, 0, err)
        buffer = io.BytesIO()
        stdout = io.TextIOWrapper(buffer, encoding="utf-8")
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(
                ["open", "--recipient", self.recipient,
                 "--envelope", self.envelope]
            )
            stdout.flush()
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertEqual(buffer.getvalue(), payload)

    def test_open_progress_goes_to_stderr(self) -> None:
        self.keygen()
        code, _, err = self.seal()
        self.assertEqual(code, 0, err)
        code, out, err = self.run_cli(
            ["open", "--recipient", self.recipient,
             "--envelope", self.envelope, "--progress"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "meet at dawn")
        self.assertIn("sequential work", err)

    def test_seal_modulus_bits_flag(self) -> None:
        self.keygen()
        code, _, err = self.seal("hi", "--modulus-bits", "256")
        self.assertEqual(code, 0, err)
        code, out, err = self.run_cli(["inspect", "--envelope", self.envelope])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["modulus_bits"], 256)


class TestValidationAndErrors(CLITestCase):
    def test_negative_iterations_rejected(self) -> None:
        self.keygen()
        code, _, err = self.run_cli(
            ["seal", "--recipient", self.recipient, "--message", "hi",
             "--delay-iterations", "-1", "--ttl-seconds", "60",
             "--out", self.envelope]
        )
        self.assertEqual(code, 2)
        self.assertIn("delay-iterations", err)

    def test_non_positive_ttl_rejected(self) -> None:
        self.keygen()
        code, _, err = self.run_cli(
            ["seal", "--recipient", self.recipient, "--message", "hi",
             "--delay-iterations", "1", "--ttl-seconds", "0",
             "--out", self.envelope]
        )
        self.assertEqual(code, 2)
        self.assertIn("ttl-seconds", err)

    def test_message_and_message_file_conflict(self) -> None:
        self.keygen()
        code, _, _ = self.run_cli(
            ["seal", "--recipient", self.recipient, "--message", "hi",
             "--message-file", __file__, "--out", self.envelope]
        )
        self.assertEqual(code, 2)

    def test_missing_files_are_2(self) -> None:
        code, _, _ = self.run_cli(
            ["inspect", "--envelope", str(self.dir / "nope.json")]
        )
        self.assertEqual(code, 2)
        code, _, _ = self.run_cli(
            ["seal", "--recipient", str(self.dir / "nope.json"),
             "--message", "hi", "--out", self.envelope]
        )
        self.assertEqual(code, 2)

    def test_inspect_malformed_json_is_2(self) -> None:
        Path(self.envelope).write_text("{not json")
        code, _, err = self.run_cli(["inspect", "--envelope", self.envelope])
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err)

    def test_inspect_needs_no_core(self) -> None:
        # inspect parses JSON directly; even with core loading broken it
        # must succeed.
        self.keygen()
        code, _, err = self.seal()
        self.assertEqual(code, 0, err)
        with mock.patch.object(
            cli, "_load_core", side_effect=AssertionError("core loaded")
        ):
            code, out, err = self.run_cli(["inspect", "--envelope", self.envelope])
        self.assertEqual(code, 0, err)
        self.assertIn("message_id", json.loads(out))

    def test_missing_core_is_expected_error_2(self) -> None:
        with mock.patch.object(
            cli, "_load_core",
            side_effect=cli.CLIError("core is not available"),
        ):
            code, _, err = self.run_cli(["keygen", "--out", self.recipient])
        self.assertEqual(code, 2)
        self.assertIn("not available", err)

    def test_unexpected_failure_is_1(self) -> None:
        def boom() -> None:
            raise RuntimeError("kaboom")

        self.fake_core.OneTimePrekey.generate = staticmethod(boom)
        code, _, err = self.run_cli(["keygen", "--out", self.recipient])
        self.assertEqual(code, 1)
        self.assertIn("unexpected error", err)
        self.assertIn("kaboom", err)


class TestBenchCommand(CLITestCase):
    def test_bench_json_schema_with_fake_core(self) -> None:
        code, out, err = self.run_cli(
            ["bench", "--iterations", "0,10", "--modulus-bits", "128"]
        )
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(result["mode"], "core")
        self.assertEqual(result["modulus_bits"], 128)
        self.assertEqual([row["iterations"] for row in result["rows"]], [0, 10])
        for row in result["rows"]:
            self.assertIsInstance(row["lock_seconds"], float)
            self.assertIsInstance(row["unlock_seconds"], float)
            self.assertIsInstance(row["envelope_bytes"], int)
            self.assertGreater(row["envelope_bytes"], 0)
        self.assertTrue(result["methodology"])
        self.assertTrue(result["caveats"])

    def test_bench_bad_iterations_is_2(self) -> None:
        code, _, _ = self.run_cli(["bench", "--iterations", "soon"])
        self.assertEqual(code, 2)
        code, _, _ = self.run_cli(["bench", "--iterations", "-5"])
        self.assertEqual(code, 2)
        code, _, _ = self.run_cli(["bench", "--modulus-bits", "32"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
