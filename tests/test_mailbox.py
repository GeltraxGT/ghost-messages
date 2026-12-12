"""Tests for ghost_messages.mailbox (RecipientVault and RelayMailbox).

Research toy only. All times are injected explicitly and puzzle
parameters are tiny, so the suite is deterministic and fast.
"""

import unittest

from ghost_messages import (
    GhostError,
    RecipientVault,
    RelayMailbox,
    open_envelope,
    seal_message,
)

NOW = 1_700_000_000


def seal_to(prekey, plaintext=b"meet at dawn", **overrides):
    kwargs = dict(
        recipient_public_key=prekey.public_key,
        recipient_prekey_id=prekey.prekey_id,
        delay_iterations=32,
        ttl_seconds=300,
        associated_data=b"room-7",
        modulus_bits=256,
        now=NOW,
    )
    kwargs.update(overrides)
    return seal_message(plaintext, **kwargs)


class RecipientVaultTests(unittest.TestCase):
    def test_issue_and_consume_exactly_once(self):
        vault = RecipientVault()
        prekey = vault.issue_prekey(ttl_seconds=3600, now=NOW)
        self.assertEqual(len(vault), 1)
        self.assertIn(prekey.prekey_id, vault)

        private_key = vault.consume(prekey.prekey_id, now=NOW)
        self.assertEqual(private_key, prekey.private_key)
        self.assertEqual(len(vault), 0)

        with self.assertRaises(GhostError):
            vault.consume(prekey.prekey_id, now=NOW)

    def test_consume_unknown_prekey_fails(self):
        vault = RecipientVault()
        with self.assertRaises(GhostError):
            vault.consume("no-such-prekey", now=NOW)

    def test_issued_prekeys_are_unique(self):
        vault = RecipientVault()
        issued = [vault.issue_prekey(ttl_seconds=3600, now=NOW) for _ in range(5)]
        self.assertEqual(len({p.prekey_id for p in issued}), 5)
        self.assertEqual(len({p.public_key for p in issued}), 5)
        self.assertEqual(len(vault), 5)

    def test_expired_prekey_is_burned_not_returned(self):
        vault = RecipientVault()
        prekey = vault.issue_prekey(ttl_seconds=60, now=NOW)
        with self.assertRaises(GhostError):
            vault.consume(prekey.prekey_id, now=NOW + 60)
        # Burned: still gone even if the clock goes backwards.
        self.assertEqual(len(vault), 0)
        with self.assertRaises(GhostError):
            vault.consume(prekey.prekey_id, now=NOW)

    def test_sweep_expired_burns_only_expired(self):
        vault = RecipientVault()
        short = vault.issue_prekey(ttl_seconds=60, now=NOW)
        long = vault.issue_prekey(ttl_seconds=3600, now=NOW)
        self.assertEqual(vault.sweep_expired(now=NOW + 59), 0)
        self.assertEqual(vault.sweep_expired(now=NOW + 60), 1)
        self.assertNotIn(short.prekey_id, vault)
        self.assertIn(long.prekey_id, vault)
        self.assertEqual(vault.sweep_expired(now=NOW + 60), 0)

    def test_consumed_key_opens_envelope_once(self):
        vault = RecipientVault()
        prekey = vault.issue_prekey(ttl_seconds=3600, now=NOW)
        envelope = seal_to(prekey)
        private_key = vault.consume(prekey.prekey_id, now=NOW)
        self.assertEqual(
            open_envelope(envelope, recipient_private_key=private_key, now=NOW),
            b"meet at dawn",
        )
        with self.assertRaises(GhostError):
            vault.consume(prekey.prekey_id, now=NOW)


class RelayMailboxTests(unittest.TestCase):
    def setUp(self):
        self.vault = RecipientVault()
        self.prekey = self.vault.issue_prekey(ttl_seconds=3600, now=NOW)
        self.mailbox = RelayMailbox()

    def test_deposit_and_claim_exactly_once(self):
        envelope = seal_to(self.prekey)
        message_id = self.mailbox.deposit(envelope, now=NOW)
        self.assertEqual(message_id, envelope.message_id)
        self.assertEqual(len(self.mailbox), 1)
        self.assertIn(message_id, self.mailbox)

        claimed = self.mailbox.claim(message_id, now=NOW)
        self.assertEqual(claimed, envelope)
        self.assertEqual(len(self.mailbox), 0)

        with self.assertRaises(GhostError):
            self.mailbox.claim(message_id, now=NOW)

    def test_claim_unknown_message_fails(self):
        with self.assertRaises(GhostError):
            self.mailbox.claim("no-such-message", now=NOW)

    def test_duplicate_deposit_rejected_without_overwriting(self):
        envelope = seal_to(self.prekey)
        self.mailbox.deposit(envelope, now=NOW)
        with self.assertRaises(GhostError):
            self.mailbox.deposit(envelope, now=NOW)
        self.assertEqual(self.mailbox.claim(envelope.message_id, now=NOW), envelope)

    def test_deposit_accepts_dict_and_json_forms(self):
        first = seal_to(self.prekey, b"one")
        second = seal_to(self.prekey, b"two")
        self.mailbox.deposit(first.to_dict(), now=NOW)
        self.mailbox.deposit(second.to_json(), now=NOW)
        self.assertEqual(self.mailbox.claim(first.message_id, now=NOW), first)
        self.assertEqual(self.mailbox.claim(second.message_id, now=NOW), second)

    def test_deposit_malformed_envelope_fails(self):
        with self.assertRaises(GhostError):
            self.mailbox.deposit("not json", now=NOW)
        with self.assertRaises(GhostError):
            self.mailbox.deposit({"version": 1}, now=NOW)
        with self.assertRaises(GhostError):
            self.mailbox.deposit(42, now=NOW)

    def test_deposit_expired_envelope_rejected(self):
        envelope = seal_to(self.prekey, ttl_seconds=60)
        with self.assertRaises(GhostError):
            self.mailbox.deposit(envelope, now=NOW + 60)
        self.assertEqual(len(self.mailbox), 0)

    def test_expired_envelope_cannot_be_claimed_and_is_burned(self):
        envelope = seal_to(self.prekey, ttl_seconds=60)
        self.mailbox.deposit(envelope, now=NOW)
        with self.assertRaises(GhostError):
            self.mailbox.claim(envelope.message_id, now=NOW + 61)
        self.assertEqual(len(self.mailbox), 0)
        with self.assertRaises(GhostError):
            self.mailbox.claim(envelope.message_id, now=NOW)

    def test_sweep_expired_burns_only_expired(self):
        short = seal_to(self.prekey, b"short", ttl_seconds=60)
        long = seal_to(self.prekey, b"long", ttl_seconds=3600)
        self.mailbox.deposit(short, now=NOW)
        self.mailbox.deposit(long, now=NOW)
        self.assertEqual(self.mailbox.sweep_expired(now=NOW + 59), 0)
        self.assertEqual(self.mailbox.sweep_expired(now=NOW + 60), 1)
        self.assertNotIn(short.message_id, self.mailbox)
        self.assertIn(long.message_id, self.mailbox)
        self.assertEqual(self.mailbox.sweep_expired(now=NOW + 60), 0)


class EndToEndTests(unittest.TestCase):
    def test_vault_mailbox_seal_claim_open_flow(self):
        vault = RecipientVault()
        mailbox = RelayMailbox()

        prekey = vault.issue_prekey(ttl_seconds=3600, now=NOW)
        envelope = seal_to(prekey, b"burn after reading")
        mailbox.deposit(envelope, now=NOW)

        claimed = mailbox.claim(envelope.message_id, now=NOW)
        private_key = vault.consume(claimed.recipient_prekey_id, now=NOW)
        self.assertEqual(
            open_envelope(claimed, recipient_private_key=private_key, now=NOW),
            b"burn after reading",
        )

        # Honest relay + recipient retain nothing for a second read.
        self.assertEqual(len(mailbox), 0)
        self.assertEqual(len(vault), 0)
        with self.assertRaises(GhostError):
            mailbox.claim(envelope.message_id, now=NOW)
        with self.assertRaises(GhostError):
            vault.consume(prekey.prekey_id, now=NOW)

    def test_expired_flow_burns_both_sides(self):
        vault = RecipientVault()
        mailbox = RelayMailbox()
        prekey = vault.issue_prekey(ttl_seconds=60, now=NOW)
        envelope = seal_to(prekey, ttl_seconds=60)
        mailbox.deposit(envelope, now=NOW)

        later = NOW + 3600
        self.assertEqual(mailbox.sweep_expired(now=later), 1)
        self.assertEqual(vault.sweep_expired(now=later), 1)
        with self.assertRaises(GhostError):
            mailbox.claim(envelope.message_id, now=later)
        with self.assertRaises(GhostError):
            vault.consume(prekey.prekey_id, now=later)


if __name__ == "__main__":
    unittest.main()
