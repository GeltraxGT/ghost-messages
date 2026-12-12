"""Read-once state for Ghost Messages: recipient vault and relay mailbox.

.. warning::

    **Research toy — not secure messaging.** These in-memory containers
    demonstrate the expiry / read-once state machine. They have not been
    audited and must not protect real secrets.

    Deletion here is honest-state deletion: ``consume``/``claim`` remove
    the only copy *this process* holds, and ``sweep_expired`` burns
    expired material. Cryptography cannot stop anyone copying a private
    key, an envelope, or plaintext before deletion, and a relay that
    secretly retains an envelope and obtains the recipient private key
    can decrypt it. Time-locking is not trusted deletion.

Semantics
---------
* :class:`RecipientVault` issues one-time prekeys and hands each private
  key out exactly once; a second consume, an unknown id, or an expired
  prekey raises :class:`~ghost_messages.core.GhostError`.
* :class:`RelayMailbox` accepts envelope deposits and lets each be
  claimed exactly once; expired envelopes cannot be claimed and are
  burned by ``sweep_expired``.

Both containers are thread-safe within a single process. They are not
persistent: restarting the process loses (burns) everything held.
"""

from __future__ import annotations

import threading
from typing import Optional, Union

from .core import Envelope, GhostError, OneTimePrekey, _resolve_now

__all__ = ["RecipientVault", "RelayMailbox"]


class RecipientVault:
    """Stores recipient one-time prekey private keys until consumed once.

    Typical flow::

        vault = RecipientVault()
        prekey = vault.issue_prekey(ttl_seconds=3600)
        # publish prekey.public_key / prekey.prekey_id to senders ...
        private_key = vault.consume(prekey.prekey_id)   # exactly once
        plaintext = open_envelope(envelope, recipient_private_key=private_key)
    """

    def __init__(self) -> None:
        self._prekeys: dict = {}
        self._lock = threading.Lock()

    def issue_prekey(
        self,
        ttl_seconds: float = 3600,
        now: Optional[float] = None,
    ) -> OneTimePrekey:
        """Create, store, and return a fresh one-time prekey.

        The returned object carries the private key for the caller's
        convenience, but the vault's copy is the one ``consume`` enforces
        exactly-once semantics on; publish only ``public_key`` and
        ``prekey_id`` to senders.
        """
        with self._lock:
            while True:
                prekey = OneTimePrekey.generate(ttl_seconds=ttl_seconds, now=now)
                if prekey.prekey_id not in self._prekeys:
                    break
            self._prekeys[prekey.prekey_id] = prekey
            return prekey

    def consume(
        self,
        prekey_id: str,
        now: Optional[float] = None,
    ) -> bytes:
        """Return the private key for ``prekey_id`` exactly once, deleting it.

        Raises :class:`GhostError` for an unknown/already-consumed id, or
        for an expired prekey (which is burned rather than returned).
        """
        moment = _resolve_now(now)
        with self._lock:
            prekey = self._prekeys.pop(prekey_id, None)
        if prekey is None:
            raise GhostError(f"unknown or already-consumed prekey: {prekey_id!r}")
        if prekey.expires_at is not None and moment >= prekey.expires_at:
            raise GhostError(f"prekey has expired and was burned: {prekey_id!r}")
        return prekey.private_key

    def sweep_expired(self, now: Optional[float] = None) -> int:
        """Burn every expired prekey; return how many were removed."""
        moment = _resolve_now(now)
        with self._lock:
            expired = [
                prekey_id
                for prekey_id, prekey in self._prekeys.items()
                if prekey.expires_at is not None and moment >= prekey.expires_at
            ]
            for prekey_id in expired:
                del self._prekeys[prekey_id]
        return len(expired)

    def __len__(self) -> int:
        with self._lock:
            return len(self._prekeys)

    def __contains__(self, prekey_id: object) -> bool:
        with self._lock:
            return prekey_id in self._prekeys


class RelayMailbox:
    """A read-once relay mailbox for sealed envelopes.

    ``deposit`` stores an envelope under its ``message_id``; ``claim``
    returns it exactly once and deletes the relay's copy. Expired
    envelopes cannot be deposited or claimed, and ``sweep_expired``
    burns whatever has expired unclaimed — after which an honest relay
    no longer retains material that could decrypt a retained ciphertext.
    """

    def __init__(self) -> None:
        self._envelopes: dict = {}
        self._lock = threading.Lock()

    def deposit(
        self,
        envelope: Union[Envelope, dict, str, bytes],
        now: Optional[float] = None,
    ) -> str:
        """Store ``envelope`` for a single claim; return its message id.

        Accepts an :class:`Envelope`, its dict form, or its JSON form.
        Raises :class:`GhostError` for a malformed envelope, an envelope
        that has already expired, or a duplicate ``message_id`` (an
        existing deposit is never silently overwritten).
        """
        if isinstance(envelope, (str, bytes, bytearray)):
            envelope = Envelope.from_json(envelope)
        elif isinstance(envelope, dict):
            envelope = Envelope.from_dict(envelope)
        elif not isinstance(envelope, Envelope):
            raise GhostError("envelope must be an Envelope, dict, or JSON string")
        if envelope.is_expired(now):
            raise GhostError("cannot deposit an expired envelope")
        with self._lock:
            if envelope.message_id in self._envelopes:
                raise GhostError(
                    f"duplicate message_id already deposited: {envelope.message_id!r}"
                )
            self._envelopes[envelope.message_id] = envelope
        return envelope.message_id

    def claim(
        self,
        message_id: str,
        now: Optional[float] = None,
    ) -> Envelope:
        """Return the envelope for ``message_id`` exactly once, deleting it.

        A second claim, an unknown id, or an expired envelope (burned
        rather than returned) raises :class:`GhostError`.
        """
        moment = _resolve_now(now)
        with self._lock:
            envelope = self._envelopes.pop(message_id, None)
        if envelope is None:
            raise GhostError(f"unknown or already-claimed message: {message_id!r}")
        if moment >= envelope.expires_at:
            raise GhostError(f"envelope has expired and was burned: {message_id!r}")
        return envelope

    def sweep_expired(self, now: Optional[float] = None) -> int:
        """Burn every expired envelope; return how many were removed."""
        moment = _resolve_now(now)
        with self._lock:
            expired = [
                message_id
                for message_id, envelope in self._envelopes.items()
                if moment >= envelope.expires_at
            ]
            for message_id in expired:
                del self._envelopes[message_id]
        return len(expired)

    def __len__(self) -> int:
        with self._lock:
            return len(self._envelopes)

    def __contains__(self, message_id: object) -> bool:
        with self._lock:
            return message_id in self._envelopes
