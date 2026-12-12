"""Ghost Messages research prototype.

.. warning::

    **Research toy — not secure messaging.** This package demonstrates
    protocol mechanics: an RSW-style repeated-squaring time-lock puzzle,
    a fresh sender ephemeral X25519 key bound to a recipient one-time
    prekey, and a read-once relay mailbox that sweeps expired envelopes.
    It has not been audited, its parameters are demonstrative, and it
    must not protect real secrets. Time-locking is not trusted deletion:
    a recipient can copy plaintext or keys before deletion, and expiry is
    enforced by honest state deletion and API checks, not by physics.

Example::

    prekey = OneTimePrekey.generate()
    envelope = seal_message(
        b"meet at dawn",
        recipient_public_key=prekey.public_key,
        recipient_prekey_id=prekey.prekey_id,
        delay_iterations=10_000,
        ttl_seconds=300,
        associated_data=b"room-7",
    )
    plaintext = open_envelope(envelope, recipient_private_key=prekey.private_key)
"""

from .core import (
    Envelope,
    GhostError,
    OneTimePrekey,
    calibrate_iterations,
    open_envelope,
    seal_message,
    solve_time_lock,
)
from .mailbox import RecipientVault, RelayMailbox

__all__ = [
    "GhostError",
    "Envelope",
    "OneTimePrekey",
    "RelayMailbox",
    "RecipientVault",
    "seal_message",
    "open_envelope",
    "solve_time_lock",
    "calibrate_iterations",
]
__version__ = "0.1.0"
