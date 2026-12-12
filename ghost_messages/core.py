"""Core protocol for Ghost Messages.

.. warning::

    **Research toy — not secure messaging.** This module demonstrates
    protocol mechanics (an RSW-style repeated-squaring time-lock puzzle,
    ephemeral/one-time-prekey X25519 key agreement, and an encrypt-then-MAC
    payload composition). It has not been audited, the parameters are
    demonstrative, the pure-Python arithmetic is not constant-time, and it
    must not be used to protect real secrets.

    Time-locking is not trusted deletion: cryptography cannot stop a
    recipient copying plaintext, a private key, or an envelope before
    deletion, and expiry is enforced by honest state deletion and API
    checks, not by physics.

Construction summary
--------------------
* Time-lock (Rivest–Shamir–Wagner style): the creator generates a
  demonstrative semiprime modulus ``n = p * q`` with the standard library,
  picks a base ``a`` coprime to ``n``, and uses the factorisation trapdoor
  to compute the solution ``s = a ** (2 ** N) mod n`` quickly via exponent
  reduction modulo ``phi(n)``. An opener has no trapdoor and must perform
  exactly ``N`` sequential squarings; there is no known shortcut without
  factoring ``n`` (which is exactly why the small demonstrative moduli
  used in tests offer no real delay security).
* Key agreement: a fresh sender ephemeral X25519 key (RFC 7748, pure
  Python) is combined with the recipient's one-time prekey. All-zero
  shared secrets (small-order points) are rejected.
* Payload: a research composition, **not a standard AEAD**. A random
  message key is wrapped with an HMAC-SHA256-derived stream keyed by
  HKDF(HMAC-SHA256) over the X25519 shared secret and the time-lock
  solution, so both the recipient key *and* the sequential work are
  required. The plaintext is encrypted with an HMAC-SHA256 counter-mode
  stream and authenticated encrypt-then-MAC; the tag covers the canonical
  encoding of every envelope header field (version, ids, ephemeral key,
  puzzle parameters, timestamps, associated data, nonce), the wrapped
  key, and the ciphertext. Tampering with any of them fails
  authentication instead of returning plaintext.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional, Union

__all__ = [
    "GhostError",
    "Envelope",
    "OneTimePrekey",
    "seal_message",
    "open_envelope",
    "solve_time_lock",
    "calibrate_iterations",
    "x25519",
    "ENVELOPE_VERSION",
    "MAX_ITERATIONS",
    "MIN_MODULUS_BITS",
    "MAX_MODULUS_BITS",
]

#: Envelope format version emitted and accepted by this implementation.
ENVELOPE_VERSION = 1

#: Upper bound on puzzle iterations. Anything larger is treated as absurd
#: (a denial-of-service attempt) rather than honest sequential work.
MAX_ITERATIONS = 20_000_000

#: Bounds on the demonstrative time-lock modulus size, in bits. The lower
#: bound keeps test parameters honest-but-tiny; the upper bound stops a
#: hostile envelope from forcing enormous arithmetic. Neither bound makes
#: the puzzle production-secure.
MIN_MODULUS_BITS = 128
MAX_MODULUS_BITS = 4096

#: Longest envelope lifetime accepted, in seconds (366 days).
MAX_TTL_SECONDS = 366 * 24 * 60 * 60

_MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024
_MAX_ASSOCIATED_DATA_BYTES = 64 * 1024
_MESSAGE_KEY_BYTES = 32
_NONCE_BYTES = 16
_TAG_BYTES = 32
_X25519_KEY_BYTES = 32


class GhostError(ValueError):
    """Raised for every expected Ghost Messages protocol/user error.

    Malformed envelopes, authentication failures, expired envelopes,
    wrong keys, absurd parameters, and read-once violations all surface
    as ``GhostError`` so callers never receive plaintext (or partial
    state) on failure.
    """


# ---------------------------------------------------------------------------
# Small validation helpers
# ---------------------------------------------------------------------------


def _require_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise GhostError(f"{name} must be an integer")
    return value


def _require_bytes(value: Any, name: str) -> bytes:
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if not isinstance(value, bytes):
        raise GhostError(f"{name} must be bytes")
    return value


def _require_id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 128:
        raise GhostError(f"{name} must be a non-empty string of at most 128 characters")
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in value):
        raise GhostError(f"{name} must not contain whitespace or control characters")
    return value


def _validate_iterations(value: Any, name: str = "iterations") -> int:
    value = _require_int(value, name)
    if value < 0 or value > MAX_ITERATIONS:
        raise GhostError(
            f"{name} must be between 0 and {MAX_ITERATIONS} (got {value})"
        )
    return value


def _validate_modulus_bits(value: Any) -> int:
    value = _require_int(value, "modulus_bits")
    if value < MIN_MODULUS_BITS or value > MAX_MODULUS_BITS:
        raise GhostError(
            f"modulus_bits must be between {MIN_MODULUS_BITS} and "
            f"{MAX_MODULUS_BITS} (got {value})"
        )
    return value


def _resolve_now(now: Optional[float]) -> int:
    """Return ``now`` as integer epoch seconds (defaults to the wall clock)."""
    if now is None:
        return int(time.time())
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise GhostError("now must be epoch seconds (int or float)")
    if not math.isfinite(now):
        raise GhostError("now must be finite")
    return int(now)


def _validate_ttl(ttl_seconds: Any) -> int:
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
        raise GhostError("ttl_seconds must be a number of seconds")
    if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
        raise GhostError("ttl_seconds must be positive")
    if ttl_seconds > MAX_TTL_SECONDS:
        raise GhostError(f"ttl_seconds must not exceed {MAX_TTL_SECONDS}")
    # Round up so a sub-second TTL still yields a usable envelope.
    return max(1, math.ceil(ttl_seconds))


# ---------------------------------------------------------------------------
# X25519 (RFC 7748), pure Python
# ---------------------------------------------------------------------------

_X25519_P = 2**255 - 19
_X25519_A24 = 121665  # (486662 - 2) / 4
_X25519_BASE_POINT = (9).to_bytes(32, "little")


def x25519(scalar: bytes, u_coordinate: bytes) -> bytes:
    """Compute the RFC 7748 X25519 function.

    ``scalar`` is a 32-byte private key (clamped internally, as the RFC
    requires) and ``u_coordinate`` a 32-byte little-endian u-coordinate
    (the top bit is masked). Returns the 32-byte little-endian result.

    This is a demonstrative pure-Python Montgomery ladder: it is *not*
    constant-time and must not protect real secrets. Callers that use the
    output as a shared secret must reject the all-zero value (small-order
    input); :func:`seal_message` and :func:`open_envelope` do.
    """
    scalar = _require_bytes(scalar, "scalar")
    u_coordinate = _require_bytes(u_coordinate, "u_coordinate")
    if len(scalar) != _X25519_KEY_BYTES:
        raise GhostError("X25519 scalar must be 32 bytes")
    if len(u_coordinate) != _X25519_KEY_BYTES:
        raise GhostError("X25519 u-coordinate must be 32 bytes")

    k_bytes = bytearray(scalar)
    k_bytes[0] &= 248
    k_bytes[31] &= 127
    k_bytes[31] |= 64
    k = int.from_bytes(k_bytes, "little")

    x_1 = int.from_bytes(u_coordinate, "little") & (2**255 - 1)
    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0
    p = _X25519_P
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        a = (x_2 + z_2) % p
        aa = (a * a) % p
        b = (x_2 - z_2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x_3 + z_3) % p
        d = (x_3 - z_3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x_3 = ((da + cb) ** 2) % p
        z_3 = (x_1 * ((da - cb) ** 2)) % p
        x_2 = (aa * bb) % p
        z_2 = (e * (aa + _X25519_A24 * e)) % p

    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2

    result = (x_2 * pow(z_2, p - 2, p)) % p
    return result.to_bytes(32, "little")


def _x25519_shared_secret(private_key: bytes, public_key: bytes) -> bytes:
    secret = x25519(private_key, public_key)
    if secret == b"\x00" * _X25519_KEY_BYTES:
        raise GhostError(
            "X25519 shared secret is all zero (small-order public key); refusing"
        )
    return secret


# ---------------------------------------------------------------------------
# One-time prekeys
# ---------------------------------------------------------------------------


@dataclass(frozen=True, repr=False)
class OneTimePrekey:
    """A recipient one-time prekey pair.

    ``private_key`` is secret material: it is redacted from ``repr`` and
    must be consumed/deleted after a single use (see
    :class:`~ghost_messages.mailbox.RecipientVault`). ``created_at`` /
    ``expires_at`` are integer epoch seconds, or ``None`` when the prekey
    was generated standalone without a lifetime.
    """

    prekey_id: str
    public_key: bytes
    private_key: bytes
    created_at: Optional[int] = None
    expires_at: Optional[int] = None

    def __post_init__(self) -> None:
        _require_id(self.prekey_id, "prekey_id")
        public = _require_bytes(self.public_key, "public_key")
        private = _require_bytes(self.private_key, "private_key")
        if len(public) != _X25519_KEY_BYTES:
            raise GhostError("prekey public_key must be 32 bytes")
        if len(private) != _X25519_KEY_BYTES:
            raise GhostError("prekey private_key must be 32 bytes")
        object.__setattr__(self, "public_key", public)
        object.__setattr__(self, "private_key", private)
        for name in ("created_at", "expires_at"):
            value = getattr(self, name)
            if value is not None:
                _require_int(value, name)
        if (
            self.created_at is not None
            and self.expires_at is not None
            and self.expires_at <= self.created_at
        ):
            raise GhostError("prekey expires_at must be after created_at")

    def __repr__(self) -> str:  # never leak the private key into logs
        return (
            f"OneTimePrekey(prekey_id={self.prekey_id!r}, "
            f"public_key={self.public_key.hex()!r}, private_key=<redacted>, "
            f"created_at={self.created_at!r}, expires_at={self.expires_at!r})"
        )

    @classmethod
    def generate(
        cls,
        ttl_seconds: Optional[float] = None,
        now: Optional[float] = None,
    ) -> "OneTimePrekey":
        """Generate a fresh one-time prekey pair.

        With ``ttl_seconds`` given, the prekey carries an expiry that a
        :class:`~ghost_messages.mailbox.RecipientVault` will enforce.
        """
        private_key = secrets.token_bytes(_X25519_KEY_BYTES)
        public_key = x25519(private_key, _X25519_BASE_POINT)
        created_at: Optional[int] = None
        expires_at: Optional[int] = None
        if ttl_seconds is not None:
            created_at = _resolve_now(now)
            expires_at = created_at + _validate_ttl(ttl_seconds)
        return cls(
            prekey_id=secrets.token_hex(16),
            public_key=public_key,
            private_key=private_key,
            created_at=created_at,
            expires_at=expires_at,
        )

    def is_expired(self, now: Optional[float] = None) -> bool:
        """True when this prekey has an expiry at or before ``now``."""
        return self.expires_at is not None and _resolve_now(now) >= self.expires_at


# ---------------------------------------------------------------------------
# Demonstrative prime / modulus generation (standard library only)
# ---------------------------------------------------------------------------


def _small_primes(limit: int = 1000) -> list:
    sieve = [True] * (limit + 1)
    sieve[0] = sieve[1] = False
    for i in range(2, int(limit**0.5) + 1):
        if sieve[i]:
            sieve[i * i :: i] = [False] * len(sieve[i * i :: i])
    return [i for i, is_p in enumerate(sieve) if is_p]


_SMALL_PRIMES = _small_primes()
_SMALL_PRIME_SET = frozenset(_SMALL_PRIMES)
# Product of the small primes: one C-speed gcd replaces hundreds of
# Python-level trial divisions when sieving candidates.
_PRIMORIAL = math.prod(_SMALL_PRIMES)


def _is_probable_prime(candidate: int, rounds: int = 16) -> bool:
    """Miller–Rabin probable-prime test with small-prime sieving.

    Demonstrative only: enough for a research toy, not a vetted prime
    generator for production key material.
    """
    if candidate < 2:
        return False
    if candidate in _SMALL_PRIME_SET:
        return True
    if math.gcd(candidate, _PRIMORIAL) != 1:
        return False
    # Write candidate - 1 = d * 2**r with d odd.
    d = candidate - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        witness = secrets.randbelow(candidate - 3) + 2
        x = pow(witness, d, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(r - 1):
            x = (x * x) % candidate
            if x == candidate - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    limit = 1 << bits
    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | 1  # exact size, odd
        # Step through odd candidates from the random start; restart with
        # a fresh start rather than overflowing the requested size.
        while candidate < limit:
            if _is_probable_prime(candidate):
                return candidate
            candidate += 2


def _generate_modulus(modulus_bits: int) -> tuple:
    """Return ``(n, p, q)`` with ``n`` an exactly ``modulus_bits`` semiprime."""
    p_bits = modulus_bits // 2
    q_bits = modulus_bits - p_bits
    while True:
        p = _generate_prime(p_bits)
        q = _generate_prime(q_bits)
        if p == q:
            continue
        n = p * q
        if n.bit_length() == modulus_bits:
            return n, p, q


# ---------------------------------------------------------------------------
# Time-lock puzzle
# ---------------------------------------------------------------------------


def solve_time_lock(
    modulus: int,
    base: int,
    iterations: int,
    progress: Optional[Callable[[int, int], None]] = None,
) -> int:
    """Solve an RSW-style puzzle by exactly ``iterations`` sequential squarings.

    Computes ``base ** (2 ** iterations) mod modulus`` the slow way: each
    squaring depends on the previous one, so the work cannot be
    parallelised (that is the point of the puzzle). ``progress(done,
    total)``, when given, is called periodically and once at completion.

    Raises :class:`GhostError` for a non-positive modulus, a base outside
    ``[0, modulus)``, or a negative/absurd iteration count.
    """
    modulus = _require_int(modulus, "modulus")
    base = _require_int(base, "base")
    iterations = _validate_iterations(iterations)
    if modulus <= 1:
        raise GhostError("modulus must be greater than 1")
    if base < 0 or base >= modulus:
        raise GhostError("base must satisfy 0 <= base < modulus")
    if progress is not None and not callable(progress):
        raise GhostError("progress must be callable")

    result = base % modulus
    if iterations == 0:
        if progress is not None:
            progress(0, 0)
        return result
    # Report roughly every 1% so callbacks stay cheap on huge puzzles.
    chunk = max(1, iterations // 100)
    done = 0
    while done < iterations:
        step = min(chunk, iterations - done)
        for _ in range(step):
            result = (result * result) % modulus
        done += step
        if progress is not None:
            progress(done, iterations)
    return result


def _create_time_lock(modulus_bits: int, iterations: int) -> tuple:
    """Create a puzzle and its solution via the factorisation trapdoor.

    Returns ``(modulus, base, solution)``. Knowing ``phi(n)`` lets the
    creator reduce the exponent ``2 ** iterations`` modulo ``phi(n)``
    (valid because ``base`` is coprime to ``n``) instead of squaring
    sequentially.
    """
    modulus, p, q = _generate_modulus(modulus_bits)
    while True:
        base = secrets.randbelow(modulus - 3) + 2  # in [2, modulus - 2]
        if math.gcd(base, modulus) == 1:
            break
    phi = (p - 1) * (q - 1)
    solution = pow(base, pow(2, iterations, phi), modulus)
    return modulus, base, solution


def calibrate_iterations(
    target_seconds: float,
    modulus_bits: int = 1024,
) -> int:
    """Estimate puzzle iterations for roughly ``target_seconds`` of work.

    Measures this machine's sequential-squaring rate at ``modulus_bits``
    and scales it to the target. The result is always positive and
    bounded by :data:`MAX_ITERATIONS`.

    Hardware speed varies — often by an order of magnitude between a
    laptop, a phone, and a server, and the opener's machine is the one
    that matters — so treat the estimate as a starting point, not a
    guarantee of wall-clock delay.
    """
    if isinstance(target_seconds, bool) or not isinstance(
        target_seconds, (int, float)
    ):
        raise GhostError("target_seconds must be a number")
    if not math.isfinite(target_seconds) or target_seconds <= 0:
        raise GhostError("target_seconds must be positive")
    modulus_bits = _validate_modulus_bits(modulus_bits)

    # A random odd modulus of the right size: squaring cost depends on the
    # size, not on whether the modulus happens to be semiprime.
    modulus = secrets.randbits(modulus_bits) | (1 << (modulus_bits - 1)) | 1
    value = secrets.randbelow(modulus - 3) + 2

    measured = 0
    batch = 50
    start = time.perf_counter()
    while True:
        for _ in range(batch):
            value = (value * value) % modulus
        measured += batch
        elapsed = time.perf_counter() - start
        # Measure for at least ~20ms (timer resolution) but never spend
        # long calibrating, however slow the modulus size is.
        if elapsed >= 0.02 or measured >= 200_000:
            break
        batch = min(batch * 2, 20_000)
    elapsed = max(time.perf_counter() - start, 1e-9)
    rate = measured / elapsed  # squarings per second on this machine
    estimate = int(rate * target_seconds)
    return max(1, min(estimate, MAX_ITERATIONS))


# ---------------------------------------------------------------------------
# HMAC-SHA256 key derivation / stream (research composition)
# ---------------------------------------------------------------------------


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF (RFC 5869) over HMAC-SHA256."""
    if not salt:
        salt = b"\x00" * hashlib.sha256().digest_size
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    output = bytearray()
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        output.extend(block)
        counter += 1
    return bytes(output[:length])


def _hmac_stream(key: bytes, label: bytes, nonce: bytes, length: int) -> bytes:
    """HMAC-SHA256 counter-mode keystream (research composition)."""
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(
            hmac.new(
                key,
                label + nonce + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
        )
        counter += 1
    return bytes(output[:length])


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _canonical_context(fields: list) -> bytes:
    """Length-prefixed canonical encoding of header fields for auth/KDF."""
    parts = [b"ghost-messages-envelope-v1"]
    for name, value in fields:
        parts.append(name.encode("ascii"))
        parts.append(len(value).to_bytes(8, "big"))
        parts.append(value)
    return b"\x00".join(parts)


# ---------------------------------------------------------------------------
# Envelope
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Envelope:
    """A sealed Ghost Messages envelope (JSON-serialisable).

    Binary fields are raw ``bytes`` in Python and base64 strings in JSON;
    the puzzle modulus/base are integers in Python and decimal strings in
    JSON (so no JSON parser can silently lose precision). Timestamps are
    integer epoch seconds; an envelope is expired when ``now >=
    expires_at``.

    Construction validates shapes and bounds but *not* authenticity —
    only :func:`open_envelope` authenticates, and it rejects any envelope
    whose fields were tampered with.
    """

    version: int
    message_id: str
    recipient_prekey_id: str
    sender_ephemeral_public_key: bytes
    puzzle_modulus: int
    puzzle_base: int
    puzzle_iterations: int
    wrapped_message_key: bytes
    nonce: bytes
    ciphertext: bytes
    tag: bytes
    created_at: int
    expires_at: int
    associated_data: bytes = b""

    def __post_init__(self) -> None:
        version = _require_int(self.version, "version")
        if version != ENVELOPE_VERSION:
            raise GhostError(f"unsupported envelope version: {version!r}")
        _require_id(self.message_id, "message_id")
        _require_id(self.recipient_prekey_id, "recipient_prekey_id")

        ephemeral = _require_bytes(
            self.sender_ephemeral_public_key, "sender_ephemeral_public_key"
        )
        if len(ephemeral) != _X25519_KEY_BYTES:
            raise GhostError("sender_ephemeral_public_key must be 32 bytes")
        object.__setattr__(self, "sender_ephemeral_public_key", ephemeral)

        modulus = _require_int(self.puzzle_modulus, "puzzle_modulus")
        if modulus % 2 == 0 or not (
            MIN_MODULUS_BITS <= modulus.bit_length() <= MAX_MODULUS_BITS
        ):
            raise GhostError(
                "puzzle_modulus must be odd with bit length between "
                f"{MIN_MODULUS_BITS} and {MAX_MODULUS_BITS}"
            )
        base = _require_int(self.puzzle_base, "puzzle_base")
        if base < 2 or base > modulus - 2:
            raise GhostError("puzzle_base must satisfy 2 <= base <= modulus - 2")
        _validate_iterations(self.puzzle_iterations, "puzzle_iterations")

        wrapped = _require_bytes(self.wrapped_message_key, "wrapped_message_key")
        if len(wrapped) != _MESSAGE_KEY_BYTES:
            raise GhostError("wrapped_message_key must be 32 bytes")
        object.__setattr__(self, "wrapped_message_key", wrapped)

        nonce = _require_bytes(self.nonce, "nonce")
        if len(nonce) != _NONCE_BYTES:
            raise GhostError(f"nonce must be {_NONCE_BYTES} bytes")
        object.__setattr__(self, "nonce", nonce)

        ciphertext = _require_bytes(self.ciphertext, "ciphertext")
        if len(ciphertext) > _MAX_PLAINTEXT_BYTES:
            raise GhostError("ciphertext is absurdly large")
        object.__setattr__(self, "ciphertext", ciphertext)

        tag = _require_bytes(self.tag, "tag")
        if len(tag) != _TAG_BYTES:
            raise GhostError("tag must be 32 bytes")
        object.__setattr__(self, "tag", tag)

        created = _require_int(self.created_at, "created_at")
        expires = _require_int(self.expires_at, "expires_at")
        if created < 0 or expires < 0:
            raise GhostError("timestamps must not be negative")
        if expires <= created:
            raise GhostError("expires_at must be after created_at")
        if expires - created > MAX_TTL_SECONDS:
            raise GhostError("envelope lifetime is absurdly long")

        associated = _require_bytes(self.associated_data, "associated_data")
        if len(associated) > _MAX_ASSOCIATED_DATA_BYTES:
            raise GhostError("associated_data is absurdly large")
        object.__setattr__(self, "associated_data", associated)

    # -- expiry -----------------------------------------------------------

    def is_expired(self, now: Optional[float] = None) -> bool:
        """True when ``now`` is at or past ``expires_at``."""
        return _resolve_now(now) >= self.expires_at

    # -- serialisation ------------------------------------------------------

    def to_dict(self) -> dict:
        """Return a JSON-serialisable dict (binary fields base64)."""

        def b64(value: bytes) -> str:
            return base64.b64encode(value).decode("ascii")

        return {
            "version": self.version,
            "message_id": self.message_id,
            "recipient_prekey_id": self.recipient_prekey_id,
            "sender_ephemeral_public_key": b64(self.sender_ephemeral_public_key),
            "puzzle_modulus": str(self.puzzle_modulus),
            "puzzle_base": str(self.puzzle_base),
            "puzzle_iterations": self.puzzle_iterations,
            "wrapped_message_key": b64(self.wrapped_message_key),
            "nonce": b64(self.nonce),
            "ciphertext": b64(self.ciphertext),
            "tag": b64(self.tag),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "associated_data": b64(self.associated_data),
        }

    def to_json(self) -> str:
        """Return the envelope as a JSON string."""
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_dict(cls, data: Any) -> "Envelope":
        """Parse and validate an envelope dict; raise GhostError if malformed."""
        if not isinstance(data, dict):
            raise GhostError("envelope must be a JSON object")
        expected = {
            "version",
            "message_id",
            "recipient_prekey_id",
            "sender_ephemeral_public_key",
            "puzzle_modulus",
            "puzzle_base",
            "puzzle_iterations",
            "wrapped_message_key",
            "nonce",
            "ciphertext",
            "tag",
            "created_at",
            "expires_at",
            "associated_data",
        }
        keys = set(data.keys())
        if keys != expected:
            missing = sorted(expected - keys)
            unknown = sorted(keys - expected)
            detail = []
            if missing:
                detail.append(f"missing fields: {', '.join(missing)}")
            if unknown:
                detail.append(f"unknown fields: {', '.join(unknown)}")
            raise GhostError("malformed envelope (" + "; ".join(detail) + ")")

        def unb64(name: str) -> bytes:
            value = data[name]
            if not isinstance(value, str):
                raise GhostError(f"{name} must be a base64 string")
            try:
                return base64.b64decode(value.encode("ascii"), validate=True)
            except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
                raise GhostError(f"{name} is not valid base64") from exc

        def bigint(name: str) -> int:
            value = data[name]
            if isinstance(value, bool):
                raise GhostError(f"{name} must be a decimal string")
            if isinstance(value, int):
                return value
            if isinstance(value, str) and value.isdigit():
                # Bound the digit count before int() so a hostile payload
                # cannot force a giant-integer parse (also keeps us clear
                # of Python's int-string conversion limit).
                if len(value) > 2000:
                    raise GhostError(f"{name} is absurdly large")
                return int(value)
            raise GhostError(f"{name} must be a decimal string")

        return cls(
            version=data["version"],
            message_id=data["message_id"],
            recipient_prekey_id=data["recipient_prekey_id"],
            sender_ephemeral_public_key=unb64("sender_ephemeral_public_key"),
            puzzle_modulus=bigint("puzzle_modulus"),
            puzzle_base=bigint("puzzle_base"),
            puzzle_iterations=data["puzzle_iterations"],
            wrapped_message_key=unb64("wrapped_message_key"),
            nonce=unb64("nonce"),
            ciphertext=unb64("ciphertext"),
            tag=unb64("tag"),
            created_at=data["created_at"],
            expires_at=data["expires_at"],
            associated_data=unb64("associated_data"),
        )

    @classmethod
    def from_json(cls, text: Union[str, bytes]) -> "Envelope":
        """Parse and validate an envelope JSON string/bytes."""
        if isinstance(text, (bytes, bytearray)):
            try:
                text = bytes(text).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise GhostError("envelope JSON is not valid UTF-8") from exc
        if not isinstance(text, str):
            raise GhostError("envelope JSON must be a string")
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError) as exc:
            raise GhostError("envelope is not valid JSON") from exc
        return cls.from_dict(data)

    # -- authentication context --------------------------------------------

    def _context(self) -> bytes:
        """Canonical encoding of every header field, bound into auth/KDF."""
        return _canonical_context(
            [
                ("version", str(self.version).encode("ascii")),
                ("message_id", self.message_id.encode("utf-8")),
                ("recipient_prekey_id", self.recipient_prekey_id.encode("utf-8")),
                ("sender_ephemeral_public_key", self.sender_ephemeral_public_key),
                ("puzzle_modulus", str(self.puzzle_modulus).encode("ascii")),
                ("puzzle_base", str(self.puzzle_base).encode("ascii")),
                ("puzzle_iterations", str(self.puzzle_iterations).encode("ascii")),
                ("nonce", self.nonce),
                ("created_at", str(self.created_at).encode("ascii")),
                ("expires_at", str(self.expires_at).encode("ascii")),
                ("associated_data", self.associated_data),
            ]
        )


# ---------------------------------------------------------------------------
# Seal / open
# ---------------------------------------------------------------------------


def _derive_wrap_key(
    shared_secret: bytes, solution: int, modulus: int, context: bytes, nonce: bytes
) -> bytes:
    """Key that wraps the message key; needs *both* secrets to derive."""
    solution_bytes = solution.to_bytes((modulus.bit_length() + 7) // 8, "big")
    return _hkdf_sha256(
        ikm=shared_secret + solution_bytes,
        salt=nonce,
        info=b"ghost-messages/wrap/v1\x00" + context,
        length=32,
    )


def _derive_payload_keys(message_key: bytes, context: bytes) -> tuple:
    enc_key = hmac.new(
        message_key, b"ghost-messages/enc/v1\x00" + context, hashlib.sha256
    ).digest()
    mac_key = hmac.new(
        message_key, b"ghost-messages/mac/v1\x00" + context, hashlib.sha256
    ).digest()
    return enc_key, mac_key


def _compute_tag(mac_key: bytes, context: bytes, wrapped: bytes, ciphertext: bytes) -> bytes:
    mac = hmac.new(mac_key, digestmod=hashlib.sha256)
    mac.update(b"ghost-messages/tag/v1\x00")
    mac.update(context)
    mac.update(len(wrapped).to_bytes(8, "big"))
    mac.update(wrapped)
    mac.update(len(ciphertext).to_bytes(8, "big"))
    mac.update(ciphertext)
    return mac.digest()


def seal_message(
    plaintext: bytes,
    recipient_public_key: bytes,
    recipient_prekey_id: str,
    delay_iterations: int = 10_000,
    ttl_seconds: float = 300,
    associated_data: bytes = b"",
    modulus_bits: int = 1024,
    now: Optional[float] = None,
) -> Envelope:
    """Seal ``plaintext`` into a time-locked, one-time-prekey envelope.

    A fresh sender ephemeral X25519 key is generated per message. The
    creator-side time-lock construction is fast (factorisation trapdoor);
    opening requires ``delay_iterations`` sequential squarings *and* the
    recipient one-time private key. ``modulus_bits`` sizes the
    demonstrative puzzle modulus (small values keep tests fast and offer
    no real delay security).

    Research toy only — see the module docstring.
    """
    plaintext = _require_bytes(plaintext, "plaintext")
    if len(plaintext) > _MAX_PLAINTEXT_BYTES:
        raise GhostError("plaintext is absurdly large")
    recipient_public_key = _require_bytes(
        recipient_public_key, "recipient_public_key"
    )
    if len(recipient_public_key) != _X25519_KEY_BYTES:
        raise GhostError("recipient_public_key must be 32 bytes")
    _require_id(recipient_prekey_id, "recipient_prekey_id")
    delay_iterations = _validate_iterations(delay_iterations, "delay_iterations")
    ttl = _validate_ttl(ttl_seconds)
    associated_data = _require_bytes(associated_data, "associated_data")
    if len(associated_data) > _MAX_ASSOCIATED_DATA_BYTES:
        raise GhostError("associated_data is absurdly large")
    modulus_bits = _validate_modulus_bits(modulus_bits)

    created_at = _resolve_now(now)
    expires_at = created_at + ttl

    ephemeral_private = secrets.token_bytes(_X25519_KEY_BYTES)
    ephemeral_public = x25519(ephemeral_private, _X25519_BASE_POINT)
    shared_secret = _x25519_shared_secret(ephemeral_private, recipient_public_key)
    del ephemeral_private

    modulus, base, solution = _create_time_lock(modulus_bits, delay_iterations)
    nonce = secrets.token_bytes(_NONCE_BYTES)
    message_id = secrets.token_hex(16)

    # Build the envelope with placeholder wrapped key/ciphertext/tag so the
    # authenticated context is derived from exactly the fields that ship.
    envelope = Envelope(
        version=ENVELOPE_VERSION,
        message_id=message_id,
        recipient_prekey_id=recipient_prekey_id,
        sender_ephemeral_public_key=ephemeral_public,
        puzzle_modulus=modulus,
        puzzle_base=base,
        puzzle_iterations=delay_iterations,
        wrapped_message_key=b"\x00" * _MESSAGE_KEY_BYTES,
        nonce=nonce,
        ciphertext=b"",
        tag=b"\x00" * _TAG_BYTES,
        created_at=created_at,
        expires_at=expires_at,
        associated_data=associated_data,
    )
    context = envelope._context()

    message_key = secrets.token_bytes(_MESSAGE_KEY_BYTES)
    wrap_key = _derive_wrap_key(shared_secret, solution, modulus, context, nonce)
    wrapped = _xor(
        message_key,
        _hmac_stream(wrap_key, b"ghost-messages/wrap-stream/v1", nonce, _MESSAGE_KEY_BYTES),
    )
    enc_key, mac_key = _derive_payload_keys(message_key, context)
    ciphertext = _xor(
        plaintext,
        _hmac_stream(enc_key, b"ghost-messages/payload-stream/v1", nonce, len(plaintext)),
    )
    tag = _compute_tag(mac_key, context, wrapped, ciphertext)
    del shared_secret, message_key, wrap_key, enc_key, mac_key

    return Envelope(
        version=ENVELOPE_VERSION,
        message_id=message_id,
        recipient_prekey_id=recipient_prekey_id,
        sender_ephemeral_public_key=ephemeral_public,
        puzzle_modulus=modulus,
        puzzle_base=base,
        puzzle_iterations=delay_iterations,
        wrapped_message_key=wrapped,
        nonce=nonce,
        ciphertext=ciphertext,
        tag=tag,
        created_at=created_at,
        expires_at=expires_at,
        associated_data=associated_data,
    )


def open_envelope(
    envelope: Union[Envelope, dict, str, bytes],
    recipient_private_key: bytes,
    now: Optional[float] = None,
    progress: Optional[Callable[[int, int], None]] = None,
) -> bytes:
    """Open an envelope with the recipient one-time private key.

    Expired envelopes are rejected *before* any sequential work.
    Otherwise this performs exactly ``puzzle_iterations`` squarings
    (reporting ``progress(done, total)``), unwraps the message key, and
    verifies the encrypt-then-MAC tag over every header field, the
    wrapped key, and the ciphertext before decrypting. Any tampering —
    ciphertext, tag, wrapped key, puzzle parameters, timestamps,
    identities, associated data — or a wrong recipient key raises
    :class:`GhostError` instead of returning plaintext.
    """
    if isinstance(envelope, (str, bytes, bytearray)):
        envelope = Envelope.from_json(envelope)
    elif isinstance(envelope, dict):
        envelope = Envelope.from_dict(envelope)
    elif not isinstance(envelope, Envelope):
        raise GhostError("envelope must be an Envelope, dict, or JSON string")

    recipient_private_key = _require_bytes(
        recipient_private_key, "recipient_private_key"
    )
    if len(recipient_private_key) != _X25519_KEY_BYTES:
        raise GhostError("recipient_private_key must be 32 bytes")
    if progress is not None and not callable(progress):
        raise GhostError("progress must be callable")

    # Expiry first: no sequential work is spent on a dead envelope.
    if envelope.is_expired(now):
        raise GhostError("envelope has expired")

    shared_secret = _x25519_shared_secret(
        recipient_private_key, envelope.sender_ephemeral_public_key
    )
    solution = solve_time_lock(
        envelope.puzzle_modulus,
        envelope.puzzle_base,
        envelope.puzzle_iterations,
        progress=progress,
    )
    context = envelope._context()
    wrap_key = _derive_wrap_key(
        shared_secret, solution, envelope.puzzle_modulus, context, envelope.nonce
    )
    message_key = _xor(
        envelope.wrapped_message_key,
        _hmac_stream(
            wrap_key, b"ghost-messages/wrap-stream/v1", envelope.nonce, _MESSAGE_KEY_BYTES
        ),
    )
    enc_key, mac_key = _derive_payload_keys(message_key, context)
    expected_tag = _compute_tag(
        mac_key, context, envelope.wrapped_message_key, envelope.ciphertext
    )
    if not hmac.compare_digest(expected_tag, envelope.tag):
        raise GhostError(
            "envelope authentication failed (tampered envelope or wrong key)"
        )
    plaintext = _xor(
        envelope.ciphertext,
        _hmac_stream(
            enc_key,
            b"ghost-messages/payload-stream/v1",
            envelope.nonce,
            len(envelope.ciphertext),
        ),
    )
    del shared_secret, message_key, wrap_key, enc_key, mac_key
    return plaintext
