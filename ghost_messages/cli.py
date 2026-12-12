"""Command-line interface for Ghost Messages.

Research toy -- not secure messaging.  This prototype demonstrates
protocol mechanics (RSW-style time-lock puzzles, one-time recipient
prekeys, read-once relay semantics).  It has not been audited and must
not be used to protect real secrets.  Time-locking is not trusted
deletion: a recipient can always copy plaintext or keys before deletion.

The cryptographic core (``ghost_messages.core``, Slice A) is imported
lazily inside each command function so that this module -- and therefore
``--help`` and ``inspect`` -- works standalone even before the core is
present.  This module implements no cryptography of its own; the only
arithmetic here is a clearly labelled repeated-squaring fallback used by
the benchmark harness when the core is unavailable, purely so the
benchmark JSON schema can be exercised standalone.

Exit codes: ``0`` success, ``2`` expected protocol/user error,
``1`` unexpected failure.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import importlib
import inspect as _inspect
import json
import os
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

__all__ = ["main", "run_benchmark", "CLIError"]

RESEARCH_TOY_WARNING = (
    "RESEARCH TOY: Ghost Messages is an unaudited prototype, not secure "
    "messaging. Do not protect real secrets with it."
)

RECIPIENT_FORMAT = "ghost-messages/recipient-private-key"
RECIPIENT_FORMAT_VERSION = 1

# Sanity bounds for user-supplied parameters.  The core enforces its own
# (possibly stricter) limits and raises GhostError for absurd values;
# these bounds only stop obviously accidental hangs / nonsense input.
MAX_DELAY_ITERATIONS = 100_000_000
MAX_TTL_SECONDS = 10 * 365 * 24 * 3600
MIN_MODULUS_BITS = 64
MAX_MODULUS_BITS = 8192

_AUTO = object()  # sentinel: "load the real core if available"


class CLIError(Exception):
    """An expected protocol/user error; reported with exit code 2."""


class _UsageError(CLIError):
    """argparse usage error, converted so main() can return 2."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # noqa: D102 - argparse hook
        raise _UsageError(f"{message}\n{self.format_usage().strip()}")


# ---------------------------------------------------------------------------
# Lazy core loading
# ---------------------------------------------------------------------------

_CORE_NAMES = (
    "GhostError",
    "Envelope",
    "OneTimePrekey",
    "seal_message",
    "open_envelope",
    "solve_time_lock",
)


def _load_core() -> Any:
    """Import the Slice A core lazily.

    Prefers ``ghost_messages.core``; falls back to the public names
    exported from the ``ghost_messages`` package.  Raises CLIError with a
    clear message when neither is available (standalone checkout).
    """
    try:
        return importlib.import_module("ghost_messages.core")
    except ModuleNotFoundError as exc:
        if exc.name not in ("ghost_messages.core", "ghost_messages"):
            raise CLIError(
                f"core module failed to import a dependency: {exc}"
            ) from exc
    package = importlib.import_module("ghost_messages")
    if all(hasattr(package, name) for name in _CORE_NAMES):
        return package
    raise CLIError(
        "the Ghost Messages core (ghost_messages.core) is not available "
        "in this checkout, so this command cannot run yet. "
        "('inspect' and '--help' work without it.)"
    )


def _core_error_types(core: Any) -> tuple[type[BaseException], ...]:
    ghost_error = getattr(core, "GhostError", None)
    if isinstance(ghost_error, type) and issubclass(ghost_error, BaseException):
        return (ghost_error,)
    return ()


def _accepts(func: Callable[..., Any], name: str) -> bool:
    """True if ``func`` accepts keyword ``name`` (or **kwargs)."""
    try:
        params = _inspect.signature(func).parameters
    except (TypeError, ValueError):
        return False
    if name in params:
        return True
    return any(p.kind is _inspect.Parameter.VAR_KEYWORD for p in params.values())


# ---------------------------------------------------------------------------
# Recipient key file encoding
#
# The core's key/id types are preserved exactly: bytes are stored base64,
# strings as-is, ints as decimal strings, each tagged with an
# "<field>_encoding" sibling so the value handed back to the core has the
# same type the core originally produced.
# ---------------------------------------------------------------------------


def _encode_value(value: Any) -> tuple[Any, str]:
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode("ascii"), "base64-bytes"
    if isinstance(value, str):
        return value, "utf-8-string"
    if isinstance(value, bool):  # before int: bool is an int subclass
        raise CLIError(f"unsupported key/id type: {type(value).__name__}")
    if isinstance(value, int):
        return str(value), "decimal-int"
    raise CLIError(f"unsupported key/id type: {type(value).__name__}")


def _decode_value(value: Any, encoding: Any, field: str) -> Any:
    if encoding in (None, "utf-8-string"):
        if not isinstance(value, str):
            raise CLIError(f"recipient file field {field!r} must be a string")
        return value
    if encoding == "base64-bytes":
        if not isinstance(value, str):
            raise CLIError(f"recipient file field {field!r} must be base64 text")
        try:
            return base64.b64decode(value.encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError) as exc:
            raise CLIError(
                f"recipient file field {field!r} is not valid base64"
            ) from exc
    if encoding == "decimal-int":
        try:
            return int(str(value), 10)
        except ValueError as exc:
            raise CLIError(
                f"recipient file field {field!r} is not a decimal integer"
            ) from exc
    raise CLIError(f"recipient file field {field!r} has unknown encoding {encoding!r}")


def _read_json_file(path: str, what: str) -> Any:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise CLIError(f"{what} file not found: {path}") from exc
    except OSError as exc:
        raise CLIError(f"cannot read {what} file {path}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise CLIError(f"{what} file {path} is not valid JSON: {exc}") from exc


def _read_recipient(path: str, *, include_private: bool) -> dict[str, Any]:
    """Read a recipient key file.

    With ``include_private=False`` (the seal path) only the public fields
    are decoded; the private key field is never touched, so sealing works
    from a public-only copy and cannot leak private material.
    """
    data = _read_json_file(path, "recipient")
    if not isinstance(data, dict):
        raise CLIError(f"recipient file {path} must contain a JSON object")
    fmt = data.get("format")
    if fmt is not None and fmt != RECIPIENT_FORMAT:
        raise CLIError(f"recipient file {path} has unknown format {fmt!r}")
    result: dict[str, Any] = {}
    for field in ("prekey_id", "public_key"):
        if field not in data:
            raise CLIError(f"recipient file {path} is missing {field!r}")
        result[field] = _decode_value(
            data[field], data.get(f"{field}_encoding"), field
        )
    if include_private:
        if "private_key" not in data:
            raise CLIError(
                f"recipient file {path} has no 'private_key' field; "
                "opening requires the private recipient file from keygen"
            )
        result["private_key"] = _decode_value(
            data["private_key"], data.get("private_key_encoding"), "private_key"
        )
    return result


def _write_text_file(path: str, text: str, *, force: bool, private: bool = False) -> None:
    target = Path(path)
    if target.exists() and not force:
        raise CLIError(
            f"refusing to overwrite existing file: {path} "
            "(pass --force to replace it)"
        )
    try:
        if private:
            # Create with owner-only permissions from the start so the
            # private key is never briefly world-readable.
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            fd = os.open(target, flags, 0o600)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
        else:
            target.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise CLIError(f"cannot write file {path}: {exc}") from exc


def _envelope_to_json(envelope: Any) -> str:
    to_json = getattr(envelope, "to_json", None)
    if callable(to_json):
        text = to_json()
        if isinstance(text, bytes):
            text = text.decode("utf-8")
        return str(text)
    to_dict = getattr(envelope, "to_dict", None)
    if callable(to_dict):
        return json.dumps(to_dict(), indent=2, sort_keys=True)
    raise CLIError("core Envelope provides neither to_json() nor to_dict()")


def _envelope_from_text(core: Any, text: str, path: str) -> Any:
    envelope_cls = getattr(core, "Envelope", None)
    if envelope_cls is None:
        raise CLIError("core does not expose Envelope")
    from_json = getattr(envelope_cls, "from_json", None)
    if callable(from_json):
        return from_json(text)
    from_dict = getattr(envelope_cls, "from_dict", None)
    if callable(from_dict):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CLIError(f"envelope file {path} is not valid JSON: {exc}") from exc
        return from_dict(data)
    raise CLIError("core Envelope provides neither from_json() nor from_dict()")


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _check_iterations(value: int, flag: str = "--delay-iterations") -> int:
    if value < 0:
        raise CLIError(f"{flag} must be >= 0, got {value}")
    if value > MAX_DELAY_ITERATIONS:
        raise CLIError(
            f"{flag}={value} exceeds the CLI sanity cap of "
            f"{MAX_DELAY_ITERATIONS}; refusing to start work that large"
        )
    return value


def _check_ttl(value: int) -> int:
    if value <= 0:
        raise CLIError(f"--ttl-seconds must be > 0, got {value}")
    if value > MAX_TTL_SECONDS:
        raise CLIError(f"--ttl-seconds={value} is unreasonably large")
    return value


def _check_modulus_bits(value: int) -> int:
    if not (MIN_MODULUS_BITS <= value <= MAX_MODULUS_BITS):
        raise CLIError(
            f"--modulus-bits must be between {MIN_MODULUS_BITS} and "
            f"{MAX_MODULUS_BITS}, got {value}"
        )
    return value


def _parse_iterations_list(text: str) -> list[int]:
    values: list[int] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            value = int(part, 10)
        except ValueError as exc:
            raise CLIError(
                f"--iterations must be a comma-separated list of integers, "
                f"got {text!r}"
            ) from exc
        values.append(_check_iterations(value, "--iterations"))
    if not values:
        raise CLIError("--iterations must name at least one iteration count")
    return values


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def _cmd_keygen(args: argparse.Namespace) -> int:
    core = _load_core()
    prekey_cls = getattr(core, "OneTimePrekey", None)
    if prekey_cls is None or not callable(getattr(prekey_cls, "generate", None)):
        raise CLIError("core does not expose OneTimePrekey.generate()")
    try:
        prekey = prekey_cls.generate()
    except _core_error_types(core) as exc:
        raise CLIError(str(exc)) from exc

    public_key, public_enc = _encode_value(prekey.public_key)
    private_key, private_enc = _encode_value(prekey.private_key)
    prekey_id, prekey_id_enc = _encode_value(prekey.prekey_id)
    record = {
        "format": RECIPIENT_FORMAT,
        "version": RECIPIENT_FORMAT_VERSION,
        "warning": (
            "PRIVATE KEY MATERIAL -- keep this file secret and delete it "
            "after the one-time prekey is used. " + RESEARCH_TOY_WARNING
        ),
        "prekey_id": prekey_id,
        "prekey_id_encoding": prekey_id_enc,
        "public_key": public_key,
        "public_key_encoding": public_enc,
        "private_key": private_key,
        "private_key_encoding": private_enc,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _write_text_file(
        args.out,
        json.dumps(record, indent=2, sort_keys=True) + "\n",
        force=args.force,
        private=True,
    )
    # Never print the private key; stdout carries only safe metadata.
    print(
        json.dumps(
            {"recipient_file": args.out, "prekey_id": str(prekey.prekey_id)},
            indent=2,
        )
    )
    print(
        "warning: wrote a PRIVATE one-time prekey file to "
        f"{args.out} (permissions 0600). Keep it secret, share only the "
        "public fields with senders, and delete it after use. "
        + RESEARCH_TOY_WARNING,
        file=sys.stderr,
    )
    return 0


def _cmd_seal(args: argparse.Namespace) -> int:
    _check_iterations(args.delay_iterations)
    _check_ttl(args.ttl_seconds)
    if args.message is not None and args.message_file is not None:
        raise CLIError("pass only one of --message and --message-file")
    if args.message_file is not None:
        try:
            message = Path(args.message_file).read_bytes()
        except OSError as exc:
            raise CLIError(f"cannot read message file {args.message_file}: {exc}") from exc
    elif args.message is not None:
        message = args.message.encode("utf-8")
    else:
        raise CLIError("seal requires --message TEXT or --message-file PATH")
    associated_data = (args.associated_data or "").encode("utf-8")

    # Public fields only: the private key in the recipient file (if any)
    # is never decoded on this path.
    recipient = _read_recipient(args.recipient, include_private=False)

    core = _load_core()
    seal_message = getattr(core, "seal_message", None)
    if not callable(seal_message):
        raise CLIError("core does not expose seal_message()")
    kwargs: dict[str, Any] = {
        "recipient_public_key": recipient["public_key"],
        "recipient_prekey_id": recipient["prekey_id"],
        "delay_iterations": args.delay_iterations,
        "ttl_seconds": args.ttl_seconds,
    }
    if _accepts(seal_message, "associated_data"):
        kwargs["associated_data"] = associated_data
    elif associated_data:
        raise CLIError(
            "core seal_message() does not accept associated_data; "
            "refusing to silently drop --associated-data"
        )
    if args.modulus_bits is not None:
        _check_modulus_bits(args.modulus_bits)
        if not _accepts(seal_message, "modulus_bits"):
            raise CLIError(
                "core seal_message() does not accept modulus_bits; "
                "the core chooses the puzzle modulus size"
            )
        kwargs["modulus_bits"] = args.modulus_bits
    try:
        envelope = seal_message(message, **kwargs)
    except _core_error_types(core) as exc:
        raise CLIError(str(exc)) from exc

    text = _envelope_to_json(envelope)
    if not text.endswith("\n"):
        text += "\n"
    _write_text_file(args.out, text, force=args.force)
    summary: dict[str, Any] = {
        "envelope_file": args.out,
        "envelope_bytes": len(text.encode("utf-8")),
        "delay_iterations": args.delay_iterations,
        "ttl_seconds": args.ttl_seconds,
    }
    message_id = _envelope_field(_safe_json(text), ("message_id", "id"))
    if isinstance(message_id, str):
        summary["message_id"] = message_id
    print(json.dumps(summary, indent=2))
    print(RESEARCH_TOY_WARNING, file=sys.stderr)
    return 0


def _cmd_open(args: argparse.Namespace) -> int:
    recipient = _read_recipient(args.recipient, include_private=True)
    try:
        envelope_text = Path(args.envelope).read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise CLIError(f"envelope file not found: {args.envelope}") from exc
    except OSError as exc:
        raise CLIError(f"cannot read envelope file {args.envelope}: {exc}") from exc

    # Cheap pre-check so a mismatched prekey fails before the sequential
    # work, when both ids are plain strings and therefore comparable.
    envelope_data = _safe_json(envelope_text)
    envelope_prekey_id = _envelope_field(
        envelope_data, ("recipient_prekey_id", "prekey_id", "recipient_id")
    )
    if (
        isinstance(envelope_prekey_id, str)
        and isinstance(recipient["prekey_id"], str)
        and envelope_prekey_id != recipient["prekey_id"]
    ):
        raise CLIError(
            "envelope is addressed to a different one-time prekey "
            f"({envelope_prekey_id!r}) than the recipient file "
            f"({recipient['prekey_id']!r})"
        )

    core = _load_core()
    open_envelope = getattr(core, "open_envelope", None)
    if not callable(open_envelope):
        raise CLIError("core does not expose open_envelope()")
    try:
        envelope = _envelope_from_text(core, envelope_text, args.envelope)
    except _core_error_types(core) as exc:
        raise CLIError(str(exc)) from exc

    kwargs: dict[str, Any] = {"recipient_private_key": recipient["private_key"]}
    if args.progress and _accepts(open_envelope, "progress"):
        def _progress(done: int, total: int) -> None:
            print(
                f"\rsequential work: {done}/{total} squarings",
                end="",
                file=sys.stderr,
                flush=True,
            )

        kwargs["progress"] = _progress
    try:
        plaintext = open_envelope(envelope, **kwargs)
    except _core_error_types(core) as exc:
        raise CLIError(str(exc)) from exc
    finally:
        if args.progress:
            print(file=sys.stderr)

    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    elif isinstance(plaintext, bytearray):
        plaintext = bytes(plaintext)
    if not isinstance(plaintext, bytes):
        raise CLIError("core open_envelope() did not return bytes")
    # Plaintext only on stdout; never any key material.
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        buffer.write(plaintext)
        if sys.stdout.isatty() and plaintext and not plaintext.endswith(b"\n"):
            buffer.write(b"\n")
        buffer.flush()
    else:  # pragma: no cover - stdout replaced by a text stream in tests
        sys.stdout.write(plaintext.decode("utf-8", errors="replace"))
    print(
        "note: the one-time prekey in the recipient file should now be "
        "deleted; this CLI does not delete it for you. "
        + RESEARCH_TOY_WARNING,
        file=sys.stderr,
    )
    return 0


# ---------------------------------------------------------------------------
# inspect: safe metadata only, no core required
# ---------------------------------------------------------------------------


def _safe_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None


def _envelope_field(data: Any, names: Sequence[str]) -> Any:
    """Look up a field at the top level or in a nested puzzle dict."""
    if not isinstance(data, dict):
        return None
    for name in names:
        if name in data:
            return data[name]
    for nested_name in ("puzzle", "time_lock", "timelock", "lock"):
        nested = data.get(nested_name)
        if isinstance(nested, dict):
            for name in names:
                if name in nested:
                    return nested[name]
    return None


def _as_int(value: Any) -> Optional[int]:
    """Best-effort integer decoding for puzzle parameters in JSON."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            if text.lower().startswith("0x"):
                return int(text, 16)
            if text.isdigit() or (text[0] == "-" and text[1:].isdigit()):
                return int(text, 10)
        except ValueError:
            return None
        try:
            raw = base64.b64decode(text.encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError):
            return None
        return int.from_bytes(raw, "big") if raw else None
    return None


def _b64_length(value: Any) -> Optional[int]:
    if isinstance(value, str):
        try:
            return len(base64.b64decode(value.encode("ascii"), validate=True))
        except (binascii.Error, UnicodeEncodeError):
            return None
    if isinstance(value, (list, tuple)):
        return len(value)
    return None


def _parse_timestamp(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            pass
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    return None


def _inspect_envelope(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise CLIError("envelope file must contain a JSON object")
    info: dict[str, Any] = {"research_toy_warning": RESEARCH_TOY_WARNING}

    version = _envelope_field(data, ("version", "format_version"))
    if version is not None:
        info["version"] = version
    for label, names in (
        ("message_id", ("message_id", "id")),
        ("recipient_prekey_id", ("recipient_prekey_id", "prekey_id", "recipient_id")),
    ):
        value = _envelope_field(data, names)
        if isinstance(value, str):
            info[label] = value

    iterations = _as_int(
        _envelope_field(
            data,
            ("delay_iterations", "iterations", "puzzle_iterations",
             "time_lock_iterations"),
        )
    )
    if iterations is not None:
        info["delay_iterations"] = iterations

    modulus = _as_int(_envelope_field(data, ("modulus", "puzzle_modulus", "n")))
    modulus_bits = _as_int(_envelope_field(data, ("modulus_bits",)))
    if modulus is not None and modulus > 0:
        info["modulus_bits"] = modulus.bit_length()
        # A short fingerprint identifies the puzzle without dumping it.
        info["modulus_sha256_prefix"] = hashlib.sha256(
            modulus.to_bytes((modulus.bit_length() + 7) // 8, "big")
        ).hexdigest()[:16]
    elif modulus_bits is not None:
        info["modulus_bits"] = modulus_bits

    for label, names in (
        ("created_at", ("created_at", "created", "issued_at")),
        ("expires_at", ("expires_at", "expires", "expiry", "valid_until")),
    ):
        value = _envelope_field(data, names)
        if value is not None:
            info[label] = value
    expires_ts = _parse_timestamp(info.get("expires_at"))
    if expires_ts is not None:
        info["expired"] = time.time() >= expires_ts

    # Sizes only for binary fields: never ciphertext, wrapped keys, tags,
    # nonces, ephemeral keys, or associated-data contents.
    for label, names in (
        ("ciphertext_bytes", ("ciphertext", "cipher_text", "payload")),
        ("wrapped_message_key_bytes", ("wrapped_message_key", "wrapped_key")),
        ("nonce_bytes", ("nonce",)),
        ("tag_bytes", ("tag", "auth_tag", "mac")),
        ("sender_ephemeral_public_key_bytes",
         ("sender_ephemeral_public_key", "ephemeral_public_key")),
        ("associated_data_bytes", ("associated_data", "aad")),
    ):
        length = _b64_length(_envelope_field(data, names))
        if length is not None:
            info[label] = length
    return info


def _cmd_inspect(args: argparse.Namespace) -> int:
    data = _read_json_file(args.envelope, "envelope")
    print(json.dumps(_inspect_envelope(data), indent=2))
    return 0


# ---------------------------------------------------------------------------
# Benchmark harness
# ---------------------------------------------------------------------------


def _fallback_solve(modulus: int, base: int, iterations: int) -> int:
    """Local repeated squaring, ONLY for standalone benchmark schema tests.

    This is not a crypto core: the modulus is a deterministic odd
    composite with no trapdoor, used solely to time sequential squaring
    when ``ghost_messages.core`` is unavailable.  Lock/envelope figures
    are reported as null in this mode rather than fabricated.
    """
    value = base % modulus
    for _ in range(iterations):
        value = (value * value) % modulus
    return value


def _fallback_modulus(modulus_bits: int) -> int:
    half = modulus_bits // 2
    modulus = ((1 << half) - 1) * ((1 << (modulus_bits - half)) + 1)
    # Nudge to exactly the requested bit length while staying odd.
    while modulus.bit_length() < modulus_bits:
        modulus = (modulus << 1) | 1
    while modulus.bit_length() > modulus_bits:
        modulus >>= 1
        modulus |= 1
    return modulus


def _measure_modulus_generation(core: Any, modulus_bits: int) -> Optional[float]:
    """Time one-time prime/modulus generation if the core exposes it.

    Returns None when the core has no such helper; in that case lock
    timing necessarily includes per-envelope modulus generation and the
    methodology notes say so instead of inventing a split.
    """
    for name in (
        "generate_modulus",
        "generate_rsa_modulus",
        "make_modulus",
        "generate_puzzle_modulus",
    ):
        func = getattr(core, name, None)
        if not callable(func):
            continue
        start = time.perf_counter()
        try:
            if _accepts(func, "modulus_bits"):
                func(modulus_bits=modulus_bits)
            elif _accepts(func, "bits"):
                func(bits=modulus_bits)
            else:
                func()
        except Exception:
            return None
        return time.perf_counter() - start
    return None


def run_benchmark(
    iterations_list: Sequence[int],
    modulus_bits: int = 1024,
    *,
    repeats: int = 1,
    message_bytes: int = 64,
    core: Any = _AUTO,
) -> dict[str, Any]:
    """Measure lock / unlock / solve timings; return a JSON-ready dict.

    With the core available each row seals and opens a real envelope
    through ``seal_message`` / ``open_envelope`` and additionally times
    the pure repeated-squaring solve via ``solve_time_lock`` using the
    puzzle parameters read back from the envelope.  Without the core, a
    clearly labelled standalone fallback times local repeated squaring
    only and reports lock/envelope figures as null.

    ``core`` may be injected (tests pass a fake core module, or None to
    force the fallback); by default the real core is loaded lazily.
    """
    _check_modulus_bits(modulus_bits)
    if repeats < 1:
        raise CLIError("--repeats must be >= 1")
    if message_bytes < 0:
        raise CLIError("--message-bytes must be >= 0")
    checked = [_check_iterations(int(v), "--iterations") for v in iterations_list]
    if not checked:
        raise CLIError("--iterations must name at least one iteration count")

    if core is _AUTO:
        try:
            core = _load_core()
        except CLIError:
            core = None

    methodology = [
        "Each row seals and opens one envelope per repeat through the "
        "core API; reported times are medians over the repeats.",
        "lock_seconds is total seal_message wall time. Unless "
        "modulus_generation_seconds is non-null, it includes per-envelope "
        "prime/modulus generation, puzzle construction via the "
        "factorisation trapdoor, key agreement and payload encryption; "
        "the core API does not expose those phases separately.",
        "unlock_seconds is total open_envelope wall time (expiry check, "
        "sequential squaring, key agreement, authentication/decryption).",
        "solve_seconds isolates the repeated-squaring work by timing "
        "solve_time_lock on the modulus/base/iterations read back from "
        "the sealed envelope.",
        "envelope_bytes is the UTF-8 length of the envelope JSON.",
        "Timings are single-machine wall-clock measurements "
        "(time.perf_counter); hardware speed varies, so iteration counts "
        "do not translate to a fixed delay on other machines.",
    ]
    caveats = [
        RESEARCH_TOY_WARNING,
        "Parameters are demonstrative; a 1024-bit modulus is far below "
        "modern RSA guidance and is used only to keep the toy fast.",
        "Sequential-work delay assumes the opener cannot parallelise "
        "repeated squaring and has no faster hardware; it is a work "
        "requirement, not a trusted clock or trusted deletion.",
    ]

    rows: list[dict[str, Any]] = []
    actual_modulus_bits: Optional[int] = None
    modulus_generation_seconds: Optional[float] = None

    if core is None:
        methodology.insert(
            0,
            "STANDALONE FALLBACK mode: no envelope was sealed or opened; "
            "the seal/open methodology below does not apply to this run. "
            "Only local repeated squaring was timed.",
        )
        caveats.append(
            "STANDALONE FALLBACK: ghost_messages.core was unavailable, so "
            "only local repeated squaring over a deterministic odd "
            "composite modulus was timed. lock_seconds and "
            "envelope_bytes are null -- not measured -- rather than "
            "fabricated. Re-run with the core present for real figures."
        )
        modulus = _fallback_modulus(modulus_bits)
        actual_modulus_bits = modulus.bit_length()
        for iterations in checked:
            solve_samples = []
            for _ in range(repeats):
                start = time.perf_counter()
                _fallback_solve(modulus, 2, iterations)
                solve_samples.append(time.perf_counter() - start)
            solve_seconds = statistics.median(solve_samples)
            rows.append(
                {
                    "iterations": iterations,
                    "lock_seconds": None,
                    "unlock_seconds": solve_seconds,
                    "solve_seconds": solve_seconds,
                    "envelope_bytes": None,
                    "modulus_bits": actual_modulus_bits,
                }
            )
        mode = "standalone-fallback"
    else:
        mode = "core"
        seal_message = getattr(core, "seal_message", None)
        open_envelope = getattr(core, "open_envelope", None)
        prekey_cls = getattr(core, "OneTimePrekey", None)
        if not callable(seal_message) or not callable(open_envelope) or prekey_cls is None:
            raise CLIError(
                "core does not expose seal_message/open_envelope/OneTimePrekey"
            )
        modulus_generation_seconds = _measure_modulus_generation(core, modulus_bits)
        if modulus_generation_seconds is not None:
            methodology.append(
                "modulus_generation_seconds is a separate one-time "
                "measurement of prime/modulus generation at the requested "
                "size; estimated_puzzle_construction_seconds per row is "
                "lock_seconds minus that figure (floored at 0) and is an "
                "estimate, since each seal generates its own modulus."
            )
        message = b"g" * message_bytes
        seal_accepts_bits = _accepts(seal_message, "modulus_bits")
        if not seal_accepts_bits:
            caveats.append(
                "core seal_message() does not accept modulus_bits, so the "
                "core chose the modulus size; modulus_bits reports the "
                "size read back from the envelope when available, and "
                "requested_modulus_bits records what was asked for."
            )
        for iterations in checked:
            lock_samples: list[float] = []
            unlock_samples: list[float] = []
            solve_samples: list[float] = []
            envelope_bytes: Optional[int] = None
            row_modulus_bits: Optional[int] = None
            for _ in range(repeats):
                try:
                    prekey = prekey_cls.generate()
                    seal_kwargs: dict[str, Any] = {
                        "recipient_public_key": prekey.public_key,
                        "recipient_prekey_id": prekey.prekey_id,
                        "delay_iterations": iterations,
                        # Generous TTL so a slow solve cannot expire the
                        # envelope mid-benchmark.
                        "ttl_seconds": 3600,
                    }
                    if _accepts(seal_message, "associated_data"):
                        seal_kwargs["associated_data"] = b"ghost-messages-bench"
                    if seal_accepts_bits:
                        seal_kwargs["modulus_bits"] = modulus_bits
                    start = time.perf_counter()
                    envelope = seal_message(message, **seal_kwargs)
                    lock_samples.append(time.perf_counter() - start)

                    envelope_text = _envelope_to_json(envelope)
                    envelope_bytes = len(envelope_text.encode("utf-8"))
                    envelope_data = _safe_json(envelope_text)
                    modulus = _as_int(
                        _envelope_field(envelope_data, ("modulus", "puzzle_modulus", "n"))
                    )
                    base = _as_int(
                        _envelope_field(envelope_data, ("base", "puzzle_base", "g"))
                    )
                    if modulus is not None and modulus > 0:
                        row_modulus_bits = modulus.bit_length()
                    solve_time_lock = getattr(core, "solve_time_lock", None)
                    if (
                        callable(solve_time_lock)
                        and modulus is not None
                        and base is not None
                    ):
                        start = time.perf_counter()
                        solve_time_lock(modulus, base, iterations)
                        solve_samples.append(time.perf_counter() - start)

                    start = time.perf_counter()
                    plaintext = open_envelope(
                        envelope, recipient_private_key=prekey.private_key
                    )
                    unlock_samples.append(time.perf_counter() - start)
                except _core_error_types(core) as exc:
                    raise CLIError(str(exc)) from exc
                if plaintext != message:
                    raise CLIError(
                        "benchmark round-trip failed: opened plaintext "
                        "does not match the sealed message"
                    )
            lock_seconds = statistics.median(lock_samples)
            row: dict[str, Any] = {
                "iterations": iterations,
                "lock_seconds": lock_seconds,
                "unlock_seconds": statistics.median(unlock_samples),
                "solve_seconds": (
                    statistics.median(solve_samples) if solve_samples else None
                ),
                "envelope_bytes": envelope_bytes,
                "modulus_bits": row_modulus_bits,
            }
            if modulus_generation_seconds is not None:
                row["estimated_puzzle_construction_seconds"] = max(
                    lock_seconds - modulus_generation_seconds, 0.0
                )
            rows.append(row)
            if row_modulus_bits is not None:
                actual_modulus_bits = row_modulus_bits

    return {
        "benchmark": "ghost-messages",
        "version": 1,
        "mode": mode,
        "research_toy_warning": RESEARCH_TOY_WARNING,
        "modulus_bits": (
            actual_modulus_bits if actual_modulus_bits is not None else modulus_bits
        ),
        "requested_modulus_bits": modulus_bits,
        "modulus_generation_seconds": modulus_generation_seconds,
        "repeats": repeats,
        "message_bytes": message_bytes,
        "rows": rows,
        "methodology": methodology,
        "caveats": caveats,
    }


def _cmd_bench(args: argparse.Namespace) -> int:
    iterations = _parse_iterations_list(args.iterations)
    _check_modulus_bits(args.modulus_bits)
    result = run_benchmark(
        iterations,
        args.modulus_bits,
        repeats=args.repeats,
        message_bytes=args.message_bytes,
    )
    if result["mode"] == "standalone-fallback":
        print(
            "warning: core unavailable; benchmark ran in standalone "
            "fallback mode (see caveats in the JSON output).",
            file=sys.stderr,
        )
    text = json.dumps(result, indent=2) + "\n"
    if args.out:
        _write_text_file(args.out, text, force=args.force)
        print(json.dumps({"benchmark_file": args.out}, indent=2))
    else:
        sys.stdout.write(text)
    return 0


# ---------------------------------------------------------------------------
# Argument parsing / entry point
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="ghost_messages",
        description=(
            "Ghost Messages CLI: seal messages behind sequential work, "
            "bound to a one-time recipient prekey, with expiry. "
            + RESEARCH_TOY_WARNING
        ),
        epilog=(
            "Exit codes: 0 success, 2 expected protocol/user error, "
            "1 unexpected failure. Time-locking is not trusted deletion: "
            "a recipient can copy plaintext or keys before deletion."
        ),
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="show a traceback for unexpected failures (exit code 1)",
    )
    sub = parser.add_subparsers(dest="command", parser_class=_Parser)

    p_keygen = sub.add_parser(
        "keygen",
        help="generate a one-time recipient prekey file (contains a private key)",
        description=(
            "Generate a one-time recipient prekey and write it to a "
            "clearly labelled private-key JSON file (permissions 0600). "
            "The private key is never printed. Share only the public "
            "fields with senders. " + RESEARCH_TOY_WARNING
        ),
    )
    p_keygen.add_argument("--out", required=True, help="recipient JSON file to write")
    p_keygen.add_argument(
        "--force", action="store_true", help="overwrite --out if it exists"
    )
    p_keygen.set_defaults(func=_cmd_keygen)

    p_seal = sub.add_parser(
        "seal",
        help="seal a message to a recipient's one-time prekey",
        description=(
            "Seal a message into an envelope JSON file. Only the public "
            "fields of the recipient file are read. " + RESEARCH_TOY_WARNING
        ),
    )
    p_seal.add_argument("--recipient", required=True, help="recipient JSON file")
    p_seal.add_argument("--message", help="message text (UTF-8)")
    p_seal.add_argument(
        "--message-file",
        help="read message bytes from this file instead of --message",
    )
    p_seal.add_argument(
        "--delay-iterations",
        type=int,
        default=10_000,
        help="sequential squarings required to open (default: 10000)",
    )
    p_seal.add_argument(
        "--ttl-seconds",
        type=int,
        default=300,
        help="envelope lifetime in seconds (default: 300)",
    )
    p_seal.add_argument(
        "--associated-data",
        default="",
        help="authenticated context string bound to the envelope (not encrypted)",
    )
    p_seal.add_argument(
        "--modulus-bits",
        type=int,
        default=None,
        help="puzzle modulus size, if the core supports choosing it",
    )
    p_seal.add_argument("--out", required=True, help="envelope JSON file to write")
    p_seal.add_argument(
        "--force", action="store_true", help="overwrite --out if it exists"
    )
    p_seal.set_defaults(func=_cmd_seal)

    p_inspect = sub.add_parser(
        "inspect",
        help="print safe envelope metadata (no ciphertext or key material)",
        description=(
            "Print safe metadata about an envelope: ids, version, "
            "iterations, modulus size/fingerprint, timestamps, expiry, "
            "and binary field sizes. Never prints ciphertext, wrapped "
            "keys, tags, or associated-data contents."
        ),
    )
    p_inspect.add_argument("--envelope", required=True, help="envelope JSON file")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_open = sub.add_parser(
        "open",
        help="open an envelope with the recipient private prekey",
        description=(
            "Open an envelope: checks expiry, performs the sequential "
            "work, authenticates, and prints the plaintext to stdout. "
            "Never prints key material. Delete the recipient file "
            "afterwards -- the prekey is one-time. " + RESEARCH_TOY_WARNING
        ),
    )
    p_open.add_argument("--recipient", required=True, help="recipient JSON file")
    p_open.add_argument("--envelope", required=True, help="envelope JSON file")
    p_open.add_argument(
        "--progress",
        action="store_true",
        help="report sequential-work progress on stderr",
    )
    p_open.set_defaults(func=_cmd_open)

    p_bench = sub.add_parser(
        "bench",
        help="benchmark lock/unlock/solve timings as JSON",
        description=(
            "Benchmark sealing, opening, and pure repeated-squaring "
            "solve times across iteration counts. Output is JSON with "
            "methodology and caveats. " + RESEARCH_TOY_WARNING
        ),
    )
    p_bench.add_argument(
        "--iterations",
        default="0,1000,10000",
        help="comma-separated iteration counts (default: 0,1000,10000)",
    )
    p_bench.add_argument(
        "--modulus-bits",
        type=int,
        default=1024,
        help="puzzle modulus size in bits (default: 1024)",
    )
    p_bench.add_argument(
        "--repeats",
        type=int,
        default=1,
        help="repeats per row; reported times are medians (default: 1)",
    )
    p_bench.add_argument(
        "--message-bytes",
        type=int,
        default=64,
        help="benchmark message size in bytes (default: 64)",
    )
    p_bench.add_argument("--out", help="write benchmark JSON to this file")
    p_bench.add_argument(
        "--force", action="store_true", help="overwrite --out if it exists"
    )
    p_bench.set_defaults(func=_cmd_bench)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point.  Returns 0, 2 (expected error) or 1 (unexpected)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help(sys.stderr)
        return 2
    try:
        return int(func(args))
    except CLIError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 1
    except Exception as exc:  # unexpected failure
        if getattr(args, "verbose", False):
            raise
        print(f"unexpected error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
