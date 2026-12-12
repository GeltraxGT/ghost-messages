#!/usr/bin/env python3
"""Benchmark harness for Ghost Messages.

Research toy -- not secure messaging.  This script measures, per
iteration count:

- ``lock_seconds``   -- total ``seal_message`` wall time (includes
  per-envelope prime/modulus generation unless the core exposes it
  separately, in which case ``modulus_generation_seconds`` is measured
  once and each row carries an estimated puzzle-construction time);
- ``unlock_seconds`` -- total ``open_envelope`` wall time;
- ``solve_seconds``  -- pure repeated-squaring time via
  ``solve_time_lock`` on the parameters read back from the envelope;
- ``envelope_bytes`` -- UTF-8 length of the envelope JSON.

Output is JSON including modulus bits, methodology, and caveats.
Timings are single-machine wall-clock figures; hardware speed varies,
so iteration counts are a work requirement, not a trusted clock.
If ``ghost_messages.core`` is unavailable the harness runs in a clearly
labelled standalone-fallback mode that times local repeated squaring
only and reports lock/envelope figures as null rather than fabricating
them.

Usage:
    python benchmarks/bench.py --iterations 0,1000,10000 --modulus-bits 1024
    python -m ghost_messages bench --iterations 0,1000,10000 --modulus-bits 1024

The implementation lives in ``ghost_messages.cli.run_benchmark`` so the
CLI and this script can never drift apart; this file is the standalone
entry point.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Allow running as a plain script from a fresh checkout.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ghost_messages.cli import (  # noqa: E402
    CLIError,
    RESEARCH_TOY_WARNING,
    _check_modulus_bits,
    _parse_iterations_list,
    _write_text_file,
    run_benchmark,
)

__all__ = ["main", "run_benchmark"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bench.py",
        description=(
            "Benchmark Ghost Messages lock/unlock/solve timings as JSON. "
            + RESEARCH_TOY_WARNING
        ),
    )
    parser.add_argument(
        "--iterations",
        default="0,1000,10000",
        help="comma-separated iteration counts (default: 0,1000,10000)",
    )
    parser.add_argument(
        "--modulus-bits",
        type=int,
        default=1024,
        help="puzzle modulus size in bits (default: 1024)",
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=1,
        help="repeats per row; reported times are medians (default: 1)",
    )
    parser.add_argument(
        "--message-bytes",
        type=int,
        default=64,
        help="benchmark message size in bytes (default: 64)",
    )
    parser.add_argument("--out", help="write benchmark JSON to this file")
    parser.add_argument(
        "--force", action="store_true", help="overwrite --out if it exists"
    )
    args = parser.parse_args(argv)
    try:
        iterations = _parse_iterations_list(args.iterations)
        _check_modulus_bits(args.modulus_bits)
        result = run_benchmark(
            iterations,
            args.modulus_bits,
            repeats=args.repeats,
            message_bytes=args.message_bytes,
        )
        text = json.dumps(result, indent=2) + "\n"
        if result["mode"] == "standalone-fallback":
            print(
                "warning: core unavailable; benchmark ran in standalone "
                "fallback mode (see caveats in the JSON output).",
                file=sys.stderr,
            )
        if args.out:
            _write_text_file(args.out, text, force=args.force)
            print(json.dumps({"benchmark_file": args.out}, indent=2))
        else:
            sys.stdout.write(text)
    except CLIError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
