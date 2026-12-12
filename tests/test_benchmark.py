"""Tests for the Ghost Messages benchmark harness.

Tiny parameters, schema validation only -- no wall-clock thresholds, so
these stay fast and non-flaky in CI.  A fake core (see test_cli) is
injected for the core path; ``core=None`` forces the clearly labelled
standalone fallback.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ghost_messages import cli  # noqa: E402

try:  # discovery (-s tests) imports test modules top-level
    from test_cli import make_fake_core
except ImportError:  # package-style: python -m unittest tests.test_benchmark
    from tests.test_cli import make_fake_core


def _load_bench_module():
    path = Path(__file__).resolve().parent.parent / "benchmarks" / "bench.py"
    spec = importlib.util.spec_from_file_location("ghost_bench", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRunBenchmarkWithCore(unittest.TestCase):
    def setUp(self) -> None:
        self.core = make_fake_core()

    def test_schema_and_rows(self) -> None:
        result = cli.run_benchmark(
            [0, 10, 50], modulus_bits=128, repeats=2, core=self.core
        )
        self.assertEqual(result["benchmark"], "ghost-messages")
        self.assertEqual(result["mode"], "core")
        self.assertEqual(result["modulus_bits"], 128)
        self.assertEqual(result["requested_modulus_bits"], 128)
        self.assertEqual(result["repeats"], 2)
        self.assertIn("RESEARCH TOY", result["research_toy_warning"])
        self.assertTrue(result["methodology"])
        self.assertTrue(result["caveats"])
        self.assertEqual(
            [row["iterations"] for row in result["rows"]], [0, 10, 50]
        )
        for row in result["rows"]:
            for key in ("lock_seconds", "unlock_seconds", "solve_seconds"):
                self.assertIsInstance(row[key], float, key)
                self.assertGreaterEqual(row[key], 0.0, key)
            self.assertIsInstance(row["envelope_bytes"], int)
            self.assertGreater(row["envelope_bytes"], 0)
            self.assertEqual(row["modulus_bits"], 128)

    def test_modulus_generation_measured_separately_when_exposed(self) -> None:
        # The fake core exposes generate_modulus(), so the harness must
        # distinguish one-time modulus generation from puzzle
        # construction instead of burying it in lock_seconds.
        result = cli.run_benchmark([0], modulus_bits=128, core=self.core)
        self.assertIsInstance(result["modulus_generation_seconds"], float)
        self.assertGreaterEqual(result["modulus_generation_seconds"], 0.0)
        row = result["rows"][0]
        self.assertIn("estimated_puzzle_construction_seconds", row)
        self.assertGreaterEqual(
            row["estimated_puzzle_construction_seconds"], 0.0
        )
        self.assertTrue(
            any("modulus_generation_seconds" in note
                for note in result["methodology"])
        )

    def test_core_without_modulus_bits_or_generator_is_honest(self) -> None:
        core = make_fake_core()
        del core.generate_modulus
        real_seal = core.seal_message

        def seal_without_bits(
            message,
            *,
            recipient_public_key,
            recipient_prekey_id,
            delay_iterations,
            ttl_seconds,
            associated_data=b"",
        ):
            return real_seal(
                message,
                recipient_public_key=recipient_public_key,
                recipient_prekey_id=recipient_prekey_id,
                delay_iterations=delay_iterations,
                ttl_seconds=ttl_seconds,
                associated_data=associated_data,
                modulus_bits=256,
            )

        core.seal_message = seal_without_bits
        result = cli.run_benchmark([0, 5], modulus_bits=128, core=core)
        # Asked for 128, core chose 256: report both, claim neither split.
        self.assertEqual(result["requested_modulus_bits"], 128)
        self.assertEqual(result["modulus_bits"], 256)
        self.assertIsNone(result["modulus_generation_seconds"])
        self.assertNotIn(
            "estimated_puzzle_construction_seconds", result["rows"][0]
        )
        self.assertTrue(
            any("does not accept modulus_bits" in note
                for note in result["caveats"])
        )


class TestRunBenchmarkFallback(unittest.TestCase):
    def test_standalone_fallback_schema(self) -> None:
        result = cli.run_benchmark([0, 100], modulus_bits=128, core=None)
        self.assertEqual(result["mode"], "standalone-fallback")
        self.assertEqual(result["modulus_bits"], 128)
        self.assertIsNone(result["modulus_generation_seconds"])
        for row in result["rows"]:
            # Not measured without the core: null, never fabricated.
            self.assertIsNone(row["lock_seconds"])
            self.assertIsNone(row["envelope_bytes"])
            self.assertIsInstance(row["unlock_seconds"], float)
            self.assertIsInstance(row["solve_seconds"], float)
            self.assertGreaterEqual(row["solve_seconds"], 0.0)
        self.assertTrue(
            any("STANDALONE FALLBACK" in note for note in result["caveats"])
        )

    def test_fallback_modulus_bit_length(self) -> None:
        for bits in (64, 65, 128, 255, 256, 1024):
            modulus = cli._fallback_modulus(bits)
            self.assertEqual(modulus.bit_length(), bits)
            self.assertEqual(modulus % 2, 1)


class TestBenchmarkValidation(unittest.TestCase):
    def test_invalid_parameters_raise_cli_error(self) -> None:
        with self.assertRaises(cli.CLIError):
            cli.run_benchmark([-1], modulus_bits=128, core=None)
        with self.assertRaises(cli.CLIError):
            cli.run_benchmark([], modulus_bits=128, core=None)
        with self.assertRaises(cli.CLIError):
            cli.run_benchmark([0], modulus_bits=32, core=None)
        with self.assertRaises(cli.CLIError):
            cli.run_benchmark([0], modulus_bits=128, repeats=0, core=None)
        with self.assertRaises(cli.CLIError):
            cli.run_benchmark([0], modulus_bits=128, message_bytes=-1, core=None)


class TestBenchScript(unittest.TestCase):
    def setUp(self) -> None:
        self.bench = _load_bench_module()
        self._saved_core = sys.modules.get("ghost_messages.core")
        sys.modules["ghost_messages.core"] = make_fake_core()

    def tearDown(self) -> None:
        if self._saved_core is None:
            sys.modules.pop("ghost_messages.core", None)
        else:
            sys.modules["ghost_messages.core"] = self._saved_core

    def test_bench_script_main_json(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = self.bench.main(
                ["--iterations", "0,10", "--modulus-bits", "128"]
            )
        self.assertEqual(code, 0, stderr.getvalue())
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["mode"], "core")
        self.assertEqual(result["modulus_bits"], 128)
        self.assertEqual(len(result["rows"]), 2)

    def test_bench_script_out_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = str(Path(tmp) / "bench.json")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = self.bench.main(
                    ["--iterations", "0", "--modulus-bits", "128",
                     "--out", out_path]
                )
            self.assertEqual(code, 0, stderr.getvalue())
            result = json.loads(Path(out_path).read_text())
            self.assertEqual(result["rows"][0]["iterations"], 0)

    def test_bench_script_bad_input_is_2(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = self.bench.main(["--iterations", "soon"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
