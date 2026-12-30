# /// script
# requires-python = ">=3.13"
# dependencies = ["tabulate>=0.9", "tqdm>=4.67.3"]
# ///
"""Regression tests for JIT reports. Run with `uv run scripts/jit/test_bench.py`."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import bench


class BenchTests(unittest.TestCase):
    def test_shared_address_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "inputs").mkdir()
            side = bench.Side("head", "rev", "evm2", str(root / "dump"), tmp)
            names = ["0x1234567890" + c * 30 for c in "ab"]
            for i, name in enumerate(names, 1):
                path = root / "inputs" / f"{name}.bin"
                path.write_bytes(bytes([i]))
                dump = root / "dump" / name
                dump.mkdir(parents=True)
                (dump / "bytecode.bin").write_bytes(path.read_bytes())
                (dump / "opt.s").write_text("nop\n" * i)
                side.samples[str(path)] = [(1000 * i, 2000 * i, 0.001 * i)]
                side.runtime[str(path)] = 10 * i
                side.runtime_cycles[str(path)] = 20 * i

            missing = "0x1234567890" + "c" * 30
            (root / "inputs" / f"{missing}.bin").touch()
            benches = bench.find_extra_benches(["inputs"], tmp)
            with patch.object(bench, "get_benches", return_value={}):
                bench.write_results(tmp, benches, side, perf=True)
            results = json.loads((root / "results.json").read_text())["results"]
            metrics = {r["test_id"]: r["compilers"][bench.COMPILER] for r in results}
            self.assertEqual(metrics[missing]["error"], "no codegen output")
            for i, name in enumerate(names, 1):
                self.assertEqual(metrics[name]["opt_s_lines"], i)
                self.assertEqual(metrics[name]["compile_cycles"], 2000 * i)

            with redirect_stdout(io.StringIO()) as report:
                bench.Runtime().report(benches, side)
            for name in names:
                self.assertIn(name, report.getvalue())
            self.assertIn("**30**", report.getvalue())

    def test_diff_keeps_ambiguous_addresses_in_full(self):
        a, b = ["0x1234567890" + suffix * 30 for suffix in "ab"]
        other = "0xabcdef1234" + "0" * 30
        benches = [f"inputs/{name}.bin" for name in (a, b, other)]
        base = bench.Side("base", "rev", "evm2", "", "")
        head = bench.Side("head", "rev", "evm2", "", "")
        base.runtime = dict(zip(benches, [10, 20, 30]))
        head.runtime = dict(zip(benches, [20, 20, 30]))
        with redirect_stdout(io.StringIO()) as report:
            bench.Runtime().report_diff(benches, head, base)
        summary, details = report.getvalue().split("<details>")
        self.assertIn(a, summary)
        self.assertNotIn(b, summary)
        self.assertIn(b, details)
        self.assertIn("0xabcdef1234…", details)

    def test_dump_subdir(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "pool.v2"
            directory.mkdir()
            code = directory / "bytecode.bin"
            code.touch()
            self.assertEqual(bench.dump_subdir(str(directory)), "pool.v2")
            self.assertEqual(bench.dump_subdir(str(code)), "bytecode")
            self.assertEqual(bench.dump_subdir(f"{tmp}/my pool.v2.bin"), "my_pool.v2")
            self.assertEqual(bench.dump_subdir("usdc_proxy"), "usdc_proxy")

    def test_reject_duplicate_dumps_before_collection(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch(
                "sys.argv", ["bench.py", tmp, "a/my pool.bin", "b/my_pool.bin", "--codegen-lines"]
            ),
            patch.object(bench, "git", return_value="rev"),
            patch.object(bench, "cargo_build"),
            patch.object(bench, "collect") as collect,
            redirect_stderr(io.StringIO()) as errors,
            self.assertRaises(SystemExit),
        ):
            bench.main()
        collect.assert_not_called()
        self.assertIn("share dump directory 'my_pool'", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
