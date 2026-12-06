# /// script
# requires-python = ">=3.13"
# dependencies = ["tabulate>=0.9", "tqdm>=4.67.3"]
# ///

import tempfile
import unittest
from pathlib import Path

from bench import COMPILER
from compare import compare, detailed_report


class ComparisonTotalsTest(unittest.TestCase):
    def runtime_report(self, base: dict[str, int | None], head: dict[str, int | None]) -> str:
        def document(path: Path, results: dict[str, int | None]) -> dict:
            rows = []
            for test_id, count in results.items():
                values = (
                    {"status": "failed", "error": "benchmark failed"}
                    if count is None
                    else {"status": "ok", "runtime_cycles": count, "runtime_instructions": count}
                )
                rows.append({"test_id": test_id, "compilers": {COMPILER: values}})
            return {"path": path, "results": rows}

        with tempfile.TemporaryDirectory() as workdir:
            base_doc = document(Path(workdir) / "base" / "results.json", base)
            head_doc = document(Path(workdir) / "head" / "results.json", head)
            return detailed_report(head_doc, base_doc, compare(head_doc, base_doc), "main")

    def runtime_cells(self, report: str, label: str) -> list[str]:
        runtime = report.split("### Runtime\n", 1)[1].split("\n### ", 1)[0]
        rows = (line.strip("|").split("|") for line in runtime.splitlines() if line.startswith("|"))
        return [cells[-1].strip() for cells in rows if cells[0].strip() == label]

    def test_missing_head_benchmark(self):
        report = self.runtime_report({"a": 1_000_000, "b": 1_000_000}, {"a": 1_000_000})
        self.assertEqual(
            self.runtime_cells(report, "**TOTAL**"), ["**=**", "**1.00M<br>1.00M<br>=**"]
        )
        self.assertEqual(self.runtime_cells(report, "b (base only)"), ["1.00M<br>-<br>-"])

    def test_failed_head_benchmark(self):
        report = self.runtime_report({"a": 1_000_000, "b": 1_000_000}, {"a": 1_000_000, "b": None})
        self.assertIn("### Failures", report)
        self.assertIn("benchmark failed", report)
        self.assertEqual(
            self.runtime_cells(report, "**TOTAL**"), ["**=**", "**1.00M<br>1.00M<br>=**"]
        )

    def test_added_head_benchmark(self):
        report = self.runtime_report({"a": 1_000_000}, {"a": 1_000_000, "b": 1_000_000})
        self.assertEqual(
            self.runtime_cells(report, "**TOTAL**"), ["**=**", "**1.00M<br>1.00M<br>=**"]
        )
        self.assertEqual(self.runtime_cells(report, "b (head only)"), ["-<br>1.00M<br>-"])

    def test_disjoint_suites(self):
        report = self.runtime_report({"a": 1_000_000}, {"b": 2_000_000})
        self.assertEqual(self.runtime_cells(report, "**TOTAL**"), ["**-**", "**-**"])
        self.assertEqual(self.runtime_cells(report, "a (base only)"), ["1.00M<br>-<br>-"])
        self.assertEqual(self.runtime_cells(report, "b (head only)"), ["-<br>2.00M<br>-"])

    def test_matching_suites(self):
        report = self.runtime_report(
            {"a": 1_000_000, "b": 1_000_000}, {"a": 900_000, "b": 1_000_000}
        )
        self.assertEqual(
            self.runtime_cells(report, "**TOTAL**"),
            ["**-5.0% 🟢**", "**2.00M<br>1.90M<br>-5.0% 🟢**"],
        )


if __name__ == "__main__":
    unittest.main()
