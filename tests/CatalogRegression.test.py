"""Smoke test the synthetic benchmark and check comparison direction without timing assertions."""
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/Measure-TokenForgeCatalogRegression.py"
sys.path.insert(0, str(SCRIPT.parent))
SUITE = runpy.run_path(str(SCRIPT))


def check_comparison():
    baseline = {"cases": {}}
    for case in SUITE["CASES"]:
        baseline["cases"][case] = {"result_sha256": case, "median": dict.fromkeys(SUITE["METRICS"], 100)}
    candidate = copy.deepcopy(baseline)
    candidate["cases"]["broad_name"]["median"].update(
        latency_ms=110, peak_rss_kib=120, operations_per_second=80)
    changes = SUITE["compare"](candidate, baseline, 10)
    assert changes["change_percent"]["broad_name"] == {
        "latency_ms": 10, "peak_rss_kib": 20, "operations_per_second": -20,
    }
    assert changes["regressions"] == ["broad_name.peak_rss_kib", "broad_name.operations_per_second"]
    candidate["cases"]["warm_pagination"]["result_sha256"] = "changed"
    try:
        SUITE["compare"](candidate, baseline, None)
    except ValueError as error:
        assert "result mismatch" in str(error)
    else:
        raise AssertionError("Different results must invalidate a comparison")


def check_binary(binary, directory):
    command = [sys.executable, "-IB", SCRIPT, "--binary", binary, "--apps", "51", "--pages", "2", "--runs", "1"]
    report = json.loads(subprocess.check_output(command, timeout=60))
    assert "comparison" not in report and report["workload"]["applications"] == 51
    assert set(report["candidate"]["cases"]) == set(SUITE["CASES"])
    for name, case in report["candidate"]["cases"].items():
        sample, = case["samples"]
        assert len(sample["elapsed_ns"]) == (2 if name == "warm_pagination" else 1)
        for metric in SUITE["METRICS"]:
            assert case["median"][metric] == sample[metric] > 0

    # Force a regression regardless of scheduler noise, using a synthetic baseline.
    saved = directory / "baseline.json"
    report["candidate"]["cases"]["broad_name"]["median"]["peak_rss_kib"] = 1
    saved.write_text(json.dumps(report), encoding="utf-8")
    command.extend(["--baseline-report", saved, "--max-regression-percent", "100"])
    process = subprocess.run(command, capture_output=True, timeout=60)
    assert process.returncode == 1, process
    assert "broad_name.peak_rss_kib" in json.loads(process.stdout)["comparison"]["regressions"]

    report["workload"]["files"]["audit.json"]["sha256"] = "0" * 64
    saved.write_text(json.dumps(report), encoding="utf-8")
    process = subprocess.run(command, capture_output=True, timeout=60)
    assert process.returncode and not process.stdout and b"Baseline workload differs" in process.stderr


if __name__ == "__main__":
    check_comparison()
    with tempfile.TemporaryDirectory() as scratch:
        check_binary(sys.argv[1], Path(scratch))
    print("Benchmark samples, saved baseline, threshold direction and parity guards passed")
