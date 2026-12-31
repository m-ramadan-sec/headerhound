"""Use the installed console script against the documented offline example."""

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args):
    return subprocess.run(
        ["headerhound", *args], cwd=ROOT, capture_output=True, text=True, timeout=15, check=False
    )


def test_same_score_regression_in_sarif():
    args = ["--report", "examples/current.json", "--config", "examples/policy.json"]
    scan = run_cli(*args, "--json")
    assert scan.returncode == 0, scan.stderr
    assert json.loads(scan.stdout)["score"] == 100
    result = run_cli(
        *args,
        "--baseline",
        "examples/baseline.json",
        "--format",
        "sarif",
        "--source",
        "examples/current.json",
        "--line",
        "8",
    )
    assert result.returncode == 1, result.stderr
    run = json.loads(result.stdout)["runs"][0]
    assert [r["ruleId"] for r in run["results"]] == ["BASELINE_HEADER_WEAKENED"]
    assert "strict-transport-security" in run["results"][0]["message"]["text"]
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 8
    assert (
        run_cli(
            "--report", "examples/baseline.json", "--baseline", "examples/current.json"
        ).returncode
        == 0
    )
