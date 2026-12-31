import json
import socket
from pathlib import Path

import pytest

from headerhound.cli import main
from headerhound.client import ScanClient
from headerhound.policy import load_policy
from headerhound.responses import parse_responses, response_record

INPUT = "examples/responses.json"
POLICY = "examples/cors-policy.json"
ARGS = ["--responses", INPUT, "--config", POLICY]
RULE = "CORS_ORIGIN_OUTSIDE_POLICY"


def example():
    return json.loads(Path(INPUT).read_text())


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def denied(*args, **kwargs):
        pytest.fail("unexpected network access")

    monkeypatch.setattr(socket, "getaddrinfo", denied)
    monkeypatch.setattr(socket.socket, "connect", denied)
    monkeypatch.setattr(ScanClient, "__init__", denied)


def test_policy_gate_and_round_trip(tmp_path, capsys):
    assert main(ARGS + ["--fail-on", "high", "--json"]) == 1
    text = capsys.readouterr().out
    data = json.loads(text)
    assert data["differences"][0]["headers_changed"] == ["access-control-allow-origin"]
    assert data["differences"][0]["additional_findings"] == [RULE]
    assert [r["score"] for r in data["reports"]] == [100, 100]
    saved = tmp_path / "report.json"
    saved.write_text(text)
    assert main(["--report", str(saved), "--config", POLICY, "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == data
    assert main(["--responses", INPUT, "--fail-on", "high"]) == 0
    assert RULE not in capsys.readouterr().out


def test_baseline_reordered_and_sarif(tmp_path, capsys):
    data = example()
    data["responses"][1]["headers"] = data["responses"][0]["headers"]
    data["responses"].reverse()
    old = tmp_path / "baseline.json"
    old.write_text(json.dumps(data))
    assert main(ARGS + ["--baseline", str(old), "--format", "sarif", "--source", INPUT]) == 1
    out = capsys.readouterr().out
    assert "example.test" not in out
    (result,) = json.loads(out)["runs"][0]["results"]
    assert result["ruleId"] == RULE and result["message"]["text"].startswith("Regression.")
    assert main(["--responses", str(old), "--config", POLICY, "--baseline", INPUT]) == 0
    data["responses"].pop()
    old.write_text(json.dumps(data))
    assert main(ARGS + ["--baseline", str(old)]) == 2


@pytest.mark.parametrize(
    "value", ["null", "*", "https://app.example.test.other", "https://app.example.test:444"]
)
def test_exact_match(value):
    data = example()
    data["responses"][0]["headers"]["Access-Control-Allow-Origin"] = value
    report = parse_responses(data)[0]
    assert RULE in {f.code for f in load_policy(POLICY).review(report).report.findings}


def test_empty_policy(tmp_path):
    config = tmp_path / "policy.json"
    config.write_text('{"cors_allowed_origins": []}')
    policy = load_policy(str(config))
    data = example()
    del data["responses"][0]["headers"]["Access-Control-Allow-Origin"]
    first, second = parse_responses(data)
    assert RULE not in {f.code for f in policy.review(first).report.findings}
    assert RULE in {f.code for f in policy.review(second).report.findings}


@pytest.mark.parametrize(
    "origins",
    [
        None,
        "*",
        [True],
        ["null"],
        ["*"],
        ["https://a", "https://a"],
        ["http://a"],
        ["https://a:443"],
        ["https://a/"],
        ["https://a:65536"],
        ["https://user@a"],
        ["https://a?key"],
    ],
)
def test_policy_input(tmp_path, origins):
    path = tmp_path / "bad"
    path.write_text(json.dumps({"cors_allowed_origins": origins}))
    with pytest.raises(ValueError):
        load_policy(str(path))


def test_helper():
    row = response_record(
        "/account",
        200,
        {
            "Cookie": "fixture_only",
            "Set-Cookie": "fixture_only",
            "X-Private": "fixture_only",
            "Authorization": "fixture_only",
            "Content-Security-Policy": "script-src 'nonce-abc123'",
            "Vary": "Origin",
        },
    )
    assert row["headers"] == {
        "content-security-policy": "script-src 'nonce-redacted'",
        "vary": "Origin",
    }


@pytest.mark.parametrize(
    "row",
    [
        {"path": "//other.test"},
        {"path": "/../a"},
        {"path": "/a?fixture_only"},
        {"path": "https://other.test"},
        {"path": "/%2e"},
        {"path": "/a#b"},
        {"status": True},
        {"status": 302},
        {"body": "fixture_only"},
        {"headers": {"Authorization": "fixture_only"}},
        {"headers": {"Set-Cookie": "fixture_only"}},
        {"headers": {"Vary": "Origin", "vary": "Origin"}},
        {"headers": {"Vary": "x\nfixture_only"}},
        {"headers": {"Vary": None}},
    ],
)
def test_invalid_rows_fail_atomically(tmp_path, row, capsys):
    data = example()
    data["responses"][1].update(row)
    p = tmp_path / "responses"
    p.write_text(json.dumps(data))
    assert main(["--responses", str(p), "--json"]) == 2
    output = capsys.readouterr()
    assert not output.out and "fixture_only" not in output.err


def test_limits(tmp_path):
    data = example()
    row = data["responses"][0]
    for rows in [[], [row, row], [dict(row, path=f"/{i}") for i in range(33)]]:
        with pytest.raises(ValueError):
            parse_responses(dict(data, responses=rows))
    for bad in [
        dict(data, site="https://user@site"),
        dict(data, format="unknown"),
        dict(data, reports=[]),
    ]:
        with pytest.raises(ValueError):
            parse_responses(bad)
    p = tmp_path / "responses"
    p.write_text(" " * 1048577)
    assert main(["--responses", str(p)]) == 2
    assert main(ARGS + ["--check-cors"]) == 2
