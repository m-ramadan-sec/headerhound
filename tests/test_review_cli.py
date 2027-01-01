import json

import pytest

from headerhound.analyzer import assess
from headerhound.cli import main
from headerhound.client import ScanClient


def save(path, headers, target="https://fixture.test/internal", cookies=()):
    r = assess(
        target=target,
        final_url=target,
        status_code=200,
        headers=headers,
        redirects=(),
        cookies=cookies,
    )
    path.write_text(json.dumps(r.to_dict()))
    return str(path)


def test_offline_gate_and_sarif(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ScanClient, "fetch", lambda *_: pytest.fail("unexpected request"))
    before = save(tmp_path / "old", {"X-Frame-Options": "DENY"})
    after = save(
        tmp_path / "new",
        {
            "Set-Cookie": "s=redacted",
            "X-Api-Key": "do-not-share",
            "Content-Security-Policy": "script-src 'nonce-abc123' 'unsafe-eval'",
        },
        cookies=("theme=private-value; Max-Age=60", "session=private-value"),
    )
    args = ["--baseline", before, "--report", after]
    assert main(args + ["--json"]) == 1
    output = capsys.readouterr().out
    assert all(x not in output for x in ["abc123", "do-not-share", "private-value"])
    payload = json.loads(output)
    assert any(f["code"] == "BASELINE_HEADER_REMOVED" for f in payload["regressions"])
    opts = ["--format", "sarif", "--source", "conf/test headers.txt", "--line", "4"]
    assert main(args + opts) == 1
    text = capsys.readouterr().out
    assert all(
        x not in text
        for x in [
            "fixture.test",
            "internal",
            "abc123",
            "private-value",
            "do-not-share",
            "theme=",
            "Cookie 'session'",
        ]
    )
    sarif = json.loads(text)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert {"BASELINE_HEADER_REMOVED", "CSP_UNSAFE_EVAL"} <= ids
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    assert rules["CSP_UNSAFE_EVAL"]["properties"]["cwe"] == "CWE-693"
    assert rules["CSP_UNSAFE_EVAL"]["properties"]["confidence"] == "high"
    assert "security" in rules["CSP_UNSAFE_EVAL"]["properties"]["tags"]
    assert ids == {r["ruleId"] for r in run["results"]}
    secure = [r for r in run["results"] if r["ruleId"] == "COOKIE_SECURE_MISSING"]
    assert len(secure) == 1 and secure[0]["level"] == "error"
    for r in run["results"]:
        assert payload["route_id"] in r["message"]["text"]
        assert r["locations"][0]["physicalLocation"] == {
            "artifactLocation": {"uri": "conf/test%20headers.txt"},
            "region": {"startLine": 4},
        }
    assert main(args + opts) == 1
    assert capsys.readouterr().out == text
    assert main(args) == 1
    assert "Regression: BASELINE_HEADER_REMOVED" in capsys.readouterr().out
    assert main(["--report", before, "--baseline", before]) == 0


def test_exceptions_are_explicit_and_visible(tmp_path, capsys):
    original = save(tmp_path / "before", {"X-Frame-Options": "DENY"})
    current = save(tmp_path / "after", {"X-Frame-Options": "SAMEORIGIN"})
    config = tmp_path / "config"
    args = ["--baseline", original, "--report", current, "--config", str(config)]
    for expires, expected in [("2000-01-01", 1), ("2099-01-01", 0)]:
        config.write_text(
            json.dumps(
                {
                    "exceptions": [
                        {
                            "rule": "BASELINE_HEADER_WEAKENED",
                            "reason": "fixture",
                            "expires": expires,
                        }
                    ]
                }
            )
        )
        assert main(args) == expected
        assert ("Excepted: " in capsys.readouterr().out) == (expected == 0)
        assert main(args + ["--json"]) == expected
        assert bool(json.loads(capsys.readouterr().out)["exceptions"]) == (expected == 0)


@pytest.mark.parametrize(
    "path", ["../config", "/etc/config", "./config", "a/../foo", "a\\b", "https://example.test", ""]
)
def test_invalid_source_no_output(path, capsys):
    assert main(["--report", "unused", "--format", "sarif", "--source", path]) == 2
    out = capsys.readouterr()
    assert not out.out and "SARIF" in out.err


def test_invalid_comparisons(tmp_path, capsys):
    first = save(tmp_path / "a", {})
    second = save(tmp_path / "b", {}, "https://different.test/")
    assert main(["--report", first, "--baseline", second]) == 2
    assert main(["--report", first, "--line", "0"]) == 2
    assert main(["--report", first, "--check-cors"]) == 2
    assert main(["--report", first, "--config", str(tmp_path / "missing")]) == 2
    assert main(["--report", first, "--config", ""]) == 2
    private = save(
        tmp_path / "p",
        {"location": "https://example.test/?code=private-token"},
        "https://fixture.test/?token=private-token",
    )
    assert "private-token" not in (tmp_path / "p").read_text()
    assert main(["--report", private, "--baseline", private]) == 2
    assert not capsys.readouterr().out
