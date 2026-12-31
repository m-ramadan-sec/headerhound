import json

import pytest

from headerhound.analyzer import assess
from headerhound.comparison import differences, regressions
from headerhound.models import Severity
from headerhound.policy import load_policy
from headerhound.reports import load_reports


def result(headers, **kwargs):
    return assess(
        target="https://fixture.test/",
        final_url="https://fixture.test/",
        headers=headers,
        status_code=200,
        redirects=(),
        **kwargs,
    )


@pytest.mark.parametrize(
    ("name", "before", "after"),
    [
        ("x-frame-options", "DENY", "SAMEORIGIN"),
        ("strict-transport-security", "max-age=60000000", "max-age=50000000"),
        ("strict-transport-security", "max-age=60000000; includeSubDomains", "max-age=60000000"),
        (
            "content-security-policy",
            "default-src 'self'",
            "default-src 'self' https://cdn.example.test",
        ),
        (
            "content-security-policy",
            "default-src 'self'; frame-ancestors 'none'",
            "default-src 'self'",
        ),
        ("cache-control", "private, no-store", "private"),
        ("access-control-allow-credentials", "false", "true"),
    ],
)
def test_regression_even_when_scores_match(name, before, after):
    old, new = result({name: before}), result({name: after})
    assert old.score == new.score
    assert name in differences(old, new)["headers_changed"]
    assert any(f.evidence == name for f in regressions(old, new))
    assert not regressions(new, old)


def test_nonce_rotation_does_not_change_baseline():
    def nonce(n):
        return result({"content-security-policy": f"script-src 'nonce-{n}' 'unsafe-inline'"})

    assert not regressions(nonce("a"), nonce("b"))
    assert regressions(nonce("a"), result({}))[0].code == "BASELINE_HEADER_REMOVED"


def test_roundtrip_never_trusts_saved_score(tmp_path):
    before = result({}, cookies=("sid=x; Secure",))
    data = before.to_dict()
    data.update(score=100, findings=[])
    path = tmp_path / "report.json"
    path.write_text(json.dumps(data))
    assert load_reports(path) == [before]
    with pytest.raises(ValueError):
        regressions(before, result({}, samples={"test": "matched", "null": "matched"}))
    for invalid in [
        {"reports": []},
        {"reports": [data, data]},
        {"reports": [None]},
        dict(data, headers={"secret": 123}),
        dict(data, cookies=[{"name": True}]),
        dict(data, cors={"samples": {}}),
    ]:
        path.write_text(json.dumps(invalid))
        with pytest.raises(ValueError):
            load_reports(path)


def test_policy_dates_targets_and_severity(tmp_path):
    path = tmp_path / "policy.json"
    item = {"rule": "CSP_MISSING", "expires": "2099-03-01", "reason": "Tracked in fixture #2"}
    current = result({})

    def review(**changes):
        path.write_text(
            json.dumps({"severity": {"XFO_MISSING": "high"}, "exceptions": [dict(item, **changes)]})
        )
        return load_policy(path).review(current)

    report = review()
    assert report.ignored[0].rule == "CSP_MISSING"
    assert report.report.score > current.score
    assert any(
        f.code == "XFO_MISSING" and f.severity == Severity.HIGH for f in report.report.findings
    )
    assert not review(expires="2000-03-01").ignored
    assert not review(target="https://fixture.test/other").ignored
    for bad in [dict(reason=" "), dict(expires="2099-02-30"), dict(rule="UNKNOWN")]:
        with pytest.raises(ValueError):
            review(**bad)


@pytest.mark.parametrize(
    "text",
    [
        "{}{}",
        "[]",
        '{"severity":{"CSP_MISSING":"wrong"}}',
        '{"exceptions":{},"exceptions":[]}',
        '{"ignore":[]}',
        '{"severity":{"TYPO":"low"}}',
    ],
)
def test_invalid_json_policy_fails_closed(tmp_path, text):
    path = tmp_path / "config"
    path.write_text(text)
    with pytest.raises(ValueError):
        load_policy(path)


def test_improvements_and_incomparable_responses():
    from dataclasses import replace

    old = result({"content-security-policy": "default-src 'unsafe-inline'"})
    secure = result({"content-security-policy": "default-src 'unsafe-inline' 'nonce-x'"})
    assert not regressions(old, secure)
    assert not regressions(secure, secure)
    for other in [replace(secure, target="https://other.test/"), replace(secure, status_code=500)]:
        with pytest.raises(ValueError):
            regressions(old, other)
    allowed = result(
        {"access-control-allow-origin": "null", "access-control-allow-credentials": "true"}
    )
    assert not regressions(allowed, result({"access-control-allow-origin": "null"}))


def test_cookie_downgrade_and_cors_expansion():
    old = result(
        {"Vary": "Origin", "Access-Control-Allow-Methods": "GET"},
        cookies=("sid=x; HttpOnly; Secure; SameSite=Strict",),
    )
    new = result(
        {
            "Access-Control-Allow-Origin": "https://fixture.test",
            "Access-Control-Allow-Methods": "GET,POST",
        },
        cookies=("sid=y; HttpOnly; Secure; SameSite=Lax",),
    )
    assert {f.evidence for f in regressions(old, new)} == {
        "set-cookie",
        "access-control-allow-methods",
        "vary",
    }
    assert differences(old, new)["cookie_attributes_changed"]
    assert not regressions(new, old)
