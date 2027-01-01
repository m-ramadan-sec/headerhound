import json

from headerhound.analyzer import assess
from headerhound.output import render_json, render_table


def _result():
    return assess(
        target="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        headers={},
        redirects=(),
    )


def test_json_report_is_machine_readable() -> None:
    payload = json.loads(render_json(_result()))
    assert payload["score"] < 100
    assert payload["final_url"] == "https://example.test/"


def test_table_report_includes_key_context() -> None:
    output = render_table(_result())
    assert "Security score:" in output
    assert "Content-Security-Policy missing" in output


def test_sarif_keeps_redirect_finding_without_hostnames() -> None:
    from headerhound.policy import Policy
    from headerhound.sarif import sarif

    result = assess(
        target="https://origin.example.test/",
        final_url="https://other.example.test/",
        status_code=200,
        headers={},
        redirects=(),
        hops=[
            {"url": "https://origin.example.test/", "status_code": 301, "headers": {}},
            {"url": "https://other.example.test/", "status_code": 200, "headers": {}},
        ],
    )
    review = Policy({}, ()).review(result, None)
    exported = json.dumps(sarif([review], "report.json", 1))
    assert "REDIRECT_CROSS_ORIGIN" in exported
    assert "example.test" not in exported
