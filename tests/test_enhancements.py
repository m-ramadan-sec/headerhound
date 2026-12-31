import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from headerhound.analyzer import assess
from headerhound.cli import build_parser, main
from headerhound.client import FetchedHop, FetchedResponse, FetchError, ScanClient
from headerhound.local import cors_preflight_samples
from headerhound.reports import load_reports
from headerhound.safety import ORIGINS, normalize_cors_origin


class FakeClient:
    def __init__(self):
        self.calls: list[tuple[str, str | None, str, dict[str, str] | None]] = []

    def fetch(self, url, *, test_origin=None, method="GET", request_headers=None):
        self.calls.append((url, test_origin, method, request_headers))
        headers: dict[str, str] = {}
        if method == "OPTIONS":
            if test_origin != "null":
                headers = {
                    "Access-Control-Allow-Origin": test_origin,
                    "Access-Control-Allow-Credentials": "true",
                    "Access-Control-Allow-Methods": "GET, POST",
                    "Access-Control-Allow-Headers": "Content-Type",
                }
        elif test_origin in {"https://headerhound.invalid", "https://frontend.example"}:
            headers = {
                "Access-Control-Allow-Origin": test_origin,
                "Access-Control-Allow-Credentials": "true",
            }
        return FetchedResponse(
            final_url=url,
            status_code=200,
            headers=headers,
            redirects=(),
            initial_url=url,
        )


def test_cors_preflight_sampling_and_custom_origin_normalization() -> None:
    client = FakeClient()
    origins = {"test": ORIGINS["test"], "null": "null", "custom1": "https://frontend.example"}
    result = cors_preflight_samples(
        client,  # type: ignore[arg-type]
        "https://api.example.test/data",
        method="POST",
        requested_headers=("content-type",),
        origins=origins,
    )
    assert result == {
        "test": "credentialed",
        "null": "unmatched",
        "custom1": "credentialed",
    }
    assert all(call[2] == "OPTIONS" for call in client.calls)
    assert client.calls[0][3] == {
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
    }
    denied = cors_preflight_samples(
        client,  # type: ignore[arg-type]
        "https://api.example.test/data",
        method="POST",
        requested_headers=("authorization",),
        origins=origins,
    )
    assert denied == {"test": "unmatched", "null": "unmatched", "custom1": "unmatched"}

    assert normalize_cors_origin("HTTPS://Frontend.Example:443/") == "https://frontend.example"
    assert normalize_cors_origin("https://frontend.example:8443") == "https://frontend.example:8443"
    for bad in [
        "",
        "http://frontend.example",
        "https://frontend.example/path",
        "https://frontend.example?x=1",
        "https://user@frontend.example",
        "https://-bad.example",
        "https://a..b.example",
        "https://frontend.example:99999",
        "https:// frontend.example",
        "not a url",
    ]:
        with pytest.raises(ValueError):
            normalize_cors_origin(bad)


def test_cli_preflight_custom_origins_and_argument_validation(monkeypatch, capsys) -> None:
    calls = []

    def fetch(self, url, *, test_origin=None, method="GET", request_headers=None):
        calls.append((url, test_origin, method, request_headers))
        headers = {}
        if test_origin in {"https://headerhound.invalid", "https://frontend.example"}:
            headers = {"Access-Control-Allow-Origin": test_origin}
            if method == "OPTIONS":
                headers.update(
                    {
                        "Access-Control-Allow-Methods": "POST",
                        "Access-Control-Allow-Headers": "Content-Type",
                    }
                )
        return FetchedResponse(
            final_url=url,
            status_code=200,
            headers=headers,
            redirects=(),
            initial_url=url,
        )

    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    assert (
        main(
            [
                "https://api.example.test/data",
                "--check-cors",
                "--cors-origin",
                "https://frontend.example",
                "--cors-preflight",
                "--cors-method",
                "POST",
                "--cors-request-header",
                "content-type",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["cors"]["samples"]["custom1"] == "matched"
    assert payload["cors"]["preflight"] == {
        "test": "matched",
        "null": "unmatched",
        "custom1": "matched",
    }
    codes = {finding["code"] for finding in payload["findings"]}
    assert {
        "CORS_CUSTOM_ORIGIN",
        "CORS_PREFLIGHT_TEST_ORIGIN",
        "CORS_PREFLIGHT_CUSTOM_ORIGIN",
    } <= codes
    assert len(calls) == 7
    assert calls[0][1:] == (None, "GET", None)
    assert calls[1][1:] == ("https://headerhound.invalid", "GET", None)
    assert calls[4][1:] == ("https://headerhound.invalid", "OPTIONS", calls[4][3])
    assert all(call[2] == "OPTIONS" for call in calls[4:])

    calls.clear()
    for args in [
        ["https://api.example.test/", "--cors-preflight"],
        ["https://api.example.test/", "--cors-origin", "https://frontend.example"],
        ["https://api.example.test/", "--cors-method", "POST"],
        ["https://api.example.test/", "--check-cors", "--cors-origin", "http://bad.example"],
        [
            "https://api.example.test/",
            "--check-cors",
            "--cors-origin",
            "https://frontend.example",
            "--cors-origin",
            "https://frontend.example/",
        ],
        ["https://api.example.test/", "--check-cors"]
        + [item for i in range(5) for item in ("--cors-origin", f"https://a{i}.example")],
    ]:
        assert main([*args, "--json"]) == 2
        capsys.readouterr()
    assert not calls


def test_redirect_chain_findings_and_report_roundtrip(tmp_path) -> None:
    hops = (
        FetchedHop("https://a.example.test/start", 301, {"location": "http://b.example.test/mid"}),
        FetchedHop("http://b.example.test/mid", 301, {"location": "https://b.example.test/final"}),
        FetchedHop(
            "https://b.example.test/final",
            200,
            {"x-frame-options": "DENY", "cache-control": "no-store"},
        ),
    )
    result = assess(
        target="https://a.example.test/start",
        initial_url="https://a.example.test/start",
        final_url="https://b.example.test/final",
        status_code=200,
        headers={"x-frame-options": "DENY", "cache-control": "no-store"},
        redirects=("https://a.example.test/start", "http://b.example.test/mid"),
        hops=hops,
    )
    assert {"REDIRECT_HEADER_MISSING", "REDIRECT_CROSS_ORIGIN"} <= {
        finding.code for finding in result.findings
    }
    assert len(result.transport["chain"]) == 3  # type: ignore[index]
    path = tmp_path / "redirect.json"
    path.write_text(json.dumps(result.to_dict()))
    assert load_reports(str(path)) == [result]


def test_custom_cors_preflight_roundtrip_and_report_validation(tmp_path) -> None:
    result = assess(
        target="https://api.example.test/data",
        final_url="https://api.example.test/data",
        status_code=200,
        headers={},
        redirects=(),
        samples={"test": "matched", "null": "unmatched", "custom1": "credentialed"},
        preflight={"test": "matched", "null": "unmatched", "custom1": "credentialed"},
        analysis_mode="active-cors",
    )
    codes = {finding.code for finding in result.findings}
    assert {"CORS_CUSTOM_ORIGIN", "CORS_PREFLIGHT_CUSTOM_ORIGIN"} <= codes
    path = tmp_path / "cors.json"
    path.write_text(json.dumps(result.to_dict()))
    assert load_reports(str(path)) == [result]
    base = result.to_dict()
    for mutate in [
        lambda d: d["cors"].update({"samples": {}}),
        lambda d: d["cors"].update({"preflight": {"test": "matched"}}),
        lambda d: d["cors"].update({"preflight": {"test": "bad", "null": "unmatched"}}),
        lambda d: d["cors"].update({"preflight": None, "samples": None}),
        lambda d: d["cors"].update(
            {"preflight": {"test": "matched", "null": "unmatched", "custom9": "matched"}}
        ),
        lambda d: d["transport"].update(
            {"chain": [{"url": "https://a.test/", "status_code": 200, "headers": {"server": "x"}}]}
        ),
        lambda d: d["transport"].update({"chain": [{"url": "https://a.test/", "status_code": 0}]}),
    ]:
        data = json.loads(json.dumps(base))
        mutate(data)
        path.write_text(json.dumps(data))
        with pytest.raises(ValueError):
            load_reports(str(path))


def test_client_redirect_loop_and_header_limits(monkeypatch) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path == "/loop":
                self.send_response(302)
                self.send_header("Location", "/loop")
            else:
                self.send_response(200)
                self.send_header("X-One", "value")
                self.send_header("X-Two", "value")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        client = ScanClient(allow_private=True, min_interval=0)
        with pytest.raises(FetchError, match="loop"):
            client.fetch(base + "/loop")
        with pytest.raises(FetchError, match="exceed"):
            ScanClient(allow_private=True, min_interval=0, max_header_count=1).fetch(base + "/ok")
        with pytest.raises(FetchError, match="exceed"):
            ScanClient(allow_private=True, min_interval=0, max_header_bytes=10).fetch(base + "/ok")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    for kwargs in [
        {"timeout": 0},
        {"max_redirects": -1},
        {"min_interval": -1},
        {"max_header_count": 0},
        {"max_header_bytes": 0},
    ]:
        with pytest.raises(ValueError):
            ScanClient(**kwargs)


def test_live_scope_dry_run_and_cli_budget(monkeypatch, tmp_path, capsys) -> None:
    calls = []

    def fetch(self, url, **kwargs):
        calls.append(url)
        return FetchedResponse(final_url=url, status_code=200, headers={}, redirects=())

    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps(
            {
                "origins": ["https://api.example.test"],
                "path_prefixes": ["/allowed"],
                "max_requests": 4,
                "max_requests_per_origin": 4,
                "min_interval": 0.3,
            }
        )
    )
    target = "https://api.example.test/allowed/item"
    assert main([target, "--scope-file", str(scope), "--dry-run", "--check-cors", "--json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["dry_run"] is True
    assert plan["planned_requests"] == 3
    assert plan["min_interval"] == 0.3
    assert plan["scope"]["restricted"] is True
    assert not calls

    assert (
        main(
            [
                target,
                "--scope-file",
                str(scope),
                "--max-requests-per-origin",
                "1",
                "--check-cors",
                "--json",
            ]
        )
        == 2
    )
    assert "per-origin" in capsys.readouterr().err
    assert main(["https://api.example.test/denied", "--scope-file", str(scope), "--json"]) == 2
    assert "outside" in capsys.readouterr().err
    assert not calls

    monkeypatch.setenv("HEADERHOUND_TOKEN", "token-secret")
    assert (
        main(
            [
                target,
                "--scope-file",
                str(scope),
                "--dry-run",
                "--auth-header",
                "Authorization=HEADERHOUND_TOKEN",
                "--check-cors",
            ]
        )
        == 0
    )
    table = capsys.readouterr().out
    assert "Dry run: no HTTP requests" in table
    assert "Authorization" in table
    assert "token-secret" not in table
    assert main([target, "--dry-run", "--format", "sarif", "--source", "x"]) == 2
    capsys.readouterr()
    assert main([target, "--dry-run", "--save-baseline", str(tmp_path / "base.json")]) == 2
    capsys.readouterr()
    with pytest.raises(SystemExit):
        build_parser().parse_args([target, "--max-requests", "0"])
    with pytest.raises(SystemExit):
        build_parser().parse_args([target, "--max-requests", "1.5"])  # type: ignore[list-item]


def test_cli_check_tls_and_offline_option_rejection(monkeypatch, tmp_path, capsys) -> None:
    calls = []

    def fetch(self, url):
        calls.append(("fetch", url))
        return FetchedResponse(final_url=url, status_code=200, headers={}, redirects=())

    tls_result = {
        "available": True,
        "applicable": True,
        "host": "api.example.test",
        "port": 443,
        "verified": True,
        "verification_skipped": False,
        "verification_error": None,
        "protocol": "TLSv1.2",
        "cipher": "TEST",
        "certificate": {"days_remaining": 100, "san": []},
    }
    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    monkeypatch.setattr(
        ScanClient,
        "inspect_tls",
        lambda self, url: calls.append(("tls", url)) or tls_result,
    )
    assert main(["https://api.example.test/", "--check-tls", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["transport"]["tls"]["protocol"] == "TLSv1.2"
    assert calls == [
        ("fetch", "https://api.example.test/"),
        ("tls", "https://api.example.test/"),
    ]

    report = tmp_path / "report.json"
    report.write_text(json.dumps(payload))
    assert main(["--report", str(report), "--check-tls"]) == 2
    capsys.readouterr()
    assert main(["--report", str(report), "--scope-file", str(tmp_path / "x.json")]) == 2
    capsys.readouterr()
    assert main(["--report", str(report), "--dry-run"]) == 2
    capsys.readouterr()


def test_cli_save_baseline_only_on_passing_gate(monkeypatch, tmp_path, capsys) -> None:
    fetch_calls = []

    def fetch(self, url):
        fetch_calls.append(url)
        return FetchedResponse(final_url=url, status_code=200, headers={}, redirects=())

    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    baseline = tmp_path / "baseline.json"
    assert main(["https://example.test/", "--save-baseline", str(baseline), "--json"]) == 0
    capsys.readouterr()
    saved = load_reports(str(baseline))
    assert [result.target for result in saved] == ["https://example.test/"]
    original = baseline.read_text()
    assert (
        main(["https://example.test/", "--fail-on", "high", "--save-baseline", str(baseline)]) == 1
    )
    capsys.readouterr()
    assert baseline.read_text() == original
    missing = tmp_path / "missing" / "baseline.json"
    assert main(["https://example.test/", "--save-baseline", str(missing), "--json"]) == 2
    assert "Cannot write baseline" in capsys.readouterr().err
    assert len(fetch_calls) == 3
