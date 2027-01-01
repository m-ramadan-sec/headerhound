import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from headerhound.analyzer import assess
from headerhound.auth import load_auth_headers
from headerhound.cli import build_parser, main
from headerhound.client import FetchedHop, FetchedResponse, ScanClient
from headerhound.comparison import differences
from headerhound.inventory import load_inventory
from headerhound.local import cors_preflight_samples
from headerhound.reports import load_reports
from headerhound.safety import (
    MAX_AUTHORIZED_CUSTOM_ORIGINS,
    ORIGINS,
    normalize_cors_origin,
    validate_route_list,
)
from headerhound.scope import Scope, load_scope


def test_authorized_route_validation_and_limits(tmp_path) -> None:
    many = [f"https://host{index}.example.test/path" for index in range(40)]
    with pytest.raises(ValueError):
        validate_route_list(many)
    routes, local = validate_route_list(many, authorized=True)
    assert len(routes) == 40
    assert not local

    mixed = [
        "http://127.0.0.1:8000/local",
        "https://public.example.test/a",
        "https://10.0.0.5/private",
        "http://localhost:9000/another-local",
    ]
    with pytest.raises(ValueError):
        validate_route_list(mixed)
    routes, local = validate_route_list(mixed, authorized=True)
    assert routes == mixed
    assert not local
    local_routes, local = validate_route_list(
        ["http://127.0.0.1:8000/a", "http://localhost:9000/b"], authorized=True
    )
    assert local_routes == ["http://127.0.0.1:8000/a", "http://localhost:9000/b"]
    assert local

    too_many = [f"https://h{index}.example.test/" for index in range(1001)]
    with pytest.raises(ValueError):
        validate_route_list(too_many, authorized=True)
    for bad in [
        ["https://a.example.test/", "https://a.example.test/"],
        ["https://a.example.test/?q=1"],
        ["https://a.example.test/a\\b"],
    ]:
        with pytest.raises(ValueError):
            validate_route_list(bad, authorized=True)


def test_scope_authorized_bounds_and_thread_safe_reserves(tmp_path) -> None:
    with pytest.raises(ValueError):
        Scope(["https://a.test"], max_requests=50000)
    with pytest.raises(ValueError):
        Scope(["https://a.test"], min_interval=0)
    scope = Scope(
        ["https://a.test"],
        max_requests=50000,
        max_requests_per_origin=50000,
        min_interval=0,
        authorized=True,
    )
    with ThreadPoolExecutor(max_workers=16) as executor:
        results = list(executor.map(lambda _: scope.reserve("https://a.test/a"), range(1000)))
    assert len(results) == 1000
    assert scope.used == 1000
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(
        json.dumps(
            {
                "origins": ["https://a.test"],
                "path_prefixes": ["/"],
                "max_requests": 50000,
                "min_interval": 0,
            }
        )
    )
    with pytest.raises(ValueError):
        load_scope(str(scope_file))
    loaded = load_scope(str(scope_file), authorized=True)
    assert loaded.min_interval == 0
    assert loaded.max_requests == 50000


def test_auth_headers_authorized_cookie_and_limits() -> None:
    headers = load_auth_headers(
        ["Cookie=SESSION", "X-Test=TOKEN"],
        {"SESSION": "a=b", "TOKEN": "value"},
        authorized=True,
    )
    assert headers == {"Cookie": "a=b", "X-Test": "value"}
    with pytest.raises(ValueError, match="Cookie"):
        load_auth_headers(["Cookie=SESSION"], {"SESSION": "a=b"})
    many = [f"X-H{i}=V{i}" for i in range(64)]
    loaded = load_auth_headers(many, {f"V{i}": "x" for i in range(64)}, authorized=True)
    assert len(loaded) == 64
    with pytest.raises(ValueError):
        load_auth_headers(
            [f"X-H{i}=V{i}" for i in range(65)],
            {f"V{i}": "x" for i in range(65)},
            authorized=True,
        )
    with pytest.raises(ValueError):
        load_auth_headers(["Host=TOKEN"], {"TOKEN": "x"}, authorized=True)


def test_safety_authorized_cors_origins() -> None:
    assert (
        normalize_cors_origin("http://Frontend.Example:80/", allow_http=True)
        == "http://frontend.example"
    )
    assert (
        normalize_cors_origin("http://127.0.0.1:8080", allow_http=True) == "http://127.0.0.1:8080"
    )
    assert normalize_cors_origin("http://[::1]:3000/", allow_http=True) == "http://[::1]:3000"
    assert (
        normalize_cors_origin("https://frontend.example", allow_http=True)
        == "https://frontend.example"
    )
    with pytest.raises(ValueError):
        normalize_cors_origin("http://frontend.example")
    with pytest.raises(ValueError):
        normalize_cors_origin("https://user@frontend.example", allow_http=True)


def test_authorized_cors_origins_and_preflight_combinations(monkeypatch, tmp_path, capsys) -> None:
    calls = []

    def fetch(self, url, *, test_origin=None, method="GET", request_headers=None):
        calls.append((url, test_origin, method, request_headers))
        headers = {}
        if test_origin is not None:
            headers["Access-Control-Allow-Origin"] = test_origin
            headers["Access-Control-Allow-Credentials"] = "true"
            if method == "OPTIONS":
                headers["Access-Control-Allow-Methods"] = "GET, POST, PUT"
                headers["Access-Control-Allow-Headers"] = "x-api-key"
        return FetchedResponse(
            final_url=url,
            status_code=200,
            headers=headers,
            redirects=(),
            initial_url=url,
        )

    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    target = "https://api.example.test/data"
    args = [
        target,
        "--authorized",
        "--check-cors",
        "--cors-preflight",
        "--cors-method",
        "POST",
        "--cors-method",
        "PUT",
        "--cors-request-header",
        "x-api-key",
        "--cors-origin",
        "http://frontend.example",
    ]
    for index in range(2, 6):
        args.extend(["--cors-origin", f"https://frontend{index}.example"])
    assert main([*args, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["metadata"]["authorized_mode"] is True
    assert payload["metadata"]["analysis_mode"] == "active-cors"
    assert payload["cors"]["samples"]["custom1"] == "credentialed"
    assert payload["cors"]["samples"]["custom5"] == "credentialed"
    assert payload["cors"]["preflight"]["custom5"] == "credentialed"
    codes = {finding["code"] for finding in payload["findings"]}
    assert {"CORS_CUSTOM_ORIGIN", "CORS_PREFLIGHT_CUSTOM_ORIGIN"} <= codes
    assert len(calls) == 1 + 7 + 7 * 2
    preflights = [call for call in calls if call[2] == "OPTIONS"]
    assert {call[3]["Access-Control-Request-Method"] for call in preflights} == {"POST", "PUT"}
    assert all(call[3]["Access-Control-Request-Headers"] == "x-api-key" for call in preflights)
    assert all(call[1] is not None for call in calls[1:])

    report_path = tmp_path / "authorized-cors.json"
    report_path.write_text(json.dumps(payload))
    loaded = load_reports(str(report_path))
    assert loaded[0].metadata["authorized_mode"] is True
    assert loaded[0].cors["samples"]["custom5"] == "credentialed"  # type: ignore[index]

    calls.clear()
    for invalid in [
        [target, "--check-cors", "--cors-origin", "http://frontend.example"],
        [target, "--check-cors"]
        + [item for index in range(5) for item in ("--cors-origin", f"https://o{index}.example")],
        [target, "--authorized", "--check-cors"]
        + [
            item
            for index in range(MAX_AUTHORIZED_CUSTOM_ORIGINS + 1)
            for item in ("--cors-origin", f"https://b{index}.example")
        ],
        [target, "--check-cors", "--cors-method", "GET", "--cors-method", "POST"],
        [target, "--check-cors", "--cors-method", "PUT"],
        [target, "--check-cors", "--cors-request-header", "x-api-key"],
        [target, "--authorized", "--check-cors", "--cors-method", "CONNECT"],
    ]:
        assert main([*invalid, "--json"]) == 2
        capsys.readouterr()
    assert not calls


def test_authorized_method_headers_cookie_cli(monkeypatch, capsys) -> None:
    calls = []

    def fetch(self, url, *, method="GET", request_headers=None, test_origin=None):
        calls.append((url, method, request_headers, test_origin))
        return FetchedResponse(
            final_url=url,
            status_code=200,
            headers={},
            redirects=(),
            initial_url=url,
        )

    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    monkeypatch.setenv("SESSION_COOKIE", "session=secret-value")
    monkeypatch.setenv("API_TOKEN", "Bearer super-secret")
    target = "https://api.example.test/resource"
    assert (
        main(
            [
                target,
                "--authorized",
                "--method",
                "PATCH",
                "--header",
                "Cookie=SESSION_COOKIE",
                "--auth-header",
                "Authorization=API_TOKEN",
                "--json",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    payload = json.loads(output)
    assert payload["metadata"]["authorized_mode"] is True
    assert calls == [
        (
            target,
            "PATCH",
            {"Cookie": "session=secret-value", "Authorization": "Bearer super-secret"},
            None,
        )
    ]
    assert "secret-value" not in output
    assert "super-secret" not in output
    calls.clear()
    assert main([target, "--method", "POST", "--json"]) == 2
    assert "require --authorized" in capsys.readouterr().err
    assert main([target, "--auth-header", "Cookie=SESSION_COOKIE", "--json"]) == 2
    assert "Cookie" in capsys.readouterr().err
    assert not calls


def test_authorized_client_supports_custom_method_and_redirect_semantics() -> None:
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            seen.append((self.path, "POST", self.headers.get("Cookie")))
            self.send_response(303)
            self.send_header("Location", "/final")
            self.end_headers()

        def do_GET(self):  # noqa: N802
            seen.append((self.path, "GET", self.headers.get("Cookie")))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        client = ScanClient(authorized=True, allow_private=True, min_interval=0)
        assert "DELETE" in client.allowed_methods
        response = client.fetch(
            base + "/start",
            method="POST",
            request_headers={"Cookie": "session=fixture"},
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    assert response.status_code == 200
    assert seen == [
        ("/start", "POST", "session=fixture"),
        ("/final", "GET", "session=fixture"),
    ]


def test_authorized_interval_private_insecure_and_mixed_routes(
    monkeypatch, tmp_path, capsys
) -> None:
    calls = []

    def fetch(self, url, **kwargs):
        calls.append((url, kwargs))
        return FetchedResponse(
            final_url=url,
            status_code=503,
            headers={},
            redirects=(),
            initial_url=url,
        )

    monkeypatch.setattr(ScanClient, "fetch", fetch)
    local = "http://127.0.0.1:8000/"
    assert main([local, "--check-cors", "--min-interval", "0", "--json"]) == 2
    capsys.readouterr()
    assert (
        main(
            [
                local,
                "--authorized",
                "--check-cors",
                "--min-interval",
                "0",
                "--insecure",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["metadata"]["authorized_mode"] is True
    assert payload["metadata"]["analysis_mode"] == "active-cors"
    assert payload["status_code"] == 503

    calls.clear()
    routes = tmp_path / "mixed.txt"
    routes.write_text(
        "\n".join(
            [
                "http://127.0.0.1:8000/local",
                "https://public.example.test/a",
                "https://10.0.0.5/private",
            ]
        )
    )
    assert main(["--urls", str(routes), "--json"]) == 2
    capsys.readouterr()
    assert not calls
    assert main(["--urls", str(routes), "--authorized", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [row["target"] for row in payload["reports"]] == [
        "http://127.0.0.1:8000/local",
        "https://public.example.test/a",
        "https://10.0.0.5/private",
    ]
    assert all(row["metadata"]["authorized_mode"] is True for row in payload["reports"])
    assert all(row["status_code"] == 503 for row in payload["reports"])


def test_authorized_scope_budget_and_dry_run(monkeypatch, tmp_path, capsys) -> None:
    calls = []
    monkeypatch.setattr(
        ScanClient,
        "fetch",
        lambda self, url, **kwargs: (
            calls.append(url)
            or FetchedResponse(final_url=url, status_code=200, headers={}, redirects=())
        ),
    )
    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps(
            {
                "origins": ["https://api.example.test"],
                "path_prefixes": ["/allowed"],
                "max_requests": 50000,
                "min_interval": 0,
            }
        )
    )
    target = "https://api.example.test/allowed/item"
    assert main([target, "--scope-file", str(scope), "--dry-run", "--json"]) == 2
    capsys.readouterr()
    assert (
        main(
            [
                target,
                "--scope-file",
                str(scope),
                "--authorized",
                "--min-interval",
                "0",
                "--dry-run",
                "--json",
            ]
        )
        == 0
    )
    plan = json.loads(capsys.readouterr().out)
    assert plan["authorized_mode"] is True
    assert plan["min_interval"] == 0
    assert plan["scope"]["max_requests"] == 50000
    assert not calls
    assert main([target, "--max-requests", "50000", "--dry-run", "--json"]) == 2
    capsys.readouterr()
    assert main([target, "--authorized", "--max-requests", "50000", "--dry-run", "--json"]) == 0
    capsys.readouterr()


def test_authorized_concurrency_and_dry_run_plan(monkeypatch, tmp_path, capsys) -> None:
    lock = threading.Lock()
    active = 0
    max_active = 0
    calls = []

    def fetch(self, url, **kwargs):
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
            calls.append(url)
        time.sleep(0.08 if url.endswith("/slow") else 0.01)
        with lock:
            active -= 1
        return FetchedResponse(final_url=url, status_code=200, headers={}, redirects=())

    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    routes = tmp_path / "routes.txt"
    urls = [
        "https://a.example.test/slow",
        "https://b.example.test/one",
        "https://c.example.test/two",
        "https://d.example.test/three",
    ]
    routes.write_text("\n".join(urls))
    assert (
        main(
            [
                "--urls",
                str(routes),
                "--authorized",
                "--concurrency",
                "4",
                "--min-interval",
                "0",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert [row["target"] for row in payload["reports"]] == urls
    assert max_active >= 2
    assert len(calls) == 4

    calls.clear()
    assert main(["--urls", str(routes), "--concurrency", "2", "--json"]) == 2
    capsys.readouterr()
    with pytest.raises(SystemExit):
        main(["https://a.example.test/", "--authorized", "--concurrency", "33"])
    capsys.readouterr()
    assert (
        main(
            [
                "https://a.example.test/",
                "--authorized",
                "--method",
                "PUT",
                "--concurrency",
                "3",
                "--dry-run",
                "--json",
            ]
        )
        == 0
    )
    plan = json.loads(capsys.readouterr().out)
    assert plan["authorized_mode"] is True
    assert plan["method"] == "PUT"
    assert plan["concurrency"] == 3
    assert not calls
    assert main(["--urls", str(routes), "--authorized", "--concurrency", "4", "--dry-run"]) == 0
    table = capsys.readouterr().out
    assert "Authorized mode: True" in table
    assert "concurrency 4" in table


def test_authorized_inventory_methods_and_limits(monkeypatch, tmp_path, capsys) -> None:
    calls = []

    def fetch(self, url, *, method="GET", **kwargs):
        calls.append((url, method))
        return FetchedResponse(final_url=url, status_code=200, headers={}, redirects=())

    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    inventory = tmp_path / "openapi.json"
    inventory.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "https://api.example.test"}],
                "paths": {
                    "/get": {"get": {}},
                    "/head": {"head": {}},
                    "/post": {"post": {}},
                    "/delete": {"delete": {}},
                },
            }
        )
    )
    assert load_inventory(str(inventory)) == [
        "https://api.example.test/get",
        "https://api.example.test/head",
    ]
    assert load_inventory(str(inventory), methods=["POST", "DELETE"]) == [
        "https://api.example.test/post",
        "https://api.example.test/delete",
    ]
    assert (
        main(
            [
                "--inventory",
                str(inventory),
                "--authorized",
                "--inventory-method",
                "POST",
                "--method",
                "POST",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert calls == [("https://api.example.test/post", "POST")]
    assert payload["reports"][0]["metadata"]["authorized_mode"] is True
    calls.clear()
    assert main(["--inventory", str(inventory), "--inventory-method", "POST"]) == 2
    capsys.readouterr()
    assert main(["https://api.example.test/", "--inventory-method", "GET"]) == 2
    capsys.readouterr()
    assert not calls

    large = tmp_path / "large.json"
    large.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "https://api.example.test"}],
                "paths": {f"/p{i}": {"get": {}} for i in range(40)},
            }
        )
    )
    assert main(["--inventory", str(large), "--dry-run", "--json"]) == 2
    capsys.readouterr()
    assert main(["--inventory", str(large), "--authorized", "--dry-run", "--json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert len(plan["targets"]) == 40
    assert not calls


def test_preflight_multiple_methods_and_aggregation() -> None:
    class FakeClient:
        def __init__(self):
            self.calls = []

        def fetch(self, url, *, test_origin=None, method="GET", request_headers=None):
            self.calls.append((method, request_headers))
            headers = {
                "Access-Control-Allow-Origin": test_origin or "",
                "Access-Control-Allow-Methods": "POST" if request_headers else "",
                "Access-Control-Allow-Headers": "authorization",
            }
            return FetchedResponse(
                final_url=url,
                status_code=200,
                headers=headers,
                redirects=(),
                initial_url=url,
            )

    client = FakeClient()
    result = cors_preflight_samples(
        client,  # type: ignore[arg-type]
        "https://api.example.test/data",
        methods=["GET", "POST"],
        requested_headers=("authorization",),
        origins={"test": ORIGINS["test"]},
    )
    assert result == {"test": "matched"}
    assert [call[1]["Access-Control-Request-Method"] for call in client.calls] == ["GET", "POST"]
    with pytest.raises(ValueError):
        cors_preflight_samples(
            client,  # type: ignore[arg-type]
            "https://api.example.test/data",
            methods=[],
            origins={"test": ORIGINS["test"]},
        )


def test_authorized_report_limits_chain_tls_and_comparison(tmp_path) -> None:
    hops = [
        FetchedHop(f"https://a.example.test/p{i}", 302, {"location": f"/p{i + 1}"})
        for i in range(14)
    ] + [FetchedHop("https://a.example.test/final", 200, {"x-frame-options": "DENY"})]
    samples = {"test": "matched", "null": "unmatched"} | {
        f"custom{i}": "matched" for i in range(1, 6)
    }
    tls = {
        "available": True,
        "applicable": True,
        "verified": True,
        "verification_skipped": False,
        "protocol": "TLSv1.2",
        "cipher": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        "certificate": {"days_remaining": 100, "san": []},
    }
    result = assess(
        target="https://a.example.test/start",
        final_url="https://a.example.test/final",
        status_code=200,
        headers={"x-frame-options": "DENY"},
        redirects=tuple(hop.url for hop in hops[:-1]),
        hops=hops,
        samples=samples,
        preflight=samples,
        analysis_mode="active-cors",
        tls=tls,
        authorized=True,
    )
    assert result.metadata["authorized_mode"] is True  # type: ignore[index]
    assert len(result.transport["chain"]) == 15  # type: ignore[index]
    codes = {finding.code for finding in result.findings}
    assert {"TLS_CIPHER_WEAK", "REDIRECT_HEADER_MISSING"} <= codes
    path = tmp_path / "report.json"
    path.write_text(json.dumps(result.to_dict()))
    assert load_reports(str(path)) == [result]

    data = result.to_dict()
    data["cors"]["samples"]["custom65"] = "matched"
    data["cors"]["preflight"]["custom65"] = "matched"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        load_reports(str(path))

    old = assess(
        target="https://a.example.test/start",
        final_url="https://a.example.test/final",
        status_code=200,
        headers={},
        redirects=(),
        hops=[FetchedHop("https://a.example.test/start", 200, {})],
        preflight={"test": "unmatched", "null": "unmatched"},
        samples={"test": "unmatched", "null": "unmatched"},
        analysis_mode="active-cors",
        tls={**tls, "cipher": "TLS_AES_256_GCM_SHA384"},
        authorized=True,
    )
    new = assess(
        target="https://a.example.test/start",
        final_url="https://a.example.test/final",
        status_code=200,
        headers={},
        redirects=(),
        hops=[FetchedHop("https://a.example.test/start", 200, {})],
        preflight={"test": "matched", "null": "unmatched"},
        samples={"test": "unmatched", "null": "unmatched"},
        analysis_mode="active-cors",
        tls={**tls, "cipher": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
        authorized=True,
    )
    diff = differences(old, new)
    assert diff["cors_preflight_changed"] is True
    assert diff["tls_changed"] is True
    assert diff["redirect_chain_changed"] is False


def test_authorized_offline_options_rejected(tmp_path, capsys) -> None:
    report = assess(
        target="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        headers={},
        redirects=(),
    )
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report.to_dict()))
    for extra in [
        ["--authorized"],
        ["--method", "GET"],
        ["--concurrency", "2"],
        ["--inventory-method", "GET"],
    ]:
        assert main(["--report", str(path), *extra]) == 2
        capsys.readouterr()
    with pytest.raises(SystemExit):
        build_parser().parse_args(["https://example.test/", "--concurrency", "0"])
