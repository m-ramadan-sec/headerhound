from __future__ import annotations

import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from headerhound.client import FetchError, ScanClient
from headerhound.inventory import load_inventory
from headerhound.local import cors_preflight_samples
from headerhound.safety import ORIGINS
from headerhound.scope import Scope, ScopeError


def _start_server(handler_cls: type[BaseHTTPRequestHandler]):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_port}"


def _stop_server(server: ThreadingHTTPServer, thread: Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join()


def test_scope_rejects_path_traversal_and_encoded_separators_live() -> None:
    received: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            received.append(self.path)
            if self.path == "/api/redirect-dot":
                self.send_response(302)
                self.send_header("Location", "/api/../api/ok")
            elif self.path == "/api/redirect-encoded-dot":
                self.send_response(302)
                self.send_header("Location", "/api/%2e%2e/admin")
            elif self.path == "/api/redirect-double-encoded-dot":
                self.send_response(302)
                self.send_header("Location", "/api/%252e%252e/admin")
            elif self.path == "/api/redirect-encoded-slash":
                self.send_response(302)
                self.send_header("Location", "/api/a%2fb")
            elif self.path == "/api/redirect-encoded-backslash":
                self.send_response(302)
                self.send_header("Location", "/api/a%5cb")
            else:
                self.send_response(200)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server, thread, base = _start_server(Handler)
    try:
        bad_paths = [
            "/api/../admin",
            "/api/./items",
            "/api/%2e%2e/admin",
            "/api/%2E%2E/admin",
            "/api/%2e/items",
            "/api/.%2e/admin",
            "/api/%2e./admin",
            "/api/%252e%252e/admin",
            "/api/%25%32%65%25%32%65/admin",
            "/api/%25252e%25252e/admin",
            "/api/a%2fb",
            "/api/a%2Fb",
            "/api/a%252fb",
            "/api/a\\b",
            "/api/a%5cb",
            "/api/a%5Cb",
            "/api/a%255cb",
            "/api/..",
            "/api/.",
            "/%2e%2e/admin",
        ]
        scope = Scope([base], ["/api"], max_requests=100)
        client = ScanClient(allow_private=True, min_interval=0, scope=scope)
        for bad in bad_paths:
            with pytest.raises(ScopeError):
                scope.authorize(base + bad)
            with pytest.raises((ScopeError, ValueError)):
                client.fetch(base + bad)
        assert received == []

        for redirect_path in (
            "/api/redirect-dot",
            "/api/redirect-encoded-dot",
            "/api/redirect-double-encoded-dot",
            "/api/redirect-encoded-slash",
            "/api/redirect-encoded-backslash",
        ):
            received.clear()
            with pytest.raises((ScopeError, FetchError)):
                client.fetch(base + redirect_path)
            assert received == [redirect_path]

        # Normal paths (including dots inside filenames and spaces) still work verbatim.
        received.clear()
        for ok_path in ("/api/items", "/api/v1.0/file.json", "/api/..foo", "/api/hello%20world"):
            response = client.fetch(base + ok_path)
            assert response.status_code == 200
        assert received == [
            "/api/items",
            "/api/v1.0/file.json",
            "/api/..foo",
            "/api/hello%20world",
        ]
    finally:
        _stop_server(server, thread)


def test_inventory_rejects_traversal_and_encoded_separators(tmp_path) -> None:
    path = tmp_path / "openapi.json"
    for bad in (
        "/api/../admin",
        "/api/./items",
        "/api/%2e%2e/admin",
        "/api/%252e%252e/admin",
        "/api/a%2fb",
        "/api/a%5cb",
        "/api/a\\b",
    ):
        path.write_text(
            json.dumps(
                {
                    "openapi": "3.0.0",
                    "servers": [{"url": "https://api.example.test"}],
                    "paths": {bad: {"get": {}}},
                }
            )
        )
        with pytest.raises(ValueError):
            load_inventory(str(path))

    postman = tmp_path / "postman.json"
    postman.write_text(
        json.dumps(
            {
                "info": {"name": "routes"},
                "item": [
                    {
                        "request": {
                            "method": "GET",
                            "url": {"raw": "https://api.example.test/api/%2e%2e/admin"},
                        }
                    }
                ],
            }
        )
    )
    with pytest.raises(ValueError):
        load_inventory(str(postman))


def test_path_validation_is_linear_on_deeply_encoded_input() -> None:
    payload = "/api/" + "%25" + ("25" * 10_000) + "2e/admin"
    scope = Scope(["https://api.example.test"], ["/api"])
    start = time.monotonic()
    with pytest.raises(ScopeError):
        scope.authorize("https://api.example.test" + payload)
    assert time.monotonic() - start < 1.0


def test_cors_preflight_safelisted_methods_allowed_when_omitted_live() -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_OPTIONS(self) -> None:  # noqa: N802
            origin = self.headers.get("Origin") or ""
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Headers", "content-type")
            if self.path == "/cred":
                self.send_header("Access-Control-Allow-Credentials", "true")
            # Intentionally omit Access-Control-Allow-Methods.
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server, thread, base = _start_server(Handler)
    try:
        client = ScanClient(
            allow_private=True, follow_redirects=False, min_interval=0, authorized=True
        )
        origin = {"test": ORIGINS["test"]}
        for method in ("GET", "HEAD", "POST"):
            assert cors_preflight_samples(
                client,
                base + "/plain",
                method=method,
                requested_headers=("content-type",),
                origins=origin,
            ) == {"test": "matched"}
            assert cors_preflight_samples(
                client,
                base + "/cred",
                method=method,
                requested_headers=("content-type",),
                origins=origin,
            ) == {"test": "credentialed"}
        assert cors_preflight_samples(
            client,
            base + "/plain",
            method="PUT",
            requested_headers=("content-type",),
            origins=origin,
        ) == {"test": "unmatched"}
    finally:
        _stop_server(server, thread)


def test_cors_preflight_fetch_standard_wildcard_rules_live() -> None:
    routes: dict[str, list[tuple[str, str]]] = {
        "/star-hdr-plain": [
            ("Access-Control-Allow-Methods", "GET"),
            ("Access-Control-Allow-Headers", "*"),
        ],
        "/star-hdr-cred": [
            ("Access-Control-Allow-Credentials", "true"),
            ("Access-Control-Allow-Methods", "GET"),
            ("Access-Control-Allow-Headers", "*"),
        ],
        "/star-method-cred": [
            ("Access-Control-Allow-Credentials", "true"),
            ("Access-Control-Allow-Methods", "*"),
            ("Access-Control-Allow-Headers", "x-custom"),
        ],
        "/star-method-plain": [
            ("Access-Control-Allow-Methods", "*"),
            ("Access-Control-Allow-Headers", "x-custom"),
        ],
        "/star-and-auth-cred": [
            ("Access-Control-Allow-Credentials", "true"),
            ("Access-Control-Allow-Methods", "GET"),
            ("Access-Control-Allow-Headers", "*, authorization"),
        ],
    }

    class Handler(BaseHTTPRequestHandler):
        def do_OPTIONS(self) -> None:  # noqa: N802
            origin = self.headers.get("Origin") or ""
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", origin)
            for name, value in routes[self.path]:
                self.send_header(name, value)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server, thread, base = _start_server(Handler)
    try:
        client = ScanClient(
            allow_private=True, follow_redirects=False, min_interval=0, authorized=True
        )
        origin = {"test": ORIGINS["test"]}
        # "*" never covers Authorization, with or without credentials.
        assert cors_preflight_samples(
            client,
            base + "/star-hdr-plain",
            method="GET",
            requested_headers=("authorization",),
            origins=origin,
        ) == {"test": "unmatched"}
        assert cors_preflight_samples(
            client,
            base + "/star-hdr-cred",
            method="GET",
            requested_headers=("authorization",),
            origins=origin,
        ) == {"test": "unmatched"}
        # In credentialed mode, "*" in Allow-Headers is literal "*", not a wildcard;
        # succeeds without credentials -> "matched".
        assert cors_preflight_samples(
            client,
            base + "/star-hdr-cred",
            method="GET",
            requested_headers=("x-custom",),
            origins=origin,
        ) == {"test": "matched"}
        # In credentialed mode, "*" in Allow-Methods is literal "*", not a wildcard;
        # PUT succeeds only without credentials -> "matched".
        assert cors_preflight_samples(
            client,
            base + "/star-method-cred",
            method="PUT",
            requested_headers=("x-custom",),
            origins=origin,
        ) == {"test": "matched"}
        # Explicit authorization alongside "*" succeeds in credentialed mode.
        assert cors_preflight_samples(
            client,
            base + "/star-and-auth-cred",
            method="GET",
            requested_headers=("authorization",),
            origins=origin,
        ) == {"test": "credentialed"}
        # Safelisted POST succeeds in credentialed mode even when Allow-Methods is "*".
        assert cors_preflight_samples(
            client,
            base + "/star-method-cred",
            method="POST",
            requested_headers=("x-custom",),
            origins=origin,
        ) == {"test": "credentialed"}
        # Non-credentialed wildcards still cover non-Authorization headers and non-safelisted methods.
        assert cors_preflight_samples(
            client,
            base + "/star-hdr-plain",
            method="GET",
            requested_headers=("x-custom",),
            origins=origin,
        ) == {"test": "matched"}
        assert cors_preflight_samples(
            client,
            base + "/star-method-plain",
            method="PUT",
            requested_headers=("x-custom",),
            origins=origin,
        ) == {"test": "matched"}
    finally:
        _stop_server(server, thread)


def test_auth_header_refuses_insecure_and_non_loopback_http(monkeypatch, capsys) -> None:
    from headerhound.cli import main

    calls: list[str] = []

    def fetch(self, url, **kwargs):
        calls.append(url)
        from headerhound.client import FetchedResponse

        return FetchedResponse(final_url=url, status_code=200, headers={}, redirects=())

    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    monkeypatch.setenv("HH_SECRET_TOKEN", "Bearer super-secret-fixture")

    for bad_args in (
        ["https://example.test/", "--auth-header", "Authorization=HH_SECRET_TOKEN", "--insecure"],
        [
            "https://example.test/",
            "--auth-header",
            "Authorization=HH_SECRET_TOKEN",
            "--insecure",
            "--authorized",
        ],
        [
            "https://example.test/",
            "--auth-header",
            "Authorization=HH_SECRET_TOKEN",
            "--insecure",
            "--dry-run",
        ],
        ["http://example.test/", "--auth-header", "Authorization=HH_SECRET_TOKEN"],
        ["http://example.test/", "--auth-header", "Authorization=HH_SECRET_TOKEN", "--authorized"],
        ["http://example.test/", "--auth-header", "Authorization=HH_SECRET_TOKEN", "--dry-run"],
        ["http://192.0.2.10/", "--auth-header", "Authorization=HH_SECRET_TOKEN", "--allow-private"],
    ):
        assert main([*bad_args, "--json"]) == 2
        err = capsys.readouterr().err
        assert "super-secret-fixture" not in err
        assert "--auth-header" in err
    assert not calls

    # Loopback HTTP and HTTPS targets remain allowed.
    for ok_url in (
        "http://127.0.0.1:8080/",
        "http://[::1]:8080/",
        "http://localhost:8080/",
        "https://example.test/",
    ):
        assert (
            main(
                [
                    ok_url,
                    "--auth-header",
                    "Authorization=HH_SECRET_TOKEN",
                    "--allow-private",
                    "--dry-run",
                    "--json",
                ]
            )
            == 0
        )
        out = capsys.readouterr().out
        assert "super-secret-fixture" not in out


def test_batch_partial_failure_preserves_results_and_skips_baseline(
    monkeypatch, tmp_path, capsys
) -> None:
    from headerhound.cli import main
    from headerhound.client import FetchedResponse

    secret = "Bearer leak-guard-token"
    monkeypatch.setenv("HH_BATCH_TOKEN", secret)
    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)

    def fetch(self, url, **kwargs):
        if "/fail" in url:
            raise FetchError(f"Could not connect: {secret}\nline2")
        return FetchedResponse(final_url=url, status_code=200, headers={}, redirects=())

    monkeypatch.setattr(ScanClient, "fetch", fetch)
    routes = tmp_path / "routes.txt"
    first = "https://a.example.test/one"
    failing = "https://b.example.test/fail"
    third = "https://c.example.test/three"
    routes.write_text(f"{first}\n{failing}\n{third}\n")
    baseline = tmp_path / "baseline.json"
    baseline.write_text("sentinel\n")

    # Sequential JSON batch.
    assert (
        main(
            [
                "--urls",
                str(routes),
                "--auth-header",
                "Authorization=HH_BATCH_TOKEN",
                "--save-baseline",
                str(baseline),
                "--json",
            ]
        )
        == 2
    )
    payload = json.loads(capsys.readouterr().out)
    assert [row["target"] for row in payload["reports"]] == [first, third]
    assert len(payload["errors"]) == 1
    assert payload["errors"][0]["target"] == failing
    assert secret not in payload["errors"][0]["error"]
    assert "[redacted]" in payload["errors"][0]["error"]
    assert "\n" not in payload["errors"][0]["error"]
    assert baseline.read_text() == "sentinel\n"

    # Concurrent JSON batch preserves deterministic order.
    assert (
        main(
            [
                "--urls",
                str(routes),
                "--authorized",
                "--concurrency",
                "3",
                "--save-baseline",
                str(baseline),
                "--json",
            ]
        )
        == 2
    )
    payload = json.loads(capsys.readouterr().out)
    assert [row["target"] for row in payload["reports"]] == [first, third]
    assert [err["target"] for err in payload["errors"]] == [failing]
    assert baseline.read_text() == "sentinel\n"

    # Table output includes succeeded reports and Error line.
    assert main(["--urls", str(routes)]) == 2
    table = capsys.readouterr().out
    assert first in table
    assert third in table
    assert f"Error: {failing}" in table

    # SARIF stays valid JSON on stdout and writes error to stderr.
    assert main(["--urls", str(routes), "--format", "sarif", "--source", "routes.txt"]) == 2
    captured = capsys.readouterr()
    sarif_doc = json.loads(captured.out)
    assert sarif_doc["version"] == "2.1.0"
    assert failing in captured.err

    # All-fail batch still outputs valid JSON with empty reports list.
    routes.write_text(f"{failing}\n")
    assert main(["--urls", str(routes), "--json"]) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["reports"] == []
    assert payload["differences"] == []
    assert [err["target"] for err in payload["errors"]] == [failing]


def test_batch_scope_error_aborts_immediately(monkeypatch, tmp_path, capsys) -> None:
    from headerhound.cli import main
    from headerhound.client import FetchedResponse

    calls: list[str] = []
    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)

    def fetch(self, url, **kwargs):
        calls.append(url)
        if "/first" in url:
            raise ScopeError("Scope request budget exceeded.")
        return FetchedResponse(final_url=url, status_code=200, headers={}, redirects=())

    monkeypatch.setattr(ScanClient, "fetch", fetch)
    routes = tmp_path / "routes.txt"
    routes.write_text("https://a.example.test/first\nhttps://a.example.test/second\n")

    assert main(["--urls", str(routes), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "budget exceeded" in captured.err
    assert calls == ["https://a.example.test/first"]

    calls.clear()
    assert main(["--urls", str(routes), "--authorized", "--concurrency", "2", "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "budget exceeded" in captured.err


def test_httpcore_private_api_shape_and_address_pinning() -> None:
    import inspect
    import socket

    import httpcore
    import httpx
    from httpcore._backends.sync import SyncStream

    from headerhound.client import _PinnedBackend, _PinnedTransport

    assert issubclass(SyncStream, httpcore.NetworkStream)
    assert list(inspect.signature(SyncStream.__init__).parameters) == ["self", "sock"]
    connect_params = inspect.signature(httpcore.SyncBackend.connect_tcp).parameters
    for name in ("host", "port", "timeout", "local_address", "socket_options"):
        assert name in connect_params
    pool_params = inspect.signature(httpcore.ConnectionPool.__init__).parameters
    for name in (
        "ssl_context",
        "max_connections",
        "max_keepalive_connections",
        "http1",
        "http2",
        "retries",
        "network_backend",
    ):
        assert name in pool_params
    default_transport = httpx.HTTPTransport()
    assert isinstance(default_transport._pool, httpcore.ConnectionPool)
    default_transport.close()

    pinned = _PinnedTransport(verify_tls=True, allow_private=True)
    try:
        assert isinstance(pinned._pool, httpcore.ConnectionPool)
        assert isinstance(pinned._pool._network_backend, _PinnedBackend)
    finally:
        pinned.close()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server, thread, _base = _start_server(Handler)
    real_getaddrinfo = socket.getaddrinfo
    seen_calls: list[tuple[str, object]] = []

    def fake_getaddrinfo(host, port, *args, **kwargs):
        seen_calls.append((host, port))
        if host == "pinned.example.invalid":
            return [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))
            ]
        return real_getaddrinfo(host, port, *args, **kwargs)

    try:
        backend = _PinnedBackend(allow_private=True)
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(socket, "getaddrinfo", fake_getaddrinfo)
            stream = backend.connect_tcp("pinned.example.invalid", server.server_port, timeout=2.0)
            stream.close()
        assert seen_calls == [("pinned.example.invalid", server.server_port)]
    finally:
        _stop_server(server, thread)
