import json

import pytest

from headerhound.auth import load_auth_headers
from headerhound.cli import main
from headerhound.client import FetchedResponse, FetchError, ScanClient


def test_load_auth_headers_and_validation() -> None:
    headers = load_auth_headers(
        ["Authorization=API_TOKEN", "X-Api-Key=API_KEY"],
        {"API_TOKEN": "Bearer fixture", "API_KEY": "secret"},
    )
    assert headers == {"Authorization": "Bearer fixture", "X-Api-Key": "secret"}
    with pytest.raises(ValueError):
        load_auth_headers(["Authorization"], {})
    with pytest.raises(ValueError):
        load_auth_headers(["bad name=TOKEN"], {"TOKEN": "x"})
    with pytest.raises(ValueError):
        load_auth_headers(["Authorization=lowercase"], {"lowercase": "x"})
    with pytest.raises(ValueError):
        load_auth_headers(["Host=TOKEN"], {"TOKEN": "x"})
    with pytest.raises(ValueError):
        load_auth_headers(["Cookie=TOKEN"], {"TOKEN": "x"})
    with pytest.raises(ValueError):
        load_auth_headers(["Authorization=TOKEN"], {})
    with pytest.raises(ValueError):
        load_auth_headers(["Authorization=TOKEN"], {"TOKEN": "bad\nvalue"})
    with pytest.raises(ValueError):
        load_auth_headers(["Authorization=TOKEN"], {"TOKEN": "x" * 8193})
    with pytest.raises(ValueError):
        load_auth_headers(["Authorization=A", "authorization=B"], {"A": "a", "B": "b"})
    with pytest.raises(ValueError):
        load_auth_headers([f"X-H{i}=V{i}" for i in range(9)], {f"V{i}": "x" for i in range(9)})


def test_client_drops_auth_on_cross_origin_redirect_and_validates_headers() -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    seen: list[tuple[str, str | None]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append((self.path, self.headers.get("Authorization")))
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{other.server_port}/final")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    other = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    first = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threads = [Thread(target=server.serve_forever, daemon=True) for server in (first, other)]
    for thread in threads:
        thread.start()
    try:
        client = ScanClient(allow_private=True, min_interval=0)
        response = client.fetch(
            f"http://127.0.0.1:{first.server_port}/start",
            request_headers={"Authorization": "Bearer fixture"},
        )
    finally:
        for server in (first, other):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join()
    assert response.status_code == 200
    assert seen == [("/start", "Bearer fixture"), ("/final", None)]
    client = ScanClient(allow_private=True, min_interval=0)
    for kwargs in [
        {"method": "POST"},
        {"request_headers": {"Bad Name": "value"}},
        {"request_headers": {"Authorization": "bad\nvalue"}},
        {"test_origin": "https://attacker.test"},
        {
            "test_origin": "https://headerhound.invalid",
            "request_headers": {"Authorization": "Bearer x"},
        },
    ]:
        if kwargs.get("test_origin") == "https://attacker.test":
            with pytest.raises(ValueError):
                client.fetch("http://127.0.0.1:1/", **kwargs)
        else:
            with pytest.raises(ValueError):
                client.fetch("http://127.0.0.1:1/", **kwargs)
    with pytest.raises(FetchError):
        client.fetch("http://127.0.0.1:1/", request_headers={"X-Test": "x"})


def test_cli_auth_headers_are_validated_and_never_stored(monkeypatch, capsys) -> None:
    calls = []

    def fetch(self, url, *, request_headers=None, **kwargs):
        calls.append(request_headers)
        return FetchedResponse(
            final_url=url,
            status_code=200,
            headers={},
            redirects=(),
            initial_url=url,
        )

    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    monkeypatch.setenv("HEADERHOUND_TOKEN", "Bearer super-secret-value")
    assert (
        main(
            [
                "https://example.test/",
                "--auth-header",
                "Authorization=HEADERHOUND_TOKEN",
                "--json",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    payload = json.loads(output)
    assert calls == [{"Authorization": "Bearer super-secret-value"}]
    assert "super-secret-value" not in output
    assert "authorization" not in payload["headers"]
    monkeypatch.delenv("HEADERHOUND_TOKEN")
    assert main(["https://example.test/", "--auth-header", "Authorization=HEADERHOUND_TOKEN"]) == 2
    assert "HEADERHOUND_TOKEN" in capsys.readouterr().err
