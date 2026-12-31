import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from headerhound.analyzer import assess
from headerhound.client import FetchError, ScanClient
from headerhound.local import cors_samples
from headerhound.safety import ORIGINS, validate_routes


@pytest.fixture
def server():
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            origin = self.headers.get("Origin")
            calls.append((self.path, origin, self.headers.get("Cookie"), time.monotonic()))
            self.send_response(302 if self.path == "/redirect" else 200)
            self.send_header(
                "Set-Cookie", "__Host-session=fixture; Secure; HttpOnly; SameSite=Lax; Path=/"
            )
            if self.path == "/redirect":
                self.send_header("Location", "/unexpected")
            if self.path == "/":
                self.send_header("X-Frame-Options", "DENY")
            if origin and self.path == "/":
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as http:
        thread = Thread(target=http.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{http.server_port}", calls
        finally:
            http.shutdown()
            thread.join()


def test_local_only_and_bounded():
    base = "http://127.0.0.1:8000/"
    assert validate_routes(["", "# fixture", base, base + "b"]) == [base, base + "b"]
    assert validate_routes(["http://[::1]:8000/"])
    for urls in [
        [],
        [base, base],
        [base, base.replace("8000", "8001")],
        ["https://fixture.test/"],
        ["http://localhost:8000/"],
        [base + "?test"],
        [base + "#a"],
        [base + "a\\b"],
        [base + str(i) for i in range(33)],
    ]:
        with pytest.raises(ValueError):
            validate_routes(urls)
    with pytest.raises(ValueError):
        ScanClient().fetch(base, test_origin="null")


def test_fixed_origins_and_rate_limit(server):
    url, calls = server
    client = ScanClient(allow_private=True, follow_redirects=False, min_interval=0.2)
    assert client.fetch(url + "/").status_code == 200
    samples = cors_samples(client, url + "/")
    assert samples == {"test": "credentialed", "null": "credentialed"}
    assert [c[1] for c in calls] == [None, *ORIGINS.values()]
    assert all(c[2] is None for c in calls)
    assert calls[2][3] - calls[0][3] >= 0.35
    result = assess(
        target=url, final_url=url, status_code=200, headers={}, redirects=(), samples=samples
    )
    assert {"CORS_NULL_ORIGIN", "CORS_TEST_ORIGIN"} <= {
        f.code for f in result.findings if f.severity.value == "high"
    }
    assert set(cors_samples(client, url + "/safe").values()) == {"unmatched"}
    with pytest.raises(FetchError):
        cors_samples(client, url + "/redirect")
    assert calls[-1][0] == "/redirect"


def test_local_cli_and_offline_batch(server, tmp_path, capsys):
    import json

    from headerhound.cli import main

    url, calls = server
    path = tmp_path / "routes.txt"
    path.write_text(url + "/\n" + url + "/safe\n")
    args = ["--urls", str(path), "--allow-private", "--check-cors", "--json"]
    assert main(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(calls) == 6
    assert payload["reports"][0]["cors"]["samples"]["test"] == "credentialed"
    diff = payload["differences"][0]
    assert "x-frame-options" in diff["headers_changed"]
    assert "CORS_TEST_ORIGIN" in diff["absent_findings"]
    assert "__Host-session=fixture" not in str(payload)
    saved = tmp_path / "saved.json"
    saved.write_text(json.dumps(payload))
    assert main(["--report", str(saved), "--baseline", str(saved)]) == 0
    assert "Route difference" in capsys.readouterr().out
    assert len(calls) == 6
    path.write_text(url + "/redirect")
    assert main(args) == 2
    assert calls[-1][0] == "/redirect"


def test_reject_whole_list_before_requests(server, tmp_path):
    from headerhound.cli import main

    url, calls = server
    path = tmp_path / "routes.txt"
    args = ["--urls", str(path)]
    path.write_text(url + "/\nhttps://example.invalid/")
    assert main(args + ["--allow-private"]) == 2
    path.write_text(url)
    assert main(args) == 2
    assert main(args + ["--allow-private", "--min-interval", "0"]) == 2
    assert main([url, "--allow-private", "--check-cors", "--insecure"]) == 2
    assert not calls
