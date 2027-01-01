import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from headerhound.analyzer import assess
from headerhound.cli import main
from headerhound.client import FetchedResponse, FetchError, ScanClient
from headerhound.local import cors_samples
from headerhound.reports import load_reports
from headerhound.safety import (
    ORIGINS,
    TargetError,
    is_local_target,
    validate_external_routes,
    validate_route_list,
)


def test_external_and_local_route_lists() -> None:
    urls, local = validate_route_list(
        ["", "# fixture", "https://a.example.test/", "https://b.example.test/path"]
    )
    assert not local
    assert urls == ["https://a.example.test/", "https://b.example.test/path"]
    assert is_local_target("http://[::1]:8000/")
    local_urls, local = validate_route_list(
        ["http://127.0.0.1:8000/", "http://127.0.0.1:8000/checkout"]
    )
    assert local
    assert local_urls == ["http://127.0.0.1:8000/", "http://127.0.0.1:8000/checkout"]
    for bad in [
        [],
        ["https://a.example.test/", "https://a.example.test/"],
        ["https://a.example.test/?token=fixture"],
        ["https://a.example.test/#fragment"],
        ["https://a.example.test/a\\b"],
        [f"https://a.example.test/{index}" for index in range(33)],
        ["http://127.0.0.1:8000/", "https://a.example.test/"],
        ["https://user:pass@a.example.test/"],
    ]:
        with pytest.raises(ValueError):
            validate_route_list(bad)
    with pytest.raises(ValueError):
        validate_external_routes(["http://127.0.0.1:8000/"])


@pytest.fixture
def origin_server():
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            origin = self.headers.get("Origin")
            calls.append((self.path, origin, self.headers.get("Cookie")))
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.send_header("Set-Cookie", "session=fixture; Secure; HttpOnly")
            elif self.path == "/forbidden":
                self.send_response(403)
            else:
                self.send_response(200)
            if origin and self.path == "/start":
                self.send_header("Access-Control-Allow-Origin", origin)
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


def test_origin_probe_is_bounded_and_accepts_external_status(origin_server) -> None:
    url, calls = origin_server
    client = ScanClient(allow_private=True, follow_redirects=True, min_interval=0)
    response = client.fetch(url + "/start")
    assert response.status_code == 200
    calls.clear()
    samples = cors_samples(client, url + "/start", require_success=False)
    assert samples == {"test": "matched", "null": "matched"}
    assert [(path, origin) for path, origin, _ in calls] == [
        ("/start", ORIGINS["test"]),
        ("/start", ORIGINS["null"]),
    ]
    assert all(cookie is None for _, _, cookie in calls)
    with pytest.raises(FetchError):
        cors_samples(client, url + "/start")
    assert set(cors_samples(client, url + "/forbidden", require_success=False).values()) == {
        "unmatched"
    }
    with pytest.raises(ValueError):
        client.fetch(url, test_origin="https://attacker.example.test")


@pytest.fixture
def fake_external_client(monkeypatch):
    calls = []

    def guard(*args, **kwargs):
        return None

    def fetch(self, url, *, test_origin=None):
        calls.append((url, test_origin))
        headers = {}
        if test_origin is not None:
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

    monkeypatch.setattr("headerhound.cli.ensure_public_target", guard)
    monkeypatch.setattr(ScanClient, "fetch", fetch)
    return calls


def test_external_active_cors_cli(fake_external_client, capsys) -> None:
    target = "https://api.example.test/data"
    assert main([target, "--check-cors", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["cors"]["samples"] == {"test": "credentialed", "null": "credentialed"}
    assert payload["metadata"]["analysis_mode"] == "active-cors"
    assert fake_external_client == [
        (target, None),
        (target, ORIGINS["test"]),
        (target, ORIGINS["null"]),
    ]


def test_external_multi_url_cli(fake_external_client, tmp_path, capsys) -> None:
    routes = tmp_path / "routes.txt"
    first = "https://a.example.test/one"
    second = "https://b.example.test/two"
    routes.write_text(f"# authorized routes\n{first}\n\n{second}\n")
    assert main(["--urls", str(routes), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [report["target"] for report in payload["reports"]] == [first, second]
    assert fake_external_client == [(first, None), (second, None)]
    assert main(["--urls", str(routes), "--check-cors", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["reports"]) == 2
    assert all(
        report["cors"]["samples"] == {"test": "credentialed", "null": "credentialed"}
        for report in payload["reports"]
    )
    assert len(fake_external_client) == 8


def test_external_routes_validate_before_requests(fake_external_client, tmp_path, capsys) -> None:
    routes = tmp_path / "routes.txt"
    routes.write_text("https://public.example.test/a\nhttps://private.example.test/b\n")

    def guard(url, *, allow_private=False):
        if "private" in url:
            raise TargetError("Refusing a target that resolves to a non-public address.")

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr("headerhound.cli.ensure_public_target", guard)
    try:
        assert main(["--urls", str(routes), "--json"]) == 2
        assert not fake_external_client
    finally:
        monkeypatch.undo()
    assert main(["https://api.example.test/", "--check-cors", "--min-interval", "0"]) == 2
    assert main(["https://api.example.test/", "--check-cors", "--insecure"]) == 2
    assert not fake_external_client
    routes.write_text("https://public.example.test/a\nhttps://public2.example.test/b\n")
    assert main(["--urls", str(routes), "--min-interval", "0"]) == 2
    routes.write_text("https://api.example.test/?token=fixture\n")
    assert main(["--urls", str(routes)]) == 2
    assert not fake_external_client


def test_active_cors_report_roundtrip(tmp_path) -> None:
    result = assess(
        target="https://api.example.test/data",
        final_url="https://api.example.test/data",
        status_code=200,
        headers={"Access-Control-Allow-Origin": "https://trusted.example.test"},
        redirects=(),
        samples={"test": "matched", "null": "unmatched"},
        analysis_mode="active-cors",
    )
    path = tmp_path / "report.json"
    path.write_text(json.dumps(result.to_dict()))
    assert load_reports(str(path)) == [result]
