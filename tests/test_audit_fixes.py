from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from headerhound.analyzer import assess
from headerhound.client import ScanClient
from headerhound.scope import Scope

ROOT = Path(__file__).resolve().parent.parent


def _codes(result) -> set[str]:
    return {finding.code for finding in result.findings}


def test_hsts_quoted_duplicates_and_whole_directive_matching() -> None:
    quoted = assess(
        target="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        headers={"strict-transport-security": 'max-age="31536000"; includeSubDomains'},
        redirects=(),
    )
    assert "HSTS_OK" in _codes(quoted)
    assert "HSTS_NO_SUBDOMAINS" not in _codes(quoted)
    assert quoted.transport is not None
    assert quoted.transport["hsts"] == {
        "present": True,
        "max_age": 31536000,
        "include_subdomains": True,
        "preload": False,
    }

    for dup_value in (
        "max-age=31536000; max-age=0",
        "max-age=31536000; MAX-AGE=31536000",
        "max-age=31536000; includeSubDomains; includesubdomains",
        "max-age=31536000; preload; preload",
    ):
        dup = assess(
            target="https://example.test/",
            final_url="https://example.test/",
            status_code=200,
            headers={"strict-transport-security": dup_value},
            redirects=(),
        )
        assert "HSTS_OK" not in _codes(dup), dup_value
        assert "HSTS_DISABLED" in _codes(dup), dup_value

    substrings = assess(
        target="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        headers={
            "strict-transport-security": "max-age=31536000; x-includesubdomains=0; x-preload=0"
        },
        redirects=(),
    )
    assert "HSTS_OK" in _codes(substrings)
    assert "HSTS_NO_SUBDOMAINS" in _codes(substrings)
    assert "HSTS_PRELOAD" not in _codes(substrings)
    assert substrings.transport is not None
    assert substrings.transport["hsts"]["include_subdomains"] is False
    assert substrings.transport["hsts"]["preload"] is False


def test_referrer_policy_last_recognized_token_wins() -> None:
    weak_last = assess(
        target="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        headers={"referrer-policy": "no-referrer, unsafe-url"},
        redirects=(),
    )
    assert "REFERRER_POLICY_WEAK" in _codes(weak_last)

    unknown_trailing = assess(
        target="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        headers={"referrer-policy": "no-referrer-when-downgrade, future-token"},
        redirects=(),
    )
    assert "REFERRER_POLICY_WEAK" in _codes(unknown_trailing)

    strong_last = assess(
        target="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        headers={"referrer-policy": "unsafe-url, strict-origin-when-cross-origin"},
        redirects=(),
    )
    assert "REFERRER_POLICY_OK" in _codes(strong_last)
    assert "REFERRER_POLICY_WEAK" not in _codes(strong_last)


def test_cookie_broad_domain_flags_domain_equal_to_request_host() -> None:
    exact = assess(
        target="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        headers={},
        redirects=(),
        cookies=("sid=fixture; Secure; HttpOnly; SameSite=Lax; Domain=example.test",),
    )
    assert "COOKIE_BROAD_DOMAIN" in _codes(exact)


def test_non_ascii_path_succeeds_live() -> None:
    received: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            received.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        scope = Scope([base], ["/api"], max_requests=5)
        client = ScanClient(allow_private=True, min_interval=0, scope=scope)
        response = client.fetch(base + "/api/café")
        assert response.status_code == 200
        assert received == ["/api/caf%C3%A9"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_no_stale_0_4_0_references_in_readme_and_example_workflow() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "v0.4.0" not in readme
    assert "v0.5.0" in readme

    workflow = (ROOT / "examples" / "code-scanning.yml").read_text(encoding="utf-8")
    assert "headerhound==0.4.0" not in workflow
    assert "headerhound==0.5.0" in workflow
