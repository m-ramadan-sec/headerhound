import pytest

from headerhound.analyzer import assess


def audit(csp="", cookie="", url="https://fixture.test/"):
    return assess(
        target=url,
        final_url=url,
        status_code=200,
        redirects=(),
        headers={"Content-Security-Policy": csp},
        cookies=(cookie,),
    )


@pytest.mark.parametrize(
    "source", ["'nonce-Abc+0_='", "'sha256-Abcd1234=='", "'sha384-aB'", "'sha512-AA'"]
)
def test_inline_override_is_local_to_source_list(source):
    result = audit(f"script-src 'unsafe-inline' {source} 'unsafe-eval'; img-src *.example.test")
    codes = {f.code: f for f in result.findings}
    assert "CSP_UNSAFE_INLINE" not in codes
    assert "CSP_UNSAFE_EVAL" in codes
    assert codes["CSP_WILDCARD"].evidence == "img-src"
    assert "Abc+" not in str(result.to_dict())


def test_inline_fallback_and_multiple_policies():
    result = audit(
        "default-src 'none'; script-src 'nonce-x' 'unsafe-inline'; style-src 'unsafe-inline', script-src data: 'nonce-!' 'unsafe-inline'"
    )
    codes = {f.code: f for f in result.findings}
    assert codes["CSP_UNSAFE_INLINE"].evidence == "script-src, style-src"
    assert "CSP_RISKY_SCRIPT_SOURCE" in codes
    assert "nonce-x" not in str(result.to_dict())


def test_context_matters():
    codes = {
        f.code
        for f in audit(
            "script-src 'nonce-a' 'strict-dynamic' * https:; img-src 'unsafe-eval' data:; report-uri /log/*"
        ).findings
    }
    assert not codes.intersection({"CSP_UNSAFE_EVAL", "CSP_WILDCARD", "CSP_RISKY_SCRIPT_SOURCE"})
    weak = audit("script-src-elem http://example.test; script-src-attr 'unsafe-inline'")
    assert {"CSP_UNSAFE_INLINE", "CSP_RISKY_SCRIPT_SOURCE"} <= {f.code for f in weak.findings}


def test_cookie_prefixes_and_invalid_samesite():
    bad = audit(
        cookie="__Host-id=private; Secure; Path=/; Domain=fixture.test; SameSite=bogus; Max-Age=10"
    )
    assert {"COOKIE_HOST_PREFIX", "COOKIE_SAMESITE_INVALID", "COOKIE_HTTPONLY_MISSING"} <= {
        f.code for f in bad.findings
    }
    assert "private;" not in str(bad.to_dict())
    valid = audit(cookie="__Host-id=x; secure; Path=/; HttpOnly; SameSite=Lax")
    assert not any(f.code.startswith("COOKIE_") for f in valid.findings)
    for url, flags in [
        ("http://fixture.test/", "Secure"),
        ("https://fixture.test/", "SameSite=Strict"),
    ]:
        assert "COOKIE_SECURE_PREFIX" in {
            f.code for f in audit(cookie="__Secure-x=a; " + flags, url=url).findings
        }
