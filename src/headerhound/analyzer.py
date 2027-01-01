"""Passive response-header, cookie, CORS, cache, and transport posture checks."""

from __future__ import annotations

from collections.abc import Mapping

from .analysis_helpers import (
    _HSTS_MIN_SECONDS,
    _LONG_COOKIE_AGE,
    _SENSITIVE_COOKIE_NAME,
    _SENSITIVE_HEADERS,
    _SYNTHETIC_ORIGINS,
    CorsMetadata,
    _finding,
    _normalize_chain,
    _normalize_headers,
    _public_url,
    _safe_evidence,
    grade,
)
from .checks_cookies import _check_cache, _check_cookies, _parse_cookie
from .checks_cors import _active_behavior, _check_cors, _cors_metadata
from .checks_headers import (
    _check_csp,
    _check_disclosure,
    _check_permissions,
    _check_policy,
    _check_redirect_chain,
    _check_transport,
    _check_xcto,
    _check_xfo,
    _transport_metadata,
)
from .checks_tls import _check_tls
from .models import CookieMetadata, ScanResult

__all__ = [
    "CorsMetadata",
    "_HSTS_MIN_SECONDS",
    "_LONG_COOKIE_AGE",
    "_SENSITIVE_COOKIE_NAME",
    "_SENSITIVE_HEADERS",
    "_SYNTHETIC_ORIGINS",
    "_active_behavior",
    "_check_cache",
    "_check_cookies",
    "_check_cors",
    "_check_csp",
    "_check_disclosure",
    "_check_permissions",
    "_check_policy",
    "_check_redirect_chain",
    "_check_tls",
    "_check_transport",
    "_check_xcto",
    "_check_xfo",
    "_cors_metadata",
    "_finding",
    "_normalize_chain",
    "_normalize_headers",
    "_parse_cookie",
    "_public_url",
    "_safe_evidence",
    "_transport_metadata",
    "assess",
    "grade",
]


def assess(
    *,
    target: str,
    final_url: str,
    status_code: int,
    headers: Mapping[str, str],
    redirects: tuple[str, ...],
    cookies: tuple[str, ...] = (),
    initial_url: str | None = None,
    attributes: tuple[CookieMetadata, ...] | None = None,
    samples: dict[str, str] | None = None,
    preflight: dict[str, str] | None = None,
    analysis_mode: str | None = None,
    hops: object = None,
    tls: dict[str, object] | None = None,
    authorized: bool = False,
) -> ScanResult:
    """Assess one response passively; cookie values are intentionally never retained."""
    normalized = _normalize_headers(headers)
    cookie_metadata = (
        attributes
        if attributes is not None
        else tuple(cookie for value in cookies if (cookie := _parse_cookie(value)) is not None)
    )
    initial = initial_url or target
    chain = _normalize_chain(
        hops, final_url=final_url, status_code=status_code, normalized=normalized
    )
    cors: dict[str, object] = dict(_cors_metadata(normalized))
    if samples:
        cors["samples"] = samples
        behavior = _active_behavior(normalized, samples)
        if behavior is not None:
            cors["active_behavior"] = behavior
    if preflight:
        cors["preflight"] = preflight
    findings = (
        *_check_csp(normalized),
        *_check_transport(normalized, initial, final_url, redirects),
        *_check_redirect_chain(chain),
        *_check_xcto(normalized),
        *_check_xfo(normalized),
        *_check_policy(
            normalized,
            "referrer-policy",
            "REFERRER_POLICY",
            "Referrer-Policy",
            5,
            "Use strict-origin-when-cross-origin or a stricter policy.",
            {"unsafe-url", "no-referrer-when-downgrade"},
        ),
        *_check_permissions(normalized),
        *_check_policy(
            normalized,
            "cross-origin-opener-policy",
            "COOP",
            "Cross-Origin-Opener-Policy",
            4,
            "Use same-origin when compatible with the application.",
            {"unsafe-none"},
        ),
        *_check_policy(
            normalized,
            "cross-origin-resource-policy",
            "CORP",
            "Cross-Origin-Resource-Policy",
            4,
            "Use same-origin or same-site where resource sharing permits.",
            {"cross-origin"},
        ),
        *_check_policy(
            normalized,
            "cross-origin-embedder-policy",
            "COEP",
            "Cross-Origin-Embedder-Policy",
            3,
            "Consider require-corp or credentialless after testing third-party resource compatibility.",
            {"unsafe-none"},
        ),
        *_check_cookies(cookie_metadata, final_url),
        *_check_cors(normalized, samples, preflight),
        *_check_tls(tls),
        *_check_disclosure(normalized),
        *_check_cache(normalized, cookie_metadata),
    )
    score = max(0, 100 - sum(finding.deduction for finding in findings))
    transport = _transport_metadata(normalized, initial, final_url, redirects)
    if chain is not None:
        transport["chain"] = chain
    if tls is not None:
        transport["tls"] = tls
    metadata: dict[str, object] = {
        "schema_version": "1.0",
        "analysis_mode": analysis_mode or ("local-cors" if samples else "passive"),
        "header_count": len(normalized),
        "cookie_values_redacted": True,
    }
    if authorized:
        metadata["authorized_mode"] = True
    return ScanResult(
        target=_public_url(target),
        final_url=_public_url(final_url),
        status_code=status_code,
        headers=normalized,
        redirects=tuple(_public_url(u) for u in redirects),
        findings=tuple(findings),
        score=score,
        grade=grade(score),
        cookies=cookie_metadata,
        cors=cors,
        transport=transport,
        metadata=metadata,
    )
