"""Shared helpers and constants for response-header analysis."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import TypedDict
from urllib.parse import urlsplit

from . import csp
from .comparison import TRACKED
from .models import Finding, Severity

_HSTS_MIN_SECONDS = 15_552_000
_LONG_COOKIE_AGE = 34_560_000
_SENSITIVE_COOKIE_NAME = re.compile(r"(?:session|sess|auth|token|sid|jwt)", re.IGNORECASE)
_SENSITIVE_HEADERS = {
    "set-cookie",
    "authorization",
    "cookie",
    "location",
    "content-location",
    "link",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
}
_SYNTHETIC_ORIGINS = {"test": "https://headerhound.invalid", "null": "null"}


class CorsMetadata(TypedDict):
    allow_origin: str | None
    allow_credentials: bool
    allow_methods: list[str]
    allow_headers: list[str]
    expose_headers: list[str]
    max_age: int | None
    vary_origin: bool


def _public_url(url: str) -> str:
    parsed = urlsplit(url)
    return parsed._replace(query="redacted" if parsed.query else "", fragment="").geturl()


def _normalize_headers(headers: Mapping[str, str], *, chain_only: bool = False) -> dict[str, str]:
    normalized = {}
    for key, value in headers.items():
        name = key.lower()
        if name == "set-cookie":
            continue
        if chain_only and name not in TRACKED:
            continue
        if name in _SENSITIVE_HEADERS:
            value = "[redacted]"
        elif name in {"content-security-policy", "content-security-policy-report-only"}:
            value = csp.redact(value)
        normalized[name] = value
    return normalized


def _normalize_chain(
    hops: object,
    *,
    final_url: str,
    status_code: int,
    normalized: Mapping[str, str],
) -> list[dict[str, object]] | None:
    if hops is None or not isinstance(hops, (list, tuple)):
        return None
    chain: list[dict[str, object]] = []
    for hop in list(hops)[:128]:
        if isinstance(hop, Mapping):
            raw_url = hop.get("url", "")
            headers = hop.get("headers")
            raw_status = hop.get("status_code", hop.get("status", 0))
        else:
            raw_url = getattr(hop, "url", "")
            headers = getattr(hop, "headers", None)
            raw_status = getattr(hop, "status_code", 0)
        if not isinstance(raw_url, str) or not raw_url:
            continue
        chain.append(
            {
                "url": _public_url(raw_url),
                "status_code": raw_status if isinstance(raw_status, int) else 0,
                "headers": _normalize_headers(
                    headers if isinstance(headers, Mapping) else {}, chain_only=True
                ),
            }
        )
    if not chain:
        chain = [
            {
                "url": _public_url(final_url),
                "status_code": status_code,
                "headers": {key: value for key, value in normalized.items() if key in TRACKED},
            }
        ]
    return chain


def _finding(
    code: str,
    title: str,
    severity: Severity,
    deduction: int,
    description: str,
    remediation: str,
    evidence: str | None = None,
) -> Finding:
    return Finding(
        code, title, severity, deduction, description, remediation, _safe_evidence(evidence)
    )


def _safe_evidence(value: str | None) -> str | None:
    if value is None:
        return None
    return "".join(char if char.isprintable() and char not in "\r\n" else "?" for char in value)[
        :200
    ]


def grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"
