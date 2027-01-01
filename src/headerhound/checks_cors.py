"""Passive and active CORS policy assessment checks."""

from __future__ import annotations

from collections.abc import Mapping

from .analysis_helpers import _SYNTHETIC_ORIGINS, CorsMetadata, _finding
from .models import Finding, Severity


def _active_behavior(headers: Mapping[str, str], samples: Mapping[str, str] | None) -> str | None:
    if not samples:
        return None
    matched = [label for label, state in samples.items() if state in {"matched", "credentialed"}]
    if not matched:
        return "not_matched"
    origin = headers.get("access-control-allow-origin")
    if origin and any(origin == _SYNTHETIC_ORIGINS.get(label) for label in matched):
        return "fixed"
    return "reflected_or_dynamic"


def _cors_metadata(headers: Mapping[str, str]) -> CorsMetadata:
    def split(name: str) -> list[str]:
        return [item.strip() for item in headers.get(name, "").split(",") if item.strip()]

    raw_max_age = headers.get("access-control-max-age", "").strip()
    max_age = int(raw_max_age) if raw_max_age.isdigit() else None
    return {
        "allow_origin": headers.get("access-control-allow-origin"),
        "allow_credentials": headers.get("access-control-allow-credentials", "").strip() == "true",
        "allow_methods": split("access-control-allow-methods"),
        "allow_headers": split("access-control-allow-headers"),
        "expose_headers": split("access-control-expose-headers"),
        "max_age": max_age,
        "vary_origin": "origin"
        in [item.strip().lower() for item in headers.get("vary", "").split(",")],
    }


def _check_cors(
    headers: Mapping[str, str],
    samples: dict[str, str] | None,
    preflight: dict[str, str] | None = None,
) -> list[Finding]:
    cors = _cors_metadata(headers)
    origin = cors["allow_origin"]
    behavior = _active_behavior(headers, samples)
    findings: list[Finding] = []
    samples = samples or {}
    preflight = preflight or {}
    if samples.get("test") in {"matched", "credentialed"}:
        credentialed = samples["test"] == "credentialed"
        detail = (
            "The server reflected or dynamically allowed the synthetic origin"
            if behavior == "reflected_or_dynamic"
            else "The server returned the test origin"
        )
        findings.append(
            _finding(
                "CORS_TEST_ORIGIN",
                "CORS matches the synthetic origin",
                Severity.HIGH if credentialed else Severity.MEDIUM,
                10 if credentialed else 4,
                detail
                + (" with credentials enabled." if credentialed else ".")
                + " Review an exact allowlist rather than relying on matching alone.",
                "Check the origin against an exact allowlist and vary cacheable responses by Origin.",
            )
        )
    if origin == "null" or samples.get("null") in {"matched", "credentialed"}:
        credentialed = (origin == "null" and cors["allow_credentials"]) or samples.get(
            "null"
        ) == "credentialed"
        findings.append(
            _finding(
                "CORS_NULL_ORIGIN",
                "CORS accepts the null origin",
                Severity.HIGH if credentialed else Severity.MEDIUM,
                10 if credentialed else 4,
                "Unrelated opaque origins can serialize as null and share the same permission.",
                "Allow specific trusted origins and reject null for restricted data.",
            )
        )
    if origin == "*":
        severity, deduction = (
            (Severity.HIGH, 12) if cors["allow_credentials"] else (Severity.LOW, 3)
        )
        findings.append(
            _finding(
                "CORS_WILDCARD_ORIGIN",
                "CORS allows every origin",
                severity,
                deduction,
                "Wildcard CORS is contextual: it is often appropriate for public resources, but is risky for data intended for a restricted audience.",
                "Restrict Access-Control-Allow-Origin to trusted origins for non-public resources.",
                "*",
            )
        )
        if cors["allow_credentials"]:
            findings.append(
                _finding(
                    "CORS_WILDCARD_CREDENTIALS",
                    "CORS combines wildcard origin and credentials",
                    Severity.HIGH,
                    10,
                    "Browsers reject this combination, but it signals a contradictory and overly broad policy.",
                    "Use explicit trusted origins when allowing credentials.",
                )
            )
    if "*" in cors["allow_methods"]:
        findings.append(
            _finding(
                "CORS_WILDCARD_METHODS",
                "CORS allows all methods",
                Severity.LOW,
                2,
                "A wildcard method policy is broad and should be justified by the resource's intended audience.",
                "Allow only the methods the endpoint requires.",
            )
        )
    if "*" in cors["allow_headers"]:
        findings.append(
            _finding(
                "CORS_WILDCARD_HEADERS",
                "CORS allows all request headers",
                Severity.LOW,
                2,
                "A wildcard header policy is broad and should be justified by the resource's intended audience.",
                "Allow only the request headers the endpoint requires.",
            )
        )
    if "*" in cors["expose_headers"]:
        findings.append(
            _finding(
                "CORS_WILDCARD_EXPOSE_HEADERS",
                "CORS exposes all response headers",
                Severity.LOW,
                2,
                "A wildcard expose-headers policy can reveal metadata to any allowed origin.",
                "Expose only the response headers that the browser client requires.",
            )
        )
    if origin and origin != "*" and not cors["vary_origin"]:
        findings.append(
            _finding(
                "CORS_VARY_MISSING",
                "CORS response is not varied by Origin",
                Severity.LOW,
                2,
                "Shared caches may serve an origin-specific response to a different Origin request.",
                "Add Vary: Origin to responses whose Allow-Origin value depends on the request.",
                "vary",
            )
        )
    if origin and origin != "*" and cors["allow_credentials"]:
        findings.append(
            _finding(
                "CORS_CREDENTIALS_ENABLED",
                "CORS permits credentialed cross-origin requests",
                Severity.INFO,
                0,
                "This may be required by a trusted frontend; passive analysis cannot determine whether the allowed origin is appropriate.",
                "Review the allowed origin and credential requirement in application context.",
                str(origin),
            )
        )
    for label, state in samples.items():
        if label.startswith("custom") and state in {"matched", "credentialed"}:
            credentialed = state == "credentialed"
            findings.append(
                _finding(
                    "CORS_CUSTOM_ORIGIN",
                    "CORS matched a configured custom origin",
                    Severity.HIGH if credentialed else Severity.MEDIUM,
                    10 if credentialed else 4,
                    "The server allowed the explicitly configured test origin"
                    + (" with credentials enabled." if credentialed else "."),
                    "Confirm the configured origin is trusted and vary cacheable responses by Origin.",
                    label,
                )
            )
    for label, state in preflight.items():
        if state not in {"matched", "credentialed"}:
            continue
        credentialed = state == "credentialed"
        if label == "test":
            code, title = (
                "CORS_PREFLIGHT_TEST_ORIGIN",
                "CORS preflight allows the synthetic origin",
            )
        elif label == "null":
            code, title = "CORS_PREFLIGHT_NULL_ORIGIN", "CORS preflight allows the null origin"
        elif label.startswith("custom"):
            code, title = (
                "CORS_PREFLIGHT_CUSTOM_ORIGIN",
                "CORS preflight allows a configured custom origin",
            )
        else:
            continue
        findings.append(
            _finding(
                code,
                title,
                Severity.HIGH if credentialed else Severity.MEDIUM,
                10 if credentialed else 4,
                "The OPTIONS preflight allowed the origin and requested header set"
                + (" with credentials enabled." if credentialed else "."),
                "Restrict preflight origins, methods and headers to exact trusted values.",
                label,
            )
        )
    return findings
