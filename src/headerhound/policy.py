"""Explicit, reviewable CI policy. Never discover config from untrusted checkouts."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import date, datetime, timezone

from .analyzer import grade
from .comparison import regressions
from .models import Finding, ScanResult, Severity
from .reports import load_json
from .responses import is_origin
from .safety import normalize_url

RULES = set(
    [
        "BASELINE_HEADER_REMOVED",
        "BASELINE_HEADER_WEAKENED",
        "CSP_REPORT_ONLY",
        "CSP_MISSING",
        "CSP_NO_DEFAULT_SRC",
        "CSP_NO_OBJECT_SRC",
        "CSP_NO_BASE_URI",
        "CSP_UNSAFE_INLINE",
        "CSP_UNSAFE_EVAL",
        "CSP_WILDCARD",
        "CSP_RISKY_SCRIPT_SOURCE",
        "HTTPS_NOT_ENFORCED",
        "HTTPS_DOWNGRADE_REDIRECT",
        "HSTS_MISSING",
        "HSTS_DISABLED",
        "HSTS_SHORT_MAX_AGE",
        "HSTS_NO_SUBDOMAINS",
        "XCTO_MISSING_OR_WEAK",
        "XFO_MISSING",
        "XFO_WEAK",
        "PERMISSIONS_POLICY_WILDCARD",
        "COOKIE_SECURE_MISSING",
        "COOKIE_HTTPONLY_MISSING",
        "COOKIE_SAMESITE_MISSING",
        "COOKIE_SAMESITE_INVALID",
        "COOKIE_SAMESITE_NONE_INSECURE",
        "COOKIE_HOST_PREFIX",
        "COOKIE_SECURE_PREFIX",
        "COOKIE_BROAD_DOMAIN",
        "COOKIE_LONG_LIFETIME",
        "CORS_TEST_ORIGIN",
        "CORS_CUSTOM_ORIGIN",
        "CORS_ORIGIN_OUTSIDE_POLICY",
        "CORS_NULL_ORIGIN",
        "CORS_WILDCARD_ORIGIN",
        "CORS_WILDCARD_CREDENTIALS",
        "CORS_WILDCARD_METHODS",
        "CORS_WILDCARD_HEADERS",
        "CORS_WILDCARD_EXPOSE_HEADERS",
        "CORS_VARY_MISSING",
        "CORS_CREDENTIALS_ENABLED",
        "CORS_PREFLIGHT_TEST_ORIGIN",
        "CORS_PREFLIGHT_NULL_ORIGIN",
        "CORS_PREFLIGHT_CUSTOM_ORIGIN",
        "REDIRECT_HEADER_MISSING",
        "REDIRECT_CROSS_ORIGIN",
        "TLS_CERTIFICATE_INVALID",
        "TLS_CERTIFICATE_EXPIRED",
        "TLS_CERTIFICATE_EXPIRING",
        "TLS_CIPHER_WEAK",
        "TLS_PROTOCOL_WEAK",
        "TLS_INSPECTION_FAILED",
        "TECHNOLOGY_DISCLOSURE",
        "CACHE_PUBLIC_SENSITIVE",
        "CACHE_POLICY_MISSING",
        "PERMISSIONS_POLICY_MISSING",
    ]
) | {
    f"{key}_{suffix}"
    for key in ("COOP", "COEP", "CORP", "REFERRER_POLICY")
    for suffix in ("MISSING", "WEAK")
}


@dataclass(frozen=True)
class ExceptionRule:
    rule: str
    reason: str
    expires: date
    target: str | None = None


@dataclass(frozen=True)
class Review:
    report: ScanResult
    regressions: tuple[Finding, ...]
    ignored: tuple[ExceptionRule, ...]


@dataclass(frozen=True)
class Policy:
    severity: dict[str, Severity]
    exceptions: tuple[ExceptionRule, ...]
    cors_allowed_origins: frozenset[str] | None = None

    def _check_origin(self, report: ScanResult) -> ScanResult:
        allowed = self.cors_allowed_origins
        origin = report.headers.get("access-control-allow-origin", "").strip()
        if allowed is None or not origin or origin in allowed:
            return report
        violation = Finding(
            "CORS_ORIGIN_OUTSIDE_POLICY",
            "CORS origin outside policy",
            Severity.HIGH,
            0,
            "The recorded Access-Control-Allow-Origin value is outside the configured list.",
            "Remove unintended sharing or review the exact HTTPS origins in the policy.",
        )
        return replace(report, findings=(*report.findings, violation))

    def review(self, current: ScanResult, baseline: ScanResult | None = None) -> Review:
        current = self._check_origin(current)
        if baseline is not None:
            baseline = self._check_origin(baseline)
        today = datetime.now(timezone.utc).date()
        ignored: dict[str, ExceptionRule] = {}

        def apply(items: tuple[Finding, ...] | list[Finding]) -> tuple[Finding, ...]:
            active = []
            for f in items:
                exception = next(
                    (
                        e
                        for e in self.exceptions
                        if e.rule == f.code
                        and e.target in (None, current.target)
                        and today < e.expires
                    ),
                    None,
                )
                if exception:
                    ignored[f.code] = exception
                else:
                    active.append(replace(f, severity=self.severity.get(f.code, f.severity)))
            return tuple(active)

        findings = apply(current.findings)
        delta = apply(regressions(baseline, current)) if baseline else ()
        score = max(0, 100 - sum(f.deduction for f in findings))
        result = replace(current, findings=findings, score=score, grade=grade(score))
        return Review(result, delta, tuple(ignored.values()))


def _exception(item: dict[str, str]) -> ExceptionRule:
    if (
        not isinstance(item, dict)
        or set(item) - {"target", "rule", "reason", "expires"}
        or not all(isinstance(v, str) and v.strip() and v.isprintable() for v in item.values())
        or item.get("rule") not in RULES
        or not item.get("reason")
        or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", item.get("expires", ""))
    ):
        raise ValueError("Each exception needs a known rule, reason and YYYY-MM-DD expiry.")
    try:
        expires = date.fromisoformat(item["expires"])
    except ValueError as exc:
        raise ValueError("Invalid exception date.") from exc
    target = normalize_url(item["target"]) if "target" in item else None
    return ExceptionRule(item["rule"], item["reason"], expires, target)


def load_policy(path: str | None) -> Policy:
    data = load_json(path) if path is not None else {}
    allowed = None
    if "cors_allowed_origins" in data:
        values = data["cors_allowed_origins"]
        if (
            not isinstance(values, list)
            or len(values) > 128
            or not all(is_origin(v) for v in values)
            or len(values) != len(set(values))
        ):
            raise ValueError(
                "Expected up to 128 distinct lowercase HTTPS origins in cors_allowed_origins."
            )
        allowed = frozenset(values)
    levels = data.get("severity", {})
    exceptions = data.get("exceptions", [])
    if (
        set(data) - {"severity", "exceptions", "cors_allowed_origins"}
        or not isinstance(levels, dict)
        or not isinstance(exceptions, list)
        or set(levels) - RULES
        or not all(v in [s.value for s in Severity] for v in levels.values())
    ):
        raise ValueError("Invalid policy keys, rule ID or severity level.")
    rules = tuple(_exception(e) for e in exceptions)
    if len({(e.rule, e.target) for e in rules}) != len(rules):
        raise ValueError("Duplicate policy exception.")
    return Policy({k: Severity(v) for k, v in levels.items()}, rules, allowed)
