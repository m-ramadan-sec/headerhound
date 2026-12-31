"""Conservative comparisons of observable response policies, independent of score."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator

from . import csp
from .models import Finding, ScanResult, Severity

PROTECTIONS = {
    "content-security-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
    "cache-control",
}
TRACKED = PROTECTIONS | {
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "vary",
}
# Only compare values with an ordered relationship.
ORDERED = {
    "x-frame-options": ("sameorigin", "deny"),
    "cross-origin-resource-policy": ("cross-origin", "same-site", "same-origin"),
    "cross-origin-opener-policy": ("unsafe-none", "same-origin-allow-popups", "same-origin"),
    "referrer-policy": (
        "unsafe-url",
        "no-referrer-when-downgrade",
        "strict-origin-when-cross-origin",
        "same-origin",
        "no-referrer",
    ),
}


def _csp_widened(old: str, new: str) -> bool:
    # Combined policies intersect. Do not infer an ordering by zipping them.
    if "," in old or "," in new:
        return False
    before, after = csp.directives(old), csp.directives(new)
    for name in (
        "default-src",
        "script-src",
        "script-src-elem",
        "script-src-attr",
        "style-src",
        "style-src-elem",
        "style-src-attr",
        "object-src",
        "connect-src",
        "frame-ancestors",
        "base-uri",
        "form-action",
        "img-src",
        "font-src",
        "media-src",
    ):

        def sources(policy: dict[str, list[str]], key: str) -> set[str] | None:
            if key not in {"frame-ancestors", "base-uri", "form-action"}:
                key = csp.effective(policy, key)
            if key not in policy:
                return None
            return set(policy[key]) - {"'none'", "'report-sample'"}

        left, right = sources(before, name), sources(after, name)
        if left is not None and (right is None or left < right):
            return True
    return False


def _weaknesses(old: ScanResult, new: ScanResult) -> Iterator[str]:
    for name, values in ORDERED.items():
        a, b = (r.headers.get(name, "").strip().lower() for r in (old, new))
        if a in values and b and (b not in values or values.index(a) > values.index(b)):
            yield name
    if old.transport and new.transport:
        a, b = old.transport["hsts"], new.transport["hsts"]
        if b["present"] and (
            (a["max_age"] or 0) > (b["max_age"] or 0)
            or (a["include_subdomains"] and not b["include_subdomains"])
        ):
            yield "strict-transport-security"
    key = "content-security-policy"
    if (
        key in old.headers
        and key in new.headers
        and _csp_widened(old.headers[key], new.headers[key])
    ):
        yield key
    if (
        old.cors
        and new.cors
        and new.cors["allow_credentials"]
        and not old.cors["allow_credentials"]
    ):
        yield "access-control-allow-credentials"
    if "cache-control" in new.headers:

        def cache(r: ScanResult) -> set[str]:
            return {v.strip().lower() for v in r.headers.get("cache-control", "").split(",")}

        if (cache(old) - cache(new)) & {"no-store", "private"} and "no-store" not in cache(new):
            yield "cache-control"


def differences(reference: ScanResult, current: ScanResult) -> dict[str, object]:
    def issues(r: ScanResult) -> set[str]:
        return {f.code for f in r.findings if f.severity != Severity.INFO}

    return {
        "reference": reference.target,
        "target": current.target,
        "status_changed": reference.status_code != current.status_code,
        "headers_changed": sorted(
            k for k in TRACKED if reference.headers.get(k) != current.headers.get(k)
        ),
        "additional_findings": sorted(issues(current) - issues(reference)),
        "absent_findings": sorted(issues(reference) - issues(current)),
    }


def regressions(old: ScanResult, new: ScanResult) -> list[Finding]:
    if "?" in old.target or "?" in new.target:
        raise ValueError("Baseline targets must not include query strings.")
    if bool((old.cors or {}).get("samples")) != bool((new.cors or {}).get("samples")):
        raise ValueError("Use the same CORS sampling mode for both reports.")
    changes = []
    for name in sorted(PROTECTIONS):
        if old.headers.get(name) and not new.headers.get(name):
            changes.append(
                Finding(
                    "BASELINE_HEADER_REMOVED",
                    "Response header removed",
                    Severity.HIGH,
                    0,
                    "A previously configured protection is missing.",
                    "Restore the header or review the policy change.",
                    name,
                )
            )
    for name in _weaknesses(old, new):
        changes.append(
            Finding(
                "BASELINE_HEADER_WEAKENED",
                "Less restrictive response policy",
                Severity.HIGH,
                0,
                "The current response relaxes a baseline restriction.",
                "Review and restore the previous protection where appropriate.",
                name,
            )
        )
    # A downgraded severity for the same observation is an improvement.
    counts = Counter((f.code, f.title, f.severity) for f in old.findings)
    levels = list(Severity)
    for f in new.findings:
        for level in levels[levels.index(f.severity) :]:
            key = f.code, f.title, level
            if counts[key]:
                counts[key] -= 1
                break
        else:
            if f.severity == Severity.INFO:
                continue
            changes.append(f)
    return changes
