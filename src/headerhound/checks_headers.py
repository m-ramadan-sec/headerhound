"""Passive security response-header, transport, and redirect-chain checks."""

from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import urlsplit

from . import csp
from .analysis_helpers import _HSTS_MIN_SECONDS, _finding
from .comparison import TRACKED
from .models import Finding, Severity


def _check_csp(headers: Mapping[str, str]) -> list[Finding]:
    value = headers.get("content-security-policy")
    if not value:
        if headers.get("content-security-policy-report-only"):
            return [
                _finding(
                    "CSP_REPORT_ONLY",
                    "CSP is report-only",
                    Severity.MEDIUM,
                    12,
                    "A report-only policy does not enforce restrictions.",
                    "Deploy an enforcing Content-Security-Policy after validating reports.",
                )
            ]
        return [
            _finding(
                "CSP_MISSING",
                "Content-Security-Policy missing",
                Severity.HIGH,
                20,
                "The browser receives no policy limiting trusted content sources.",
                "Define a restrictive Content-Security-Policy, beginning with default-src.",
            )
        ]
    directives = {key for policy in value.split(",") for key in csp.directives(policy)}
    findings = csp.risks(value)
    if "default-src" not in directives:
        findings.append(
            _finding(
                "CSP_NO_DEFAULT_SRC",
                "CSP has no default-src",
                Severity.MEDIUM,
                6,
                "Unspecified fetch directives may fall back to permissive browser defaults.",
                "Set default-src and explicitly allow only required origins.",
            )
        )
    if "object-src" not in directives:
        findings.append(
            _finding(
                "CSP_NO_OBJECT_SRC",
                "CSP does not define object-src",
                Severity.INFO,
                0,
                "This is a defense-in-depth recommendation, not proof of an insecure policy.",
                "Consider object-src 'none' when plugins are not required.",
            )
        )
    if "base-uri" not in directives:
        findings.append(
            _finding(
                "CSP_NO_BASE_URI",
                "CSP does not define base-uri",
                Severity.INFO,
                0,
                "This is a defense-in-depth recommendation, not proof of an insecure policy.",
                "Consider base-uri 'self' or 'none' when compatible.",
            )
        )
    return findings or [
        _finding(
            "CSP_OK",
            "Content-Security-Policy present",
            Severity.INFO,
            0,
            "An enforcing CSP is present; review its directives for application-specific needs.",
            "Keep the policy under review as application resources change.",
        )
    ]


def _check_transport(
    headers: Mapping[str, str], initial_url: str, final_url: str, redirects: tuple[str, ...]
) -> list[Finding]:
    initial_https = initial_url.lower().startswith("https://")
    final_https = final_url.lower().startswith("https://")
    findings: list[Finding] = []
    if not final_https:
        findings.append(
            _finding(
                "HTTPS_NOT_ENFORCED",
                "Final response is not HTTPS",
                Severity.HIGH,
                15,
                "The scan ended on HTTP, so transport confidentiality is not enforced.",
                "Serve the target over HTTPS and redirect HTTP requests to HTTPS.",
            )
        )
    elif not initial_https:
        findings.append(
            _finding(
                "HTTPS_REDIRECT",
                "HTTP redirects to HTTPS",
                Severity.INFO,
                0,
                "The initial HTTP target ultimately reached HTTPS.",
                "Keep redirects in place and validate all hostnames over HTTPS.",
            )
        )
    if initial_https and any(url.lower().startswith("http://") for url in redirects):
        findings.append(
            _finding(
                "HTTPS_DOWNGRADE_REDIRECT",
                "HTTPS redirect chain includes HTTP",
                Severity.HIGH,
                12,
                "A redirect from an HTTPS entry point passed through HTTP.",
                "Keep every redirect target on HTTPS.",
            )
        )
    hsts = headers.get("strict-transport-security")
    if not final_https:
        return findings + [
            _finding(
                "HSTS_NOT_APPLICABLE",
                "HSTS not evaluated over HTTP",
                Severity.INFO,
                0,
                "Browsers ignore HSTS delivered over HTTP.",
                "Evaluate HSTS on the HTTPS response.",
            )
        ]
    if not hsts:
        return findings + [
            _finding(
                "HSTS_MISSING",
                "Strict-Transport-Security missing",
                Severity.HIGH,
                15,
                "HTTPS visitors are not instructed to prefer future secure connections.",
                f"Set Strict-Transport-Security with max-age of at least {_HSTS_MIN_SECONDS} seconds after testing.",
            )
        ]
    match = re.search(r"(?:^|;)\s*max-age\s*=\s*([0-9]{1,18})\s*(?=;|$)", hsts, re.IGNORECASE)
    if not match or int(match.group(1)) == 0:
        findings.append(
            _finding(
                "HSTS_DISABLED",
                "HSTS is disabled or invalid",
                Severity.HIGH,
                12,
                "The HSTS max-age is absent, invalid, or zero.",
                "Set a positive max-age after testing HTTPS across the site.",
                hsts,
            )
        )
    elif int(match.group(1)) < _HSTS_MIN_SECONDS:
        findings.append(
            _finding(
                "HSTS_SHORT_MAX_AGE",
                "HSTS max-age is short",
                Severity.MEDIUM,
                6,
                f"The max-age is below the recommended {_HSTS_MIN_SECONDS} seconds.",
                "Increase max-age gradually after validating HTTPS operations.",
                hsts,
            )
        )
    else:
        findings.append(
            _finding(
                "HSTS_OK",
                "Strict-Transport-Security present",
                Severity.INFO,
                0,
                "HSTS has a substantial max-age.",
                "Consider includeSubDomains only when every subdomain supports HTTPS.",
                hsts,
            )
        )
    if "includesubdomains" not in hsts.lower():
        findings.append(
            _finding(
                "HSTS_NO_SUBDOMAINS",
                "HSTS does not cover subdomains",
                Severity.INFO,
                0,
                "Subdomain coverage is optional and should only be enabled when every subdomain supports HTTPS.",
                "Consider includeSubDomains after verifying all subdomains.",
            )
        )
    if "preload" in hsts.lower():
        findings.append(
            _finding(
                "HSTS_PRELOAD",
                "HSTS preload token present",
                Severity.INFO,
                0,
                "The response requests preload eligibility; browser-list inclusion has separate requirements.",
                "Confirm preload-list requirements before relying on this token.",
            )
        )
    return findings


def _transport_metadata(
    headers: Mapping[str, str], initial_url: str, final_url: str, redirects: tuple[str, ...]
) -> dict[str, object]:
    hsts = headers.get("strict-transport-security", "")
    match = re.search(r"(?:^|;)\s*max-age\s*=\s*([0-9]{1,18})\s*(?=;|$)", hsts, re.IGNORECASE)
    return {
        "initial_scheme": urlsplit(initial_url).scheme.lower(),
        "final_scheme": urlsplit(final_url).scheme.lower(),
        "redirected_to_https": initial_url.lower().startswith("http://")
        and final_url.lower().startswith("https://"),
        "redirect_chain_has_http": any(url.lower().startswith("http://") for url in redirects[1:]),
        "hsts": {
            "present": bool(hsts),
            "max_age": int(match.group(1)) if match else None,
            "include_subdomains": "includesubdomains" in hsts.lower(),
            "preload": "preload" in hsts.lower(),
        },
    }


def _check_redirect_chain(chain: list[dict[str, object]] | None) -> list[Finding]:
    if not chain or len(chain) <= 1:
        return []
    final_headers = chain[-1].get("headers")
    if not isinstance(final_headers, Mapping):
        return []
    expected = sorted(name for name in TRACKED if final_headers.get(name))
    findings: list[Finding] = []
    for index, hop in enumerate(chain[:-1], start=1):
        url = str(hop.get("url", ""))
        headers = hop.get("headers")
        if not url.lower().startswith("https://") or not isinstance(headers, Mapping):
            continue
        missing = [name for name in expected if not headers.get(name)]
        if missing:
            findings.append(
                _finding(
                    "REDIRECT_HEADER_MISSING",
                    "Intermediate redirect omitted protection headers",
                    Severity.LOW,
                    2,
                    f"HTTPS redirect hop {index} omitted protection headers that are present on the final response.",
                    "Apply the same security headers consistently to redirect responses.",
                    ", ".join(missing),
                )
            )
    for index in range(1, len(chain)):
        previous = urlsplit(str(chain[index - 1].get("url", ""))).hostname
        current = urlsplit(str(chain[index].get("url", ""))).hostname
        if previous and current and previous.lower() != current.lower():
            findings.append(
                _finding(
                    "REDIRECT_CROSS_ORIGIN",
                    "Redirect chain changes hostname",
                    Severity.LOW,
                    2,
                    f"Hop {index} redirects from {previous} to {current}; review trust and header handling across hosts.",
                    "Keep redirects on HTTPS hosts you control and apply security headers on each hop.",
                    f"{previous} -> {current}",
                )
            )
    return findings


def _check_xcto(headers: Mapping[str, str]) -> list[Finding]:
    value = headers.get("x-content-type-options")
    if value and value.strip().lower() == "nosniff":
        return [
            _finding(
                "XCTO_OK",
                "X-Content-Type-Options present",
                Severity.INFO,
                0,
                "The response requests strict MIME-type handling.",
                "Keep this header on relevant responses.",
                value,
            )
        ]
    return [
        _finding(
            "XCTO_MISSING_OR_WEAK",
            "X-Content-Type-Options missing or weak",
            Severity.MEDIUM,
            8,
            "Browsers may MIME-sniff a response in some contexts.",
            "Send X-Content-Type-Options: nosniff.",
            value,
        )
    ]


def _check_xfo(headers: Mapping[str, str]) -> list[Finding]:
    value = headers.get("x-frame-options")
    if value and value.strip().lower() in {"deny", "sameorigin"}:
        return [
            _finding(
                "XFO_OK",
                "X-Frame-Options present",
                Severity.INFO,
                0,
                "The response sets a recognized frame-embedding restriction.",
                "Also use CSP frame-ancestors for modern, flexible framing control.",
                value,
            )
        ]
    if value:
        return [
            _finding(
                "XFO_WEAK",
                "X-Frame-Options has an unsupported value",
                Severity.MEDIUM,
                7,
                "Browsers may ignore this framing directive.",
                "Use DENY or SAMEORIGIN, and set CSP frame-ancestors where appropriate.",
                value,
            )
        ]
    return [
        _finding(
            "XFO_MISSING",
            "X-Frame-Options missing",
            Severity.MEDIUM,
            8,
            "The response has no legacy anti-clickjacking header.",
            "Use X-Frame-Options: DENY or SAMEORIGIN; CSP frame-ancestors is the modern complement.",
        )
    ]


def _check_policy(
    headers: Mapping[str, str],
    header: str,
    code: str,
    title: str,
    deduction: int,
    remediation: str,
    weak_values: set[str] | None = None,
) -> list[Finding]:
    value = headers.get(header)
    if not value:
        return [
            _finding(
                f"{code}_MISSING",
                f"{title} missing",
                Severity.LOW,
                deduction,
                f"The response does not declare {title}.",
                remediation,
            )
        ]
    if weak_values and value.strip().lower() in weak_values:
        return [
            _finding(
                f"{code}_WEAK",
                f"{title} is permissive",
                Severity.LOW,
                deduction,
                f"The configured {title} value is permissive.",
                remediation,
                value,
            )
        ]
    return [
        _finding(
            f"{code}_OK",
            f"{title} present",
            Severity.INFO,
            0,
            f"The response declares {title}.",
            "Review this policy as application requirements change.",
            value,
        )
    ]


def _check_permissions(headers: Mapping[str, str]) -> list[Finding]:
    value = headers.get("permissions-policy")
    if value and "=*" in value.replace(" ", ""):
        return [
            _finding(
                "PERMISSIONS_POLICY_WILDCARD",
                "Permissions-Policy delegates to all origins",
                Severity.LOW,
                4,
                "One or more features are allowed for every origin.",
                "Limit each feature to self or named, trusted origins.",
                value,
            )
        ]
    return _check_policy(
        headers,
        "permissions-policy",
        "PERMISSIONS_POLICY",
        "Permissions-Policy",
        4,
        "Explicitly disable unneeded browser features, for example geolocation=().",
    )


def _check_disclosure(headers: Mapping[str, str]) -> list[Finding]:
    names = {
        "server": "Server",
        "x-powered-by": "X-Powered-By",
        "x-aspnet-version": "X-AspNet-Version",
        "x-aspnetmvc-version": "X-AspNetMvc-Version",
    }
    return [
        _finding(
            "TECHNOLOGY_DISCLOSURE",
            f"{title} discloses technology details",
            Severity.LOW,
            2,
            "Technology headers are usually a hardening concern rather than proof of a vulnerability.",
            "Remove unnecessary version or framework disclosure where operationally practical.",
            headers[name],
        )
        for name, title in names.items()
        if headers.get(name)
    ]
