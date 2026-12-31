"""Stable, conservative classification metadata for findings."""

from __future__ import annotations

A05 = "A05:2021 Security Misconfiguration"
A02 = "A02:2021 Cryptographic Failures"
A01 = "A01:2021 Broken Access Control"
A04 = "A04:2021 Insecure Design"
A07 = "A07:2021 Identification and Authentication Failures"

_GROUPS: tuple[tuple[str, str, str, str], ...] = (
    ("CORS_PREFLIGHT_", "CWE-942", A05, "medium"),
    ("CORS_CUSTOM_ORIGIN", "CWE-942", A05, "medium"),
    ("CORS_TEST_ORIGIN", "CWE-942", A05, "medium"),
    ("CORS_NULL_ORIGIN", "CWE-942", A05, "medium"),
    ("CORS_VARY_MISSING", "CWE-524", A04, "low"),
    ("CORS_WILDCARD_EXPOSE_HEADERS", "CWE-942", A05, "low"),
    ("CORS_WILDCARD_CREDENTIALS", "CWE-942", A05, "high"),
    ("CORS_", "CWE-942", A05, "high"),
    ("COOKIE_SECURE_MISSING", "CWE-614", A05, "high"),
    ("COOKIE_HTTPONLY_MISSING", "CWE-1004", A05, "high"),
    ("COOKIE_SAMESITE_NONE_INSECURE", "CWE-614", A05, "high"),
    ("COOKIE_SAMESITE_", "CWE-1275", A05, "medium"),
    ("COOKIE_", "CWE-614", A05, "high"),
    ("CSP_RISKY_SCRIPT_SOURCE", "CWE-693", A05, "medium"),
    ("CSP_", "CWE-693", A05, "high"),
    ("HSTS_", "CWE-319", A02, "high"),
    ("HTTPS_", "CWE-319", A02, "high"),
    ("XFO_", "CWE-1021", A05, "high"),
    ("XCTO_", "CWE-693", A05, "high"),
    ("PERMISSIONS_POLICY", "CWE-693", A05, "high"),
    ("COOP_", "CWE-693", A05, "high"),
    ("COEP_", "CWE-693", A05, "high"),
    ("CORP_", "CWE-693", A05, "high"),
    ("REFERRER_POLICY_", "CWE-693", A05, "high"),
    ("CACHE_PUBLIC_SENSITIVE", "CWE-524", A04, "medium"),
    ("CACHE_", "CWE-524", A04, "medium"),
    ("TECHNOLOGY_DISCLOSURE", "CWE-200", A05, "medium"),
    ("TLS_CERTIFICATE_", "CWE-295", A02, "high"),
    ("TLS_PROTOCOL_", "CWE-326", A02, "high"),
    ("TLS_CIPHER_", "CWE-327", A02, "high"),
    ("TLS_INSPECTION_", "CWE-295", A02, "low"),
    ("REDIRECT_", "CWE-693", A05, "medium"),
    ("BASELINE_", "CWE-693", A05, "high"),
)


def finding_context(code: str) -> tuple[str, str, str]:
    """Return (CWE, OWASP category, confidence) for a finding rule ID."""
    for prefix, cwe, owasp, confidence in _GROUPS:
        if code.startswith(prefix):
            return cwe, owasp, confidence
    return "CWE-693", A05, "medium"
