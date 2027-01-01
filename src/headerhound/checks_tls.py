"""TLS session and certificate metadata assessment checks."""

from __future__ import annotations

from collections.abc import Mapping

from .analysis_helpers import _finding
from .models import Finding, Severity


def _check_tls(tls: dict[str, object] | None) -> list[Finding]:
    if not isinstance(tls, dict) or not tls.get("applicable", True):
        return []
    findings: list[Finding] = []
    verification_error = tls.get("verification_error")
    if verification_error and not tls.get("verified") and not tls.get("verification_skipped"):
        findings.append(
            _finding(
                "TLS_CERTIFICATE_INVALID",
                "TLS certificate did not verify",
                Severity.HIGH,
                15,
                "The HTTPS certificate chain or hostname verification failed.",
                "Deploy a trusted certificate matching the target hostname.",
                str(verification_error),
            )
        )
        return findings
    if not tls.get("available"):
        if tls.get("error"):
            findings.append(
                _finding(
                    "TLS_INSPECTION_FAILED",
                    "TLS inspection did not complete",
                    Severity.LOW,
                    0,
                    "The TLS handshake could not be inspected; no conclusion about certificate strength is available.",
                    "Review the endpoint manually or rerun from a network that can reach its TLS listener.",
                    str(tls.get("error")),
                )
            )
        return findings
    protocol = str(tls.get("protocol") or "")
    if protocol.startswith("SSL") or protocol in {"TLSv1", "TLSv1.1"}:
        findings.append(
            _finding(
                "TLS_PROTOCOL_WEAK",
                "TLS uses a deprecated protocol version",
                Severity.HIGH,
                12,
                "The server negotiated an obsolete TLS/SSL protocol version.",
                "Disable TLS 1.0/1.1 and SSL and require TLS 1.2 or newer.",
                protocol,
            )
        )
    cipher = str(tls.get("cipher") or "")
    lowered_cipher = cipher.lower()
    if any(
        marker in lowered_cipher
        for marker in ("rc4", "3des", "_des_", "_null_", "_export", "anon", "_md5")
    ):
        findings.append(
            _finding(
                "TLS_CIPHER_WEAK",
                "TLS negotiated a weak cipher suite",
                Severity.HIGH,
                10,
                "The negotiated cipher name matches a legacy or unauthenticated suite.",
                "Disable legacy ciphers and prefer authenticated AEAD cipher suites.",
                cipher,
            )
        )
    certificate = tls.get("certificate")
    if isinstance(certificate, Mapping):
        days = certificate.get("days_remaining")
        if isinstance(days, int):
            if days < 0:
                findings.append(
                    _finding(
                        "TLS_CERTIFICATE_EXPIRED",
                        "TLS certificate has expired",
                        Severity.HIGH,
                        15,
                        f"The leaf certificate expired {abs(days)} day(s) ago.",
                        "Renew and deploy the certificate before it expires.",
                    )
                )
            elif days <= 30:
                findings.append(
                    _finding(
                        "TLS_CERTIFICATE_EXPIRING",
                        "TLS certificate expires soon",
                        Severity.MEDIUM,
                        5,
                        f"The leaf certificate expires in {days} day(s).",
                        "Renew and automate certificate deployment.",
                    )
                )
    return findings
