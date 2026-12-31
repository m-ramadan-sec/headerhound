"""Opt-in, bounded TLS certificate and protocol inspection."""

from __future__ import annotations

import math
import socket
import ssl
import time
from typing import Any, cast
from urllib.parse import urlsplit

from .safety import resolve_public_records


def _clean(value: object, limit: int = 400) -> str:
    text = str(value)
    return "".join(c if c.isprintable() and c not in "\r\n" else "?" for c in text)[:limit]


def _name(entries: object) -> str:
    if not isinstance(entries, tuple):
        return ""
    parts: list[str] = []
    for rdn in entries:
        if not isinstance(rdn, tuple):
            continue
        for pair in rdn:
            if isinstance(pair, tuple) and len(pair) == 2:
                parts.append(f"{pair[0]}={pair[1]}")
    return _clean(", ".join(parts))


def _handshake(
    records: list[tuple[int, int, int, str, tuple[object, ...]]],
    host: str,
    timeout: float,
    context: ssl.SSLContext,
) -> tuple[str | None, str | None, dict[str, Any]]:
    last_error: Exception | None = None
    for family, socktype, protocol, _, sockaddr in records:
        sock = socket.socket(family, socktype, protocol)
        try:
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            with context.wrap_socket(sock, server_hostname=host) as wrapped:
                cipher = wrapped.cipher()
                return (
                    wrapped.version(),
                    cipher[0] if cipher else None,
                    cast(dict[str, Any], wrapped.getpeercert() or {}),
                )
        except ssl.SSLCertVerificationError:
            sock.close()
            raise
        except (OSError, ssl.SSLError) as exc:
            sock.close()
            last_error = exc
    if last_error is not None:
        raise last_error
    raise OSError("Could not connect for TLS inspection.")


def _certificate(der: dict[str, Any]) -> dict[str, object]:
    not_after = der.get("notAfter")
    days_remaining: int | None = None
    if isinstance(not_after, str):
        try:
            days_remaining = math.floor((ssl.cert_time_to_seconds(not_after) - time.time()) / 86400)
        except ValueError:
            days_remaining = None
    san: list[str] = []
    raw_san = der.get("subjectAltName")
    if isinstance(raw_san, tuple):
        for entry in raw_san:
            if (
                isinstance(entry, tuple)
                and len(entry) == 2
                and entry[0] in {"DNS", "IP", "IP Address"}
            ):
                san.append(_clean(entry[1], 253))
    san = san[:64]
    return {
        "subject": _name(der.get("subject")),
        "issuer": _name(der.get("issuer")),
        "not_before": _clean(der.get("notBefore", ""), 64),
        "not_after": _clean(not_after or "", 64),
        "days_remaining": days_remaining,
        "san": san,
    }


def inspect_tls(
    url: str,
    *,
    timeout: float = 10.0,
    verify_tls: bool = True,
    allow_private: bool = False,
) -> dict[str, object]:
    """Inspect the negotiated TLS session for an HTTPS URL using pinned addresses."""
    parts = urlsplit(url)
    host = parts.hostname
    if parts.scheme.lower() != "https" or not host:
        return {"available": False, "applicable": False}
    port = parts.port or 443
    records = resolve_public_records(host, port, allow_private=allow_private)
    base: dict[str, object] = {
        "available": True,
        "applicable": True,
        "host": host.lower(),
        "port": port,
        "verified": False,
        "verification_skipped": not verify_tls,
        "verification_error": None,
        "protocol": None,
        "cipher": None,
        "certificate": None,
    }
    if not verify_tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            version, cipher, _ = _handshake(records, host, timeout, context)
        except (OSError, ssl.SSLError):
            return {**base, "available": False, "error": "TLS handshake failed."}
        return {**base, "protocol": version, "cipher": cipher}

    context = ssl.create_default_context()
    try:
        version, cipher, certificate = _handshake(records, host, timeout, context)
    except ssl.SSLCertVerificationError:
        base.update(
            {
                "verification_error": "certificate verification failed",
                "available": False,
                "error": "certificate verification failed",
            }
        )
        return base
    except (TimeoutError, OSError, ssl.SSLError):
        return {**base, "available": False, "error": "TLS handshake failed."}
    return {
        **base,
        "verified": True,
        "protocol": version,
        "cipher": cipher,
        "certificate": _certificate(certificate),
    }
