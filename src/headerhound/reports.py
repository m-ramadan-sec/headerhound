"""Load bounded local inputs. Re-evaluate observations, never saved scores or prose."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .analyzer import assess
from .comparison import TRACKED
from .models import CookieMetadata, ScanResult
from .safety import MAX_AUTHORIZED_CUSTOM_ORIGINS, MAX_AUTHORIZED_ROUTES, normalize_url


def read_text(path: str, limit: int = 64 * 1024) -> str:
    try:
        with Path(path).open("rb") as file:
            data = file.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Input exceeds the allowed size.")
        return data.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError("Cannot read UTF-8 input file.") from exc


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key.")
    return obj


def load_json(path: str, limit: int = 64 * 1024) -> dict[str, Any]:
    text = read_text(path, limit)
    try:
        data = json.loads(text, object_pairs_hook=_unique)
    except (RecursionError, ValueError) as exc:
        raise ValueError("Expected valid JSON with unique keys.") from exc
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object.")
    return data


def _plain(value: Any) -> bool:
    return isinstance(value, str) and value.isprintable()


def _cookie(data: dict[str, Any]) -> CookieMetadata:
    cookie = CookieMetadata(**data)
    if (
        not _plain(cookie.name)
        or not cookie.name
        or any(type(flag) is not bool for flag in (cookie.secure, cookie.httponly, cookie.expires))
        or any(
            v is not None and not _plain(v) for v in (cookie.path, cookie.domain, cookie.samesite)
        )
        or (cookie.max_age is not None and type(cookie.max_age) is not int)
    ):
        raise ValueError
    return cookie


_SAMPLE_STATES = {"matched", "unmatched", "credentialed"}
_TLS_KEYS = {
    "available",
    "applicable",
    "host",
    "port",
    "verified",
    "verification_skipped",
    "verification_error",
    "protocol",
    "cipher",
    "certificate",
    "error",
}
_CERT_KEYS = {"subject", "issuer", "not_before", "not_after", "days_remaining", "san"}


def _sample_label(label: object, authorized: bool) -> bool:
    if label in {"test", "null"}:
        return True
    if not isinstance(label, str):
        return False
    match = re.fullmatch(r"custom([1-9][0-9]*)", label)
    if not match:
        return False
    maximum = MAX_AUTHORIZED_CUSTOM_ORIGINS if authorized else 4
    return 1 <= int(match.group(1)) <= maximum


def _samples(value: Any, *, authorized: bool = False) -> dict[str, str]:
    maximum = MAX_AUTHORIZED_CUSTOM_ORIGINS + 2 if authorized else 6
    if (
        not isinstance(value, dict)
        or len(value) > maximum
        or not {"test", "null"} <= value.keys()
        or any(not _sample_label(k, authorized) for k in value)
        or any(v not in _SAMPLE_STATES for v in value.values())
    ):
        raise ValueError
    return dict(value)


def _chain(value: Any) -> list[dict[str, Any]] | None:
    if value is None:
        return None
    if not isinstance(value, list) or not 1 <= len(value) <= 128:
        raise ValueError
    chain: list[dict[str, Any]] = []
    for hop in value:
        if not isinstance(hop, dict) or set(hop) != {"url", "status_code", "headers"}:
            raise ValueError
        url, status, headers = hop["url"], hop["status_code"], hop["headers"]
        if (
            not _plain(url)
            or type(status) is not int
            or not 100 <= status <= 599
            or not isinstance(headers, dict)
            or len(headers) > 64
            or not all(
                isinstance(k, str) and k == k.lower() and k in TRACKED and _plain(v)
                for k, v in headers.items()
            )
        ):
            raise ValueError
        chain.append({"url": normalize_url(url), "status_code": status, "headers": dict(headers)})
    return chain


def _tls(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) - _TLS_KEYS:
        raise ValueError
    for key in ("available", "applicable", "verified", "verification_skipped"):
        if key in value and type(value[key]) is not bool:
            raise ValueError
    for key in ("host", "verification_error", "protocol", "cipher", "error"):
        if value.get(key) is not None and (not _plain(value[key]) or len(value[key]) > 1024):
            raise ValueError
    if "port" in value and (type(value["port"]) is not int or not 1 <= value["port"] <= 65535):
        raise ValueError
    certificate = value.get("certificate")
    if certificate is not None:
        if not isinstance(certificate, dict) or set(certificate) - _CERT_KEYS:
            raise ValueError
        for key in ("subject", "issuer", "not_before", "not_after"):
            if key in certificate and (
                not _plain(certificate[key]) or len(certificate[key]) > 1024
            ):
                raise ValueError
        days = certificate.get("days_remaining")
        if days is not None and type(days) is not int:
            raise ValueError
        san = certificate.get("san", [])
        if (
            not isinstance(san, list)
            or len(san) > 64
            or not all(_plain(entry) and len(entry) <= 253 for entry in san)
        ):
            raise ValueError
    return dict(value)


def _restore(item: dict[str, Any]) -> ScanResult:
    target, final = item["target"], item["final_url"]
    status, headers = item["status_code"], item["headers"]
    redirects, cookies = item["redirects"], item["cookies"]
    cors = item["cors"]
    metadata = item["metadata"]
    transport = item.get("transport", {})
    if (
        not isinstance(cors, dict)
        or not isinstance(metadata, dict)
        or not isinstance(transport, dict)
    ):
        raise ValueError
    authorized = metadata.get("authorized_mode", False)
    if type(authorized) is not bool:
        raise ValueError
    samples = (
        _samples(cors["samples"], authorized=authorized)
        if cors.get("samples") is not None
        else None
    )
    preflight = (
        _samples(cors["preflight"], authorized=authorized)
        if cors.get("preflight") is not None
        else None
    )
    mode = metadata.get("analysis_mode", "passive")
    valid_modes = {"local-cors", "active-cors"} if samples is not None else {"passive"}
    if (
        type(status) is not int
        or not 100 <= status <= 599
        or not isinstance(headers, dict)
        or len({k.lower() for k in headers}) != len(headers)
        or not all(_plain(k) and _plain(v) for k, v in headers.items())
        or not isinstance(redirects, list)
        or not isinstance(cookies, list)
        or len(cookies) > 256
        or not all(_plain(url) for url in (target, final, *redirects))
        or metadata["schema_version"] != "1.0"
        or mode not in valid_modes
    ):
        raise ValueError
    if samples is None and preflight is not None:
        raise ValueError
    if preflight is not None and samples is not None and preflight.keys() != samples.keys():
        raise ValueError
    chain = _chain(transport.get("chain"))
    tls = _tls(transport.get("tls"))
    return assess(
        target=normalize_url(target),
        final_url=normalize_url(final),
        status_code=status,
        headers=headers,
        redirects=tuple(normalize_url(u) for u in redirects),
        attributes=tuple(_cookie(c) for c in cookies),
        samples=samples,
        preflight=preflight,
        analysis_mode=mode,
        hops=chain,
        tls=tls,
        authorized=authorized,
    )


def load_reports(path: str) -> list[ScanResult]:
    data = load_json(path, 64 * 1024 * 1024)
    if "responses" in data or "format" in data:
        raise ValueError("Use --responses to review a response bundle.")
    items = data.get("reports", [data])
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_AUTHORIZED_ROUTES:
        raise ValueError("Invalid number of reports.")
    try:
        results = [_restore(item) for item in items]
    except (KeyError, TypeError, AttributeError, ValueError, OverflowError) as exc:
        raise ValueError(
            "Invalid HeaderHound report. Use CLI JSON with response metadata."
        ) from exc
    if len({r.target for r in results}) != len(results):
        raise ValueError("Duplicate report target.")
    return results
