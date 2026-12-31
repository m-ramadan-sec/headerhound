"""Load bounded local inputs. Re-evaluate observations, never saved scores or prose."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .analyzer import assess
from .models import CookieMetadata, ScanResult
from .safety import MAX_ROUTES, ORIGINS, normalize_url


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


def _restore(item: dict[str, Any]) -> ScanResult:
    target, final = item["target"], item["final_url"]
    status, headers = item["status_code"], item["headers"]
    redirects, cookies = item["redirects"], item["cookies"]
    samples = item["cors"].get("samples")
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
        or item["metadata"]["schema_version"] != "1.0"
        or item["metadata"].get("analysis_mode", "passive")
        != ("local-cors" if samples is not None else "passive")
    ):
        raise ValueError
    if samples is not None and (
        not isinstance(samples, dict)
        or samples.keys() != ORIGINS.keys()
        or not all(x in {"matched", "unmatched", "credentialed"} for x in samples.values())
    ):
        raise ValueError
    return assess(
        target=normalize_url(target),
        final_url=normalize_url(final),
        status_code=status,
        headers=headers,
        redirects=tuple(normalize_url(u) for u in redirects),
        attributes=tuple(_cookie(c) for c in cookies),
        samples=samples,
    )


def load_reports(path: str) -> list[ScanResult]:
    data = load_json(path, 8 * 1024 * 1024)
    if "responses" in data or "format" in data:
        raise ValueError("Use --responses to review a response bundle.")
    items = data.get("reports", [data])
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ROUTES:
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
