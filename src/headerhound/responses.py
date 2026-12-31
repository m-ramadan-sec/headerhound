"""Import selected headers from existing application tests without resolving a host."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from . import csp
from .analyzer import assess
from .comparison import TRACKED
from .models import ScanResult
from .safety import MAX_ROUTES

FORMAT = "headerhound-responses-v1"
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def is_origin(value: object) -> bool:
    """Require an explicit serialized HTTPS origin with a lowercase ASCII DNS name."""
    if not isinstance(value, str) or not value.startswith("https://"):
        return False
    host, sep, port = value[8:].partition(":")
    if sep and (not re.fullmatch("[1-9][0-9]{0,4}", port) or int(port) > 65535 or port == "443"):
        return False
    return (
        len(host) <= 253
        and not host.split(".")[-1].isdigit()
        and all(_LABEL.fullmatch(label) for label in host.split("."))
    )


def response_record(path: str, status: int, headers: Mapping[str, str]) -> dict[str, Any]:
    """Select policy headers from one in-memory response. Use non-sensitive route labels."""
    if (
        not isinstance(path, str)
        or not re.fullmatch(r"/[A-Za-z0-9._~/-]{0,511}", path)
        or "//" in path
        or set(path.split("/")) & {".", ".."}
        or type(status) is not int
        or not 200 <= status < 300
    ):
        raise ValueError("Expected a plain route path and a successful 2xx status.")
    kept: dict[str, str] = {}
    for key, value in headers.items():
        name = key.lower()
        if name not in TRACKED:
            continue
        if (
            name in kept
            or not isinstance(value, str)
            or not value.isprintable()
            or not value.strip()
            or len(value) > 16384
        ):
            raise ValueError("Duplicate or invalid response policy header.")
        value = value.strip()
        if name.startswith("content-security-policy"):
            value = csp.redact(value)
        kept[name] = value
    return {"path": path, "status": status, "headers": kept}


def parse_responses(data: dict[str, Any]) -> list[ScanResult]:
    if set(data) != {"format", "site", "responses"} or data["format"] != FORMAT:
        raise ValueError("Expected a headerhound-responses-v1 file with site and responses.")
    site, rows = data["site"], data["responses"]
    if not is_origin(site):
        raise ValueError("Use a lowercase HTTPS site origin without credentials, path or query.")
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_ROUTES:
        raise ValueError(f"Supply 1 to {MAX_ROUTES} saved responses.")
    results: dict[str, ScanResult] = {}
    for row in rows:
        if (
            not isinstance(row, dict)
            or set(row) != {"path", "status", "headers"}
            or not isinstance(row["headers"], dict)
            or any(k.lower() not in TRACKED for k in row["headers"])
        ):
            raise ValueError("Include only path, status and supported policy headers.")
        record = response_record(row["path"], row["status"], row["headers"])
        url = site + record["path"]
        if url in results:
            raise ValueError("Duplicate response path.")
        results[url] = assess(
            target=url,
            final_url=url,
            status_code=record["status"],
            headers=record["headers"],
            redirects=(),
        )
    return list(results.values())
