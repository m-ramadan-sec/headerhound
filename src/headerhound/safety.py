"""Input validation and conservative target-safety checks."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import SplitResult, urlsplit, urlunsplit


class TargetError(ValueError):
    """Raised when a target is malformed or is not allowed by policy."""


def normalize_url(value: str) -> str:
    """Validate an absolute HTTP(S) URL and remove its non-request fragment."""
    try:
        if any(character.isspace() or not character.isprintable() for character in value):
            raise TargetError("Target URLs cannot contain whitespace or control characters.")
        parsed = urlsplit(value.strip())
        _validate_parts(parsed)
        # Fragments are not sent in HTTP requests and should not affect reports.
        return urlunsplit(
            (parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.query, "")
        )
    except (TypeError, ValueError) as exc:
        raise TargetError(
            "Invalid URL. Supply an absolute http:// or https:// URL without credentials."
        ) from exc


def _validate_parts(parsed: SplitResult) -> None:
    if parsed.scheme.lower() not in {"http", "https"}:
        raise TargetError("Only http:// and https:// targets are supported.")
    if not parsed.netloc or not parsed.hostname:
        raise TargetError("A target URL must include a host.")
    if "@" in parsed.netloc or "\\" in parsed.netloc:
        raise TargetError("Credentials in target URLs are not supported.")
    # Accessing .port validates malformed and out-of-range port values.
    _ = parsed.port


def ensure_public_target(url: str, *, allow_private: bool = False) -> None:
    """Block resolved non-global addresses unless the caller explicitly opts in.

    This reduces accidental requests to loopback, private, link-local, and reserved
    services. DNS is resolved once here, so callers scanning sensitive environments
    should use an egress-controlled network as an additional safeguard.
    """
    if allow_private:
        return
    host = urlsplit(url).hostname
    assert host is not None  # normalize_url establishes this invariant.
    try:
        addresses = {
            str(record[4][0]) for record in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        }
    except socket.gaierror as exc:
        raise TargetError(f"Could not resolve host {host!r}: {exc}") from exc
    if not addresses:
        raise TargetError(f"Could not resolve host {host!r}.")
    non_public = [address for address in addresses if not ipaddress.ip_address(address).is_global]
    if non_public:
        raise TargetError(
            "Refusing a target that resolves to a non-public address "
            f"({', '.join(non_public)}). Use --allow-private only for systems you are "
            "authorized to scan."
        )


ORIGINS = {"test": "https://headerhound.invalid", "null": "null"}
MAX_ROUTES = 32


def validate_routes(lines: list[str]) -> list[str]:
    """Validate the entire list before starting any network traffic."""
    routes = []
    origin = None
    for line in lines:
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        url = normalize_url(raw)
        parts = urlsplit(url)
        if (
            parts.hostname not in {"127.0.0.1", "::1"}
            or not parts.port
            or parts.netloc
            != (f"[::1]:{parts.port}" if parts.hostname == "::1" else f"127.0.0.1:{parts.port}")
            or "?" in raw
            or "#" in raw
            or "\\" in raw
        ):
            raise ValueError(
                "Local tests require literal 127.0.0.1 or [::1], an explicit port and plain paths."
            )
        current = parts.scheme, parts.netloc
        if origin and origin != current:
            raise ValueError("All routes must use the same local origin.")
        origin = current
        if url in routes:
            raise ValueError("Duplicate route in local test.")
        routes.append(url)
    if not 1 <= len(routes) <= MAX_ROUTES:
        raise ValueError(f"Supply 1 to {MAX_ROUTES} local routes.")
    return routes
