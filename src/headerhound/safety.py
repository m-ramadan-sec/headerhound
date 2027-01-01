"""Input validation and conservative target-safety checks."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import cast
from urllib.parse import SplitResult, urlsplit, urlunsplit


class TargetError(ValueError):
    """Raised when a target is malformed or is not allowed by policy."""


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def validate_request_path(path: str) -> str:
    """Reject dot segments, backslashes, and encoded slashes/backslashes in O(n) time."""
    effective = path or "/"
    if "\\" in effective:
        raise TargetError("Path cannot contain backslashes.")
    for segment in effective.split("/"):
        out: list[str] = []
        for char in segment:
            out.append(char)
            while (
                len(out) >= 3
                and out[-3] == "%"
                and out[-2] in _HEX_DIGITS
                and out[-1] in _HEX_DIGITS
            ):
                decoded = chr(int(out[-2] + out[-1], 16))
                out[-3:] = [decoded]
                if decoded in {"/", "\\"}:
                    raise TargetError("Path cannot contain encoded slashes or backslashes.")
        if "".join(out) in {".", ".."}:
            raise TargetError("Path cannot contain '.' or '..' segments.")
    return effective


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


def resolve_public_records(
    host: str, port: int | None = None, *, allow_private: bool = False
) -> list[tuple[int, int, int, str, tuple[object, ...]]]:
    """Resolve and validate addresses before connecting or inspecting TLS."""
    try:
        records = cast(
            list[tuple[int, int, int, str, tuple[object, ...]]],
            socket.getaddrinfo(host, port, type=socket.SOCK_STREAM),
        )
    except socket.gaierror as exc:
        raise TargetError(f"Could not resolve host {host!r}: {exc}") from exc
    if not records:
        raise TargetError(f"Could not resolve host {host!r}.")
    if not allow_private:
        non_public = sorted(
            {
                str(record[4][0])
                for record in records
                if not ipaddress.ip_address(str(record[4][0])).is_global
            }
        )
        if non_public:
            raise TargetError(
                "Refusing a target that resolves to a non-public address "
                f"({', '.join(non_public)}). Use --allow-private only for systems you are "
                "authorized to scan."
            )
    return records


def ensure_public_target(url: str, *, allow_private: bool = False) -> None:
    """Block resolved non-global addresses unless the caller explicitly opts in.

    This reduces accidental requests to loopback, private, link-local, and reserved
    services. Connections revalidate the address and connect to the validated result;
    use an egress-controlled network as an additional safeguard for hostile hosts.
    """
    if allow_private:
        return
    host = urlsplit(url).hostname
    assert host is not None  # normalize_url establishes this invariant.
    resolve_public_records(host, None, allow_private=False)


ORIGINS = {"test": "https://headerhound.invalid", "null": "null"}
MAX_ROUTES = 32
MAX_AUTHORIZED_ROUTES = 1000
MAX_CUSTOM_ORIGINS = 4
MAX_AUTHORIZED_CUSTOM_ORIGINS = 64
_HOSTNAME = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")


def normalize_cors_origin(value: str, *, allow_http: bool = False) -> str:
    """Validate one explicit origin for an additional CORS probe."""
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or any(character.isspace() or not character.isprintable() for character in value)
    ):
        raise ValueError("Custom CORS origins must be plain origins.")
    raw = value[:-1] if value.endswith("/") else value
    parsed = urlsplit(raw)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Custom CORS origins must use a valid port.") from exc
    host = (parsed.hostname or "").lower()
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    if (
        parsed.scheme.lower() not in allowed_schemes
        or not host
        or parsed.path
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
        and not 1 <= port <= 65535
    ):
        raise ValueError(
            "Custom CORS origins must be plain "
            + ("HTTP(S)" if allow_http else "HTTPS")
            + " origins without paths or queries."
        )
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME.fullmatch(host) or ".." in host:
            raise ValueError("Custom CORS origins must use a valid hostname.") from None
    encoded_host = f"[{host}]" if ":" in host else host
    scheme = parsed.scheme.lower()
    default_port = 443 if scheme == "https" else 80
    suffix = "" if port in (None, default_port) else f":{port}"
    return f"{scheme}://{encoded_host}{suffix}"


def _is_local_host(host: str | None) -> bool:
    if not host:
        return False
    host = host.lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_local_target(url: str) -> bool:
    """Return whether a URL uses a loopback hostname or address."""
    return _is_local_host(urlsplit(url).hostname)


def _is_local_line(raw: str) -> bool:
    try:
        return _is_local_host(urlsplit(raw).hostname)
    except ValueError:
        return False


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


def validate_external_routes(lines: list[str]) -> list[str]:
    """Validate a bounded list of external URLs without starting any requests."""
    routes = []
    for line in lines:
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        if any(character in raw for character in "?#\\"):
            raise ValueError("External URL lists cannot include queries, fragments or backslashes.")
        url = normalize_url(raw)
        if is_local_target(url):
            raise ValueError("Loopback targets must use the local route list rules.")
        if url in routes:
            raise ValueError("Duplicate URL in external scan list.")
        routes.append(url)
    if not 1 <= len(routes) <= MAX_ROUTES:
        raise ValueError(f"Supply 1 to {MAX_ROUTES} external URLs.")
    return routes


def validate_authorized_routes(lines: list[str]) -> list[str]:
    """Validate a larger mixed-origin list for explicitly authorized scans."""
    routes: list[str] = []
    for line in lines:
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        if any(character in raw for character in "?#\\"):
            raise ValueError("Route lists cannot include queries, fragments or backslashes.")
        url = normalize_url(raw)
        if url in routes:
            raise ValueError("Duplicate URL in authorized scan list.")
        routes.append(url)
    if not 1 <= len(routes) <= MAX_AUTHORIZED_ROUTES:
        raise ValueError(f"Supply 1 to {MAX_AUTHORIZED_ROUTES} authorized URLs.")
    return routes


def validate_route_list(lines: list[str], *, authorized: bool = False) -> tuple[list[str], bool]:
    """Validate the whole list before traffic and identify the local loopback mode."""
    active = [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]
    if authorized:
        routes = validate_authorized_routes(lines)
        return routes, all(is_local_target(route) for route in routes)
    if any(_is_local_line(raw) for raw in active):
        return validate_routes(lines), True
    return validate_external_routes(lines), False
