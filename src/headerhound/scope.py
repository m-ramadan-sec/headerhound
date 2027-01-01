"""Explicit live-scan scope, path allowlists and request budgets."""

from __future__ import annotations

import math
import threading
from typing import Any
from urllib.parse import SplitResult, urlsplit

from .safety import TargetError, normalize_url, validate_request_path


class ScopeError(ValueError):
    """Raised when a target or request exceeds the reviewed live-scan scope."""


def origin_key(url: str) -> str:
    """Canonical origin used for scope matching and same-origin header rules."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if not host:
        raise ScopeError("A target URL must include a host.")
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError as exc:
        raise ScopeError("Invalid target port.") from exc
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    return f"{parts.scheme.lower()}://{host}:{port}"


def _scope_origin(value: object) -> str:
    if not isinstance(value, str) or not value.strip() or "#" in value or "?" in value:
        raise ValueError("Scope origins must be plain http(s) origins without query or fragment.")
    url = normalize_url(value.strip())
    parts: SplitResult = urlsplit(url)
    if parts.path != "/":
        raise ValueError("Scope origins cannot include a path.")
    return origin_key(url)


def _path_prefix(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value.startswith("/")
        or len(value) > 512
        or not value.isprintable()
        or any(character in value for character in "?#\\")
    ):
        raise ValueError("Scope path prefixes must be printable absolute paths.")
    validate_request_path(value)
    return value.rstrip("/") or "/"


def _path_allowed(path: str, prefixes: tuple[str, ...]) -> bool:
    for prefix in prefixes:
        if prefix == "/" or path == prefix or path.startswith(prefix + "/"):
            return True
    return False


class Scope:
    """Stateful request budget and origin/path allowlist for one live run."""

    def __init__(
        self,
        origins: list[str] | None,
        path_prefixes: list[str] | None = None,
        *,
        max_requests: int = 256,
        max_requests_per_origin: int | None = None,
        min_interval: float | None = None,
        authorized: bool = False,
    ) -> None:
        canonical: tuple[str, ...] | None
        max_origins = 1024 if authorized else 64
        max_prefixes = 256 if authorized else 32
        max_budget = 1_000_000 if authorized else 10_000
        if origins is None:
            canonical = None
        else:
            if not 1 <= len(origins) <= max_origins:
                raise ValueError(f"Scope must declare 1 to {max_origins} origins.")
            canonical = tuple(dict.fromkeys(_scope_origin(origin) for origin in origins))
            if len(canonical) != len(origins):
                raise ValueError("Scope contains duplicate origins.")
        prefixes = tuple(dict.fromkeys(_path_prefix(prefix) for prefix in (path_prefixes or ["/"])))
        if origins is not None and not 1 <= len(prefixes) <= max_prefixes:
            raise ValueError(f"Scope must declare 1 to {max_prefixes} path prefixes.")
        if type(max_requests) is not int or not 1 <= max_requests <= max_budget:
            raise ValueError(f"Scope max_requests must be between 1 and {max_budget}.")
        if max_requests_per_origin is not None and (
            type(max_requests_per_origin) is not int
            or not 1 <= max_requests_per_origin <= max_budget
        ):
            raise ValueError(f"Scope max_requests_per_origin must be between 1 and {max_budget}.")
        minimum, maximum = (0.0, 3600.0) if authorized else (0.2, 60.0)
        if min_interval is not None and (
            isinstance(min_interval, bool)
            or not isinstance(min_interval, (int, float))
            or not math.isfinite(min_interval)
            or not minimum <= min_interval <= maximum
        ):
            raise ValueError(
                f"Scope min_interval must be between {minimum:g} and {maximum:g} seconds."
            )
        self.origins = frozenset(canonical) if canonical is not None else None
        self.path_prefixes = prefixes
        self.max_requests = max_requests
        self.max_requests_per_origin = max_requests_per_origin
        self.min_interval = float(min_interval) if min_interval is not None else None
        self.authorized = authorized
        self.used = 0
        self.per_origin: dict[str, int] = {}
        self._lock = threading.Lock()

    @property
    def restricted(self) -> bool:
        """Whether this scope enforces an origin and path allowlist."""
        return self.origins is not None

    def authorize(self, url: str) -> str:
        """Require a URL to match a declared origin and path prefix."""
        origin = origin_key(url)
        path = urlsplit(url).path or "/"
        try:
            validate_request_path(path)
        except TargetError as exc:
            raise ScopeError(str(exc)) from exc
        if self.origins is not None:
            if origin not in self.origins:
                raise ScopeError("Target origin is outside the authorized scope.")
            if not _path_allowed(path, self.path_prefixes):
                raise ScopeError("Target path is outside the authorized scope.")
        return origin

    def reserve(self, url: str) -> str:
        """Authorize and consume one request from the total and per-origin budgets."""
        origin = self.authorize(url)
        with self._lock:
            if self.used >= self.max_requests:
                raise ScopeError("Scope request budget exceeded.")
            used_for_origin = self.per_origin.get(origin, 0)
            if (
                self.max_requests_per_origin is not None
                and used_for_origin >= self.max_requests_per_origin
            ):
                raise ScopeError("Scope request budget for this origin exceeded.")
            self.used += 1
            self.per_origin[origin] = used_for_origin + 1
        return origin

    def check_plan(self, urls: list[str], per_target: int) -> None:
        """Reject a dry-run plan that would exceed the configured request budget."""
        origins: dict[str, int] = {}
        for url in urls:
            origin = self.authorize(url)
            origins[origin] = origins.get(origin, 0) + per_target
        total = len(urls) * per_target
        if total > self.max_requests:
            raise ScopeError("Scope request budget is smaller than the planned request count.")
        if self.max_requests_per_origin is not None and any(
            count > self.max_requests_per_origin for count in origins.values()
        ):
            raise ScopeError("Scope per-origin request budget is smaller than the planned count.")


def load_scope(path: str, *, authorized: bool = False) -> Scope:
    from .reports import load_json

    data: dict[str, Any] = load_json(path)
    allowed = {
        "origins",
        "path_prefixes",
        "max_requests",
        "max_requests_per_origin",
        "min_interval",
    }
    if set(data) - allowed or "origins" not in data or not isinstance(data["origins"], list):
        raise ValueError("Invalid scope file keys or missing origins list.")
    origins = data["origins"]
    prefixes = data.get("path_prefixes", ["/"])
    if not isinstance(origins, list) or not isinstance(prefixes, list):
        raise ValueError("Scope origins and path_prefixes must be lists.")
    if not all(isinstance(item, str) for item in origins) or not all(
        isinstance(item, str) for item in prefixes
    ):
        raise ValueError("Scope origins and path_prefixes must contain strings.")
    return Scope(
        origins,
        prefixes,
        max_requests=data.get("max_requests", 256),
        max_requests_per_origin=data.get("max_requests_per_origin"),
        min_interval=data.get("min_interval"),
        authorized=authorized,
    )
