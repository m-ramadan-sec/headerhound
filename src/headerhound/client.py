"""Bounded, defensive HTTP retrieval for HeaderHound."""

from __future__ import annotations

import math
import re
import socket
import threading
import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from urllib.parse import quote, urljoin, urlsplit

import httpcore
import httpx

# httpcore does not publicly export SyncStream and httpx.HTTPTransport has no public
# network_backend parameter; httpcore is tightly pinned in pyproject.toml and guarded
# by a regression test in tests/test_hardening.py.
from httpcore._backends.sync import SyncStream as _SyncStream

from . import __version__
from .safety import (
    ORIGINS,
    TargetError,
    ensure_public_target,
    normalize_url,
    resolve_public_records,
    validate_request_path,
)
from .scope import Scope, ScopeError, origin_key

_HEADER_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_PATH_SAFE = "/:@!$&'()*+,;=-._~%"
_DEFAULT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_AUTHORIZED_METHODS = _DEFAULT_METHODS | {"POST", "PUT", "PATCH", "DELETE"}


class FetchError(RuntimeError):
    """A user-facing failure to retrieve a target."""


@dataclass(frozen=True)
class FetchedHop:
    url: str
    status_code: int
    headers: dict[str, str]


@dataclass(frozen=True)
class FetchedResponse:
    final_url: str
    status_code: int
    headers: dict[str, str]
    redirects: tuple[str, ...]
    cookies: tuple[str, ...] = ()
    initial_url: str | None = None
    hops: tuple[FetchedHop, ...] = ()


class _PinnedBackend(httpcore.SyncBackend):
    """Resolve, validate and connect to the same address to reduce rebinding risk."""

    def __init__(self, allow_private: bool) -> None:
        self.allow_private = allow_private

    def connect_tcp(  # type: ignore[override]
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: list[tuple[int, int, int | bytes]] | None = None,
    ) -> httpcore.NetworkStream:
        records = resolve_public_records(host, port, allow_private=self.allow_private)
        options = [] if socket_options is None else list(socket_options)
        last_error: OSError | None = None
        for family, socktype, protocol, _, sockaddr in records:
            sock = socket.socket(family, socktype, protocol)
            try:
                if timeout is not None:
                    sock.settimeout(timeout)
                if local_address is not None:
                    sock.bind((local_address, 0))
                sock.connect(sockaddr)
                for option in options:
                    sock.setsockopt(*option)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                return _SyncStream(sock)
            except TimeoutError as exc:
                sock.close()
                raise httpcore.ConnectTimeout(str(exc)) from exc
            except OSError as exc:
                sock.close()
                last_error = exc
        raise httpcore.ConnectError(str(last_error) if last_error else "Could not connect.")


class _PinnedTransport(httpx.HTTPTransport):
    def __init__(self, *, verify_tls: bool, allow_private: bool) -> None:
        super().__init__(verify=verify_tls, trust_env=False, http2=False)
        ssl_context = httpx.create_ssl_context(verify=verify_tls, trust_env=False)
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            max_connections=1,
            max_keepalive_connections=0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=_PinnedBackend(allow_private),
        )


class ScanClient:
    """Fetch one resource with explicit bounds and a small request interval."""

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        max_redirects: int = 5,
        follow_redirects: bool = True,
        verify_tls: bool = True,
        min_interval: float = 0.2,
        allow_private: bool = False,
        scope: Scope | None = None,
        probe_origins: Collection[str] | None = None,
        max_header_count: int = 256,
        max_header_bytes: int = 65536,
        authorized: bool = False,
    ) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be greater than zero")
        if max_redirects < 0:
            raise ValueError("max_redirects cannot be negative")
        if not math.isfinite(min_interval) or min_interval < 0:
            raise ValueError("min_interval cannot be negative")
        if type(max_header_count) is not int or max_header_count < 1:
            raise ValueError("max_header_count must be a positive integer")
        if type(max_header_bytes) is not int or max_header_bytes < 1:
            raise ValueError("max_header_bytes must be a positive integer")
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.follow_redirects = follow_redirects
        self.verify_tls = verify_tls
        self.min_interval = min_interval
        self.allow_private = allow_private
        self.scope = scope
        self.probe_origins = (
            frozenset(ORIGINS.values()) if probe_origins is None else frozenset(probe_origins)
        )
        self.max_header_count = max_header_count
        self.max_header_bytes = max_header_bytes
        self.authorized = authorized
        self.allowed_methods = _AUTHORIZED_METHODS if authorized else _DEFAULT_METHODS
        self._last_request = 0.0
        self._rate_lock = threading.Lock()

    def fetch(
        self,
        url: str,
        *,
        test_origin: str | None = None,
        method: str = "GET",
        request_headers: Mapping[str, str] | None = None,
    ) -> FetchedResponse:
        method = method.upper()
        if method not in self.allowed_methods:
            raise ValueError(
                "Only "
                + ", ".join(sorted(self.allowed_methods))
                + " requests are supported in this mode."
            )
        if test_origin is not None and test_origin not in self.probe_origins:
            raise ValueError(
                "Origin checks require a fixed synthetic or explicitly allowed origin."
            )
        extra_headers = dict(request_headers or {})
        for name, value in extra_headers.items():
            if (
                not isinstance(name, str)
                or not _HEADER_NAME.fullmatch(name)
                or not isinstance(value, str)
                or not value
                or len(value) > 8192
                or any(not 32 <= ord(character) <= 126 for character in value)
            ):
                raise ValueError("Invalid request header.")
        if test_origin is not None and any(
            name.lower() in {"authorization", "cookie", "proxy-authorization"}
            for name in extra_headers
        ):
            raise ValueError("Origin probes cannot include authentication data.")
        # Never follow redirects for an Origin probe, and do not reuse cookies.
        follow_redirects = self.follow_redirects and test_origin is None
        initial_origin = origin_key(url)
        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=httpx.Timeout(self.timeout),
                verify=self.verify_tls,
                trust_env=False,
                transport=_PinnedTransport(
                    verify_tls=self.verify_tls, allow_private=self.allow_private
                ),
                headers={
                    "User-Agent": f"HeaderHound/{__version__} (+https://github.com/m-ramadan-sec/headerhound)",
                    "Accept": "*/*",
                },
            ) as client:
                if test_origin is not None:
                    client.headers["Origin"] = test_origin
                current_url = url
                current_method = method
                history: list[str] = []
                visited = {url}
                hops: list[FetchedHop] = []
                final_headers: dict[str, str] = {}
                response_cookies: tuple[str, ...] = ()
                while True:
                    authorized_path = urlsplit(current_url).path or "/"
                    try:
                        validate_request_path(authorized_path)
                    except TargetError as exc:
                        if self.scope is not None:
                            raise ScopeError(str(exc)) from exc
                        raise
                    ensure_public_target(current_url, allow_private=self.allow_private)
                    if self.scope is not None:
                        self.scope.reserve(current_url)
                    self._pace_request()
                    client.cookies.clear()
                    hop_request_headers = (
                        extra_headers
                        if extra_headers and origin_key(current_url) == initial_origin
                        else None
                    )
                    request = client.build_request(
                        current_method, current_url, headers=hop_request_headers
                    )
                    sent_path = request.url.raw_path.split(b"?", 1)[0].decode("ascii", "replace")
                    expected_path = quote(authorized_path, safe=_PATH_SAFE)
                    if sent_path != expected_path:
                        message = "Normalized request path does not match the authorized path."
                        if self.scope is not None:
                            raise ScopeError(message)
                        raise TargetError(message)
                    response = client.send(request, stream=True)
                    try:
                        final_url = str(response.url)
                        status_code = response.status_code
                        response_headers = response.headers
                        raw_headers = response_headers.multi_items()
                        if (
                            len(raw_headers) > self.max_header_count
                            or sum(
                                len(key.encode("latin-1", "replace"))
                                + len(value.encode("latin-1", "replace"))
                                + 4
                                for key, value in raw_headers
                            )
                            > self.max_header_bytes
                        ):
                            raise FetchError("Response headers exceed the configured limit.")
                        response_cookies = tuple(response_headers.get_list("set-cookie"))
                        location = response_headers.get("location")
                        final_headers = {
                            key.lower(): value
                            for key, value in response_headers.items()
                            if key.lower() != "set-cookie"
                        }
                    finally:
                        response.close()
                    hops.append(FetchedHop(final_url, status_code, final_headers))
                    if (
                        not follow_redirects
                        or not location
                        or status_code
                        not in {
                            301,
                            302,
                            303,
                            307,
                            308,
                        }
                    ):
                        break
                    if len(history) >= self.max_redirects:
                        raise FetchError(f"Too many redirects (limit: {self.max_redirects}).")
                    history.append(final_url)
                    if status_code == 303 or (
                        status_code in {301, 302} and current_method not in {"GET", "HEAD"}
                    ):
                        current_method = "GET"
                    try:
                        validate_request_path(urlsplit(location).path)
                    except TargetError as exc:
                        if self.scope is not None:
                            raise ScopeError(str(exc)) from exc
                        raise
                    current_url = normalize_url(urljoin(final_url, location))
                    if current_url in visited:
                        raise FetchError("Redirect loop detected.")
                    visited.add(current_url)
        except httpx.TooManyRedirects as exc:
            raise FetchError(f"Too many redirects (limit: {self.max_redirects}).") from exc
        except httpx.TimeoutException as exc:
            raise FetchError(f"Request timed out after {self.timeout:g} seconds.") from exc
        except httpx.ConnectError as exc:
            raise FetchError("Could not connect to target.") from exc
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            raise FetchError("HTTP request failed.") from exc

        return FetchedResponse(
            final_url=final_url,
            status_code=status_code,
            headers=final_headers,
            redirects=tuple(history),
            cookies=response_cookies,
            initial_url=url,
            hops=tuple(hops),
        )

    def inspect_tls(self, url: str) -> dict[str, object]:
        """Inspect TLS using the same address validation, scope and rate limits."""
        if urlsplit(url).scheme.lower() != "https":
            return {"available": False, "applicable": False}
        ensure_public_target(url, allow_private=self.allow_private)
        if self.scope is not None:
            self.scope.reserve(url)
        self._pace_request()
        from .tls import inspect_tls

        return inspect_tls(
            url,
            timeout=self.timeout,
            verify_tls=self.verify_tls,
            allow_private=self.allow_private,
        )

    def _pace_request(self) -> None:
        with self._rate_lock:
            remaining = self.min_interval - (time.monotonic() - self._last_request)
            if remaining > 0:
                time.sleep(remaining)
            self._last_request = time.monotonic()
