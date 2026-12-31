"""Bounded, opt-in active CORS checks with fixed or explicit synthetic origins."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .client import FetchError, ScanClient
from .safety import ORIGINS


def _headers(response: object) -> dict[str, str]:
    raw = getattr(response, "headers", {})
    return {key.lower(): value for key, value in raw.items()}


def cors_samples(
    client: ScanClient,
    url: str,
    *,
    require_success: bool = True,
    origins: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Record header matches, never response bodies or authentication data."""
    probes = ORIGINS if origins is None else origins
    samples = {}
    for label, origin in probes.items():
        response = client.fetch(url, test_origin=origin)
        if require_success and not 200 <= response.status_code < 300:
            raise FetchError("CORS sample did not return a 2xx response. Check the test route.")
        headers = _headers(response)
        match = headers.get("access-control-allow-origin") == origin
        credentials = headers.get("access-control-allow-credentials") == "true"
        samples[label] = ("credentialed" if credentials else "matched") if match else "unmatched"
    return samples


def cors_preflight_samples(
    client: ScanClient,
    url: str,
    *,
    method: str = "GET",
    methods: Sequence[str] | None = None,
    requested_headers: tuple[str, ...] = ("authorization",),
    origins: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Send bounded OPTIONS preflights for each selected method and origin."""
    probes = ORIGINS if origins is None else origins
    source = (method,) if methods is None else methods
    selected = tuple(dict.fromkeys(item.upper() for item in source))
    if not selected or any(not item.isalpha() or len(item) > 32 for item in selected):
        raise ValueError("Preflight methods must be non-empty HTTP method tokens.")
    requested = tuple(header.lower() for header in requested_headers)
    samples: dict[str, str] = {}
    ranks = {"unmatched": 0, "matched": 1, "credentialed": 2}
    for label, origin in probes.items():
        best = "unmatched"
        for item in selected:
            request_headers = {
                "Access-Control-Request-Method": item,
                "Access-Control-Request-Headers": ", ".join(requested),
            }
            response = client.fetch(
                url,
                test_origin=origin,
                method="OPTIONS",
                request_headers=request_headers,
            )
            headers = _headers(response)
            origin_ok = headers.get("access-control-allow-origin") == origin
            allowed_methods = {
                value.strip().upper()
                for value in headers.get("access-control-allow-methods", "").split(",")
                if value.strip()
            }
            method_ok = item in allowed_methods or "*" in allowed_methods
            allowed_headers = {
                value.strip().lower()
                for value in headers.get("access-control-allow-headers", "").split(",")
                if value.strip()
            }
            headers_ok = (
                not requested
                or "*" in allowed_headers
                or all(header in allowed_headers for header in requested)
            )
            matched = 200 <= response.status_code < 300 and origin_ok and method_ok and headers_ok
            credentials = headers.get("access-control-allow-credentials") == "true"
            state = ("credentialed" if credentials else "matched") if matched else "unmatched"
            if ranks[state] > ranks[best]:
                best = state
        samples[label] = best
    return samples
