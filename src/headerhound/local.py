"""Bounded, opt-in integration checks for one development server."""

from __future__ import annotations

from .client import FetchError, ScanClient
from .safety import ORIGINS


def cors_samples(client: ScanClient, url: str) -> dict[str, str]:
    """Record header matches, never response bodies or authentication data."""
    samples = {}
    for label, origin in ORIGINS.items():
        response = client.fetch(url, test_origin=origin)
        if not 200 <= response.status_code < 300:
            raise FetchError("CORS sample did not return a 2xx response. Check the test route.")
        headers = response.headers
        match = headers.get("access-control-allow-origin") == origin
        credentials = headers.get("access-control-allow-credentials") == "true"
        samples[label] = ("credentialed" if credentials else "matched") if match else "unmatched"
    return samples
