"""Opt-in request headers loaded from environment variables without disclosure."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence

_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
_FORBIDDEN = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "proxy-connection",
    "proxy-authorization",
    "origin",
    "access-control-request-method",
    "access-control-request-headers",
}
MAX_AUTH_HEADERS = 8
MAX_AUTHORIZED_AUTH_HEADERS = 64


def load_auth_headers(
    specs: Sequence[str] | None,
    environ: Mapping[str, str] | None = None,
    *,
    authorized: bool = False,
) -> dict[str, str]:
    """Resolve NAME=ENV pairs into request headers; never echo secret values."""
    source = os.environ if environ is None else environ
    limit = MAX_AUTHORIZED_AUTH_HEADERS if authorized else MAX_AUTH_HEADERS
    forbidden = set(_FORBIDDEN)
    if not authorized:
        forbidden.add("cookie")
    headers: dict[str, str] = {}
    for spec in specs or ():
        if not isinstance(spec, str) or spec.count("=") != 1:
            raise ValueError("Request headers use the form NAME=ENV_VARIABLE.")
        name, env_name = spec.split("=", 1)
        if not _HEADER_NAME.fullmatch(name) or not _ENV_NAME.fullmatch(env_name):
            raise ValueError(
                "Request headers use a valid header name and uppercase environment name."
            )
        if name.lower() in forbidden:
            if name.lower() == "cookie" and not authorized:
                raise ValueError(
                    "Cookie headers require --authorized and must be loaded from an environment variable."
                )
            raise ValueError(
                f"Request header {name} is managed by the HTTP client and cannot be set."
            )
        if any(existing.lower() == name.lower() for existing in headers):
            raise ValueError(f"Duplicate request header {name}.")
        if len(headers) >= limit:
            raise ValueError(f"At most {limit} request headers are supported.")
        value = source.get(env_name)
        if not value:
            raise ValueError(f"Environment variable {env_name} is missing or empty.")
        if len(value) > 8192 or any(not 32 <= ord(character) <= 126 for character in value):
            raise ValueError(
                f"Environment variable {env_name} must contain printable ASCII without newlines."
            )
        headers[name] = value
    return headers
