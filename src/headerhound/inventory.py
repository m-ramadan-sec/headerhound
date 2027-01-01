"""Bounded route inventory import from explicit OpenAPI/Swagger or Postman files."""

from __future__ import annotations

import re
from collections.abc import Collection
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .safety import TargetError, normalize_url, validate_request_path

_PLACEHOLDER = re.compile(r"\{\{([^{}]+)\}\}")


def _base_url(value: str) -> str:
    if "?" in value or "#" in value:
        raise ValueError("Base URLs cannot include a query string or fragment.")
    parts = urlsplit(normalize_url(value))
    validate_request_path(parts.path or "/")
    prefix = parts.path.rstrip("/")
    return urlunsplit((parts.scheme.lower(), parts.netloc, prefix, "", ""))


def _join(base: str, path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    validate_request_path(path)
    return normalize_url(base.rstrip("/") + path)


def _openapi_urls(
    data: dict[str, Any], base_override: str | None, methods: frozenset[str]
) -> list[str]:
    if base_override is not None:
        base = _base_url(base_override)
    else:
        servers = data.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            candidate = servers[0].get("url")
            if not isinstance(candidate, str) or candidate.startswith("/") or "{" in candidate:
                raise ValueError("OpenAPI server URL is relative or templated; supply --base-url.")
            base = _base_url(candidate)
        elif isinstance(data.get("host"), str) and data["host"]:
            schemes = data.get("schemes")
            scheme = (
                schemes[0].lower()
                if isinstance(schemes, list) and schemes and schemes[0] in {"http", "https"}
                else "https"
            )
            prefix = data.get("basePath") if isinstance(data.get("basePath"), str) else ""
            base = _base_url(f"{scheme}://{data['host']}{prefix}")
        else:
            raise ValueError("OpenAPI document has no usable server URL; supply --base-url.")
    paths = data.get("paths")
    if not isinstance(paths, dict):
        raise ValueError("OpenAPI inventory requires a paths object.")
    urls: list[str] = []
    for path, operations in paths.items():
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or any(character in path for character in "{}?#")
            or "\\" in path
            or not isinstance(operations, dict)
        ):
            continue
        available = {key.lower() for key in operations if isinstance(key, str)}
        if available & methods:
            validate_request_path(path)
            urls.append(_join(base, path))
    return list(dict.fromkeys(urls))


def _postman_url(raw: str, variables: dict[str, str], base_override: str | None) -> str | None:
    unresolved = False

    def replace(match: re.Match[str]) -> str:
        nonlocal unresolved
        key = match.group(1).strip()
        if key in variables:
            return variables[key]
        if base_override is not None and key.lower() in {"baseurl", "base_url", "host", "url"}:
            return base_override
        unresolved = True
        return match.group(0)

    value = _PLACEHOLDER.sub(replace, raw.strip())
    if base_override is not None and value.startswith("/"):
        value = base_override.rstrip("/") + "/" + value.lstrip("/")
    if unresolved or "{{" in value or "}}" in value or not value:
        return None
    try:
        normalized = normalize_url(value)
    except ValueError:
        return None
    parts = urlsplit(normalized)
    try:
        validate_request_path(parts.path or "/")
    except TargetError:
        raise
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def _postman_items(
    items: object,
    variables: dict[str, str],
    base_override: str | None,
    urls: list[str],
    methods: frozenset[str],
) -> None:
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        local_variables = dict(variables)
        declared = item.get("variable")
        if isinstance(declared, list):
            for entry in declared:
                if (
                    isinstance(entry, dict)
                    and isinstance(entry.get("key"), str)
                    and isinstance(entry.get("value"), str)
                ):
                    local_variables[entry["key"]] = entry["value"]
        if "item" in item:
            _postman_items(item["item"], local_variables, base_override, urls, methods)
            continue
        request = item.get("request")
        if request is None:
            continue
        method = "GET"
        raw_url: object = None
        if isinstance(request, str):
            raw_url = request
        elif isinstance(request, dict):
            declared_method = request.get("method")
            if isinstance(declared_method, str):
                method = declared_method.upper()
            url = request.get("url")
            if isinstance(url, str):
                raw_url = url
            elif isinstance(url, dict):
                raw_url = url.get("raw")
                if not isinstance(raw_url, str):
                    protocol = url.get("protocol")
                    host = url.get("host")
                    path = url.get("path")
                    if isinstance(host, list) and all(isinstance(p, str) for p in host):
                        host_value = ".".join(host)
                        scheme = protocol if isinstance(protocol, str) else "https"
                        path_value = (
                            "/".join(p for p in path if isinstance(p, str))
                            if isinstance(path, list)
                            else ""
                        )
                        raw_url = f"{scheme}://{host_value}/{path_value}".rstrip("/")
        if method.lower() not in methods or not isinstance(raw_url, str):
            continue
        resolved = _postman_url(raw_url, local_variables, base_override)
        if resolved is not None:
            urls.append(resolved)


def _postman_urls(
    data: dict[str, Any], base_override: str | None, methods: frozenset[str]
) -> list[str]:
    variables: dict[str, str] = {}
    for entry in data.get("variable", []):
        if (
            isinstance(entry, dict)
            and isinstance(entry.get("key"), str)
            and isinstance(entry.get("value"), str)
        ):
            variables[entry["key"]] = entry["value"]
    urls: list[str] = []
    _postman_items(data.get("item"), variables, base_override, urls, methods)
    return list(dict.fromkeys(urls))


def load_inventory(
    path: str,
    *,
    base_url: str | None = None,
    methods: Collection[str] | None = None,
) -> list[str]:
    """Extract route URLs for the selected methods from a bounded inventory file."""
    from .reports import load_json

    data = load_json(path, 1024 * 1024)
    selected = frozenset(method.lower() for method in (methods or ("GET", "HEAD")))
    if any(key in data for key in ("openapi", "swagger")):
        urls = _openapi_urls(data, base_url, selected)
    elif isinstance(data.get("item"), list) and isinstance(data.get("info"), dict):
        urls = _postman_urls(data, base_url, selected)
    else:
        raise ValueError(
            "Unsupported inventory. Supply an OpenAPI/Swagger or Postman collection JSON file."
        )
    if not urls:
        raise ValueError("Inventory did not contain any routes matching the selected methods.")
    return urls
