"""Cookie metadata parsing and cache-policy checks."""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlsplit

from .analysis_helpers import _LONG_COOKIE_AGE, _SENSITIVE_COOKIE_NAME, _finding
from .models import CookieMetadata, Finding, Severity


def _parse_cookie(value: str) -> CookieMetadata | None:
    first, *attributes = value.split(";")
    if "=" not in first:
        return None
    name = first.split("=", 1)[0].strip()
    if not name or any(not character.isprintable() or character in "\r\n" for character in name):
        return None
    parsed: dict[str, str | bool] = {}
    for attribute in attributes:
        key, separator, raw_value = attribute.strip().partition("=")
        if key:
            parsed[key.strip().lower()] = raw_value.strip() if separator else True
    try:
        max_age = int(str(parsed["max-age"])) if "max-age" in parsed else None
    except ValueError:
        max_age = None
    return CookieMetadata(
        name=name,
        secure="secure" in parsed,
        httponly="httponly" in parsed,
        samesite=str(parsed["samesite"]).lower() if "samesite" in parsed else None,
        domain=str(parsed["domain"]).lstrip(".").lower() if "domain" in parsed else None,
        path=str(parsed["path"]) if "path" in parsed else None,
        max_age=max_age,
        expires="expires" in parsed,
    )


def _check_cookies(cookies: tuple[CookieMetadata, ...], final_url: str) -> list[Finding]:
    findings: list[Finding] = []
    host = (urlsplit(final_url).hostname or "").lower()
    for cookie in cookies:
        sensitive = bool(_SENSITIVE_COOKIE_NAME.search(cookie.name)) or (
            cookie.max_age is None and not cookie.expires
        )
        label = f"Cookie '{cookie.name}'"
        if not cookie.secure:
            findings.append(
                _finding(
                    "COOKIE_SECURE_MISSING",
                    f"{label} missing Secure",
                    Severity.HIGH if sensitive else Severity.LOW,
                    10 if sensitive else 2,
                    "This cookie can be sent over an unencrypted HTTP request if one is reachable.",
                    "Set the Secure attribute; serve the application only over HTTPS.",
                )
            )
        if cookie.name.startswith(("__Host-", "__Secure-")):
            host_only = cookie.name.startswith("__Host-")
            if (
                not cookie.secure
                or not final_url.lower().startswith("https://")
                or (host_only and (cookie.domain is not None or cookie.path != "/"))
            ):
                findings.append(
                    _finding(
                        "COOKIE_HOST_PREFIX" if host_only else "COOKIE_SECURE_PREFIX",
                        f"{label} violates prefix requirements",
                        Severity.HIGH,
                        8,
                        "Browsers enforcing cookie prefixes may reject this cookie.",
                        "Set Secure over HTTPS."
                        + (" Set Path=/ and omit Domain." if host_only else ""),
                    )
                )
        if not cookie.httponly:
            findings.append(
                _finding(
                    "COOKIE_HTTPONLY_MISSING",
                    f"{label} missing HttpOnly",
                    Severity.MEDIUM if sensitive else Severity.LOW,
                    7 if sensitive else 1,
                    "Client-side scripts have access to this cookie.",
                    "Set HttpOnly unless client-side JavaScript must read this cookie.",
                )
            )
        if not cookie.samesite:
            findings.append(
                _finding(
                    "COOKIE_SAMESITE_MISSING",
                    f"{label} missing SameSite",
                    Severity.MEDIUM if sensitive else Severity.LOW,
                    5 if sensitive else 1,
                    "The cookie has no explicit cross-site sending policy.",
                    "Set SameSite=Lax or Strict unless a cross-site flow requires None.",
                )
            )
        elif cookie.samesite not in {"lax", "strict", "none"}:
            findings.append(
                _finding(
                    "COOKIE_SAMESITE_INVALID",
                    f"{label} has invalid SameSite",
                    Severity.MEDIUM,
                    4,
                    "An unknown value leaves cross-site behavior to browser defaults.",
                    "Choose Lax or Strict, or use None with Secure for required cross-site flows.",
                )
            )
        elif cookie.samesite == "none" and not cookie.secure:
            findings.append(
                _finding(
                    "COOKIE_SAMESITE_NONE_INSECURE",
                    f"{label} uses SameSite=None without Secure",
                    Severity.HIGH,
                    10,
                    "Modern browsers require Secure for SameSite=None; the configuration weakens transport safety and may be rejected.",
                    "Set Secure or use a more restrictive SameSite value.",
                )
            )
        if cookie.domain and (cookie.domain == host or host.endswith(f".{cookie.domain}")):
            findings.append(
                _finding(
                    "COOKIE_BROAD_DOMAIN",
                    f"{label} is scoped to a parent domain",
                    Severity.LOW,
                    2,
                    "The cookie is available to sibling subdomains under its Domain attribute; this may be intentional.",
                    "Omit Domain to make the cookie host-only unless subdomain sharing is required.",
                    cookie.domain,
                )
            )
        if cookie.max_age is not None and cookie.max_age > _LONG_COOKIE_AGE:
            findings.append(
                _finding(
                    "COOKIE_LONG_LIFETIME",
                    f"{label} has a long lifetime",
                    Severity.LOW,
                    2,
                    "The cookie persists for more than 400 days; persistence should match the account/session risk.",
                    "Use the shortest practical Max-Age and rotate credentials as appropriate.",
                )
            )
    return findings


def _check_cache(headers: Mapping[str, str], cookies: tuple[CookieMetadata, ...]) -> list[Finding]:
    cache_control = headers.get("cache-control", "").lower()
    pragma = headers.get("pragma", "").lower()
    sensitive = any(_SENSITIVE_COOKIE_NAME.search(cookie.name) for cookie in cookies)
    if not sensitive:
        return []
    if "public" in cache_control:
        return [
            _finding(
                "CACHE_PUBLIC_SENSITIVE",
                "Sensitive response permits public caching",
                Severity.MEDIUM,
                7,
                "A response setting a session-like cookie also declares public caching. This is a conservative signal, not proof that sensitive content is present.",
                "Use Cache-Control: private, no-store for authenticated or sensitive responses.",
                headers.get("cache-control"),
            )
        ]
    if not cache_control and "no-cache" not in pragma:
        return [
            _finding(
                "CACHE_POLICY_MISSING",
                "No cache policy on a session-like response",
                Severity.LOW,
                3,
                "The response sets a session-like cookie but provides no cache directive; content sensitivity cannot be inferred from headers alone.",
                "Use an explicit private or no-store policy for sensitive responses.",
            )
        ]
    return []
