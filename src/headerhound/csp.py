"""CSP source-list analysis. Inspect each enforced policy separately."""

from __future__ import annotations

import re

from .models import Finding, Severity

# CSP3 source grammar. This tests syntax, not entropy or matching DOM content.
_TOKEN = re.compile(r"'(?:nonce|sha256|sha384|sha512)-[a-zA-Z0-9+/_-]+={0,2}'", re.I)
_NONCE = re.compile(r"'nonce-[^'\s;,]*'", re.I)
_FETCH = {
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "font-src",
    "connect-src",
    "worker-src",
    "media-src",
    "frame-src",
    "child-src",
    "object-src",
    "manifest-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
}


def redact(value: str) -> str:
    def mask(m: re.Match[str]) -> str:
        return "'nonce-redacted'" if _TOKEN.fullmatch(m[0]) else "'nonce-!'"

    return _NONCE.sub(mask, value)


def directives(policy: str) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for item in policy.split(";"):
        parts = item.split()
        if parts:
            result.setdefault(parts[0].lower(), parts[1:])
    return result


def effective(policy: dict[str, list[str]], name: str) -> str:
    """Return the directive supplying this script/style source list."""
    if name in policy:
        return name
    base = name.removesuffix("-elem").removesuffix("-attr")
    return base if base in policy else "default-src"


def allows_inline(sources: set[str], *, script: bool) -> bool:
    tokens = {v.lower() for v in sources}
    return (
        "'unsafe-inline'" in tokens
        and not (script and "'strict-dynamic'" in tokens)
        and not any(_TOKEN.fullmatch(s) for s in tokens)
    )


def restrictions(policy: dict[str, list[str]], name: str) -> set[str] | None:
    """Compare only source lists with understood fallback semantics."""
    key = (
        name if name in {"frame-ancestors", "base-uri", "form-action"} else effective(policy, name)
    )
    if key not in policy:
        return None
    tokens = set(policy[key]) - {"'none'", "'report-sample'"}
    if name.startswith(("script-", "style-")):
        script = name.startswith("script-")
        if not allows_inline(tokens, script=script):
            tokens.discard("'unsafe-inline'")
        if script and "'strict-dynamic'" in tokens:
            tokens = {t for t in tokens if t.startswith("'")}
    else:
        # Nonces, hashes and inline keywords are script/style controls.
        tokens = {
            t
            for t in tokens
            if not _TOKEN.fullmatch(t) and t not in {"'unsafe-inline'", "'strict-dynamic'"}
        }
    return tokens


def risks(value: str) -> list[Finding]:
    inline, evaluation, wildcards, broad = set(), set(), set(), set()
    for raw in value.split(","):
        policy = directives(raw)
        for kind in ("script", "style"):
            for use in ("elem", "attr"):
                name = effective(policy, f"{kind}-src-{use}")
                sources = {s.lower() for s in policy.get(name, [])}
                dynamic = kind == "script" and "'strict-dynamic'" in sources
                if allows_inline(sources, script=kind == "script"):
                    inline.add(name)
                if (
                    kind == "script"
                    and use == "elem"
                    and not dynamic
                    and any(
                        s in {"http:", "https:", "data:", "blob:", "filesystem:"}
                        or s.startswith("http://")
                        for s in sources
                    )
                ):
                    broad.add(name)
        name = effective(policy, "script-src")
        if "'unsafe-eval'" in (s.lower() for s in policy.get(name, [])):
            evaluation.add(name)
        for key, tokens in policy.items():
            if key not in _FETCH or key.endswith("-attr"):
                continue
            if key.startswith("script-src") and "'strict-dynamic'" in map(str.lower, tokens):
                continue
            if any("*" in token for token in tokens):
                wildcards.add(key)

    issues = [
        (
            inline,
            "CSP_UNSAFE_INLINE",
            7,
            "CSP allows inline scripts or styles",
            "Inline content can run without an approved nonce or hash in the affected context.",
            "Remove 'unsafe-inline'. Use a fresh per-response nonce or an exact hash for trusted blocks and replace inline handlers.",
        ),
        (
            evaluation,
            "CSP_UNSAFE_EVAL",
            8,
            "CSP permits dynamic script evaluation",
            "String-to-code APIs can run untrusted input even when scripts use nonces.",
            "Remove 'unsafe-eval' and replace eval-like APIs with structured parsing or precompiled code.",
        ),
        (
            wildcards,
            "CSP_WILDCARD",
            7,
            "CSP includes wildcard sources",
            "A wildcard extends trust beyond a fixed host or port for the named directive.",
            "List only required origins and ports. Use 'none' for unused resource types.",
        ),
        (
            broad,
            "CSP_RISKY_SCRIPT_SOURCE",
            6,
            "CSP trusts broad or insecure script sources",
            "Scheme-wide, HTTP and generated URLs can admit scripts outside the intended trust boundary.",
            "Replace broad schemes with specific HTTPS origins or a tested nonce or hash policy.",
        ),
    ]
    return [
        Finding(code, title, Severity.MEDIUM, penalty, why, fix, ", ".join(sorted(names)))
        for names, code, penalty, title, why, fix in issues
        if names
    ]
