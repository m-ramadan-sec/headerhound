"""Command-line interface for HeaderHound."""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import re
import sys
import threading
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .analyzer import _public_url, assess
from .auth import load_auth_headers
from .client import FetchError, ScanClient
from .inventory import load_inventory
from .local import cors_preflight_samples, cors_samples
from .models import ScanResult
from .output import render_reviews
from .policy import load_policy
from .reports import load_json, load_reports, read_text
from .responses import parse_responses
from .safety import (
    MAX_AUTHORIZED_CUSTOM_ORIGINS,
    MAX_AUTHORIZED_ROUTES,
    MAX_CUSTOM_ORIGINS,
    MAX_ROUTES,
    ORIGINS,
    TargetError,
    ensure_public_target,
    is_local_target,
    normalize_cors_origin,
    normalize_url,
    validate_route_list,
    validate_routes,
)
from .sarif import source_uri
from .scope import Scope, ScopeError, load_scope

_CORS_REQUEST_HEADERS = ("authorization", "content-type", "x-requested-with")
_AUTHORIZED_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
_PREFLIGHT_METHODS = ("GET", "HEAD", "POST")
_HEADER_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_MAX_CONCURRENCY = 32


@dataclass(frozen=True)
class _LiveSetup:
    targets: list[str]
    local: bool
    batch: bool
    scope: Scope
    min_interval: float
    auth_headers: dict[str, str]
    origins: dict[str, str]
    per_target_requests: int
    method: str
    cors_methods: list[str]
    cors_request_headers: list[str]
    concurrency: int
    authorized: bool
    allow_private: bool


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="headerhound",
        description="Audit HTTP security headers and compare saved reports.",
        epilog="Only review systems and data you own or have explicit permission to assess. Stay within the agreed scope.",
    )
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("url", nargs="?", help="Absolute HTTP(S) URL")
    inputs.add_argument(
        "--urls",
        metavar="FILE",
        help=(
            f"Up to {MAX_ROUTES} routes (or {MAX_AUTHORIZED_ROUTES} with --authorized), "
            "one absolute URL per line"
        ),
    )
    inputs.add_argument(
        "--inventory",
        metavar="FILE",
        help="OpenAPI/Swagger or Postman JSON file listing route paths for the selected methods",
    )
    inputs.add_argument(
        "--report", metavar="JSON", help="Reassess a saved HeaderHound CLI report offline"
    )
    inputs.add_argument(
        "--responses", metavar="JSON", help="Review saved policy headers for one HTTPS site offline"
    )
    parser.add_argument(
        "--base-url",
        metavar="URL",
        help="Override the server or collection base URL when loading --inventory",
    )
    parser.add_argument(
        "--inventory-method",
        action="append",
        metavar="METHOD",
        help="Inventory HTTP method to include; repeatable (default GET/HEAD; others require --authorized)",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help=(
            "Explicitly confirm authorization for unrestricted live assessment: "
            "relaxes target, private-address, interval, TLS, CORS, method, header and concurrency defaults"
        ),
    )
    parser.add_argument(
        "--method",
        metavar="METHOD",
        help="Request method for each target (default GET; non-GET requires --authorized)",
    )
    parser.add_argument(
        "--concurrency",
        type=_concurrency,
        default=1,
        metavar="COUNT",
        help="Parallel targets (default 1; values above 1 require --authorized; max 32)",
    )
    parser.add_argument(
        "--scope-file",
        metavar="JSON",
        help="Reviewed JSON scope with origins, path prefixes, request budgets and minimum interval",
    )
    parser.add_argument("--max-requests", type=_request_count, metavar="COUNT")
    parser.add_argument("--max-requests-per-origin", type=_request_count, metavar="COUNT")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate targets and print the bounded request plan without sending HTTP requests",
    )
    parser.add_argument(
        "--baseline",
        metavar="JSON",
        help="Fail on regressions against a file in the same format (CLI report for live checks)",
    )
    parser.add_argument(
        "--save-baseline",
        metavar="JSON",
        help="Atomically write current reports as a baseline only when all gates pass",
    )
    parser.add_argument("--config", metavar="JSON", help="Severity overrides and dated exceptions")
    parser.add_argument(
        "--check-cors",
        action="store_true",
        help="Test fixed and null origins on a loopback server or authorized external target",
    )
    parser.add_argument(
        "--cors-origin",
        action="append",
        metavar="ORIGIN",
        help=(
            f"Additional explicit origin to test with --check-cors "
            f"(up to {MAX_CUSTOM_ORIGINS}, or {MAX_AUTHORIZED_CUSTOM_ORIGINS} with --authorized)"
        ),
    )
    parser.add_argument(
        "--cors-preflight",
        action="store_true",
        help="Also send bounded OPTIONS preflight probes with --check-cors",
    )
    parser.add_argument(
        "--cors-method",
        action="append",
        metavar="METHOD",
        help=(
            "Access-Control-Request-Method value for preflight probes; repeatable in authorized mode "
            "(default GET)"
        ),
    )
    parser.add_argument(
        "--cors-request-header",
        action="append",
        metavar="NAME",
        help=(
            "Requested header for preflight probes; repeatable (default authorization; "
            "custom names require --authorized)"
        ),
    )
    parser.add_argument(
        "--check-tls",
        action="store_true",
        help="Inspect the negotiated TLS session and certificate for HTTPS targets",
    )
    parser.add_argument(
        "--auth-header",
        "--header",
        dest="auth_header",
        action="append",
        metavar="NAME=ENV",
        help=(
            "Load one request header value from an environment variable (never echoed or stored); "
            "repeatable, Cookie and up to 64 headers require --authorized"
        ),
    )
    parser.add_argument(
        "--source", metavar="FILE", help="Repository-relative policy or route file for SARIF"
    )
    parser.add_argument(
        "--line", type=_nonnegative_int, default=1, help="SARIF source line (default: 1)"
    )
    parser.add_argument(
        "--format",
        choices=("table", "json", "sarif"),
        default="table",
        help="Report format (default: table)",
    )
    parser.add_argument(
        "--json",
        dest="format",
        action="store_const",
        const="json",
        help="Alias for --format json",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=10.0,
        metavar="SECONDS",
        help="Per-request timeout (default: 10)",
    )
    parser.add_argument(
        "--max-redirects",
        type=_nonnegative_int,
        default=5,
        metavar="COUNT",
        help="Maximum redirects to follow (default: 5)",
    )
    parser.add_argument("--no-redirects", action="store_true", help="Do not follow redirects")
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Permit loopback, private, and reserved targets; only use on authorized systems",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification (not recommended; local/CORS use requires --authorized)",
    )
    parser.add_argument(
        "--min-interval",
        type=_nonnegative_float,
        default=0.2,
        metavar="SECONDS",
        help="Minimum interval before a request (default: 0.2; values below 0.2 require --authorized in active/local modes)",
    )
    parser.add_argument(
        "--fail-under",
        type=_score,
        metavar="SCORE",
        help="Exit with status 1 when the completed scan score is below SCORE (0-100)",
    )
    parser.add_argument(
        "--min-score",
        dest="fail_under",
        type=_score,
        metavar="SCORE",
        help="Alias for --fail-under SCORE",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high"),
        help="Exit with status 1 when a finding meets or exceeds this severity",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _probe_origins(args: argparse.Namespace) -> dict[str, str]:
    custom = args.cors_origin or []
    limit = MAX_AUTHORIZED_CUSTOM_ORIGINS if args.authorized else MAX_CUSTOM_ORIGINS
    if len(custom) > limit:
        raise ValueError(f"At most {limit} custom CORS origins are supported in this mode.")
    origins = dict(ORIGINS)
    seen = set(origins.values())
    for index, raw in enumerate(custom, start=1):
        origin = normalize_cors_origin(raw, allow_http=args.authorized)
        if origin in seen:
            raise ValueError("Duplicate CORS origin in --cors-origin.")
        seen.add(origin)
        origins[f"custom{index}"] = origin
    return origins


def _request_methods(args: argparse.Namespace) -> tuple[str, list[str], list[str]]:
    method = (args.method or "GET").upper()
    if not _HEADER_TOKEN.fullmatch(method) or method not in _AUTHORIZED_METHODS:
        raise ValueError("Supported request methods are " + ", ".join(_AUTHORIZED_METHODS) + ".")
    if not args.authorized and method != "GET":
        raise ValueError("Non-GET request methods require --authorized.")
    cors_methods: list[str] = []
    for raw in args.cors_method or ["GET"]:
        item = raw.upper()
        if not _HEADER_TOKEN.fullmatch(item) or item not in _AUTHORIZED_METHODS:
            raise ValueError("CORS preflight methods must be supported HTTP method tokens.")
        if not args.authorized and item not in _PREFLIGHT_METHODS:
            raise ValueError("This CORS preflight method requires --authorized.")
        if item not in cors_methods:
            cors_methods.append(item)
    if not args.authorized and len(cors_methods) > 1:
        raise ValueError("Multiple --cors-method values require --authorized.")
    headers: list[str] = []
    for raw in args.cors_request_header or ["authorization"]:
        item = raw.lower()
        if not _HEADER_TOKEN.fullmatch(item):
            raise ValueError("CORS request header names must be valid header tokens.")
        if not args.authorized and item not in _CORS_REQUEST_HEADERS:
            raise ValueError(
                "Only authorization, content-type and x-requested-with CORS request "
                "headers are supported without --authorized."
            )
        if item not in headers:
            headers.append(item)
    if len(headers) > 32:
        raise ValueError("At most 32 CORS request headers can be requested.")
    return method, cors_methods, headers


def _inventory_methods(args: argparse.Namespace) -> list[str]:
    if args.inventory_method and args.inventory is None:
        raise ValueError("--inventory-method requires --inventory.")
    methods: list[str] = []
    for raw in args.inventory_method or ["GET", "HEAD"]:
        item = raw.upper()
        if not _HEADER_TOKEN.fullmatch(item) or item not in _AUTHORIZED_METHODS:
            raise ValueError("Inventory methods must be supported HTTP method tokens.")
        if not args.authorized and item not in {"GET", "HEAD"}:
            raise ValueError("Inventory methods other than GET/HEAD require --authorized.")
        if item not in methods:
            methods.append(item)
    return methods


def _live_targets(args: argparse.Namespace) -> tuple[list[str], bool, bool]:
    if args.inventory is not None:
        methods = _inventory_methods(args)
        targets, local = validate_route_list(
            load_inventory(args.inventory, base_url=args.base_url, methods=methods),
            authorized=args.authorized,
        )
        return targets, False if args.authorized else local, True
    if args.inventory_method:
        _inventory_methods(args)
    if args.base_url is not None:
        raise ValueError("--base-url requires --inventory.")
    if args.urls is not None:
        limit = 1024 * 1024 if args.authorized else 64 * 1024
        targets, local = validate_route_list(
            read_text(args.urls, limit).splitlines(), authorized=args.authorized
        )
        return targets, False if args.authorized else local, True
    if args.check_cors:
        candidate = normalize_url(args.url)
        if is_local_target(candidate) and not args.authorized:
            return validate_routes([args.url]), True, False
        return [candidate], False, False
    return [normalize_url(args.url)], False, False


def _prepare_live(args: argparse.Namespace) -> _LiveSetup:
    if (
        args.cors_preflight or args.cors_origin or args.cors_request_header or args.cors_method
    ) and not args.check_cors:
        raise ValueError("CORS preflight and custom-origin options require --check-cors.")
    if args.dry_run and args.format == "sarif":
        raise ValueError("--dry-run supports table or JSON output, not SARIF.")
    if args.dry_run and (args.baseline is not None or args.save_baseline is not None):
        raise ValueError("--dry-run cannot be combined with --baseline or --save-baseline.")
    if args.concurrency > _MAX_CONCURRENCY:
        raise ValueError(f"--concurrency cannot exceed {_MAX_CONCURRENCY}.")
    if args.concurrency > 1 and not args.authorized:
        raise ValueError("--concurrency above 1 requires --authorized.")
    method, cors_methods, cors_request_headers = _request_methods(args)
    targets, local, batch = _live_targets(args)
    active = batch or args.check_cors
    allow_private = args.allow_private or args.authorized

    if args.scope_file is not None:
        loaded = load_scope(args.scope_file, authorized=args.authorized)
        assert loaded.origins is not None
        if args.max_requests is not None or args.max_requests_per_origin is not None:
            scope = Scope(
                sorted(loaded.origins),
                list(loaded.path_prefixes),
                max_requests=(
                    args.max_requests if args.max_requests is not None else loaded.max_requests
                ),
                max_requests_per_origin=(
                    args.max_requests_per_origin
                    if args.max_requests_per_origin is not None
                    else loaded.max_requests_per_origin
                ),
                min_interval=loaded.min_interval,
                authorized=args.authorized,
            )
        else:
            scope = loaded
    else:
        fallback_budget = 10_000 if args.authorized else 256
        scope = Scope(
            None,
            None,
            max_requests=args.max_requests if args.max_requests is not None else fallback_budget,
            max_requests_per_origin=args.max_requests_per_origin,
            min_interval=None,
            authorized=args.authorized,
        )
    min_interval = max(args.min_interval, scope.min_interval or 0.0)
    if not args.authorized:
        if local:
            if not allow_private or min_interval < 0.2 or args.insecure:
                raise ValueError(
                    "Local tests require --allow-private, TLS verification and --min-interval of at least 0.2."
                )
        elif active:
            if min_interval < 0.2:
                raise ValueError("Active scans require --min-interval of at least 0.2.")
            if args.check_cors and args.insecure:
                raise ValueError("Active CORS checks require TLS certificate verification.")
    for target in targets:
        scope.authorize(target)
        ensure_public_target(target, allow_private=allow_private)
    auth_headers = load_auth_headers(args.auth_header, authorized=args.authorized)
    if auth_headers:
        if args.insecure:
            raise ValueError(
                "Refusing to combine --auth-header with --insecure (TLS verification must remain enabled)."
            )
        for target in targets:
            if urlsplit(target).scheme.lower() == "http" and not is_local_target(target):
                raise ValueError(
                    "Refusing to send --auth-header over plain http:// to a non-loopback target. Use https://."
                )
    origins = _probe_origins(args) if args.check_cors else dict(ORIGINS)
    per_target = 1
    if args.check_cors:
        per_target += len(origins)
    if args.cors_preflight:
        per_target += len(origins) * len(cors_methods)
    if args.check_tls:
        per_target += 1
    scope.check_plan(targets, per_target)
    return _LiveSetup(
        targets=targets,
        local=local,
        batch=batch,
        scope=scope,
        min_interval=min_interval,
        auth_headers=auth_headers,
        origins=origins,
        per_target_requests=per_target,
        method=method,
        cors_methods=cors_methods,
        cors_request_headers=cors_request_headers,
        concurrency=args.concurrency,
        authorized=args.authorized,
        allow_private=allow_private,
    )


def _collect_offline(args: argparse.Namespace) -> list[ScanResult]:
    if args.responses is not None:
        return parse_responses(load_json(args.responses, 1024 * 1024))
    return load_reports(args.report)


def _sanitize_error(message: str, secrets: Sequence[str] = ()) -> str:
    sanitized = message
    for secret in secrets:
        if secret:
            sanitized = sanitized.replace(secret, "[redacted]")
    return "".join(
        char if char.isprintable() and char not in "\r\n" else "?" for char in sanitized
    )[:300]


def _collect_live(
    args: argparse.Namespace, setup: _LiveSetup
) -> tuple[list[ScanResult], list[dict[str, str]]]:
    client = ScanClient(
        timeout=args.timeout,
        max_redirects=args.max_redirects,
        follow_redirects=not (setup.local or args.no_redirects),
        verify_tls=not args.insecure,
        min_interval=setup.min_interval,
        allow_private=setup.allow_private,
        scope=setup.scope,
        probe_origins=setup.origins.values(),
        authorized=setup.authorized,
    )
    secret_values = tuple(setup.auth_headers.values())

    def scan_target(target: str) -> ScanResult:
        if setup.auth_headers or setup.method != "GET":
            response = client.fetch(
                target,
                method=setup.method,
                request_headers=setup.auth_headers or None,
            )
        else:
            response = client.fetch(target)
        if setup.local and not 200 <= response.status_code < 300:
            raise FetchError(
                "Expected a 2xx response from each local test route. Redirects are disabled."
            )
        samples = None
        preflight = None
        if args.check_cors:
            probe_url = target if setup.local else response.final_url
            samples = cors_samples(
                client,
                probe_url,
                require_success=setup.local,
                origins=setup.origins,
            )
            if args.cors_preflight:
                preflight = cors_preflight_samples(
                    client,
                    probe_url,
                    methods=setup.cors_methods,
                    requested_headers=tuple(setup.cors_request_headers),
                    origins=setup.origins,
                )
        tls = client.inspect_tls(response.final_url) if args.check_tls else None
        return assess(
            target=target,
            final_url=response.final_url,
            status_code=response.status_code,
            headers=response.headers,
            redirects=response.redirects,
            cookies=response.cookies,
            initial_url=response.initial_url,
            samples=samples,
            preflight=preflight,
            hops=response.hops,
            tls=tls,
            analysis_mode="active-cors" if samples is not None and not setup.local else None,
            authorized=setup.authorized,
        )

    if not setup.batch:
        return [scan_target(setup.targets[0])], []

    if setup.concurrency <= 1:
        results: list[ScanResult] = []
        errors: list[dict[str, str]] = []
        for target in setup.targets:
            try:
                results.append(scan_target(target))
            except ScopeError:
                raise
            except (FetchError, TargetError) as exc:
                errors.append(
                    {
                        "target": _public_url(target),
                        "error": _sanitize_error(str(exc), secret_values),
                    }
                )
        return results, errors

    abort = threading.Event()
    outcomes: dict[int, tuple[str, ScanResult | dict[str, str]]] = {}

    def run_indexed(target: str) -> tuple[str, ScanResult | dict[str, str]] | None:
        if abort.is_set():
            return None
        try:
            return ("ok", scan_target(target))
        except ScopeError:
            abort.set()
            raise
        except (FetchError, TargetError) as exc:
            return (
                "err",
                {
                    "target": _public_url(target),
                    "error": _sanitize_error(str(exc), secret_values),
                },
            )

    with ThreadPoolExecutor(max_workers=setup.concurrency) as executor:
        future_map = {
            executor.submit(run_indexed, target): index
            for index, target in enumerate(setup.targets)
        }
        try:
            for future in as_completed(future_map):
                outcome = future.result()
                if outcome is not None:
                    outcomes[future_map[future]] = outcome
        except ScopeError:
            abort.set()
            for pending in future_map:
                pending.cancel()
            raise

    results = []
    errors = []
    for index in range(len(setup.targets)):
        kind, payload = outcomes[index]
        if kind == "ok":
            assert isinstance(payload, ScanResult)
            results.append(payload)
        else:
            assert isinstance(payload, dict)
            errors.append(payload)
    return results, errors


def _plan_payload(args: argparse.Namespace, setup: _LiveSetup) -> dict[str, object]:
    return {
        "dry_run": True,
        "authorized_mode": setup.authorized,
        "targets": setup.targets,
        "local_mode": setup.local,
        "batch": setup.batch,
        "planned_requests": len(setup.targets) * setup.per_target_requests,
        "per_target_requests": setup.per_target_requests,
        "min_interval": setup.min_interval,
        "method": setup.method,
        "concurrency": setup.concurrency,
        "scope": {
            "restricted": setup.scope.restricted,
            "origins": sorted(setup.scope.origins) if setup.scope.origins is not None else None,
            "path_prefixes": list(setup.scope.path_prefixes),
            "max_requests": setup.scope.max_requests,
            "max_requests_per_origin": setup.scope.max_requests_per_origin,
        },
        "checks": {
            "cors": args.check_cors,
            "cors_preflight": args.cors_preflight,
            "cors_origins": sorted(setup.origins.values()),
            "cors_methods": setup.cors_methods,
            "cors_request_headers": setup.cors_request_headers,
            "tls": args.check_tls,
            "auth_header_names": sorted(setup.auth_headers),
        },
    }


def _render_plan(plan: dict[str, object], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(plan, indent=2, sort_keys=True)
    scope = plan["scope"]
    checks = plan["checks"]
    targets = plan["targets"]
    assert isinstance(scope, dict) and isinstance(checks, dict) and isinstance(targets, list)
    cors_origins = checks["cors_origins"]
    cors_methods = checks["cors_methods"]
    auth_names = checks["auth_header_names"]
    assert (
        isinstance(cors_origins, list)
        and isinstance(cors_methods, list)
        and isinstance(auth_names, list)
    )
    lines = [
        "Dry run: no HTTP requests were sent.",
        f"Authorized mode: {plan['authorized_mode']}",
        f"Targets: {len(targets)}",
        f"Planned requests: {plan['planned_requests']}",
        f"Request method: {plan['method']} (concurrency {plan['concurrency']})",
        f"Minimum interval: {plan['min_interval']} seconds",
        f"Scope restricted: {scope['restricted']}",
        f"Request budget: {scope['max_requests']} total, {scope['max_requests_per_origin']} per origin",
        f"CORS active: {checks['cors']} (preflight: {checks['cors_preflight']}, origins: {len(cors_origins)}, methods: {', '.join(cors_methods)})",
        f"TLS inspection: {checks['tls']}",
        f"Auth header names: {', '.join(auth_names) or 'none'}",
    ]
    lines.extend(f"- {target}" for target in targets)
    return "\n".join(lines)


def _save_baseline(path: str, results: list[ScanResult]) -> None:
    payload: object = (
        results[0].to_dict()
        if len(results) == 1
        else {"reports": [result.to_dict() for result in results]}
    )
    target = Path(path)
    temporary = target.with_name(target.name + ".tmp")
    try:
        temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary.replace(target)
    except OSError:
        with contextlib.suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.line < 1 or (args.format != "sarif" and (args.source or args.line != 1)):
            raise ValueError("Use --source and a positive --line with --format sarif.")
        source = source_uri(args.source) if args.format == "sarif" else ""
        policy = load_policy(args.config)
        offline = args.report is not None or args.responses is not None
        setup: _LiveSetup | None = None
        if offline:
            if args.check_cors:
                raise ValueError("Offline mode cannot send test origins.")
            if (
                args.inventory is not None
                or args.inventory_method
                or args.base_url is not None
                or args.authorized
                or args.method is not None
                or args.concurrency != 1
                or args.scope_file is not None
                or args.max_requests is not None
                or args.max_requests_per_origin is not None
                or args.auth_header
                or args.check_tls
                or args.cors_preflight
                or args.cors_origin
                or args.cors_request_header
                or args.cors_method
                or args.dry_run
            ):
                raise ValueError("Offline mode cannot use live scan options.")
        else:
            setup = _prepare_live(args)
            if args.dry_run:
                print(_render_plan(_plan_payload(args, setup), args.format))
                return 0
        baseline = {}
        if args.baseline is not None:
            previous = (
                parse_responses(load_json(args.baseline, 1024 * 1024))
                if args.responses is not None
                else load_reports(args.baseline)
            )
            baseline = {r.target: r for r in previous}
        if offline:
            results = _collect_offline(args)
            errors: list[dict[str, str]] = []
        else:
            assert setup is not None
            results, errors = _collect_live(args, setup)
        if baseline and not errors and baseline.keys() != {r.target for r in results}:
            raise ValueError("Baseline and current report must contain exactly the same targets.")
        reviews = [policy.review(r, baseline.get(r.target)) for r in results]
        output = render_reviews(
            reviews,
            args.format,
            source,
            args.line,
            batch=(
                args.urls is not None
                or args.inventory is not None
                or args.responses is not None
                or len(results) > 1
                or bool(errors)
            ),
            errors=errors,
        )
        gate_failed = any(
            review.regressions
            or (args.fail_under is not None and review.report.score < args.fail_under)
            or (args.fail_on and _has_severity(review.report, args.fail_on))
            for review in reviews
        )
        if not errors and not gate_failed and args.save_baseline is not None:
            try:
                _save_baseline(args.save_baseline, results)
            except OSError as exc:
                raise ValueError(f"Cannot write baseline file: {exc}") from exc
    except (TargetError, FetchError, ValueError) as exc:
        _write_error(str(exc), args.format)
        return 2
    print(output)
    if errors:
        if args.format == "sarif":
            for error in errors:
                _write_error(f"{error['target']}: {error['error']}", "table")
        return 2
    return 1 if gate_failed else 0


def _write_error(message: str, output_format: str) -> None:
    if output_format == "json":
        print(json.dumps({"error": message}), file=sys.stderr)
    else:
        print(f"headerhound: error: {message}", file=sys.stderr)


def _positive_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def _nonnegative_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def _nonnegative_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def _request_count(value: str) -> int:
    number = _nonnegative_int(value)
    if not 1 <= number <= 1_000_000:
        raise argparse.ArgumentTypeError("must be between 1 and 1000000")
    return number


def _concurrency(value: str) -> int:
    number = _nonnegative_int(value)
    if not 1 <= number <= _MAX_CONCURRENCY:
        raise argparse.ArgumentTypeError(f"must be between 1 and {_MAX_CONCURRENCY}")
    return number


def _score(value: str) -> int:
    number = _nonnegative_int(value)
    if number > 100:
        raise argparse.ArgumentTypeError("must be between 0 and 100")
    return number


def _has_severity(result: ScanResult, threshold: str) -> bool:
    """Return whether a ScanResult has a finding at the selected threshold."""
    ranks = {"info": 0, "low": 1, "medium": 2, "high": 3}
    return any(ranks[finding.severity.value] >= ranks[threshold] for finding in result.findings)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
