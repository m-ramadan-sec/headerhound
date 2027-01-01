"""Command-line interface for HeaderHound."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

from .cli_live import (
    _collect_live,
    _inventory_methods,
    _live_targets,
    _LiveSetup,
    _plan_payload,
    _prepare_live,
    _probe_origins,
    _render_plan,
    _request_methods,
    _sanitize_error,
)
from .cli_options import (
    _AUTHORIZED_METHODS,
    _CORS_REQUEST_HEADERS,
    _HEADER_TOKEN,
    _MAX_CONCURRENCY,
    _PREFLIGHT_METHODS,
    _concurrency,
    _nonnegative_float,
    _nonnegative_int,
    _positive_float,
    _request_count,
    _score,
    build_parser,
)
from .client import FetchError, ScanClient
from .models import ScanResult
from .output import render_reviews
from .policy import load_policy
from .reports import _restore, load_json, load_reports
from .responses import FORMAT as RESPONSES_FORMAT
from .responses import parse_responses, response_record
from .safety import MAX_AUTHORIZED_ROUTES, TargetError, ensure_public_target
from .sarif import source_uri

__all__ = [
    "ScanClient",
    "_AUTHORIZED_METHODS",
    "_CORS_REQUEST_HEADERS",
    "_HEADER_TOKEN",
    "_MAX_CONCURRENCY",
    "_PREFLIGHT_METHODS",
    "_LiveSetup",
    "_collect_live",
    "_collect_offline",
    "_concurrency",
    "_has_severity",
    "_inventory_methods",
    "_live_targets",
    "_nonnegative_float",
    "_nonnegative_int",
    "_plan_payload",
    "_positive_float",
    "_prepare_live",
    "_probe_origins",
    "_render_plan",
    "_request_count",
    "_request_methods",
    "_sanitize_error",
    "_save_baseline",
    "_score",
    "_write_error",
    "build_parser",
    "ensure_public_target",
    "main",
]


_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _collect_offline(args: argparse.Namespace) -> list[ScanResult]:
    if args.responses is not None:
        return parse_responses(load_json(args.responses, 1024 * 1024))
    return load_reports(args.report)


def _build_baseline_bytes(results: list[ScanResult], *, response_bundle: bool) -> bytes:
    if not results:
        raise ValueError("Cannot save an empty baseline.")
    if response_bundle:
        sites: set[str] = set()
        rows: list[dict[str, object]] = []
        for result in results:
            parts = urlsplit(result.target)
            sites.add(f"{parts.scheme}://{parts.netloc}")
            rows.append(response_record(parts.path or "/", result.status_code, result.headers))
        if len(sites) != 1:
            raise ValueError("Response bundle baseline requires a single HTTPS site origin.")
        payload: dict[str, object] = {
            "format": RESPONSES_FORMAT,
            "site": next(iter(sites)),
            "responses": rows,
        }
        serialized = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        encoded = serialized.encode("utf-8")
        if len(encoded) > 1024 * 1024:
            raise ValueError("Response bundle baseline exceeds the allowed size.")
        parse_responses(json.loads(serialized))
        return encoded

    report_payload: dict[str, object] = (
        results[0].to_dict()
        if len(results) == 1
        else {"reports": [result.to_dict() for result in results]}
    )
    serialized = json.dumps(report_payload, indent=2, sort_keys=True) + "\n"
    encoded = serialized.encode("utf-8")
    if len(encoded) > 64 * 1024 * 1024:
        raise ValueError("Baseline report exceeds the allowed size.")
    parsed = json.loads(serialized)
    if "responses" in parsed or "format" in parsed:
        raise ValueError("Invalid HeaderHound report baseline.")
    items = parsed.get("reports", [parsed])
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_AUTHORIZED_ROUTES:
        raise ValueError("Invalid number of reports.")
    restored = [_restore(item) for item in items]
    if len({r.target for r in restored}) != len(restored):
        raise ValueError("Duplicate report target.")
    return encoded


def _save_baseline(path: str, results: list[ScanResult], *, response_bundle: bool = False) -> None:
    encoded = _build_baseline_bytes(results, response_bundle=response_bundle)
    target = Path(path)
    fd, raw_temp = tempfile.mkstemp(
        dir=target.parent,
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    temp_path = Path(raw_temp)
    replaced = False
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, target)
        replaced = True
    finally:
        if fd != -1:
            with contextlib.suppress(OSError):
                os.close(fd)
        if not replaced:
            with contextlib.suppress(OSError):
                temp_path.unlink(missing_ok=True)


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
            setup = _prepare_live(args, target_guard=ensure_public_target)
            if setup.method in _MUTATING_METHODS:
                print(
                    f"headerhound: warning: HTTP method {setup.method} may change or delete target data.",
                    file=sys.stderr,
                )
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
                _save_baseline(
                    args.save_baseline,
                    results,
                    response_bundle=args.responses is not None,
                )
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


def _has_severity(result: ScanResult, threshold: str) -> bool:
    """Return whether a ScanResult has a finding at the selected threshold."""
    ranks = {"info": 0, "low": 1, "medium": 2, "high": 3}
    return any(ranks[finding.severity.value] >= ranks[threshold] for finding in result.findings)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
