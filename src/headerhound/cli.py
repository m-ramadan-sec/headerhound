"""Command-line interface for HeaderHound."""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Sequence

from . import __version__
from .analyzer import assess
from .client import FetchError, ScanClient
from .local import cors_samples
from .models import ScanResult
from .output import render_reviews
from .policy import load_policy
from .reports import load_json, load_reports, read_text
from .responses import parse_responses
from .safety import TargetError, ensure_public_target, normalize_url, validate_routes
from .sarif import source_uri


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
        help="Up to 32 routes on one loopback test server, one absolute URL per line",
    )
    inputs.add_argument(
        "--report", metavar="JSON", help="Reassess a saved HeaderHound CLI report offline"
    )
    inputs.add_argument(
        "--responses", metavar="JSON", help="Review saved policy headers for one HTTPS site offline"
    )
    parser.add_argument(
        "--baseline",
        metavar="JSON",
        help="Fail on regressions against a file in the same format (CLI report for live checks)",
    )
    parser.add_argument("--config", metavar="JSON", help="Severity overrides and dated exceptions")
    parser.add_argument(
        "--check-cors",
        action="store_true",
        help="Test fixed and null origins on a loopback test server",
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
        help="Disable TLS certificate verification (not recommended)",
    )
    parser.add_argument(
        "--min-interval",
        type=_nonnegative_float,
        default=0.2,
        metavar="SECONDS",
        help="Minimum interval before a request (default: 0.2)",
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


def _collect(args: argparse.Namespace) -> list[ScanResult]:
    if args.report is not None or args.responses is not None:
        if args.check_cors:
            raise ValueError("Offline mode cannot send test origins.")
        if args.responses is not None:
            return parse_responses(load_json(args.responses, 1024 * 1024))
        return load_reports(args.report)
    local = args.urls is not None or args.check_cors
    if local:
        if not args.allow_private or args.min_interval < 0.2 or args.insecure:
            raise ValueError(
                "Local tests require --allow-private, TLS verification and --min-interval of at least 0.2."
            )
        lines = read_text(args.urls).splitlines() if args.urls is not None else [args.url]
        targets = validate_routes(lines)
    else:
        target = normalize_url(args.url)
        ensure_public_target(target, allow_private=args.allow_private)
        targets = [target]
    client = ScanClient(
        timeout=args.timeout,
        max_redirects=args.max_redirects,
        follow_redirects=not (local or args.no_redirects),
        verify_tls=not args.insecure,
        min_interval=args.min_interval,
        allow_private=args.allow_private,
    )
    results = []
    for target in targets:
        response = client.fetch(target)
        if local and not 200 <= response.status_code < 300:
            raise FetchError(
                "Expected a 2xx response from each local test route. Redirects are disabled."
            )
        results.append(
            assess(
                target=target,
                final_url=response.final_url,
                status_code=response.status_code,
                headers=response.headers,
                redirects=response.redirects,
                cookies=response.cookies,
                initial_url=response.initial_url,
                samples=cors_samples(client, target) if args.check_cors else None,
            )
        )
    return results


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.line < 1 or (args.format != "sarif" and (args.source or args.line != 1)):
            raise ValueError("Use --source and a positive --line with --format sarif.")
        source = source_uri(args.source) if args.format == "sarif" else ""
        policy = load_policy(args.config)
        baseline = {}
        if args.baseline is not None:
            previous = (
                parse_responses(load_json(args.baseline, 1024 * 1024))
                if args.responses is not None
                else load_reports(args.baseline)
            )
            baseline = {r.target: r for r in previous}
        results = _collect(args)
        if baseline and baseline.keys() != {r.target for r in results}:
            raise ValueError("Baseline and current report must contain exactly the same targets.")
        reviews = [policy.review(r, baseline.get(r.target)) for r in results]
        output = render_reviews(
            reviews,
            args.format,
            source,
            args.line,
            batch=args.urls is not None or args.responses is not None or len(results) > 1,
        )
    except (TargetError, FetchError, ValueError) as exc:
        _write_error(str(exc), args.format)
        return 2
    print(output)
    for review in reviews:
        if (
            review.regressions
            or (args.fail_under is not None and review.report.score < args.fail_under)
            or (args.fail_on and _has_severity(review.report, args.fail_on))
        ):
            return 1
    return 0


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
