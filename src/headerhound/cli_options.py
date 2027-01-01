"""Argument parsing and CLI option validators for HeaderHound."""

from __future__ import annotations

import argparse
import math
import re

from . import __version__
from .safety import (
    MAX_AUTHORIZED_CUSTOM_ORIGINS,
    MAX_AUTHORIZED_ROUTES,
    MAX_CUSTOM_ORIGINS,
    MAX_ROUTES,
)

_CORS_REQUEST_HEADERS = ("authorization", "content-type", "x-requested-with")
_AUTHORIZED_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
_PREFLIGHT_METHODS = ("GET", "HEAD", "POST")
_HEADER_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_MAX_CONCURRENCY = 32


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
