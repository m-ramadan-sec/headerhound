"""Human-readable and JSON report rendering."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict

from .comparison import differences
from .models import ScanResult
from .policy import Review
from .sarif import route_id, sarif


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, sort_keys=True)


def render_table(result: ScanResult) -> str:
    """Render a dependency-free table suitable for CI logs and terminals."""
    rows = [("Severity", "Finding", "Details")]
    for finding in result.findings:
        detail = finding.description
        if finding.evidence:
            detail = f"{detail} Value: {finding.evidence}"
        rows.append((finding.severity.value.upper(), finding.title, detail))

    widths = [
        max(len(_clip(row[column], 74 if column == 2 else 32)) for row in rows)
        for column in range(3)
    ]
    separator = "+" + "+".join("-" * (width + 2) for width in widths) + "+"
    lines = [
        f"Target: {result.target}",
        f"Final URL: {result.final_url}",
        f"HTTP status: {result.status_code}",
        f"Security score: {result.score}/100 (grade {result.grade})",
    ]
    if result.redirects:
        lines.append(f"Redirects followed: {len(result.redirects)}")
    lines.extend(["", separator, _row(rows[0], widths), separator])
    lines.extend(
        _row(tuple(_clip(cell, 74 if index == 2 else 32) for index, cell in enumerate(row)), widths)
        for row in rows[1:]
    )
    lines.append(separator)
    return "\n".join(lines)


def _row(row: tuple[str, ...], widths: list[int]) -> str:
    return (
        "|" + "|".join(f" {cell:<{width}} " for cell, width in zip(row, widths, strict=True)) + "|"
    )


def _clip(value: str, limit: int) -> str:
    return value if len(value) <= limit else f"{value[: limit - 1]}…"


def render_reviews(
    reviews: list[Review],
    fmt: str,
    source: str = "",
    line: int = 1,
    *,
    batch: bool = False,
    errors: Sequence[Mapping[str, str]] | None = None,
) -> str:
    error_rows = [dict(item) for item in (errors or ())]
    if fmt == "sarif":
        return json.dumps(sarif(reviews, source, line), indent=2)
    routes = [differences(reviews[0].report, r.report) for r in reviews[1:]]
    if fmt == "json":
        rows = []
        for review in reviews:
            data = review.report.to_dict()
            data["route_id"] = route_id(review.report)
            data["regressions"] = [f.to_dict() for f in review.regressions]
            data["exceptions"] = [
                {**asdict(item), "expires": item.expires.isoformat()} for item in review.ignored
            ]
            rows.append(data)
        if batch or error_rows:
            payload: dict[str, object] = {"reports": rows, "differences": routes}
            if error_rows:
                payload["errors"] = error_rows
            return json.dumps(payload, indent=2, sort_keys=True)
        return json.dumps(rows[0], indent=2, sort_keys=True)
    lines = []
    for review in reviews:
        lines.append(render_table(review.report))
        for f in review.report.findings:
            if f.severity.value != "info":
                lines.append(f"{f.code}  {f.description} Fix: {f.remediation}")
        for f in review.regressions:
            lines.append(f"Regression: {f.code}  {f.title}  {f.evidence or ''}")
        for e in review.ignored:
            lines.append(f"Excepted: {e.rule} until {e.expires} UTC ({e.reason})")
    for route in routes:
        lines.append("Route difference: " + json.dumps(route, sort_keys=True))
    for err in error_rows:
        lines.append(f"Error: {err.get('target', '')}  {err.get('error', '')}")
    return "\n".join(lines)
