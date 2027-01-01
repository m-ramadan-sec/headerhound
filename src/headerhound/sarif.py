"""SARIF 2.1.0 for repository-owned policy or route definitions."""

from __future__ import annotations

import hashlib
import re
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote

from . import __version__
from .models import ScanResult, Severity
from .policy import Review


def route_id(report: ScanResult) -> str:
    """Stable local join key for mapping a SARIF result to a JSON report."""
    return hashlib.sha256(report.target.encode()).hexdigest()[:16]


def source_uri(name: str | None) -> str:
    if not name or not re.fullmatch(r"[a-zA-Z0-9_. /-]+", name):
        raise ValueError("SARIF requires --source with a repository-relative file path.")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.name or name != str(path):
        raise ValueError("Use a repository-relative SARIF source without traversal.")
    return quote(name)


def sarif(reviews: list[Review], source: str, line: int) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    levels = {
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }
    for review in reviews:
        # Findings can contain cookie names, policy values and private URLs. Do not
        # publish titles or evidence copied from responses to the code scanning API.
        route = route_id(review.report)
        seen = set()
        regressions = set(review.regressions)
        ranks = list(Severity)
        findings = sorted(
            (*review.regressions, *review.report.findings),
            key=lambda f: ranks.index(f.severity),
            reverse=True,
        )
        for f in findings:
            changed = f in regressions
            if f.severity == Severity.INFO and not changed:
                continue
            detail = f.evidence if f.code.startswith("BASELINE_") else ""
            identity = (f.code, detail)
            if identity in seen:
                continue
            seen.add(identity)
            properties: dict[str, object] = {"tags": ["security"]}
            if f.cwe:
                properties.update(
                    {
                        "cwe": f.cwe,
                        "tags": ["security", f.cwe, f"external/cwe/{f.cwe}"],
                    }
                )
            if f.owasp:
                properties["owasp"] = f.owasp
            if f.confidence:
                properties["confidence"] = f.confidence
            rules.setdefault(
                f.code,
                {
                    "id": f.code,
                    "shortDescription": {"text": f.code.replace("_", " ").capitalize()},
                    "help": {"text": f.remediation},
                    "properties": properties,
                },
            )
            label = "Regression. " if changed else ""
            if detail:
                label += detail + ". "
            # The redirect description can contain private hostnames.
            description = (
                "The redirect chain changes hostname."
                if f.code == "REDIRECT_CROSS_ORIGIN"
                else f.description
            )
            results.append(
                {
                    "ruleId": f.code,
                    "level": levels[f.severity],
                    "message": {"text": f"{label}{description} {f.remediation} Route {route}."},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": source},
                                "region": {"startLine": line},
                            }
                        }
                    ],
                    "partialFingerprints": {"headerhound/v1": f"{route}:{f.code}:{detail}"},
                }
            )
    driver = {
        "name": "HeaderHound",
        "version": __version__,
        "informationUri": "https://github.com/m-ramadan-sec/headerhound",
        "rules": list(rules.values()),
    }
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }
