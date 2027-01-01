from __future__ import annotations

import json
from pathlib import Path

import pytest

from headerhound.cli import main
from headerhound.client import FetchedResponse, ScanClient

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_mutating_method_emits_single_line_stderr_warning(monkeypatch, capsys, method: str) -> None:
    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(
        ScanClient,
        "fetch",
        lambda self, url, **kwargs: FetchedResponse(
            final_url=url, status_code=200, headers={}, redirects=()
        ),
    )

    assert main(["https://example.test/", "--authorized", "--method", method, "--json"]) == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["target"] == "https://example.test/"
    lines = captured.err.splitlines()
    assert len(lines) == 1
    assert method in lines[0]
    assert "warning" in lines[0].lower()

    # Dry-run also warns on stderr without changing exit code or stdout format.
    assert (
        main(["https://example.test/", "--authorized", "--method", method, "--dry-run", "--json"])
        == 0
    )
    captured = capsys.readouterr()
    plan = json.loads(captured.out)
    assert plan["method"] == method
    assert len(captured.err.splitlines()) == 1


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_non_mutating_method_does_not_emit_warning(monkeypatch, capsys, method: str) -> None:
    monkeypatch.setattr("headerhound.cli.ensure_public_target", lambda *a, **k: None)
    monkeypatch.setattr(
        ScanClient,
        "fetch",
        lambda self, url, **kwargs: FetchedResponse(
            final_url=url, status_code=200, headers={}, redirects=()
        ),
    )

    assert main(["https://example.test/", "--authorized", "--method", method, "--json"]) == 0
    captured = capsys.readouterr()
    json.loads(captured.out)
    assert captured.err == ""


def test_readme_and_python_314_metadata() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "does not perform destructive actions" not in readme
    assert "read-only" in readme
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert method in readme

    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "Programming Language :: Python :: 3.14" in pyproject

    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert '"3.14"' in ci
