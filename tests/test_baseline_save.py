from __future__ import annotations

import json
import os
import socket
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from headerhound.analyzer import assess
from headerhound.cli import _save_baseline, main
from headerhound.client import ScanClient
from headerhound.reports import load_reports
from headerhound.responses import FORMAT, parse_responses

RESPONSES_FIXTURE = "examples/responses.json"
CORS_POLICY = "examples/cors-policy.json"


@pytest.fixture(autouse=True)
def offline(monkeypatch) -> None:
    def denied(*args, **kwargs):
        pytest.fail("unexpected network access")

    monkeypatch.setattr(socket, "getaddrinfo", denied)
    monkeypatch.setattr(socket.socket, "connect", denied)
    monkeypatch.setattr(ScanClient, "__init__", denied)


def _sample_result(target: str, *, csp: str = "default-src 'self'", status: int = 200):
    return assess(
        target=target,
        final_url=target,
        status_code=status,
        headers={
            "Content-Security-Policy": csp,
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Authorization": "Bearer fixture-secret-token",
            "X-Private": "fixture-private-value",
        },
        redirects=(),
        cookies=("session=fixture-cookie-value; Secure; HttpOnly; SameSite=Lax",),
    )


def test_responses_save_baseline_round_trip(tmp_path: Path, capsys) -> None:
    saved = tmp_path / "responses-baseline.json"
    assert main(["--responses", RESPONSES_FIXTURE, "--save-baseline", str(saved), "--json"]) == 0
    capsys.readouterr()

    bundle = json.loads(saved.read_text(encoding="utf-8"))
    assert bundle["format"] == FORMAT
    assert bundle["site"] == "https://shop.example.test"
    assert [row["path"] for row in bundle["responses"]] == ["/catalog", "/orders"]

    # Must be accepted directly as a --baseline for --responses.
    assert main(["--responses", RESPONSES_FIXTURE, "--baseline", str(saved), "--json"]) == 0
    capsys.readouterr()


def test_save_baseline_preserves_unrelated_tmp_file(tmp_path: Path, monkeypatch) -> None:
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"old": true}\n', encoding="utf-8")
    unrelated_tmp = tmp_path / "baseline.json.tmp"
    unrelated_tmp.write_text("unrelated user data\n", encoding="utf-8")

    # On success, unrelated .tmp file must be untouched.
    _save_baseline(str(baseline), [_sample_result("https://app.example.test/one")])
    assert unrelated_tmp.read_text(encoding="utf-8") == "unrelated user data\n"
    assert [r.target for r in load_reports(str(baseline))] == ["https://app.example.test/one"]

    # On replace failure, unrelated .tmp file must still be untouched and old baseline kept.
    previous = baseline.read_text(encoding="utf-8")

    def fail_replace(src, dst):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    monkeypatch.setattr(Path, "replace", fail_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        _save_baseline(str(baseline), [_sample_result("https://app.example.test/two")])
    assert unrelated_tmp.read_text(encoding="utf-8") == "unrelated user data\n"
    assert baseline.read_text(encoding="utf-8") == previous


def test_cli_report_single_and_multiple_baseline_reload(tmp_path: Path, capsys) -> None:
    single_saved = tmp_path / "single.json"
    assert main(["--report", "examples/current.json", "--save-baseline", str(single_saved)]) == 0
    capsys.readouterr()
    single_data = json.loads(single_saved.read_text(encoding="utf-8"))
    assert "reports" not in single_data
    assert [r.target for r in load_reports(str(single_saved))] == ["https://shop.example.test/"]
    assert main(["--report", "examples/current.json", "--baseline", str(single_saved)]) == 0
    capsys.readouterr()

    multi_saved = tmp_path / "multi.json"
    multi_results = [
        _sample_result("https://app.example.test/a"),
        _sample_result("https://app.example.test/b"),
    ]
    _save_baseline(str(multi_saved), multi_results)
    multi_data = json.loads(multi_saved.read_text(encoding="utf-8"))
    assert len(multi_data["reports"]) == 2
    assert [r.target for r in load_reports(str(multi_saved))] == [
        "https://app.example.test/a",
        "https://app.example.test/b",
    ]


def test_save_baseline_successful_replace_and_permissions(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    baseline.write_text("old-content\n", encoding="utf-8")
    _save_baseline(str(baseline), [_sample_result("https://app.example.test/fresh")])
    assert [r.target for r in load_reports(str(baseline))] == ["https://app.example.test/fresh"]
    assert list(tmp_path.iterdir()) == [baseline]
    if os.name == "posix":
        mode = stat.S_IMODE(baseline.stat().st_mode)
        assert mode == 0o600


def test_save_baseline_keeps_old_baseline_on_failure_and_cleans_temp(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    # Missing directory exits 2 with a clear error.
    missing = tmp_path / "missing" / "baseline.json"
    assert main(["--report", "examples/current.json", "--save-baseline", str(missing)]) == 2
    assert "Cannot write baseline" in capsys.readouterr().err

    # Destination is an existing directory: failed replace leaves directory intact and cleans temp.
    baseline_dir = tmp_path / "dir-as-baseline"
    baseline_dir.mkdir()
    assert main(["--report", "examples/current.json", "--save-baseline", str(baseline_dir)]) == 2
    assert "Cannot write baseline" in capsys.readouterr().err
    assert baseline_dir.is_dir()
    assert list(tmp_path.glob("*.tmp")) == []

    # Interrupted write leaves old baseline untouched and removes only the temp file created.
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"keep": true}\n', encoding="utf-8")
    real_fdopen = os.fdopen

    class FailingWriter:
        def __init__(self, handle) -> None:
            self._handle = handle

        def write(self, data: bytes) -> int:
            self._handle.write(data[:10])
            raise OSError("disk full")

        def flush(self) -> None:
            pass

        def fileno(self) -> int:
            return self._handle.fileno()

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            self._handle.close()

    def failing_fdopen(fd: int, mode: str = "r", *args, **kwargs):
        return FailingWriter(real_fdopen(fd, mode, *args, **kwargs))

    monkeypatch.setattr(os, "fdopen", failing_fdopen)
    assert main(["--report", "examples/current.json", "--save-baseline", str(baseline)]) == 2
    assert "Cannot write baseline" in capsys.readouterr().err
    assert baseline.read_text(encoding="utf-8") == '{"keep": true}\n'
    assert set(tmp_path.iterdir()) == {baseline, baseline_dir}

    # Unwritable directory (POSIX, non-root) exits 2 and leaves no temp file.
    if os.name == "posix" and os.geteuid() != 0:
        readonly_dir = tmp_path / "readonly"
        readonly_dir.mkdir()
        existing = readonly_dir / "baseline.json"
        existing.write_text('{"locked": true}\n', encoding="utf-8")
        readonly_dir.chmod(0o500)
        try:
            assert (
                main(["--report", "examples/current.json", "--save-baseline", str(existing)]) == 2
            )
            assert "Cannot write baseline" in capsys.readouterr().err
            assert existing.read_text(encoding="utf-8") == '{"locked": true}\n'
            assert list(readonly_dir.iterdir()) == [existing]
        finally:
            readonly_dir.chmod(0o700)


def test_save_baseline_concurrent_writers(tmp_path: Path) -> None:
    baseline = tmp_path / "concurrent.json"
    targets = [f"https://app.example.test/route-{i}" for i in range(12)]

    def writer(target: str) -> None:
        _save_baseline(str(baseline), [_sample_result(target)])

    with ThreadPoolExecutor(max_workers=6) as executor:
        list(executor.map(writer, targets))

    reloaded = load_reports(str(baseline))
    assert len(reloaded) == 1
    assert reloaded[0].target in targets
    assert list(tmp_path.iterdir()) == [baseline]


def test_save_baseline_response_bundle_redacts_and_drops_secrets(tmp_path: Path) -> None:
    saved = tmp_path / "bundle.json"
    result = _sample_result(
        "https://app.example.test/account",
        csp="script-src 'nonce-supersecret123'",
    )
    _save_baseline(str(saved), [result], response_bundle=True)
    raw = saved.read_text(encoding="utf-8")
    assert "supersecret123" not in raw
    assert "fixture-secret-token" not in raw
    assert "fixture-private-value" not in raw
    assert "fixture-cookie-value" not in raw
    assert "authorization" not in raw.lower()
    assert "cookie" not in raw.lower()
    assert "nonce-redacted" in raw
    parsed = parse_responses(json.loads(raw))
    assert [r.target for r in parsed] == ["https://app.example.test/account"]


def test_save_baseline_skipped_when_policy_gate_fails(tmp_path: Path, capsys) -> None:
    baseline = tmp_path / "baseline.json"
    baseline.write_text("sentinel\n", encoding="utf-8")
    assert (
        main(
            [
                "--responses",
                RESPONSES_FIXTURE,
                "--config",
                CORS_POLICY,
                "--fail-on",
                "high",
                "--save-baseline",
                str(baseline),
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert baseline.read_text(encoding="utf-8") == "sentinel\n"
    assert list(tmp_path.iterdir()) == [baseline]


def test_save_baseline_validates_before_writing(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    baseline.write_text("original\n", encoding="utf-8")

    # Empty results rejected before creating any temp file.
    with pytest.raises(ValueError):
        _save_baseline(str(baseline), [])
    with pytest.raises(ValueError):
        _save_baseline(str(baseline), [], response_bundle=True)

    # Mixed origins rejected for response bundle.
    with pytest.raises(ValueError):
        _save_baseline(
            str(baseline),
            [
                _sample_result("https://one.example.test/a"),
                _sample_result("https://two.example.test/b"),
            ],
            response_bundle=True,
        )

    # Invalid HTTP status rejected by response_record / parse_responses.
    with pytest.raises(ValueError):
        _save_baseline(
            str(baseline),
            [_sample_result("https://one.example.test/a", status=302)],
            response_bundle=True,
        )

    assert baseline.read_text(encoding="utf-8") == "original\n"
    assert list(tmp_path.iterdir()) == [baseline]
