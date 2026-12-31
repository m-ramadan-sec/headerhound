# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

## [0.4.0] - 2026-12-31

### Added

- Review up to 32 saved responses for one HTTPS site with `--responses`. Compare routes, enforce baselines and export SARIF offline.
- Use `response_record` in application tests to select policy headers without copying cookies or request data.
- Enforce exact CORS origins with `cors_allowed_origins` and `--fail-on high`. Network behavior is unchanged.

## [0.3.0] - 2026-12-31

### Added

- Offline comparison of single and multi-route reports, including regressions that leave the score unchanged.
- Explicit JSON policies for severity overrides and time-limited exceptions.
- Local, rate-limited route checks and optional synthetic and null Origin tests.
- SARIF 2.1.0 output, an upload workflow template and offline fixtures.

### Changed

- CSP checks use script and style fallbacks, nonce and hash syntax, and per-directive evidence.
- Cookie prefix violations, invalid SameSite values, missing HttpOnly on persistent cookies and null CORS permissions can now reduce the score.
- Mask URL queries and CSP nonces in reports. Do not replay received cookies on redirects.
- Reassess historical observations with the same analyzer before comparing scores.

## [0.2.0] - 2026-09-07

### Added

- Passive cookie metadata analysis with value redaction.
- Passive CORS, cache, transport, and technology-disclosure checks.
- Structured JSON sections for cookies, CORS, transport, and scan metadata.
- `--json`, `--min-score`, and `--fail-on` CLI options.

### Changed

- CSP analysis now evaluates directive-level hardening signals.
- Redirect targets are checked against the existing private-address policy.

## [0.1.1] - 2026-09-07

### Added

- Wheel and source-distribution validation in GitHub Actions.
- A GitHub Release-to-PyPI workflow using Trusted Publishing and OIDC.

### Changed

- Hardened package metadata and limited source-distribution contents to release-relevant files.
- Clarified PyPI and pipx installation guidance.

## [0.1.0] - 2026-09-07

### Added

- Initial defensive HTTP security-header scanner CLI.
- Explainable terminal and JSON reports with weighted scores.
- Bounded redirects, TLS verification, timeouts, and private-target protection.
- Unit and local HTTP integration tests, linting, and GitHub Actions CI.
