# Changelog

All notable changes to this project are documented in this file.

## Unreleased

- Omit hostnames from cross-host redirect messages in SARIF while preserving the rule ID and remediation. Local JSON reports still contain route information.

## [0.5.0] - 2027-01-01

### Added

- Opt-in active CORS sampling with `--check-cors` on authorized external targets and external `--urls` lists, without redirects or cookies.
- Bounded multi-URL live scanning for up to 32 external URLs across origins with `--urls`; every target is validated before the first request.
- Explicit scope files (`--scope-file`) with origin and path allowlists, total and per-origin request budgets, minimum interval, plus `--max-requests`, `--max-requests-per-origin` and request-free `--dry-run` planning.
- Bounded CORS preflight probes (`--cors-preflight`, `--cors-method`, `--cors-request-header`) and up to four explicit `--cors-origin` probes.
- Environment-sourced request headers with `--auth-header NAME=ENV`; values stay out of reports, are dropped on cross-origin redirects and are never sent on Origin probes.
- Bounded route inventory import with `--inventory` for OpenAPI/Swagger and Postman GET/HEAD paths, with optional `--base-url`.
- Normalized redirect-hop chains with missing protection-header and cross-hostname findings, redirect-loop detection, and pinned-address connections with response header limits.
- Optional TLS protocol, cipher and certificate metadata inspection with `--check-tls`.
- Finding classification metadata (`cwe`, `owasp`, `confidence`) in JSON and SARIF rule properties.
- Atomic `--save-baseline` writes only when all gates pass and no batch target failed.
- Explicit `--authorized` mode with relaxed, clearly labeled live-scan limits: up to 1,000 mixed or private routes, `min_interval` down to 0, optional `--insecure` active/CORS scans and larger scope budgets.
- Bounded `--concurrency` (1–32) for authorized scans with thread-safe rate limiting and scope reservations, plus deterministic report ordering.
- Bodyless custom `--method` and `--inventory-method` support for GET, HEAD, OPTIONS, POST, PUT, PATCH and DELETE in authorized mode.
- Up to 64 environment-sourced `--auth-header` values in authorized mode, including an opt-in `Cookie` header that is never echoed or stored in reports.
- Up to 64 custom HTTP(S) CORS origins, multiple preflight methods, up to 32 requested CORS header names, 128-hop redirect chains and deeper TLS cipher assessment.
- `metadata.authorized_mode` report flag with round-trip validation for expanded custom-origin sample labels and larger saved report sets.
- Explicit `httpcore>=1.0.9,<1.1` runtime dependency with a regression test covering the pinned-address transport API.

### Fixed

- Parse `Strict-Transport-Security` directives strictly: accept quoted `max-age` values (RFC 6797), treat any duplicated directive as invalid (`HSTS_DISABLED`, never `HSTS_OK`; score changes from `100`/`HSTS_OK` to `-12` on duplicated directives, and from `HSTS_DISABLED` to `HSTS_OK` on valid quoted `max-age`), and match `includeSubDomains` and `preload` only as whole valueless directive names rather than substrings (removing false `HSTS_PRELOAD` and restoring `HSTS_NO_SUBDOMAINS` when matched only inside another directive name).
- Evaluate comma-separated `Referrer-Policy` fallback lists using the last recognized token (responses such as `no-referrer, unsafe-url` now report `REFERRER_POLICY_WEAK`, `-5` score).
- Flag `COOKIE_BROAD_DOMAIN` whenever a cookie sets a `Domain` attribute covering subdomains, including when `Domain` equals the request host (`-2` score for those cookies).
- Compare authorized and wire request paths in the same percent-encoded form so valid non-ASCII paths (e.g., `/api/café`) succeed while keeping all traversal and separator checks intact.
- Update stale `0.4.0` references in `README.md` and `examples/code-scanning.yml` to `0.5.0`.
- Save `--responses --save-baseline` output as a validated `headerhound-responses-v1` bundle using `response_record` (preserving redaction and excluding cookies/secrets) so it round-trips directly as `--responses --baseline`, and validate CLI report baselines before writing.
- Replace predictable `<baseline>.tmp` writes in `_save_baseline` with unique `tempfile.mkstemp` files in the destination directory, `fsync`, atomic `os.replace`, owner-only permissions on POSIX, and cleanup limited strictly to the temporary file created by the current run.
- Reject `.` and `..` path segments (including percent-encoded and double/multi-encoded forms), encoded slashes (`%2f`), and literal or encoded backslashes (`\`, `%5c`) in linear time across scope authorization, initial targets, inventory imports, and redirect hops, and verify the wire path sent by `httpx` matches the authorized path exactly.
- Treat CORS-safelisted methods (`GET`, `HEAD`, `POST`) as allowed during preflight evaluation even when omitted from `Access-Control-Allow-Methods`.
- Enforce Fetch-standard CORS preflight wildcard rules: `*` in `Access-Control-Allow-Headers` never covers `Authorization`; in credentialed mode (`Access-Control-Allow-Credentials: true`), `*` in `Access-Control-Allow-Headers` or `Access-Control-Allow-Methods` is treated literally rather than as a wildcard; and `credentialed` is only reported when credentialed rules succeed (reporting `matched` if only non-credentialed rules succeed).

### Changed

- Refuse to combine `--auth-header` with `--insecure` or with a non-loopback plain `http://` target.
- Continue batch runs when an individual target fails to fetch, recording sanitized per-target errors in deterministic order, exiting `2`, and skipping `--save-baseline`; scope violations and exhausted request budgets still abort immediately.
- External active CORS reports record `metadata.analysis_mode` as `active-cors`; saved `local-cors` reports remain readable.
- Saved reports preserve preflight states, custom-origin sample labels, normalized redirect chains and TLS metadata for offline replay.
- Split `cli.py` into `cli.py`, `cli_options.py`, and `cli_live.py`, and split `analyzer.py` into `analyzer.py`, `analysis_helpers.py`, `checks_headers.py`, `checks_cookies.py`, `checks_cors.py`, and `checks_tls.py` with no public API or CLI changes.
- Defaults remain conservative and backwards compatible; permissive limits require an explicit `--authorized` opt-in.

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
