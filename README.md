# <img src="assets/badge.png" width="40" alt=""> HeaderHound

[Website](https://headerhound.moramadan.com/) · [العربية](https://headerhound.moramadan.com/ar/) · [Release v0.5.0](https://github.com/m-ramadan-sec/headerhound/releases/tag/v0.5.0) · [PyPI](https://pypi.org/project/headerhound/) · [Marketplace](https://github.com/marketplace/actions/headerhound-snapshot-audit)

[![CI](https://github.com/m-ramadan-sec/headerhound/actions/workflows/ci.yml/badge.svg)](https://github.com/m-ramadan-sec/headerhound/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Catch changes in HTTP security headers before deployment. Compare two saved reports offline, check a single authorized response, or test a short list of local routes or authorized external URLs. Get a terminal summary, JSON or SARIF 2.1.0.

**Only assess systems and data you own or have explicit permission to review. Respect the agreed scope and applicable law.** Default mode is read-only; `--authorized` can send `POST`, `PUT`, `PATCH`, and `DELETE`, which may change or delete data. It does not crawl, exploit vulnerabilities, or fuzz endpoints.

## Install

[HeaderHound 0.5.0 on PyPI](https://pypi.org/project/headerhound/0.5.0/) requires Python 3.10 or newer. In a virtual environment, run

```bash
python -m pip install --upgrade headerhound==0.5.0
headerhound --version
```

## Try the offline example

Use the versioned fixtures in the [examples directory](https://github.com/m-ramadan-sec/headerhound/tree/v0.5.0/examples). Cloning the repository requires network access. Comparing the files works offline.

```bash
git clone --depth 1 --branch v0.5.0 https://github.com/m-ramadan-sec/headerhound.git
cd headerhound
headerhound --report examples/current.json --baseline examples/baseline.json
```

Both synthetic responses score 100. The current response cuts HSTS from 63,072,000 to 31,536,000 seconds. Both values clear the scoring threshold, but the command returns **1** and reports `BASELINE_HEADER_WEAKENED`. Swap the two paths to check the improvement and get **0**.

## CI and local testing

### Compare reports

Save a reviewed run with `--json`. Supply it as `--baseline` alongside a new scan, or compare two saved CLI reports without sending any requests.

```bash
headerhound --report examples/baseline.json --json > before.json
headerhound --report examples/current.json --json > after.json
headerhound --report after.json --baseline before.json --config examples/policy.json --json
```

- **0** means the selected gates passed. **1** means a regression or threshold failure. **2** means invalid input, a failed request or an incomparable baseline. Check exit codes before consuming redirected output.
- The CLI reassesses raw observations under the current rules. It ignores saved scores, finding descriptions and previous exceptions. Both reports must cover the same unique targets with the same CORS sampling mode. Query strings are redacted, so query-bearing targets cannot be baseline keys.
- The gate checks removed [protection headers](src/headerhound/comparison.py), new or escalated actionable findings, shorter HSTS, lost subdomain coverage, selected policy relaxations, cookie scope and SameSite changes, and CORS changes. Removing a server banner is fine. Adding a different but equally scoped CSP host is not an ordered change.
- JSON input uses the CLI schema 1.0, up to 64 MiB and 1,000 reports with up to 256 cookies per response. The example files keep only the observations needed for replay. Keep baseline files and policy changes under review.

### Review saved routes and enforce a CORS policy

A retired frontend can stay on one route's allowlist even when both routes score 100. From the example checkout, run

```bash
headerhound --responses examples/responses.json --config examples/cors-policy.json --fail-on high
```

The command returns **1**. The [saved headers](examples/responses.json) for `/catalog` allow the approved frontend. The value recorded for `/orders` falls outside the [policy](examples/cors-policy.json). Look for `CORS_ORIGIN_OUTSIDE_POLICY`. Add `--json` for differences relative to the first route. For comparisons over time, supply a second response bundle with `--baseline` and the same paths. Use `--report` to read exported CLI JSON.

In your own application tests, pass existing response objects to the helper before saving. Use stable, non-sensitive path labels and a site name you can safely include in a report.

```python
import json
from pathlib import Path
from headerhound.responses import FORMAT, response_record


def save_routes(responses):
    rows = [response_record(path, r.status_code, r.headers) for path, r in responses.items()]
    data = {"format": FORMAT, "site": "https://shop.example.test", "responses": rows}
    Path("responses.json").write_text(json.dumps(data), encoding="utf-8")
```

- Supply 1–32 distinct 2xx responses for one lowercase HTTPS DNS origin, up to 1 MiB per file. Each row uses a plain path, numeric status and a single string per [supported policy header](src/headerhound/comparison.py). No queries, fragments, encoded paths or dot segments. Include all applicable policy headers. Omitted headers are assessed as absent.
- The helper selects policy headers and masks CSP nonces. The file reader rejects unexpected fields and headers, including cookies. Review retained values, paths and hostnames for sensitive data before saving or sharing. Do not pass HAR files, bodies or request headers.
- Use `cors_allowed_origins` in a separately reviewed config. List up to 128 exact HTTPS origins, using lowercase ASCII DNS names without paths or default ports. An empty list permits no origin value. Omitting this option disables the extra rule. A missing header grants no origin and triggers no policy violation. Wildcards and `null` are outside this list.
- The rule defaults to high severity and carries no score deduction. Use `--fail-on high` to enforce it. Both sides of a baseline comparison use the current policy. This offline review checks recorded values only. It cannot establish how the site answers other origins, redirects, preflights or authenticated requests.

### Verify a fix after an authorized assessment

The [fixed fixture](examples/retested.json) removes the retired origin from the recorded `/orders` response. Both commands use synthetic evidence. Run them separately.

```bash
headerhound --responses examples/retested.json --baseline examples/responses.json --config examples/cors-policy.json --fail-on high
headerhound --responses examples/responses.json --baseline examples/retested.json --config examples/cors-policy.json --json
```

The first command passes. The second simulates the old value returning and fails on a regression. For a handoff, record the route label, policy version, observed value, date and limits of the assessment in the private report. Keep a sanitized, reviewed copy of the fixed responses as a CI baseline. A passing retest covers only the observations in that file.

### Check local and authorized external routes

Start your own application and edit [routes.txt](examples/routes.txt) to match its read-only test routes. The first route is the reference for the differences section.

```bash
headerhound --urls examples/routes.txt --allow-private --min-interval 0.5 --json
headerhound http://127.0.0.1:8000/ --allow-private --check-cors
headerhound https://staging.example.com/api --check-cors --min-interval 0.5
```

`--urls` and `--check-cors` can be combined. Loopback targets keep the strict local rules: literal `127.0.0.1` or `[::1]`, an explicit port, plain paths on one origin, `--allow-private`, enabled TLS verification and at least 0.2 seconds between requests. External lists accept 1–32 distinct public HTTP(S) URLs, potentially on multiple origins, with no credentials, queries, fragments or backslashes. Blank lines and lines starting with `#` are ignored. Every target is validated before the first request. External lists run sequentially with at least 0.2 seconds between requests and bounded redirects. A non-2xx result stops a local list but is recorded normally for external URLs. Use `--allow-private` only for private targets you are authorized to scan.

Import read-only routes from an explicit OpenAPI/Swagger or Postman JSON file with `--inventory FILE` (add `--base-url URL` when the document uses relative or missing server details). Only plain GET/HEAD paths without templates or queries are selected, capped at 32 routes. Review the derived list before scanning. `--scope-file JSON` enforces reviewed `origins`, optional `path_prefixes`, `max_requests`, `max_requests_per_origin` and `min_interval` across every request, including redirect hops. `--max-requests` and `--max-requests-per-origin` override the budget without a scope file. Use `--dry-run` to validate targets, scope, budgets and required environment variables and print the request plan without sending HTTP requests.

The default sends one GET per target. `--check-cors` adds two GETs, one with `Origin: https://headerhound.invalid` and one with `Origin: null`. Up to four additional explicit HTTPS origins can be tested with `--cors-origin ORIGIN`. `--cors-preflight` adds two bounded OPTIONS probes per origin with `--cors-method GET|HEAD|POST` (default GET) and repeatable `--cors-request-header authorization|content-type|x-requested-with` (default `authorization`). Preflight evaluation follows the Fetch standard: `GET`, `HEAD` and `POST` are safelisted methods even when omitted from `Access-Control-Allow-Methods`; `*` in `Access-Control-Allow-Headers` never covers `Authorization`; in credentialed mode (`Access-Control-Allow-Credentials: true`), `*` in `Allow-Headers` or `Allow-Methods` is treated literally rather than as a wildcard; and `credentialed` is only reported when credentialed rules succeed (otherwise `matched` is reported if non-credentialed rules succeed). Origin and preflight probes never follow redirects, and the CLI does not replay cookies. For an external target, the probes use the final URL reached by the passive request. Active CORS checks require TLS verification and at least 0.2 seconds between requests. A matching origin with credentials enabled has high severity. A match can also reflect a fixed allowlist. A non-match does not prove access is restricted. The check does not simulate browser cookies or prove data access. Only use these options on systems you own or have explicit permission to assess.

Optional `--auth-header NAME=ENV` loads one request header value from an environment variable, keeping the value out of shell history and reports. Up to eight headers are accepted. HeaderHound refuses to combine `--auth-header` with `--insecure` or with plain `http://` targets other than loopback addresses. The value is sent only to the initial target origin and is dropped on cross-origin redirects; it is never sent on Origin probes. Managed framing headers, `Cookie`, `Origin` and `Access-Control-Request-*` names are rejected by default. `--check-tls` inspects the final HTTPS listener's negotiated protocol, cipher name and certificate metadata using the same address checks, scope budget and rate limit. Redirect-hop analysis records each hop and flags missing protection headers plus cross-hostname redirects.

In batch runs (`--urls` or `--inventory`), a single failed target does not discard results from other targets: HeaderHound records a sanitized per-target error in deterministic order (JSON `errors` array, table `Error:` lines, or stderr lines for SARIF), continues scanning the remaining targets, skips `--save-baseline`, and exits `2`. Scope violations and exhausted request budgets still abort the entire run immediately.

#### Explicit authorized mode

Use `--authorized` only after confirming you own or have explicit written permission to assess every target. It is an explicit opt-in that relaxes the conservative live-scan defaults while keeping the tool bounded and defensive; without it, all default limits and rejections above stay in force. Review the plan first:

```bash
headerhound --urls routes.txt --authorized --method POST --check-tls --dry-run
headerhound https://staging.example.com/api --authorized --concurrency 4 --min-interval 0.05 --json
```

In authorized mode:

- Target lists accept up to 1,000 mixed or private HTTP(S) URLs without a separate `--allow-private`, and `--concurrency 1..32` scans targets in parallel with deterministic report order. Request pacing and scope budgets are synchronized across workers.
- `--min-interval` may be as low as `0`, and `--insecure` is permitted for active and CORS scans. Scope files may declare up to 1,024 origins, 256 path prefixes and 1,000,000 requests, with `min_interval` from `0` upward.
- `--method` and `--inventory-method` accept GET, HEAD, OPTIONS, POST, PUT, PATCH and DELETE. Requests remain bodyless and redirects keep their normal method semantics.
- Up to 64 `--auth-header` values are allowed, and `Cookie` may be loaded from an environment variable. Header values still never appear in reports, dry-run plans or error messages, and are sent only to the initial origin.
- Up to 64 explicit HTTP or HTTPS `--cors-origin` values and multiple preflight methods are accepted, with up to 32 requested CORS header names. Origin probes still never follow redirects or replay cookies.
- Redirect chains up to 128 hops, deeper TLS cipher checks and up to 64 custom-origin sample labels are preserved in reports. Reports carry `metadata.authorized_mode: true`, which also allows up to 1,000 offline reports to be reloaded.

Even in this mode HeaderHound does not fuzz, crawl, exploit, submit request bodies, harvest credentials or evade rate limits. Prefer the narrowest target list, method, budget and concurrency that answer your assessment question.

### Configure a gate

Pass `--config examples/policy.json` explicitly. The [sample policy](examples/policy.json) shows both settings. Config and URL list files must be UTF-8 and at most 64 KiB each.

- `severity` maps [rule IDs](src/headerhound/policy.py) to `info`, `low`, `medium` or `high`. Levels control `--fail-on` and SARIF. They do not alter score deductions or waive regressions.
- Each exception needs a rule ID, a nonempty reason and an ISO date. It stops applying at **00:00 UTC on the expiry date**. Use an exact `target` to scope it to one route. Without a target it applies to every route.
- Active exceptions exclude matching findings from scoring, gates and SARIF. Applied exceptions appear in terminal and JSON output. A missing header may trigger both its own rule and a separate baseline rule. Review both before accepting a change.
- `--save-baseline FILE` atomically writes the current reports in baseline format only when every gate passes (`--fail-under`, `--fail-on` and baseline regressions). A failing run leaves an existing baseline untouched. Use it to ratchet a reviewed baseline in CI after a successful retest.

### GitHub code scanning

```bash
headerhound --report examples/current.json --baseline examples/baseline.json \
  --format sarif --source examples/current.json --line 8 > headerhound.sarif
```

The example still exits 1. Inspect the report locally. For real results, point `--source` at a tracked repository-relative file that owns the policy or route definition. `--line` defaults to 1. All findings use that location. A response cannot identify the responsible source line automatically.

[The optional workflow](examples/code-scanning.yml) shows how to upload SARIF before enforcing the gate. Replace the file paths with your own reviewed inputs. Use it only in a repository with code scanning enabled and permission to upload results. The CLI never uploads results itself.

Each result uses a stable rule ID and a route fingerprint. Match it to the local JSON `route_id`. For reports from the 0.5.0 CLI, check cross-host redirect messages for hostnames before sharing SARIF. Snapshot Audit 1.3.0 omits these names from its SARIF export. Repeated findings of the same rule on one route use the highest severity. Header-level regressions retain the affected header name. Treat fingerprints as linkable identifiers.

## Single-response checks

For a local test, use a server you control on port 8000. Loopback addresses are blocked by default. Limit the exception to this local command and keep redirects off.

```bash
headerhound http://127.0.0.1:8000 --allow-private --no-redirects --format json
```

For a public HTTPS service you are authorized to review, substitute its address for the placeholder below. Avoid private paths, credentials and tokens. Reports include URLs.

```bash
headerhound https://staging.example.com --json --min-score 80 --fail-on high
```

JSON runtime errors are written to standard error.
Use `--fail-under SCORE` to return exit status `1` when a completed scan is below a chosen CI threshold.
`--min-score` is an alias for `--fail-under`; `--fail-on low|medium|high` returns `1` when a finding meets that severity.

## Checks

HeaderHound checks the following response policies and signals.

- `Content-Security-Policy` — including report-only mode, no `default-src`, wildcards, broad script sources, effective inline rules and dynamic evaluation. Script and style checks account for directive fallback, nonce and hash syntax, and script `strict-dynamic`
- `Strict-Transport-Security` — HTTPS-only evaluation, invalid/disabled values, and short `max-age`
- `X-Content-Type-Options` and `X-Frame-Options`
- `Referrer-Policy` and `Permissions-Policy`
- `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, and `Cross-Origin-Embedder-Policy`
- `Set-Cookie` attributes without exposing cookie values: `Secure`, `HttpOnly`, `SameSite`, `__Host-` and `__Secure-` prefixes, parent-domain scope and long lifetimes
- Passive CORS policy (`Access-Control-Allow-*`), including wildcard origin/method/header/expose settings and missing `Vary: Origin`
- Optional active CORS probes: fixed synthetic and null origins, up to four explicit HTTPS origins by default (up to 64 HTTP(S) origins with `--authorized`), and bounded preflight method/header checks
- Optional bounded TLS protocol and certificate expiry inspection with `--check-tls`
- Redirect-hop protection-header consistency, cross-hostname redirects and HTTPS downgrades
- HTTP-to-HTTPS redirects, HSTS `max-age`, `includeSubDomains`, and `preload`
- Technology disclosure headers (`Server`, `X-Powered-By`, and ASP.NET version headers)
- Conservative cache signals when a response sets a session-like cookie

The score starts at 100 and subtracts each active deduction, with a floor of zero. Use it to prioritize review. A score of 100 does not establish compliance or application security.

## JSON output

JSON output has stable top-level `target`, `final_url`, `status`, `score`, `grade`, `headers`, `cookies`, `cors`, `transport`, `findings`, and `metadata` sections. Findings also carry `cwe`, `owasp` and `confidence` classification metadata, and SARIF rules include corresponding properties. `transport` records the normalized redirect `chain` and optional `tls` details. The report omits raw `Set-Cookie` values and masks CSP nonces, URL queries and sensitive headers. JSON and terminal output can still contain hostnames, paths, cookie names, custom headers and exception reasons. Review before sharing.

CORS checks are passive unless you explicitly opt into active probes with `--check-cors` on a local test server or an authorized external target. `metadata.analysis_mode` is `passive`, `local-cors` or `active-cors`; saved reports using an active mode, redirect chains, preflight states and TLS metadata can be reloaded offline.

## GitHub Actions integration

After checkout, [HeaderHound Snapshot Audit](https://github.com/m-ramadan-sec/headerhound-action) reads a sanitized [response snapshot](https://github.com/m-ramadan-sec/headerhound-action/blob/v1.3.0/example.json), a CLI JSON report or a saved response bundle. Keep credentials, cookie values and private URLs out of the repository. Snapshot Audit 1.3.0 runs offline and rejects incomplete batches. It reviews recorded TLS and redirect observations when present.

To enforce a CORS allowlist, keep your sanitized bundle and policy under `security/` and add this step after checkout.

```yaml
- uses: m-ramadan-sec/headerhound-action@v1.3.0
  with:
    report: security/responses.json
    config: security/cors-policy.json
    fail-on: high
    min-score: "80"
```

Set `baseline` to a previous report for the same targets to catch regressions even when the score stays the same. The [Action inputs](https://github.com/m-ramadan-sec/headerhound-action/tree/v1.3.0#readme) also support a policy file, a severity threshold and SARIF export. Uploading SARIF to GitHub code scanning is a separate workflow step.

### Optional live check

The included [manual workflow example](.github/workflows/headerhound-example.yml) installs HeaderHound from PyPI, scans one explicitly configured HTTPS target, uploads the JSON report, and fails CI when policy thresholds are missed. It does not run on pushes, pull requests, schedules, or arbitrary URLs.

To use it in your repository:

1. Copy `.github/workflows/headerhound-example.yml` to your repository.
2. In **Settings → Secrets and variables → Actions → Variables**, add `HEADERHOUND_TARGET` with an HTTPS endpoint you own or are authorized to assess, such as `https://staging.example.com`.
3. Optionally add `HEADERHOUND_MIN_SCORE` (the example defaults to `80`).
4. Run **HeaderHound (example)** manually from the Actions tab.

The workflow runs:

```bash
python -m pip install --upgrade headerhound
headerhound "$HEADERHOUND_TARGET" --json --min-score 80 --fail-on high
```

`--min-score SCORE` and `--fail-under SCORE` are equivalent: both return exit code `1` when the completed score is below the threshold. `--fail-on low|medium|high` returns `1` if a finding meets or exceeds that severity. Exit code `2` means HeaderHound could not safely validate or fetch the target.

Use a repository variable rather than a secret for a normal staging URL. Do not put credentials, access tokens, or sensitive query parameters in a target URL: the URL is included in the resulting report. Private, localhost, and link-local targets are blocked by default; do not add `--allow-private` to a shared CI workflow unless the runner and target are tightly controlled.

## Safety and network behavior

- Only `http` and `https` URLs are accepted; credentials embedded in URLs are rejected.
- By default, targets resolving to loopback, private, link-local, multicast, reserved, or unspecified addresses are rejected. Use `--allow-private` only on systems you are authorized to scan.
- Connections resolve, validate and connect to the same address to reduce DNS-rebinding windows (with `httpcore` explicitly declared and tightly pinned). Response headers are bounded by count and size; redirect loops are rejected.
- Path authorization rejects `.` and `..` segments (including percent-encoded and multi-encoded forms), encoded slashes (`%2f`), and literal or encoded backslashes (`\`, `%5c`) on initial targets, inventory imports, and redirect hops in linear time, and verifies the exact wire path sent matches the authorized path.
- TLS certificates are verified by default. `--insecure` exists only for authorized diagnostic use.
- The default timeout is 10 seconds, redirects are limited to 5, and the client disables environment proxy settings and retries. Each redirect target is rechecked against the public-address and scope policy.
- The single-response mode follows permitted redirects. The minimum interval applies to each request, including redirect hops. By default multi-URL and active CORS modes remain sequential and enforce at least 0.2 seconds between requests; `--authorized` allows lower intervals down to 0 and bounded concurrency. Scope budgets cover every HTTP connection attempt, including redirects, probes and TLS inspection.
- Origin probes use only fixed synthetic, null or explicitly reviewed origins, never follow redirects and never replay cookies. External URL lists and inventories are validated in full before the first request. Environment-sourced request headers are sent only to the initial origin and are omitted from reports.

Private-address filtering is a useful guardrail, not a complete SSRF defense against hostile networks. Run scans from a suitably restricted network when targets may be untrusted.

## Architecture

```text
CLI → saved observations or bounded HTTP client → analyzer → policy and baseline → table, JSON or SARIF
```

- `cli.py`, `cli_options.py` and `cli_live.py`: argument parsing, live-scan planning/execution, error sanitization and CLI orchestration
- `safety.py`, `scope.py` and `auth.py`: URL and path validation, public-target policy, reviewed scope budgets and environment-sourced request headers
- `client.py` and `tls.py`: pinned-address retrieval, redirect bounds, header limits and optional TLS inspection
- `inventory.py`: bounded OpenAPI/Swagger and Postman route extraction
- `analyzer.py`, `analysis_helpers.py`, `checks_headers.py`, `checks_cookies.py`, `checks_cors.py`, `checks_tls.py`, `csp.py`, `catalog.py` and `local.py`: checks, scoring, finding classifications and active CORS sampling
- `reports.py`, `comparison.py` and `policy.py`: offline review and gates
- `output.py` and `sarif.py`: report rendering

## Limitations

Only the specified routes and explicitly enabled probes are checked. By default the analyzer inspects the final response and compares normalized redirect hops; it cannot infer application permissions or prove the absence of security issues. Optional TLS inspection reports negotiated protocol, cipher name and certificate expiry metadata, not full cryptographic configuration or chain revocation. Certificate checks use the local trust store and fail closed when verification is required. Nonce and hash checks evaluate source syntax only. They do not verify entropy or match page content. Multiple CSP policies are inspected individually. The comparator does not compute their full intersection or order every possible policy rewrite. Prefix checks conservatively require HTTPS even in local development.

References include [CSP Level 3](https://www.w3.org/TR/CSP3/), [Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie), [Fetch CORS](https://fetch.spec.whatwg.org/#http-cors-protocol) and [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support).

## Release process

Maintainers run tests, linting, formatting, `python -m build`, and `python -m twine check dist/*` before creating a matching GitHub release tag. The release workflow uses PyPI Trusted Publishing.

## Development

```bash
python -m pip install -e '.[dev]'
ruff check .
ruff format --check .
mypy src/headerhound --check-untyped-defs
pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [ROADMAP.md](ROADMAP.md).

## Maintainer and license

Maintained by [Mohamed Ramadan](https://www.moramadan.com/) ([m-ramadan-sec](https://github.com/m-ramadan-sec)).

MIT. See [LICENSE](LICENSE).
