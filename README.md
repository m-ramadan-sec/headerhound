# <img src="assets/badge.png" width="40" alt=""> HeaderHound

[Website](https://headerhound.moramadan.com/) · [العربية](https://headerhound.moramadan.com/ar/) · [Release v0.4.0](https://github.com/m-ramadan-sec/headerhound/releases/tag/v0.4.0) · [PyPI](https://pypi.org/project/headerhound/) · [Marketplace](https://github.com/marketplace/actions/headerhound-snapshot-audit)

[![CI](https://github.com/m-ramadan-sec/headerhound/actions/workflows/ci.yml/badge.svg)](https://github.com/m-ramadan-sec/headerhound/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Catch changes in HTTP security headers before deployment. Compare two saved reports offline, check a single authorized response, or test a short list of routes on a local development server. Get a terminal summary, JSON or SARIF 2.1.0.

**Only assess systems and data you own or have explicit permission to review. Respect the agreed scope and applicable law.** It does not crawl, exploit vulnerabilities, fuzz endpoints, or perform destructive actions.

## Install

[HeaderHound 0.4.0 on PyPI](https://pypi.org/project/headerhound/0.4.0/) requires Python 3.10 or newer. In a virtual environment, run

```bash
python -m pip install --upgrade headerhound==0.4.0
headerhound --version
```

## Try the offline example

Use the versioned fixtures in the [examples directory](https://github.com/m-ramadan-sec/headerhound/tree/v0.4.0/examples). Cloning the repository requires network access. Comparing the files works offline.

```bash
git clone --depth 1 --branch v0.4.0 https://github.com/m-ramadan-sec/headerhound.git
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
- JSON input uses the CLI schema 1.0, up to 8 MiB and 32 reports with up to 256 cookies per response. The example files keep only the observations needed for replay. Keep baseline files and policy changes under review.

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

### Check routes on a development server

Start your own application and edit [routes.txt](examples/routes.txt) to match its read-only test routes. The first route is the reference for the differences section.

```bash
headerhound --urls examples/routes.txt --allow-private --min-interval 0.5 --json
headerhound http://127.0.0.1:8000/ --allow-private --check-cors
```

`--urls` and `--check-cors` can be combined. Both require an explicit port on literal `127.0.0.1` or `[::1]`. A list accepts 1–32 distinct URLs on one origin. Blank lines and lines starting with `#` are ignored. No queries, fragments, redirects, disabled TLS verification or concurrency. Requests start at least 0.2 seconds apart. A non-2xx result stops the local check.

The default sends one GET per local route. `--check-cors` adds two GETs, one with `Origin: https://headerhound.invalid` and one with `Origin: null`. The CLI sends no authentication data and does not replay cookies. A matching origin with credentials enabled has high severity. A match can also reflect a fixed allowlist. A non-match does not prove access is restricted. The check does not simulate browser cookies, preflights or authenticated data access.

### Configure a gate

Pass `--config examples/policy.json` explicitly. The [sample policy](examples/policy.json) shows both settings. Config and URL list files must be UTF-8 and at most 64 KiB each.

- `severity` maps [rule IDs](src/headerhound/policy.py) to `info`, `low`, `medium` or `high`. Levels control `--fail-on` and SARIF. They do not alter score deductions or waive regressions.
- Each exception needs a rule ID, a nonempty reason and an ISO date. It stops applying at **00:00 UTC on the expiry date**. Use an exact `target` to scope it to one route. Without a target it applies to every route.
- Active exceptions exclude matching findings from scoring, gates and SARIF. Applied exceptions appear in terminal and JSON output. A missing header may trigger both its own rule and a separate baseline rule. Review both before accepting a change.

### GitHub code scanning

```bash
headerhound --report examples/current.json --baseline examples/baseline.json \
  --format sarif --source examples/current.json --line 8 > headerhound.sarif
```

The example still exits 1. Inspect the report locally. For real results, point `--source` at a tracked repository-relative file that owns the policy or route definition. `--line` defaults to 1. All findings use that location. A response cannot identify the responsible source line automatically.

[The optional workflow](examples/code-scanning.yml) shows how to upload SARIF before enforcing the gate. Replace the file paths with your own reviewed inputs. Use it only in a repository with code scanning enabled and permission to upload results. The CLI never uploads results itself.

Each result uses a stable rule ID and a route fingerprint. Match it to the local JSON `route_id`. SARIF omits raw URLs, cookie names, response values and exception reasons. Repeated findings of the same rule on one route use the highest severity. Header-level regressions retain the affected header name. Treat fingerprints as linkable identifiers.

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
- Passive CORS policy (`Access-Control-Allow-*`), including wildcard origin/method/header settings
- HTTP-to-HTTPS redirects, HSTS `max-age`, `includeSubDomains`, and `preload`
- Technology disclosure headers (`Server`, `X-Powered-By`, and ASP.NET version headers)
- Conservative cache signals when a response sets a session-like cookie

The score starts at 100 and subtracts each active deduction, with a floor of zero. Use it to prioritize review. A score of 100 does not establish compliance or application security.

## JSON output

JSON output has stable top-level `target`, `final_url`, `status`, `score`, `grade`, `headers`, `cookies`, `cors`, `transport`, `findings`, and `metadata` sections. The report omits raw `Set-Cookie` values and masks CSP nonces and URL queries. JSON and terminal output can still contain hostnames, paths, cookie names, custom headers and exception reasons. Review before sharing.

CORS checks are passive unless you explicitly opt into the loopback integration test.

## GitHub Actions integration

After checkout, [HeaderHound Snapshot Audit](https://github.com/m-ramadan-sec/headerhound-action) reads a sanitized [response snapshot](https://github.com/m-ramadan-sec/headerhound-action/blob/v1.2.0/example.json), a CLI JSON report or a saved response bundle. Keep credentials, cookie values and private URLs out of the repository. The Action makes no requests to the recorded URLs.

To enforce a CORS allowlist, keep your sanitized bundle and policy under `security/` and add this step after checkout.

```yaml
- uses: m-ramadan-sec/headerhound-action@v1.2.0
  with:
    report: security/responses.json
    config: security/cors-policy.json
    fail-on: high
    min-score: "80"
```

Set `baseline` to a previous report for the same targets to catch regressions even when the score stays the same. The [Action inputs](https://github.com/m-ramadan-sec/headerhound-action/tree/v1.2.0#readme) also support a policy file, a severity threshold and SARIF export. Uploading SARIF to GitHub code scanning is a separate workflow step.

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
- TLS certificates are verified by default. `--insecure` exists only for authorized diagnostic use.
- The default timeout is 10 seconds, redirects are limited to 5, and the client disables environment proxy settings. Each redirect target is rechecked against the public-address policy.
- The single-response mode follows permitted redirects. The minimum interval applies to each request, including redirect hops.

Private-address filtering is a useful guardrail, not a complete SSRF defense against DNS rebinding or hostile networks. Run scans from a suitably restricted network when targets may be untrusted.

## Architecture

```text
CLI → saved observations or bounded HTTP client → analyzer → policy and baseline → table, JSON or SARIF
```

- `safety.py`: URL validation and conservative public-target policy
- `client.py`: timeouts, redirect bound, TLS policy, and retrieval errors
- `analyzer.py`, `csp.py` and `local.py` implement checks and scoring.
- `reports.py`, `comparison.py` and `policy.py` handle offline review.
- `output.py` and `sarif.py` render the reports.

## Limitations

Only the specified routes are checked. The analyzer inspects the final response on a redirect chain. It cannot infer application permissions, evaluate TLS strength or prove the absence of security issues. Nonce and hash checks evaluate source syntax only. They do not verify entropy or match page content. Multiple CSP policies are inspected individually. The comparator does not compute their full intersection or order every possible policy rewrite. Prefix checks conservatively require HTTPS even in local development.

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
