# Security Policy

## Supported versions

Security fixes are applied to the latest released version (`0.5.0`) and the `main` branch.

## Security guarantees and boundaries

- Path authorization rejects `.` and `..` segments (including percent-encoded and multi-encoded forms), encoded slashes (`%2f`), and literal or encoded backslashes (`\`, `%5c`) across initial targets, inventory imports, and redirect hops in linear time, and verifies the exact request path sent on the wire matches the authorized path.
- `--auth-header` refuses to run with `--insecure` or against non-loopback plain `http://` targets, and never echoes or writes secret header values into reports, plans, or error output.
- Active CORS preflight evaluation follows the Fetch standard: `GET`, `HEAD`, and `POST` are treated as safelisted methods, `*` in `Access-Control-Allow-Headers` never covers `Authorization`, and credentialed responses (`Access-Control-Allow-Credentials: true`) treat `*` literally.
- Connections resolve, validate against the private-address policy, and connect to the same resolved IP address (pinned via `httpcore>=1.0.9,<1.1`).
- In batch runs, individual target fetch failures are sanitized and recorded without discarding other targets (exit code `2`, `--save-baseline` skipped), while scope violations and exhausted request budgets abort immediately.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Report it privately to the repository owner through GitHub's private vulnerability reporting feature, if enabled, or use the contact details published on the maintainer's GitHub profile. Include reproduction steps, impact, affected version, and any proposed mitigation.

We aim to acknowledge reports within 7 days and provide a status update within 30 days. Please do not access data, disrupt services, or scan systems without authorization while researching an issue.
