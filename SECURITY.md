# Security Policy — cutover-ops

## What needs protecting

`cutover-ops` fingerprints network, DNS, HTTP/HTTPS, and TLS endpoints before and after maintenance cutovers to detect regressions and recommend rollbacks.

- **Assets at risk:** Pre/post-cutover baseline files, internal endpoint inventories, and rollback decision integrity.
- **Threat actors & vectors:** Malformed `cutover.json` / `baseline.json` inputs; unresponsive or malicious target endpoints causing hang/DoS during probing; TLS certificate/subject spoofing during cutover validation; supply-chain tampering.

## Security controls

| Control | How it works | Framework mapping |
|---|---|---|
| Bounded network & TLS timeouts (`checks.py`) | Probes enforce explicit socket/HTTP timeouts so hung targets cannot stall the runner indefinitely. | OWASP A05 (Availability / DoS) |
| TLS certificate & subject inspection | Captures and compares TLS certificate subjects and HTTP status codes between baseline and post-cutover runs. | OWASP A02, A08 |
| Zero external runtime dependencies | Uses Python 3.11+ standard library only (`socket`, `ssl`, `urllib`, `json`). | OWASP A06, SLSA |
| Deterministic exit codes | Explicitly signals `ROLLBACK_RECOMMENDED` (exit code `2`) on critical target failures to prevent silent pass-through. | OWASP A09 |
| CI/CD & supply-chain hardening | SHA-pinned GitHub Actions, `permissions: {}` default-deny, `persist-credentials: false`, CodeQL (`security-extended`), and Dependabot 7-day cooldown. | SLSA, OWASP A05 / A06 |

## Secrets & credentials handling

`cutover-ops` does not require firewall or DNS provider credentials. Avoid putting authenticated bearer URLs or secret query parameters into `cutover.json` target definitions.

## Known limits

- Probe results reflect the network vantage point of the host running `cutover-ops`.
- Does not execute automated firewall/DNS rollbacks; operator action is required.
- Baseline JSON files are not cryptographically signed.

## Reporting a vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories rather than opening a public issue:

- **Private advisory:** https://github.com/Kaathihan/cutover-ops/security/advisories/new
