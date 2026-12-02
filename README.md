# cutover-ops

[![CI](https://github.com/Kaathihan/cutover-ops/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/cutover-ops/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/cutover-ops/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/cutover-ops/actions/workflows/codeql.yml)

Zero-dependency Python 3.11+ CLI for pre- and post-cutover network, DNS, HTTP/HTTPS, and TLS validation.

Fingerprints target endpoints before a maintenance window, re-checks them concurrently afterward, flags regressions (failed critical targets, IP shifts, >2x latency spikes, HTTP status or TLS subject/expiry changes), and writes a Markdown sign-off report.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="cutover-ops terminal preview" src="assets/hero-light.svg" width="880">
</picture>

## Workflow

```mermaid
flowchart LR
    A["1. init-plan<br/>Generate cutover.json"] --> B["2. record (Pre-Cutover)<br/>Fingerprint baseline.json"]
    B --> C["Maintenance Window<br/>Firewall / WAN / DNS Cutover"]
    C --> D["3. verify (Post-Cutover)<br/>Concurrent Re-Check & Diff"]
    D --> E{"Regressions?"}
    E -- "None" --> F["PASS<br/>Export signoff.md"]
    E -- "Non-Critical / Spike / IP Shift" --> G["WARN<br/>Review Anomalies"]
    E -- "Critical Endpoint Failed" --> H["ROLLBACK_RECOMMENDED<br/>Exit Code 2"]
```

## Install

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Usage

Generate a sample cutover plan:

```bash
cutover-ops init-plan --out cutover.json --client "Acme Corp" --ticket "CHG-2026-0412"
```

Record the pre-cutover baseline before making network or DNS changes:

```bash
cutover-ops record --plan cutover.json --out baseline.json
```

Verify post-cutover and export Markdown and JSON reports:

```bash
cutover-ops verify \
  --plan cutover.json \
  --baseline baseline.json \
  --md signoff.md \
  --json result.json
```

## Check Types & Exit Codes

| Type | Checks | Key Fields |
| --- | --- | --- |
| `tcp` | TCP handshake, resolved IPs, latency | `host`, `port`, `max_latency_ms` |
| `http` | Status code, optional body substring, latency | `url`, `expected_status`, `body_contains`, `max_latency_ms` |
| `dns` | `A`, `AAAA`, `ANY` resolution, expected IPs | `host`, `record_type`, `expected_ips`, `max_latency_ms` |
| `tls` | TLS handshake, cert validity, subject, days left | `host`, `port`, `min_tls_days`, `max_latency_ms` |

Exit codes: `0` for `PASS` or `WARN`, `1` for CLI/file/JSON errors, `2` for `ROLLBACK_RECOMMENDED` (critical target failed).

## Examples

- [`examples/demo.sh`](examples/demo.sh) (Bash demo into a temporary directory)
- [`examples/demo.ps1`](examples/demo.ps1) (PowerShell equivalent)
- [`examples/sample-signoff.md`](examples/sample-signoff.md) (generated Markdown sign-off report)

```bash
./examples/demo.sh
```

## Tests & Security

```bash
.venv/bin/pytest -q
```

12 tests. See [SECURITY.md](SECURITY.md) for the threat model, controls, known limits, and vulnerability reporting.
