# cutover-ops

**Network & Firewall Cutover Pre-Flight + Live Rollback Validator** for MSP weekend and maintenance cutovers.

`cutover-ops` is a zero-dependency (Python 3.11+ stdlib only) CLI that fingerprints critical network, DNS, HTTP/HTTPS, and TLS endpoints **before** a maintenance cutover, re-validates them **after** the cutover, flags exact regressions (newly failing endpoints, IP changes, latency spikes >2x, HTTP status/TLS subject shifts), and produces a client-ready **Cutover Sign-Off Markdown report**.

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

## Installation

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Quickstart

### 1. Generate a Sample Cutover Plan

```bash
cutover-ops init-plan --out cutover.json --client "Acme Corp" --ticket "CHG-2026-0412"
```

### 2. Record Pre-Cutover Baseline

Run before making any firewall, routing, or DNS changes:

```bash
cutover-ops record --plan cutover.json --out baseline.json
```

### 3. Verify Post-Cutover & Generate Sign-Off Report

Run immediately after the cutover:

```bash
cutover-ops verify \
  --plan cutover.json \
  --baseline baseline.json \
  --md signoff.md \
  --json result.json
```

## Supported Check Types

| Type | What It Validates | Key Fields |
| --- | --- | --- |
| `tcp` | TCP 3-way handshake, resolved IPs, latency | `host`, `port`, `max_latency_ms` |
| `http` | HTTP/HTTPS status code, optional body substring, latency | `url`, `expected_status`, `body_contains`, `max_latency_ms` |
| `dns` | DNS resolution (`A`, `AAAA`, `ANY`), optional IP assertions | `host`, `record_type`, `expected_ips`, `max_latency_ms` |
| `tls` | TLS handshake, cert validity, subject, days remaining | `host`, `port`, `min_tls_days`, `max_latency_ms` |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | `PASS` or `WARN` (no critical failures) |
| `1` | CLI usage, missing file, or invalid plan/baseline JSON |
| `2` | `ROLLBACK_RECOMMENDED` (one or more critical targets failed) |

## Development

```bash
.venv/bin/pytest
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
