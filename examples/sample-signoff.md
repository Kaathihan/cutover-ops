# Cutover Sign-Off Report: Weekend Firewall & WAN Cutover

**Decision:** `PASS (Cutover Verified)`

## Change Metadata

| Field | Value |
| --- | --- |
| **Client** | Acme Corp |
| **Change Ticket** | CHG-2026-0412 |
| **Baseline Recorded (UTC)** | `2026-12-01T19:44:22+00:00` |
| **Verified At (UTC)** | `2026-12-01T19:44:22+00:00` |

## Executive Summary

| Metric | Count |
| --- | --- |
| Total Checks | 4 |
| Passed | 4 |
| Failed | 0 |
| Regressions Flagged | 0 |

## Regressions & Anomalies

No regressions detected compared to the pre-cutover baseline.

## Detailed Target Results

| Target | Type | Critical | Status | Latency (Base -> Curr) | Resolved IPs | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| Edge Firewall HTTPS Port | `tcp` | Yes | **PASS** | 31.03ms -> 34.11ms | 104.20.23.154, 172.66.147.243 | TCP example.com:443 connected |
| Public Web App Health | `http` | Yes | **PASS** | 81.48ms -> 71.67ms | 104.20.23.154, 172.66.147.243 | HTTP 200 |
| Primary App DNS A Record | `dns` | Yes | **PASS** | 5.07ms -> 5.50ms | 104.20.23.154, 172.66.147.243 | Resolved 104.20.23.154, 172.66.147.243 |
| Edge TLS Certificate | `tls` | Yes | **PASS** | 50.10ms -> 52.18ms | 104.20.23.154, 172.66.147.243 | TLS: commonName=example.com (83d) |

## Sign-Off Checklist

- [x] All critical endpoints verified post-cutover
- [x] Zero unexpected IP, TLS, or latency regressions
- [ ] Engineer Sign-Off: ________________________  Time (UTC): ____________
- [ ] Client / CAB Approval: ___________________  Time (UTC): ____________
