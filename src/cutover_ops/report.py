"""Client-ready Markdown Cutover Sign-Off report generator."""

from __future__ import annotations

from cutover_ops.models import BaselineSnapshot, CheckResult, VerificationReport


def _esc(value: str) -> str:
    """Escape pipe characters for Markdown table cells."""
    return value.replace("|", "\\|").replace("\n", " ")


def _status_badge(status: str) -> str:
    badges = {
        "PASS": "PASS (Cutover Verified)",
        "WARN": "WARN (Review Anomalies)",
        "ROLLBACK_RECOMMENDED": "ROLLBACK RECOMMENDED (Critical Failure)",
    }
    return badges.get(status, status)


def _format_extra(result: CheckResult) -> str:
    parts: list[str] = []
    if result.http_status is not None:
        parts.append(f"HTTP {result.http_status}")
    if result.tls_subject:
        days = f"{result.tls_days_remaining}d" if result.tls_days_remaining is not None else "?"
        parts.append(f"TLS: {result.tls_subject} ({days})")
    if result.error:
        parts.append(f"Error: {result.error}")
    elif result.details and not parts:
        parts.append(result.details)
    return "; ".join(parts) if parts else "-"


def render_markdown(
    report: VerificationReport,
    baseline: BaselineSnapshot | None = None,
) -> str:
    """Render a VerificationReport into a client-ready Cutover Sign-Off Markdown document."""
    base_by_id: dict[str, CheckResult] = (
        {r.target_id: r for r in baseline.results} if baseline else {}
    )

    lines: list[str] = [
        f"# Cutover Sign-Off Report: {report.plan_name}",
        "",
        f"**Decision:** `{_status_badge(report.overall_status)}`",
        "",
        "## Change Metadata",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| **Client** | {_esc(report.client)} |",
        f"| **Change Ticket** | {_esc(report.change_ticket)} |",
        f"| **Baseline Recorded (UTC)** | `{report.baseline_recorded_at}` |",
        f"| **Verified At (UTC)** | `{report.verified_at}` |",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count |",
        "| --- | --- |",
        f"| Total Checks | {report.total_checks} |",
        f"| Passed | {report.passed_checks} |",
        f"| Failed | {report.failed_checks} |",
        f"| Regressions Flagged | {len(report.regressions)} |",
        "",
        "## Regressions & Anomalies",
        "",
    ]

    if not report.regressions:
        lines.append("No regressions detected compared to the pre-cutover baseline.")
    else:
        lines.extend(
            [
                "| Severity | Category | Target | Baseline | Current | Details |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for reg in report.regressions:
            lines.append(
                f"| `{reg.severity.upper()}` | `{reg.category}` | {_esc(reg.target_name)} "
                f"| {_esc(reg.baseline_value)} | {_esc(reg.current_value)} | {_esc(reg.message)} |"
            )

    lines.extend(
        [
            "",
            "## Detailed Target Results",
            "",
            "| Target | Type | Critical | Status | Latency (Base -> Curr) | Resolved IPs | Notes |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )

    for res in report.results:
        status_str = "PASS" if res.passed else "FAIL"
        crit_str = "Yes" if res.critical else "No"
        base = base_by_id.get(res.target_id)
        if base is not None:
            lat_str = f"{base.latency_ms:.2f}ms -> {res.latency_ms:.2f}ms"
        else:
            lat_str = f"{res.latency_ms:.2f}ms"
        ips_str = ", ".join(res.resolved_ips) if res.resolved_ips else "-"
        notes_str = _format_extra(res)
        lines.append(
            f"| {_esc(res.target_name)} | `{res.type}` | {crit_str} | **{status_str}** "
            f"| {lat_str} | {_esc(ips_str)} | {_esc(notes_str)} |"
        )

    lines.extend(
        [
            "",
            "## Sign-Off Checklist",
            "",
            f"- [{'x' if report.overall_status == 'PASS' else ' '}] All critical endpoints verified post-cutover",
            f"- [{'x' if not report.regressions else ' '}] Zero unexpected IP, TLS, or latency regressions",
            "- [ ] Engineer Sign-Off: ________________________  Time (UTC): ____________",
            "- [ ] Client / CAB Approval: ___________________  Time (UTC): ____________",
            "",
        ]
    )

    return "\n".join(lines)
