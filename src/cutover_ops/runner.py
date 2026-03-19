"""Concurrent check runner and baseline regression comparator."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from cutover_ops.checks import run_check
from cutover_ops.models import (
    BaselineSnapshot,
    CheckResult,
    CutoverPlan,
    OverallStatus,
    RegressionItem,
    VerificationReport,
    utc_now_iso,
)


def run_all_checks(plan: CutoverPlan) -> list[CheckResult]:
    """Execute all target checks concurrently while preserving target order."""
    if not plan.targets:
        return []

    worker_count = min(plan.max_workers, len(plan.targets))
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        return list(executor.map(run_check, plan.targets))


def record_baseline(plan: CutoverPlan) -> BaselineSnapshot:
    """Fingerprint all targets in the plan and return a BaselineSnapshot."""
    results = run_all_checks(plan)
    return BaselineSnapshot(
        plan_name=plan.name,
        recorded_at=utc_now_iso(),
        results=results,
    )


def compare_with_baseline(
    plan: CutoverPlan,
    baseline: BaselineSnapshot,
    current_results: list[CheckResult],
) -> VerificationReport:
    """Diff post-cutover results against baseline to flag exact regressions."""
    baseline_by_id: dict[str, CheckResult] = {r.target_id: r for r in baseline.results}
    regressions: list[RegressionItem] = []

    for curr in current_results:
        base = baseline_by_id.get(curr.target_id)
        if base is None:
            continue

        if base.passed and not curr.passed:
            severity = "critical" if curr.critical else "warning"
            regressions.append(
                RegressionItem(
                    target_id=curr.target_id,
                    target_name=curr.target_name,
                    category="new_failure",
                    severity=severity,
                    baseline_value="PASS",
                    current_value=f"FAIL ({curr.error or 'unknown error'})",
                    message=f"Endpoint '{curr.target_name}' was passing pre-cutover and is now failing.",
                )
            )

        base_ips = sorted(set(base.resolved_ips))
        curr_ips = sorted(set(curr.resolved_ips))
        if (base_ips or curr_ips) and base_ips != curr_ips:
            regressions.append(
                RegressionItem(
                    target_id=curr.target_id,
                    target_name=curr.target_name,
                    category="ip_change",
                    severity="warning",
                    baseline_value=", ".join(base_ips) or "none",
                    current_value=", ".join(curr_ips) or "none",
                    message=(
                        f"Resolved IP(s) changed for '{curr.target_name}': "
                        f"{base_ips or ['none']} -> {curr_ips or ['none']}"
                    ),
                )
            )

        if (
            base.latency_ms > 0
            and curr.latency_ms > base.latency_ms * plan.latency_spike_factor
        ):
            ratio = curr.latency_ms / base.latency_ms
            regressions.append(
                RegressionItem(
                    target_id=curr.target_id,
                    target_name=curr.target_name,
                    category="latency_spike",
                    severity="warning",
                    baseline_value=f"{base.latency_ms:.2f}ms",
                    current_value=f"{curr.latency_ms:.2f}ms",
                    message=(
                        f"Latency spike ({ratio:.2f}x baseline, >{plan.latency_spike_factor:.1f}x) "
                        f"for '{curr.target_name}': {base.latency_ms:.2f}ms -> {curr.latency_ms:.2f}ms"
                    ),
                )
            )

        if (
            base.http_status is not None
            and curr.http_status is not None
            and base.http_status != curr.http_status
        ):
            regressions.append(
                RegressionItem(
                    target_id=curr.target_id,
                    target_name=curr.target_name,
                    category="http_status_change",
                    severity="warning",
                    baseline_value=str(base.http_status),
                    current_value=str(curr.http_status),
                    message=(
                        f"HTTP status changed for '{curr.target_name}': "
                        f"{base.http_status} -> {curr.http_status}"
                    ),
                )
            )

        if (
            base.tls_subject is not None
            and curr.tls_subject is not None
            and base.tls_subject != curr.tls_subject
        ):
            regressions.append(
                RegressionItem(
                    target_id=curr.target_id,
                    target_name=curr.target_name,
                    category="tls_change",
                    severity="warning",
                    baseline_value=base.tls_subject,
                    current_value=curr.tls_subject,
                    message=(
                        f"TLS certificate subject changed for '{curr.target_name}': "
                        f"'{base.tls_subject}' -> '{curr.tls_subject}'"
                    ),
                )
            )

    passed_count = sum(1 for r in current_results if r.passed)
    failed_count = len(current_results) - passed_count

    has_critical_failure = any((not r.passed and r.critical) for r in current_results) or any(
        reg.severity == "critical" for reg in regressions
    )
    has_warning = failed_count > 0 or any(reg.severity == "warning" for reg in regressions)

    overall_status: OverallStatus
    if has_critical_failure:
        overall_status = "ROLLBACK_RECOMMENDED"
    elif has_warning:
        overall_status = "WARN"
    else:
        overall_status = "PASS"

    return VerificationReport(
        plan_name=plan.name,
        client=plan.client,
        change_ticket=plan.change_ticket,
        baseline_recorded_at=baseline.recorded_at,
        verified_at=utc_now_iso(),
        overall_status=overall_status,
        total_checks=len(current_results),
        passed_checks=passed_count,
        failed_checks=failed_count,
        regressions=regressions,
        results=current_results,
    )
