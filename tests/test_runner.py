"""Tests for cutover_ops.runner regression detection."""

from cutover_ops.models import BaselineSnapshot, CheckResult, CheckTarget, CutoverPlan
from cutover_ops.runner import compare_with_baseline


def _sample_plan() -> CutoverPlan:
    return CutoverPlan(
        name="Core Cutover",
        client="Acme",
        change_ticket="CHG-100",
        latency_spike_factor=2.0,
        targets=[
            CheckTarget(id="web", name="Web App", type="http", host="app.local", url="http://app.local/"),
            CheckTarget(id="dns", name="App DNS", type="dns", host="app.local"),
            CheckTarget(id="db", name="DB Port", type="tcp", host="db.local", port=5432, critical=True),
        ],
    )


def test_compare_detects_no_regressions_when_clean():
    plan = _sample_plan()
    base = BaselineSnapshot(
        plan_name=plan.name,
        recorded_at="2026-12-01T00:00:00+00:00",
        results=[
            CheckResult("web", "Web App", "http", True, 15.0, ["10.0.0.10"], http_status=200),
            CheckResult("dns", "App DNS", "dns", True, 5.0, ["10.0.0.10"]),
            CheckResult("db", "DB Port", "tcp", True, 2.0, ["10.0.0.20"]),
        ],
    )
    curr = [
        CheckResult("web", "Web App", "http", True, 18.0, ["10.0.0.10"], http_status=200),
        CheckResult("dns", "App DNS", "dns", True, 6.0, ["10.0.0.10"]),
        CheckResult("db", "DB Port", "tcp", True, 2.5, ["10.0.0.20"]),
    ]

    report = compare_with_baseline(plan, base, curr)
    assert report.overall_status == "PASS"
    assert report.regressions == []
    assert report.passed_checks == 3
    assert report.failed_checks == 0


def test_compare_flags_failure_ip_change_and_latency_spike():
    plan = _sample_plan()
    base = BaselineSnapshot(
        plan_name=plan.name,
        recorded_at="2026-12-01T00:00:00+00:00",
        results=[
            CheckResult("web", "Web App", "http", True, 10.0, ["10.0.0.10"], http_status=200),
            CheckResult("dns", "App DNS", "dns", True, 5.0, ["10.0.0.10"]),
            CheckResult("db", "DB Port", "tcp", True, 2.0, ["10.0.0.20"]),
        ],
    )
    curr = [
        CheckResult("web", "Web App", "http", True, 25.0, ["10.0.0.10"], http_status=200),
        CheckResult("dns", "App DNS", "dns", True, 5.0, ["10.0.0.99"]),
        CheckResult(
            "db",
            "DB Port",
            "tcp",
            False,
            2.0,
            ["10.0.0.20"],
            error="Connection refused",
            critical=True,
        ),
    ]

    report = compare_with_baseline(plan, base, curr)
    assert report.overall_status == "ROLLBACK_RECOMMENDED"
    categories = {r.category for r in report.regressions}
    assert categories == {"latency_spike", "ip_change", "new_failure"}
