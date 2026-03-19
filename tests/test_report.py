"""Tests for cutover_ops.report Markdown generation."""

from cutover_ops.models import (
    BaselineSnapshot,
    CheckResult,
    RegressionItem,
    VerificationReport,
)
from cutover_ops.report import render_markdown


def test_render_markdown_includes_sections_and_regressions():
    baseline = BaselineSnapshot(
        plan_name="WAN Cutover",
        recorded_at="2026-12-01T01:00:00+00:00",
        results=[
            CheckResult("web", "Portal", "http", True, 12.0, ["10.0.0.1"], http_status=200),
        ],
    )
    report = VerificationReport(
        plan_name="WAN Cutover",
        client="Acme Corp",
        change_ticket="CHG-999",
        baseline_recorded_at="2026-12-01T01:00:00+00:00",
        verified_at="2026-12-01T02:00:00+00:00",
        overall_status="ROLLBACK_RECOMMENDED",
        total_checks=1,
        passed_checks=0,
        failed_checks=1,
        regressions=[
            RegressionItem(
                target_id="web",
                target_name="Portal",
                category="new_failure",
                severity="critical",
                baseline_value="PASS",
                current_value="FAIL (timeout)",
                message="Endpoint 'Portal' was passing pre-cutover and is now failing.",
            )
        ],
        results=[
            CheckResult(
                "web",
                "Portal",
                "http",
                False,
                5000.0,
                ["10.0.0.1"],
                error="timeout",
                critical=True,
            )
        ],
    )

    md = render_markdown(report, baseline=baseline)
    assert "# Cutover Sign-Off Report: WAN Cutover" in md
    assert "Acme Corp" in md
    assert "CHG-999" in md
    assert "ROLLBACK RECOMMENDED" in md
    assert "new_failure" in md
    assert "12.00ms -> 5000.00ms" in md
    assert "## Sign-Off Checklist" in md
