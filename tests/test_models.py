"""Tests for cutover_ops.models."""

import pytest

from cutover_ops.models import BaselineSnapshot, CheckResult, CheckTarget, CutoverPlan


def test_target_validation_errors():
    with pytest.raises(ValueError, match="invalid type"):
        CheckTarget(id="t1", name="Bad", type="icmp", host="127.0.0.1")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="requires 'port'"):
        CheckTarget(id="t2", name="TCP", type="tcp", host="127.0.0.1")

    with pytest.raises(ValueError, match="requires 'url'"):
        CheckTarget(id="t3", name="HTTP", type="http", host="127.0.0.1")

    with pytest.raises(ValueError, match="timeout_s must be > 0"):
        CheckTarget(id="t4", name="DNS", type="dns", host="localhost", timeout_s=0)


def test_plan_duplicate_ids_rejected():
    t1 = CheckTarget(id="dup", name="One", type="dns", host="localhost")
    t2 = CheckTarget(id="dup", name="Two", type="dns", host="localhost")
    with pytest.raises(ValueError, match="Duplicate target id"):
        CutoverPlan(name="Plan", client="Acme", change_ticket="CHG-1", targets=[t1, t2])


def test_plan_and_baseline_roundtrip():
    plan = CutoverPlan(
        name="Test Cutover",
        client="Acme",
        change_ticket="CHG-42",
        targets=[
            CheckTarget(id="tcp1", name="SSH", type="tcp", host="127.0.0.1", port=22),
            CheckTarget(
                id="http1",
                name="Web",
                type="http",
                host="127.0.0.1",
                url="http://127.0.0.1:8080/health",
                expected_status=200,
                body_contains="ok",
            ),
        ],
    )
    loaded_plan = CutoverPlan.from_dict(plan.to_dict())
    assert loaded_plan.name == "Test Cutover"
    assert len(loaded_plan.targets) == 2
    assert loaded_plan.targets[1].body_contains == "ok"

    snap = BaselineSnapshot(
        plan_name=plan.name,
        recorded_at="2026-12-01T00:00:00+00:00",
        results=[
            CheckResult(
                target_id="tcp1",
                target_name="SSH",
                type="tcp",
                passed=True,
                latency_ms=1.25,
                resolved_ips=["127.0.0.1"],
            )
        ],
    )
    loaded_snap = BaselineSnapshot.from_dict(snap.to_dict())
    assert loaded_snap.plan_name == "Test Cutover"
    assert loaded_snap.results[0].resolved_ips == ["127.0.0.1"]
