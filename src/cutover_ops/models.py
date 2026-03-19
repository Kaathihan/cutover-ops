"""Data models and JSON serialization for cutover-ops."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

CheckType = Literal["tcp", "http", "dns", "tls"]
RegressionCategory = Literal[
    "new_failure",
    "ip_change",
    "latency_spike",
    "tls_change",
    "http_status_change",
]
Severity = Literal["critical", "warning", "info"]
OverallStatus = Literal["PASS", "WARN", "ROLLBACK_RECOMMENDED"]

VALID_CHECK_TYPES: tuple[str, ...] = ("tcp", "http", "dns", "tls")


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass(slots=True)
class CheckTarget:
    """Declarative specification for a single network/service check."""

    id: str
    name: str
    type: CheckType
    host: str
    port: int | None = None
    url: str | None = None
    expected_status: int | None = 200
    body_contains: str | None = None
    expected_ips: list[str] | None = None
    record_type: str = "A"
    min_tls_days: int = 14
    max_latency_ms: float | None = None
    timeout_s: float = 5.0
    critical: bool = True

    def __post_init__(self) -> None:
        if self.type not in VALID_CHECK_TYPES:
            raise ValueError(
                f"Target '{self.id}' has invalid type '{self.type}'. "
                f"Expected one of: {', '.join(VALID_CHECK_TYPES)}"
            )
        if self.type in ("tcp", "tls") and self.port is None:
            raise ValueError(f"Target '{self.id}' of type '{self.type}' requires 'port'")
        if self.type == "http" and not self.url:
            raise ValueError(f"Target '{self.id}' of type 'http' requires 'url'")
        if self.timeout_s <= 0:
            raise ValueError(f"Target '{self.id}' timeout_s must be > 0")

    def to_dict(self) -> dict[str, Any]:
        """Serialize target to a JSON-compatible dictionary."""
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CheckTarget:
        """Deserialize a CheckTarget from a dictionary."""
        return cls(
            id=str(data["id"]),
            name=str(data["name"]),
            type=data["type"],
            host=str(data["host"]),
            port=int(data["port"]) if data.get("port") is not None else None,
            url=str(data["url"]) if data.get("url") is not None else None,
            expected_status=(
                int(data["expected_status"])
                if data.get("expected_status") is not None
                else (200 if data["type"] == "http" else None)
            ),
            body_contains=data.get("body_contains"),
            expected_ips=list(data["expected_ips"]) if data.get("expected_ips") is not None else None,
            record_type=str(data.get("record_type", "A")),
            min_tls_days=int(data.get("min_tls_days", 14)),
            max_latency_ms=(
                float(data["max_latency_ms"])
                if data.get("max_latency_ms") is not None
                else None
            ),
            timeout_s=float(data.get("timeout_s", 5.0)),
            critical=bool(data.get("critical", True)),
        )


@dataclass(slots=True)
class CutoverPlan:
    """Declarative cutover validation plan."""

    name: str
    client: str
    change_ticket: str
    targets: list[CheckTarget]
    latency_spike_factor: float = 2.0
    max_workers: int = 16

    def __post_init__(self) -> None:
        seen_ids: set[str] = set()
        for target in self.targets:
            if target.id in seen_ids:
                raise ValueError(f"Duplicate target id '{target.id}' in plan")
            seen_ids.add(target.id)
        if self.latency_spike_factor <= 1.0:
            raise ValueError("latency_spike_factor must be > 1.0")
        if self.max_workers < 1:
            raise ValueError("max_workers must be >= 1")

    def to_dict(self) -> dict[str, Any]:
        """Serialize plan to a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "client": self.client,
            "change_ticket": self.change_ticket,
            "latency_spike_factor": self.latency_spike_factor,
            "max_workers": self.max_workers,
            "targets": [t.to_dict() for t in self.targets],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CutoverPlan:
        """Deserialize a CutoverPlan from a dictionary."""
        targets = [CheckTarget.from_dict(item) for item in data.get("targets", [])]
        return cls(
            name=str(data["name"]),
            client=str(data.get("client", "Client")),
            change_ticket=str(data.get("change_ticket", "CHG-0000")),
            targets=targets,
            latency_spike_factor=float(data.get("latency_spike_factor", 2.0)),
            max_workers=int(data.get("max_workers", 16)),
        )


@dataclass(slots=True)
class CheckResult:
    """Captured fingerprint of a single target check execution."""

    target_id: str
    target_name: str
    type: str
    passed: bool
    latency_ms: float
    resolved_ips: list[str] = field(default_factory=list)
    http_status: int | None = None
    tls_subject: str | None = None
    tls_expiry: str | None = None
    tls_days_remaining: int | None = None
    error: str | None = None
    details: str | None = None
    critical: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize result to a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CheckResult:
        """Deserialize a CheckResult from a dictionary."""
        return cls(
            target_id=str(data["target_id"]),
            target_name=str(data["target_name"]),
            type=str(data["type"]),
            passed=bool(data["passed"]),
            latency_ms=float(data["latency_ms"]),
            resolved_ips=list(data.get("resolved_ips", [])),
            http_status=int(data["http_status"]) if data.get("http_status") is not None else None,
            tls_subject=data.get("tls_subject"),
            tls_expiry=data.get("tls_expiry"),
            tls_days_remaining=(
                int(data["tls_days_remaining"])
                if data.get("tls_days_remaining") is not None
                else None
            ),
            error=data.get("error"),
            details=data.get("details"),
            critical=bool(data.get("critical", True)),
        )


@dataclass(slots=True)
class BaselineSnapshot:
    """Pre-cutover baseline fingerprint of all targets in a plan."""

    plan_name: str
    recorded_at: str
    results: list[CheckResult]

    def to_dict(self) -> dict[str, Any]:
        """Serialize baseline snapshot to a JSON-compatible dictionary."""
        return {
            "plan_name": self.plan_name,
            "recorded_at": self.recorded_at,
            "results": [r.to_dict() for r in self.results],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BaselineSnapshot:
        """Deserialize a BaselineSnapshot from a dictionary."""
        return cls(
            plan_name=str(data["plan_name"]),
            recorded_at=str(data["recorded_at"]),
            results=[CheckResult.from_dict(r) for r in data.get("results", [])],
        )


@dataclass(slots=True)
class RegressionItem:
    """Single regression or anomaly detected between baseline and post-cutover."""

    target_id: str
    target_name: str
    category: RegressionCategory
    severity: Severity
    baseline_value: str
    current_value: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize regression item to a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(slots=True)
class VerificationReport:
    """Complete post-cutover verification and regression diff report."""

    plan_name: str
    client: str
    change_ticket: str
    baseline_recorded_at: str
    verified_at: str
    overall_status: OverallStatus
    total_checks: int
    passed_checks: int
    failed_checks: int
    regressions: list[RegressionItem]
    results: list[CheckResult]

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification report to a JSON-compatible dictionary."""
        return {
            "plan_name": self.plan_name,
            "client": self.client,
            "change_ticket": self.change_ticket,
            "baseline_recorded_at": self.baseline_recorded_at,
            "verified_at": self.verified_at,
            "overall_status": self.overall_status,
            "total_checks": self.total_checks,
            "passed_checks": self.passed_checks,
            "failed_checks": self.failed_checks,
            "regressions": [r.to_dict() for r in self.regressions],
            "results": [r.to_dict() for r in self.results],
        }
