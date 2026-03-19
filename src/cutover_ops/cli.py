"""Command-line interface for cutover-ops."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from cutover_ops import __version__
from cutover_ops.models import BaselineSnapshot, CheckTarget, CutoverPlan
from cutover_ops.report import render_markdown
from cutover_ops.runner import compare_with_baseline, record_baseline, run_all_checks


def build_sample_plan(
    name: str = "Weekend Firewall & WAN Cutover",
    client: str = "Acme Corp",
    change_ticket: str = "CHG-2026-0412",
) -> CutoverPlan:
    """Create a representative sample CutoverPlan covering TCP, HTTP, DNS, and TLS checks."""
    return CutoverPlan(
        name=name,
        client=client,
        change_ticket=change_ticket,
        latency_spike_factor=2.0,
        max_workers=16,
        targets=[
            CheckTarget(
                id="edge-fw-tcp",
                name="Edge Firewall HTTPS Port",
                type="tcp",
                host="example.com",
                port=443,
                max_latency_ms=250.0,
                timeout_s=5.0,
                critical=True,
            ),
            CheckTarget(
                id="web-app-http",
                name="Public Web App Health",
                type="http",
                host="example.com",
                url="https://example.com/",
                expected_status=200,
                body_contains="Example Domain",
                max_latency_ms=1000.0,
                timeout_s=5.0,
                critical=True,
            ),
            CheckTarget(
                id="app-dns-a",
                name="Primary App DNS A Record",
                type="dns",
                host="example.com",
                record_type="A",
                expected_ips=None,
                max_latency_ms=200.0,
                timeout_s=5.0,
                critical=True,
            ),
            CheckTarget(
                id="edge-tls-cert",
                name="Edge TLS Certificate",
                type="tls",
                host="example.com",
                port=443,
                min_tls_days=14,
                max_latency_ms=500.0,
                timeout_s=5.0,
                critical=True,
            ),
        ],
    )


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _load_json(path: Path) -> dict:
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _cmd_init_plan(args: argparse.Namespace) -> int:
    plan = build_sample_plan(
        name=args.name,
        client=args.client,
        change_ticket=args.ticket,
    )
    out_path = Path(args.out)
    _write_json(out_path, plan.to_dict())
    print(f"Sample cutover plan written to {out_path} ({len(plan.targets)} targets)")
    return 0


def _cmd_record(args: argparse.Namespace) -> int:
    plan = CutoverPlan.from_dict(_load_json(Path(args.plan)))
    snapshot = record_baseline(plan)
    out_path = Path(args.out)
    _write_json(out_path, snapshot.to_dict())

    passed = sum(1 for r in snapshot.results if r.passed)
    total = len(snapshot.results)
    print(f"Baseline recorded to {out_path} ({passed}/{total} checks passed)")
    for res in snapshot.results:
        status = "PASS" if res.passed else "FAIL"
        print(f"  [{status}] {res.target_name} ({res.type}) - {res.latency_ms:.2f}ms")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    plan = CutoverPlan.from_dict(_load_json(Path(args.plan)))
    baseline = BaselineSnapshot.from_dict(_load_json(Path(args.baseline)))
    current_results = run_all_checks(plan)
    report = compare_with_baseline(plan, baseline, current_results)

    if args.json:
        json_path = Path(args.json)
        _write_json(json_path, report.to_dict())

    if args.md:
        md_path = Path(args.md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown(report, baseline=baseline), encoding="utf-8")

    print(
        f"Verification [{report.overall_status}]: "
        f"{report.passed_checks}/{report.total_checks} passed, "
        f"{len(report.regressions)} regression(s)"
    )
    for reg in report.regressions:
        print(f"  [{reg.severity.upper()}] {reg.category}: {reg.message}")

    if args.md:
        print(f"Sign-off report written to {args.md}")
    if args.json:
        print(f"JSON result written to {args.json}")

    return 2 if report.overall_status == "ROLLBACK_RECOMMENDED" else 0


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="cutover-ops",
        description="Network & Firewall Cutover Pre-Flight + Live Rollback Validator",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    init_p = subparsers.add_parser(
        "init-plan",
        help="Generate a sample declarative cutover plan JSON file",
    )
    init_p.add_argument("--out", required=True, help="Output path for cutover plan JSON")
    init_p.add_argument(
        "--name",
        default="Weekend Firewall & WAN Cutover",
        help="Cutover plan name",
    )
    init_p.add_argument("--client", default="Acme Corp", help="Client name")
    init_p.add_argument("--ticket", default="CHG-2026-0412", help="Change ticket ID")
    init_p.set_defaults(func=_cmd_init_plan)

    rec_p = subparsers.add_parser(
        "record",
        help="Concurrently fingerprint all targets pre-cutover into a baseline JSON",
    )
    rec_p.add_argument("--plan", required=True, help="Path to cutover plan JSON")
    rec_p.add_argument("--out", required=True, help="Output path for baseline JSON")
    rec_p.set_defaults(func=_cmd_record)

    ver_p = subparsers.add_parser(
        "verify",
        help="Re-run checks post-cutover, diff against baseline, and generate reports",
    )
    ver_p.add_argument("--plan", required=True, help="Path to cutover plan JSON")
    ver_p.add_argument("--baseline", required=True, help="Path to baseline JSON")
    ver_p.add_argument("--md", help="Optional output path for Markdown sign-off report")
    ver_p.add_argument("--json", help="Optional output path for JSON verification result")
    ver_p.set_defaults(func=_cmd_verify)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, json.JSONDecodeError, KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
