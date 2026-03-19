"""End-to-end CLI tests for init-plan, record, and verify."""

from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path

from cutover_ops.cli import main


class _OkHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b"service-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def test_cli_init_plan(tmp_path: Path):
    plan_path = tmp_path / "cutover.json"
    rc = main(["init-plan", "--out", str(plan_path), "--client", "TestCo", "--ticket", "CHG-7"])
    assert rc == 0
    data = json.loads(plan_path.read_text(encoding="utf-8"))
    assert data["client"] == "TestCo"
    assert data["change_ticket"] == "CHG-7"
    assert len(data["targets"]) == 4


def test_cli_end_to_end_record_and_verify(tmp_path: Path):
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    plan_path = tmp_path / "plan.json"
    baseline_path = tmp_path / "baseline.json"
    md_path = tmp_path / "signoff.md"
    json_path = tmp_path / "result.json"

    plan_payload = {
        "name": "Local E2E Cutover",
        "client": "E2E Client",
        "change_ticket": "CHG-E2E",
        "latency_spike_factor": 100.0,
        "max_workers": 4,
        "targets": [
            {
                "id": "local-tcp",
                "name": "Local HTTP Socket",
                "type": "tcp",
                "host": "127.0.0.1",
                "port": port,
                "critical": True,
            },
            {
                "id": "local-http",
                "name": "Local HTTP Health",
                "type": "http",
                "host": "127.0.0.1",
                "url": f"http://127.0.0.1:{port}/",
                "expected_status": 200,
                "body_contains": "service-ok",
                "critical": True,
            },
            {
                "id": "local-dns",
                "name": "Localhost DNS",
                "type": "dns",
                "host": "localhost",
                "record_type": "A",
                "expected_ips": ["127.0.0.1"],
                "critical": True,
            },
        ],
    }
    plan_path.write_text(json.dumps(plan_payload), encoding="utf-8")

    try:
        rc_rec = main(["record", "--plan", str(plan_path), "--out", str(baseline_path)])
        assert rc_rec == 0
        assert baseline_path.exists()

        rc_ver = main(
            [
                "verify",
                "--plan",
                str(plan_path),
                "--baseline",
                str(baseline_path),
                "--md",
                str(md_path),
                "--json",
                str(json_path),
            ]
        )
        assert rc_ver == 0
        assert md_path.exists()
        assert json_path.exists()
        result_data = json.loads(json_path.read_text(encoding="utf-8"))
        assert result_data["overall_status"] == "PASS"
        assert result_data["passed_checks"] == 3

        # Simulate outage by stopping the HTTP server and verifying rollback exit code 2
        httpd.shutdown()
        httpd.server_close()

        rc_fail = main(
            [
                "verify",
                "--plan",
                str(plan_path),
                "--baseline",
                str(baseline_path),
                "--json",
                str(json_path),
            ]
        )
        assert rc_fail == 2
        fail_data = json.loads(json_path.read_text(encoding="utf-8"))
        assert fail_data["overall_status"] == "ROLLBACK_RECOMMENDED"
        assert any(r["category"] == "new_failure" for r in fail_data["regressions"])
    finally:
        try:
            httpd.shutdown()
            httpd.server_close()
        except Exception:
            pass
