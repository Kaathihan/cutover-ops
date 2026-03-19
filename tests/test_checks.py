"""Tests for cutover_ops.checks using local sockets, HTTP server, and mocked TLS."""

from __future__ import annotations

import http.server
import socket
import threading
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from cutover_ops.checks import check_dns, check_http, check_tcp, check_tls
from cutover_ops.models import CheckTarget


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _HealthHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            body = b'{"status":"healthy"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def test_tcp_check_pass_and_fail():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    try:
        target = CheckTarget(
            id="tcp-ok",
            name="Local TCP",
            type="tcp",
            host="127.0.0.1",
            port=port,
            timeout_s=2.0,
        )
        res = check_tcp(target)
        assert res.passed is True
        assert "127.0.0.1" in res.resolved_ips
        assert res.latency_ms >= 0.0
    finally:
        server.close()

    closed_port = _free_port()
    fail_target = CheckTarget(
        id="tcp-fail",
        name="Closed TCP",
        type="tcp",
        host="127.0.0.1",
        port=closed_port,
        timeout_s=1.0,
    )
    fail_res = check_tcp(fail_target)
    assert fail_res.passed is False
    assert fail_res.error is not None


def test_http_check_status_and_body():
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HealthHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        ok_target = CheckTarget(
            id="http-ok",
            name="Health Endpoint",
            type="http",
            host="127.0.0.1",
            url=f"http://127.0.0.1:{port}/health",
            expected_status=200,
            body_contains="healthy",
        )
        ok_res = check_http(ok_target)
        assert ok_res.passed is True
        assert ok_res.http_status == 200

        bad_body = CheckTarget(
            id="http-bad-body",
            name="Health Body Mismatch",
            type="http",
            host="127.0.0.1",
            url=f"http://127.0.0.1:{port}/health",
            expected_status=200,
            body_contains="nonexistent-token",
        )
        bad_res = check_http(bad_body)
        assert bad_res.passed is False
        assert "missing" in (bad_res.error or "")

        bad_status = CheckTarget(
            id="http-404",
            name="Missing Route",
            type="http",
            host="127.0.0.1",
            url=f"http://127.0.0.1:{port}/missing",
            expected_status=200,
        )
        status_res = check_http(bad_status)
        assert status_res.passed is False
        assert status_res.http_status == 404
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_dns_check_localhost():
    target = CheckTarget(
        id="dns-local",
        name="Localhost DNS",
        type="dns",
        host="localhost",
        record_type="A",
        expected_ips=["127.0.0.1"],
    )
    res = check_dns(target)
    assert res.passed is True
    assert "127.0.0.1" in res.resolved_ips

    mismatch = CheckTarget(
        id="dns-mismatch",
        name="Localhost Mismatch",
        type="dns",
        host="localhost",
        record_type="A",
        expected_ips=["203.0.113.99"],
    )
    bad_res = check_dns(mismatch)
    assert bad_res.passed is False
    assert "Expected IPs" in (bad_res.error or "")


def test_tls_check_with_mocked_handshake():
    future_dt = datetime.now(timezone.utc) + timedelta(days=45)
    not_after_str = future_dt.strftime("%b %d %H:%M:%S %Y GMT")
    fake_cert = {
        "subject": ((("commonName", "edge.example.com"),),),
        "notAfter": not_after_str,
    }

    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = fake_cert
    mock_ssock.__enter__.return_value = mock_ssock

    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock

    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = mock_ssock

    with (
        patch("cutover_ops.checks._resolve_ips", return_value=["93.184.216.34"]),
        patch("cutover_ops.checks.socket.create_connection", return_value=mock_sock),
        patch("cutover_ops.checks.ssl.create_default_context", return_value=mock_ctx),
    ):
        target = CheckTarget(
            id="tls-edge",
            name="Edge TLS",
            type="tls",
            host="edge.example.com",
            port=443,
            min_tls_days=30,
        )
        res = check_tls(target)
        assert res.passed is True
        assert res.tls_subject == "commonName=edge.example.com"
        assert res.tls_days_remaining is not None and res.tls_days_remaining >= 44

        strict_target = CheckTarget(
            id="tls-strict",
            name="Edge TLS Strict",
            type="tls",
            host="edge.example.com",
            port=443,
            min_tls_days=60,
        )
        strict_res = check_tls(strict_target)
        assert strict_res.passed is False
        assert "expires in" in (strict_res.error or "")
