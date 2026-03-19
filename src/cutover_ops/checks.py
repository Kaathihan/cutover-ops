"""Stdlib network, DNS, HTTP, and TLS check implementations."""

from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from cutover_ops.models import CheckResult, CheckTarget


def _resolve_ips(
    host: str,
    port: int | None = None,
    record_type: str = "ANY",
) -> list[str]:
    """Resolve unique IP addresses for a hostname using the system resolver."""
    family_map = {
        "A": socket.AF_INET,
        "AAAA": socket.AF_INET6,
        "ANY": socket.AF_UNSPEC,
    }
    family = family_map.get(record_type.upper(), socket.AF_UNSPEC)
    infos = socket.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.append(addr)
    return sorted(seen)


def _elapsed_ms(start_perf: float) -> float:
    return round((time.perf_counter() - start_perf) * 1000.0, 2)


def _check_latency_threshold(
    target: CheckTarget,
    latency_ms: float,
) -> str | None:
    """Return an error string if latency exceeds max_latency_ms, else None."""
    if target.max_latency_ms is not None and latency_ms > target.max_latency_ms:
        return f"Latency {latency_ms:.2f}ms exceeded threshold {target.max_latency_ms:.2f}ms"
    return None


def _extract_tls_metadata(cert: dict) -> tuple[str | None, str | None, int | None]:
    """Extract subject string, ISO-8601 expiry, and days remaining from peer cert."""
    if not cert:
        return None, None, None

    subject_parts: list[str] = []
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key in ("commonName", "organizationName"):
                subject_parts.append(f"{key}={value}")
    subject = ", ".join(subject_parts) if subject_parts else None

    not_after = cert.get("notAfter")
    if not not_after:
        return subject, None, None

    expiry_ts = ssl.cert_time_to_seconds(not_after)
    expiry_dt = datetime.fromtimestamp(expiry_ts, tz=timezone.utc)
    days_remaining = int((expiry_dt - datetime.now(timezone.utc)).total_seconds() // 86400)
    return subject, expiry_dt.replace(microsecond=0).isoformat(), days_remaining


def check_tcp(target: CheckTarget) -> CheckResult:
    """Verify TCP three-way handshake reachability and latency."""
    start = time.perf_counter()
    resolved_ips: list[str] = []
    try:
        resolved_ips = _resolve_ips(target.host, target.port)
        with socket.create_connection((target.host, target.port), timeout=target.timeout_s):
            latency_ms = _elapsed_ms(start)
        latency_err = _check_latency_threshold(target, latency_ms)
        return CheckResult(
            target_id=target.id,
            target_name=target.name,
            type=target.type,
            passed=latency_err is None,
            latency_ms=latency_ms,
            resolved_ips=resolved_ips,
            error=latency_err,
            details=f"TCP {target.host}:{target.port} connected",
            critical=target.critical,
        )
    except OSError as exc:
        return CheckResult(
            target_id=target.id,
            target_name=target.name,
            type=target.type,
            passed=False,
            latency_ms=_elapsed_ms(start),
            resolved_ips=resolved_ips,
            error=f"TCP connection failed: {exc}",
            critical=target.critical,
        )


def check_http(target: CheckTarget) -> CheckResult:
    """Verify HTTP/HTTPS endpoint status code, optional body substring, and latency."""
    assert target.url is not None
    start = time.perf_counter()
    parsed = urllib.parse.urlparse(target.url)
    hostname = parsed.hostname or target.host
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    resolved_ips: list[str] = []

    try:
        resolved_ips = _resolve_ips(hostname, port)
    except OSError:
        resolved_ips = []

    req = urllib.request.Request(
        target.url,
        headers={"User-Agent": "cutover-ops/0.1.0"},
        method="GET",
    )
    ssl_ctx = ssl.create_default_context() if parsed.scheme == "https" else None

    status_code: int | None = None
    body_text = ""
    fetch_error: str | None = None

    try:
        with urllib.request.urlopen(req, timeout=target.timeout_s, context=ssl_ctx) as resp:
            status_code = resp.status
            if target.body_contains is not None:
                body_text = resp.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        if target.body_contains is not None:
            try:
                body_text = exc.read(65536).decode("utf-8", errors="replace")
            except Exception:
                body_text = ""
    except (urllib.error.URLError, OSError, ssl.SSLError) as exc:
        fetch_error = f"HTTP request failed: {exc}"

    latency_ms = _elapsed_ms(start)

    if fetch_error is not None:
        return CheckResult(
            target_id=target.id,
            target_name=target.name,
            type=target.type,
            passed=False,
            latency_ms=latency_ms,
            resolved_ips=resolved_ips,
            http_status=status_code,
            error=fetch_error,
            critical=target.critical,
        )

    errors: list[str] = []
    if target.expected_status is not None and status_code != target.expected_status:
        errors.append(f"Expected HTTP {target.expected_status}, got {status_code}")
    if target.body_contains is not None and target.body_contains not in body_text:
        errors.append(f"Response body missing '{target.body_contains}'")
    latency_err = _check_latency_threshold(target, latency_ms)
    if latency_err:
        errors.append(latency_err)

    return CheckResult(
        target_id=target.id,
        target_name=target.name,
        type=target.type,
        passed=len(errors) == 0,
        latency_ms=latency_ms,
        resolved_ips=resolved_ips,
        http_status=status_code,
        error="; ".join(errors) if errors else None,
        details=f"HTTP {status_code} from {target.url}",
        critical=target.critical,
    )


def check_dns(target: CheckTarget) -> CheckResult:
    """Verify DNS resolution and optional expected IP assertions."""
    start = time.perf_counter()
    try:
        resolved_ips = _resolve_ips(target.host, None, record_type=target.record_type)
        latency_ms = _elapsed_ms(start)
    except OSError as exc:
        return CheckResult(
            target_id=target.id,
            target_name=target.name,
            type=target.type,
            passed=False,
            latency_ms=_elapsed_ms(start),
            resolved_ips=[],
            error=f"DNS resolution failed: {exc}",
            critical=target.critical,
        )

    errors: list[str] = []
    if not resolved_ips:
        errors.append(f"No {target.record_type} records resolved for {target.host}")
    elif target.expected_ips is not None:
        missing = [ip for ip in target.expected_ips if ip not in resolved_ips]
        if missing:
            errors.append(
                f"Expected IPs {target.expected_ips} not all present in {resolved_ips}"
            )

    latency_err = _check_latency_threshold(target, latency_ms)
    if latency_err:
        errors.append(latency_err)

    return CheckResult(
        target_id=target.id,
        target_name=target.name,
        type=target.type,
        passed=len(errors) == 0,
        latency_ms=latency_ms,
        resolved_ips=resolved_ips,
        error="; ".join(errors) if errors else None,
        details=f"Resolved {', '.join(resolved_ips)}" if resolved_ips else None,
        critical=target.critical,
    )


def check_tls(target: CheckTarget) -> CheckResult:
    """Verify TLS handshake, certificate validity, subject, and remaining days."""
    assert target.port is not None
    start = time.perf_counter()
    resolved_ips: list[str] = []
    ctx = ssl.create_default_context()

    try:
        resolved_ips = _resolve_ips(target.host, target.port)
        with socket.create_connection((target.host, target.port), timeout=target.timeout_s) as sock:
            with ctx.wrap_socket(sock, server_hostname=target.host) as ssock:
                cert = ssock.getpeercert()
        latency_ms = _elapsed_ms(start)
    except (OSError, ssl.SSLError) as exc:
        return CheckResult(
            target_id=target.id,
            target_name=target.name,
            type=target.type,
            passed=False,
            latency_ms=_elapsed_ms(start),
            resolved_ips=resolved_ips,
            error=f"TLS handshake failed: {exc}",
            critical=target.critical,
        )

    subject, expiry_iso, days_remaining = _extract_tls_metadata(cert or {})
    errors: list[str] = []
    if days_remaining is not None and days_remaining < target.min_tls_days:
        errors.append(
            f"TLS cert expires in {days_remaining} days (< min {target.min_tls_days})"
        )
    latency_err = _check_latency_threshold(target, latency_ms)
    if latency_err:
        errors.append(latency_err)

    return CheckResult(
        target_id=target.id,
        target_name=target.name,
        type=target.type,
        passed=len(errors) == 0,
        latency_ms=latency_ms,
        resolved_ips=resolved_ips,
        tls_subject=subject,
        tls_expiry=expiry_iso,
        tls_days_remaining=days_remaining,
        error="; ".join(errors) if errors else None,
        details=f"TLS valid ({days_remaining}d remaining)" if days_remaining is not None else "TLS valid",
        critical=target.critical,
    )


_CHECK_DISPATCH = {
    "tcp": check_tcp,
    "http": check_http,
    "dns": check_dns,
    "tls": check_tls,
}


def run_check(target: CheckTarget) -> CheckResult:
    """Execute the appropriate check for a target."""
    handler = _CHECK_DISPATCH[target.type]
    return handler(target)
