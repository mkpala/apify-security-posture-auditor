"""Zero-dependency web, HTTP header, cookie, and TLS security posture auditor."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Callable

GRADE_THRESHOLDS = (
    (90, "A"),
    (80, "B"),
    (70, "C"),
    (55, "D"),
    (0, "F"),
)

SEVERITY_PENALTY = {"high": 20, "medium": 10, "low": 4}
SERVER_VERSION_RE = re.compile(r"/\d")

REQUIRED_HEADERS = (
    ("strict-transport-security", "high", "Strict-Transport-Security", "Enable HSTS with max-age=31536000; includeSubDomains."),
    ("content-security-policy", "high", "Content-Security-Policy", "Define a restrictive Content-Security-Policy."),
    ("x-content-type-options", "medium", "X-Content-Type-Options", "Set X-Content-Type-Options: nosniff."),
    ("x-frame-options", "medium", "X-Frame-Options", "Set X-Frame-Options: DENY or SAMEORIGIN."),
    ("referrer-policy", "low", "Referrer-Policy", "Set Referrer-Policy: strict-origin-when-cross-origin."),
    ("permissions-policy", "low", "Permissions-Policy", "Restrict unused browser features via Permissions-Policy."),
)


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    message: str
    remediation: str


@dataclass(frozen=True)
class HttpResult:
    final_url: str
    status_code: int
    headers: list[tuple[str, str]]


@dataclass(frozen=True)
class TlsResult:
    protocol_version: str
    issuer: str
    subject: str
    san_count: int
    not_after: str
    days_until_expiry: int


def normalize_url(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise ValueError("Empty URL or domain.")
    if "://" not in value:
        value = f"https://{value}"
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid HTTP(S) URL: {raw}")
    return urllib.parse.urlunparse(parsed)


def _is_disallowed_ip(ip_text: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_text)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_host(hostname: str, allow_private: bool = False) -> None:
    if allow_private:
        return
    lowered = hostname.lower().rstrip(".")
    if lowered in {"localhost"} or lowered.endswith(".local"):
        raise ValueError(f"Blocked non-public host: {hostname}")
    try:
        ipaddress.ip_address(lowered)
    except ValueError:
        pass
    else:
        if _is_disallowed_ip(lowered):
            raise ValueError(f"Blocked private/non-routable IP: {hostname}")
        return

    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {hostname}: {exc}") from exc

    for info in infos:
        addr = info[4][0]
        if _is_disallowed_ip(addr):
            raise ValueError(f"Host {hostname} resolves to non-public IP {addr}")


def default_http_probe(url: str, timeout: float = 10.0) -> HttpResult:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "SecurityPostureAuditor/1.0 (+https://apify.com)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return HttpResult(
                final_url=resp.geturl(),
                status_code=getattr(resp, "status", 200),
                headers=list(resp.headers.items()),
            )
    except urllib.error.HTTPError as exc:
        headers = list(exc.headers.items())
        final_url = exc.geturl() or url
        code = exc.code
        exc.close()
        return HttpResult(final_url=final_url, status_code=code, headers=headers)


def default_tls_probe(hostname: str, port: int = 443, timeout: float = 10.0) -> TlsResult:
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            cert = tls_sock.getpeercert() or {}
            protocol = tls_sock.version() or "unknown"

    not_after_raw = cert.get("notAfter", "")
    if not_after_raw:
        expires = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (expires - datetime.now(timezone.utc)).days
        not_after_iso = expires.isoformat()
    else:
        days_left = -1
        not_after_iso = "unknown"

    issuer_parts = [f"{k}={v}" for rdn in cert.get("issuer", ()) for k, v in rdn]
    subject_parts = [f"{k}={v}" for rdn in cert.get("subject", ()) for k, v in rdn]
    san_count = len(cert.get("subjectAltName", ()))

    return TlsResult(
        protocol_version=protocol,
        issuer=", ".join(issuer_parts),
        subject=", ".join(subject_parts),
        san_count=san_count,
        not_after=not_after_iso,
        days_until_expiry=days_left,
    )


def _check_headers(headers: list[tuple[str, str]]) -> list[Finding]:
    header_map: dict[str, str] = {}
    set_cookies: list[str] = []
    for k, v in headers:
        lk = k.lower()
        if lk == "set-cookie":
            set_cookies.append(v)
        elif lk not in header_map:
            header_map[lk] = v.strip()

    findings: list[Finding] = []
    for key, severity, display, remediation in REQUIRED_HEADERS:
        val = header_map.get(key)
        if not val:
            findings.append(Finding(severity, "missing-security-header", f"Missing {display} header.", remediation))
            continue
        if key == "x-content-type-options" and val.lower() != "nosniff":
            findings.append(Finding("medium", "weak-security-header", f"X-Content-Type-Options is '{val}'.", remediation))
        elif key == "x-frame-options" and val.upper() not in {"DENY", "SAMEORIGIN"}:
            findings.append(Finding("medium", "weak-security-header", f"X-Frame-Options is '{val}'.", remediation))

    server = header_map.get("server", "")
    if server and SERVER_VERSION_RE.search(server):
        findings.append(
            Finding(
                "medium",
                "leaky-server-header",
                f"Server header exposes version details: '{server}'.",
                "Suppress version tokens (e.g., server_tokens off in nginx).",
            )
        )

    powered_by = header_map.get("x-powered-by", "")
    if powered_by:
        findings.append(
            Finding(
                "medium",
                "leaky-powered-by",
                f"X-Powered-By exposes framework details: '{powered_by}'.",
                "Disable X-Powered-By header in application middleware.",
            )
        )

    acao = header_map.get("access-control-allow-origin", "")
    acac = header_map.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(
            Finding(
                "high",
                "cors-wildcard-credentials",
                "CORS allows wildcard origin '*' with Access-Control-Allow-Credentials: true.",
                "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
            )
        )

    for cookie in set_cookies:
        lower_cookie = cookie.lower()
        cookie_name = cookie.split("=", 1)[0].strip() or "cookie"
        missing_flags = [
            flag
            for flag in ("secure", "httponly", "samesite")
            if flag not in lower_cookie
        ]
        if missing_flags:
            findings.append(
                Finding(
                    "medium",
                    "insecure-cookie-flags",
                    f"Cookie '{cookie_name}' is missing flags: {', '.join(missing_flags)}.",
                    "Set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies.",
                )
            )

    return findings


def _check_tls(tls: TlsResult) -> list[Finding]:
    findings: list[Finding] = []
    if tls.protocol_version not in {"TLSv1.2", "TLSv1.3"}:
        findings.append(
            Finding(
                "high",
                "weak-tls-version",
                f"Negotiated outdated TLS protocol: {tls.protocol_version}.",
                "Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
            )
        )
    if tls.days_until_expiry < 0:
        findings.append(
            Finding(
                "high",
                "tls-cert-expired",
                f"TLS certificate expired ({tls.not_after}).",
                "Renew the TLS certificate immediately and verify automated renewal.",
            )
        )
    elif tls.days_until_expiry < 7:
        findings.append(
            Finding(
                "high",
                "tls-cert-expiring-critical",
                f"TLS certificate expires in {tls.days_until_expiry} days ({tls.not_after}).",
                "Renew certificate immediately.",
            )
        )
    elif tls.days_until_expiry < 30:
        findings.append(
            Finding(
                "medium",
                "tls-cert-expiring-soon",
                f"TLS certificate expires in {tls.days_until_expiry} days ({tls.not_after}).",
                "Verify automated renewal pipeline before expiry.",
            )
        )
    return findings


def _score_and_grade(findings: list[Finding]) -> tuple[int, str]:
    score = 100
    for item in findings:
        score -= SEVERITY_PENALTY.get(item.severity, 0)
    score = max(0, min(100, score))
    grade = next(letter for cutoff, letter in GRADE_THRESHOLDS if score >= cutoff)
    return score, grade


def audit_target(
    raw_url: str,
    *,
    timeout: float = 10.0,
    check_security_txt: bool = True,
    allow_private: bool = False,
    http_probe: Callable[[str, float], HttpResult] = default_http_probe,
    tls_probe: Callable[[str, int, float], TlsResult] = default_tls_probe,
) -> dict:
    """Audit a single domain/URL and return a structured JSON-serializable report."""
    url = normalize_url(raw_url)
    parsed = urllib.parse.urlparse(url)
    hostname = parsed.hostname or ""
    validate_public_host(hostname, allow_private=allow_private)

    findings: list[Finding] = []
    http_res = http_probe(url, timeout)
    final_parsed = urllib.parse.urlparse(http_res.final_url)

    if parsed.scheme == "http" and final_parsed.scheme != "https":
        findings.append(
            Finding(
                "high",
                "missing-https-redirect",
                "HTTP endpoint did not redirect to HTTPS.",
                "Configure a 301 redirect from HTTP (80) to HTTPS (443).",
            )
        )

    findings.extend(_check_headers(http_res.headers))

    tls_info: dict | None = None
    if final_parsed.scheme == "https":
        port = final_parsed.port or 443
        tls_res = tls_probe(final_parsed.hostname or hostname, port, timeout)
        tls_info = asdict(tls_res)
        findings.extend(_check_tls(tls_res))

    security_txt_present: bool | None = None
    if check_security_txt:
        sec_url = f"{final_parsed.scheme}://{final_parsed.netloc}/.well-known/security.txt"
        try:
            sec_res = http_probe(sec_url, timeout)
            security_txt_present = sec_res.status_code == 200
            if not security_txt_present:
                findings.append(
                    Finding(
                        "low",
                        "missing-security-txt",
                        "No /.well-known/security.txt disclosure policy found.",
                        "Publish an RFC 9116 security.txt file with vulnerability reporting contacts.",
                    )
                )
        except Exception:
            security_txt_present = False

    score, grade = _score_and_grade(findings)
    severity_counts = {
        lvl: sum(1 for f in findings if f.severity == lvl)
        for lvl in ("high", "medium", "low")
    }

    return {
        "inputUrl": raw_url,
        "finalUrl": http_res.final_url,
        "statusCode": http_res.status_code,
        "auditedAt": datetime.now(timezone.utc).isoformat(),
        "score": score,
        "grade": grade,
        "securityTxtPresent": security_txt_present,
        "tls": tls_info,
        "summary": severity_counts,
        "findings": [asdict(f) for f in findings],
    }
