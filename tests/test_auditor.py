import unittest

from src.auditor import HttpResult, TlsResult, audit_target, normalize_url, validate_public_host


class AuditorTests(unittest.TestCase):
    def test_blocks_private_and_loopback_hosts_ssrf(self):
        for host in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "localhost"):
            with self.assertRaises(ValueError):
                validate_public_host(host)

    def test_hardened_target_scores_grade_a(self):
        def fake_http(url: str, timeout: float) -> HttpResult:
            if url.endswith("security.txt"):
                return HttpResult(url, 200, [])
            return HttpResult(
                url,
                200,
                [
                    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
                    ("Content-Security-Policy", "default-src 'self'"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"),
                    ("Referrer-Policy", "strict-origin-when-cross-origin"),
                    ("Permissions-Policy", "geolocation=()"),
                    ("Server", "edge"),
                    ("Set-Cookie", "sid=abc; Secure; HttpOnly; SameSite=Lax"),
                ],
            )

        def fake_tls(host: str, port: int, timeout: float) -> TlsResult:
            return TlsResult("TLSv1.3", "CN=Let's Encrypt", f"CN={host}", 2, "2027-06-01T00:00:00+00:00", 160)

        report = audit_target(
            "example.com",
            allow_private=True,
            http_probe=fake_http,
            tls_probe=fake_tls,
        )
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")
        self.assertTrue(report["securityTxtPresent"])
        self.assertEqual(report["findings"], [])

    def test_insecure_target_scores_grade_f_and_clamps_score(self):
        def fake_http(url: str, timeout: float) -> HttpResult:
            if url.endswith("security.txt"):
                return HttpResult(url, 404, [])
            return HttpResult(
                url,
                200,
                [
                    ("Server", "nginx/1.18.0"),
                    ("X-Powered-By", "PHP/8.1"),
                    ("Access-Control-Allow-Origin", "*"),
                    ("Access-Control-Allow-Credentials", "true"),
                    ("Set-Cookie", "session=xyz"),
                ],
            )

        def fake_tls(host: str, port: int, timeout: float) -> TlsResult:
            return TlsResult("TLSv1.1", "CN=OldCA", f"CN={host}", 1, "2026-12-20T00:00:00+00:00", -2)

        report = audit_target(
            "https://vulnerable.example",
            allow_private=True,
            http_probe=fake_http,
            tls_probe=fake_tls,
        )
        self.assertEqual(report["grade"], "F")
        self.assertGreaterEqual(report["score"], 0)
        rules = {f["rule"] for f in report["findings"]}
        self.assertIn("cors-wildcard-credentials", rules)
        self.assertIn("insecure-cookie-flags", rules)
        self.assertIn("weak-tls-version", rules)
        self.assertIn("tls-cert-expired", rules)
        self.assertIn("leaky-server-header", rules)
        self.assertIn("leaky-powered-by", rules)

    def test_invalid_url_rejected(self):
        with self.assertRaises(ValueError):
            normalize_url("   ")
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.com")


if __name__ == "__main__":
    unittest.main()
