import unittest
from tests import _setup  # noqa
from url_analyzer import analyze_url, is_blocked_target


class T(unittest.TestCase):
    def test_ssrf_targets_blocked_and_never_fetched(self):
        for u in ("http://127.0.0.1/", "http://localhost:8080/x", "http://169.254.169.254/latest/meta-data", "http://10.0.0.5/", "http://[::1]/", "http://2130706433/",
                  "http://0x7f000001/", "http://metadata.google.internal/", "http://192.168.1.1/admin"):
            r = analyze_url(u); self.assertEqual(r["verdict"], "BLOCKED_TARGET", u); self.assertFalse(r["fetched"])
        self.assertIsNone(is_blocked_target("example.com"))

    def test_invalid_inputs(self):
        for u in ("", "ftp://a.com", "javascript:alert(1)", "http://", "http://a b.com", "x" * 3000, "file:///etc/passwd"):
            self.assertEqual(analyze_url(u)["verdict"], "INVALID_URL", u)

    def test_suspicious_patterns(self):
        r = analyze_url("http://paypal.com@login-verify-account.example.tk:8081/signin/verify"); self.assertEqual(r["verdict"], "SUSPICIOUS_PATTERNS"); self.assertTrue(r["indicators"])
        self.assertEqual(analyze_url("https://xn--pple-43d.com/")["indicators"][0].split()[0], "internationalized/punycode")

    def test_clean_url_is_not_declared_safe(self):
        r = analyze_url("https://example.com/docs"); self.assertEqual(r["mode"], "LOCAL ANALYSIS ONLY"); self.assertNotIn("SAFE", r["verdict"].replace("NO_PATTERNS", ""))
        self.assertIn("NOT mean", r["explanation"]); self.assertEqual(r["reputation"]["status"], "NOT_CONFIGURED")


if __name__ == "__main__": unittest.main()
