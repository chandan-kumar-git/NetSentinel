import json, unittest
from tests import _setup  # noqa
from config import settings
import payload_validator as pv

SECRET = bytes.fromhex("ab" * 16)


class T(unittest.TestCase):
    def setUp(self): settings.hmac_keys = "k1:" + SECRET.hex()
    def tearDown(self): settings.hmac_keys = ""

    def msg(self, body=None, key="k1", tamper=False):
        body = body or {"a": 1}; m = {"key_id": key, "body": body, "sig": pv.sign(body, SECRET)}
        if tamper: m["body"] = {"a": 2}
        return json.dumps(m).encode()

    def test_valid(self):
        r = pv.validate_payload(self.msg(), "ns-signed-json"); self.assertEqual(r["validation_status"], "VALID")
        self.assertTrue(r["integrity_check_performed"] and r["integrity_check_result"] and r["authorization_context_available"])

    def test_tampered_invalid(self):
        r = pv.validate_payload(self.msg(tamper=True), "ns-signed-json"); self.assertEqual(r["validation_status"], "INVALID"); self.assertFalse(r["integrity_check_result"])

    def test_unavailable_cases(self):
        self.assertEqual(pv.validate_payload(self.msg(key="nokey"), "ns-signed-json")["validation_status"], "UNAVAILABLE")
        self.assertEqual(pv.validate_payload(None, "ns-signed-json")["validation_status"], "UNAVAILABLE")
        self.assertEqual(pv.validate_payload(b"x", "smtp")["validation_status"], "UNAVAILABLE")
        r = pv.validate_payload(self.msg(), "ns-signed-json", {"encrypted": True}); self.assertEqual(r["validation_status"], "UNAVAILABLE"); self.assertFalse(r["integrity_check_performed"])

    def test_malformed_and_oversize(self):
        self.assertEqual(pv.validate_payload(b"{not json", "ns-signed-json")["validation_status"], "INVALID")
        self.assertEqual(pv.validate_payload(b'{"x":1}', "ns-signed-json")["validation_status"], "INVALID")
        self.assertEqual(pv.validate_payload(b"a" * (settings.max_payload_bytes + 1), "ns-signed-json")["validation_status"], "INCONCLUSIVE")

    def test_http_syntax_is_inconclusive_never_valid(self):
        self.assertEqual(pv.validate_payload(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", "http1-request")["validation_status"], "INCONCLUSIVE")
        self.assertEqual(pv.validate_payload(b"\x00\x01garbage", "http1-request")["validation_status"], "INVALID")

    def test_result_never_leaks_secret_or_payload(self):
        r = json.dumps(pv.validate_payload(self.msg(), "ns-signed-json")); self.assertNotIn(SECRET.hex(), r); self.assertNotIn('"sig"', r)


if __name__ == "__main__": unittest.main()
