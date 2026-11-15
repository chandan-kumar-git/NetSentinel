import io, time, unittest
from tests import _setup
from config import settings
from datasets.make_demo_pcap import demo
try:
    from fastapi.testclient import TestClient
    import app as appmod
    HAVE = True
except Exception:  # FastAPI/httpx not installed
    HAVE = False


@unittest.skipUnless(HAVE, "fastapi + httpx required")
class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _setup.trained_model(); settings.admin_password = "pw-for-tests"; cls.cm = TestClient(appmod.app); cls.c = cls.cm.__enter__()
        cls.auth = {"Authorization": "Bearer " + cls.c.post("/auth/login", json={"username": "admin", "password": "pw-for-tests"}).json()["token"]}

    @classmethod
    def tearDownClass(cls): cls.cm.__exit__(None, None, None)
    def get(self, p): return self.c.get(p, headers=self.auth)
    def post(self, p, **k): return self.c.post(p, headers=self.auth, **k)

    def wait(self, jid):
        for _ in range(150):
            j = self.get(f"/jobs/{jid}").json()
            if j["status"] != "RUNNING": return j
            time.sleep(0.1)
        self.fail("job timeout")

    def test_auth_is_required_and_login_validates(self):
        self.assertEqual(self.c.get("/health").json()["status"], "ok")
        for p in ("/status", "/events", "/settings", "/model/info", "/ui/bootstrap"): self.assertEqual(self.c.get(p).status_code, 401, p)
        for p in ("/capture/start", "/model/train", "/simulate", "/upload/pcap"): self.assertEqual(self.c.post(p, json={}).status_code, 401, p)
        self.assertEqual(self.c.post("/auth/login", json={"username": "admin", "password": "wrong"}).status_code, 401); self.assertEqual(self.get("/status").json()["model"], "READY")

    def test_predict_validation_and_result(self):
        self.assertEqual(self.post("/predict", json={"features": "bad"}).status_code, 422)
        self.assertEqual(self.post("/predict", json={"features": _setup.flow_of_class("dos")}).json()["decision"] in ("MALICIOUS", "SUSPICIOUS"), True)

    def test_pcap_upload_uses_actual_file_and_reports_guard(self):
        p = _setup.TMP + "/u.pcap"; n = demo(p, sessions=7, defects=True)
        j = self.wait(self.post("/upload/pcap", files={"file": ("u.pcap", open(p, "rb"))}).json()["job_id"])
        self.assertEqual(j["status"], "COMPLETE"); self.assertEqual(j["result"]["parse_stats"]["packets_read"], n); self.assertEqual(j["result"]["guard"]["rejected"], 12)

    def test_bad_uploads(self):
        self.assertEqual(self.post("/upload/pcap", files={"file": ("x.txt", b"hi")}).status_code, 415)
        self.assertEqual(self.post("/upload/pcap", files={"file": ("x.pcap", b"")}).status_code, 422)
        self.assertEqual(self.wait(self.post("/upload/pcap", files={"file": ("x.pcap", b"not a capture")}).json()["job_id"])["status"], "PARSE_ERROR")
        settings.max_upload_bytes = 10
        try: self.assertEqual(self.post("/upload/csv", files={"file": ("x.csv", b"a" * 100)}).status_code, 413)
        finally: settings.max_upload_bytes = 50 * 1024 * 1024

    def test_csv_and_export(self):
        import data_engine as de
        j = self.wait(self.post("/upload/csv", files={"file": ("f.csv", io.BytesIO(de.generate_synthetic(120, 4).to_csv(index=False).encode()))}).json()["job_id"])
        self.assertEqual(j["status"], "COMPLETE"); self.assertEqual(j["result"]["mode"], "LABELED EVALUATION"); self.assertIn("row,true_label", self.get(f"/jobs/{j['id']}/export.csv").text)

    def test_url_payload_guard_settings_intel(self):
        self.assertEqual(self.post("/analyze-url", json={"url": "http://169.254.169.254/"}).json()["verdict"], "BLOCKED_TARGET")
        self.assertEqual(self.post("/inspect-payload", json={"payload_b64": "!!!", "protocol": "x"}).status_code, 422)
        self.assertEqual(self.post("/guard/lab/sqli").json()["findings"][0]["id"], "sqli"); self.assertEqual(self.post("/guard/inspect", json={"hex": "zz"}).status_code, 422)
        self.assertEqual(self.post("/settings", json={"threshold": 5}).status_code, 422)
        self.assertTrue(any(r["ip"] == "203.0.113.5" for r in self.post("/intel", json={"ip": "203.0.113.5", "kind": "suspicious", "reason": "t"}).json())); self.assertEqual(self.c.delete("/intel/203.0.113.5", headers=self.auth).status_code, 200)

    def test_simulation_labeled_and_capture_unavailable_is_honest(self):
        r = self.post("/simulate", json={"kind": "dos", "n": 10}).json(); self.assertEqual(r["label"], "SYNTHETIC SIMULATION")
        s = self.post("/capture/start", json={"interface": "definitely-not-an-interface"}).json(); self.assertEqual(s["state"], "UNAVAILABLE"); self.assertTrue(s["error"])
