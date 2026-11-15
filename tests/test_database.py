import json, time, unittest
from tests import _setup  # noqa
import database as db
from config import settings


def ev(key, **k): return {"event_key": key, "ts": k.pop("ts", time.time()), "source": k.pop("source", "API_INPUT"), "decision": k.pop("decision", "NORMAL"), "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "dst_port": 80, **k}


class T(unittest.TestCase):
    def test_insert_dedupe_incident_and_pagination(self):
        a = db.insert_event(ev("db-k1", decision="MALICIOUS")); self.assertIsNotNone(a); self.assertIsNone(db.insert_event(ev("db-k1")))          # unique event_key
        for i in range(5): db.insert_event(ev(f"db-p{i}", source="PCAP_ANALYSIS"))
        pg = db.list_events(limit=2, offset=0, source="PCAP_ANALYSIS"); self.assertEqual(len(pg["items"]), 2); self.assertGreaterEqual(pg["total"], 5)
        self.assertTrue(any(i["event_id"] == a for i in db.list_incidents()["items"]))
        self.assertEqual(db.list_events(limit=10_000)["limit"], 500)                                                                               # page size is capped

    def test_parameterized_sql_resists_injection(self):
        db.insert_event(ev("db-inj", src_ip="1.1.1.1'; DROP TABLE events;--")); self.assertGreater(db.list_events(limit=1)["total"], 0)
        self.assertEqual(len(db.list_events(decision="x' OR '1'='1")["items"]), 0)

    def test_ui_feed_summary_guard_and_audit(self):
        u = {"status": "Attack", "src": "9.9.9.9"}; i = db.insert_event(ev("db-ui", decision="MALICIOUS", status="Attack", pkts=10, bytes=100, category="dos", ui=u))
        self.assertTrue(any(x["id"] == i for x in db.ui_events(50))); s = db.summary(); self.assertGreaterEqual(s["Attack"], 1); self.assertGreaterEqual(s["packets"], 10)
        g = db.add_guard({"findings": [{"id": "ttl", "part": "Header", "sev": "drop", "name": "TTL is zero", "msg": "m"}], "src": "3.3.3.3", "dst": "4.4.4.4", "port": 80, "proto": "TCP", "t": time.time(), "action": "Rejected", "severity": "High"}, "PCAP_ANALYSIS", "s1")
        self.assertTrue(any(x["db_id"] == g for x in db.list_guard(20))); db.audit("tester", "unit", {"a": 1}); self.assertEqual(db.list_audit(1)["items"][0]["action"], "unit")

    def test_retention_purge_and_quarantine_registry(self):
        db.insert_event(ev("db-old", ts=time.time() - 400 * 86400)); old = settings.retention_days; settings.retention_days = 30
        try: self.assertGreaterEqual(db.purge_old(), 1)
        finally: settings.retention_days = old
        db.quarantine_set("7.7.7.7", "r", True); self.assertEqual(next(q for q in db.quarantine_list() if q["src_ip"] == "7.7.7.7")["simulated"], 1)

    def test_schema_migration_adds_columns(self):
        import sqlite3, tempfile
        old = settings.db_path; settings.db_path = tempfile.mkdtemp() + "/old.db"
        c = sqlite3.connect(settings.db_path); c.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, event_key TEXT, ts REAL, source TEXT, decision TEXT)"); c.commit(); c.close()
        try:
            db.init_db()
            with db.conn() as c2: cols = {r[1] for r in c2.execute("PRAGMA table_info(events)")}
            self.assertTrue({"ui", "status", "pkts"} <= cols)
        finally: settings.db_path = old


if __name__ == "__main__": unittest.main()
