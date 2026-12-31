"""Unit tests for Phase 3: Flask API endpoints and dashboard HTML rendering."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app as soc_app  # noqa: E402
import db  # noqa: E402
import seed_demo  # noqa: E402


class TestPhase3DashboardAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_soc.db")
        seed_demo.seed(self.db_path)
        self.flask_app = soc_app.create_app(db_path=self.db_path)
        self.client = self.flask_app.test_client()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_index_renders_html(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Home SOC", html)
        self.assertIn("/api/summary", html)

    def test_summary_endpoint(self) -> None:
        resp = self.client.get("/api/summary")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["total_devices"], 6)
        self.assertEqual(data["trusted_devices"], 4)
        self.assertEqual(data["open_alerts_24h"], 3)
        self.assertEqual(data["max_risk_score"], 90)
        self.assertEqual(len(data["timeline"]["labels"]), 12)
        self.assertEqual(data["severity_counts"]["HIGH"], 1)
        self.assertEqual(data["severity_counts"]["MED"], 2)

    def test_devices_and_trust_toggle(self) -> None:
        resp = self.client.get("/api/devices")
        self.assertEqual(resp.status_code, 200)
        devices = resp.get_json()["devices"]
        self.assertEqual(len(devices), 6)
        first = devices[0]
        for key in ("vendor", "mac_type", "device_type", "is_gateway", "is_randomized_mac", "online"):
            self.assertIn(key, first)

        target_mac = "d4:3d:7e:88:c1:90"
        t1 = self.client.post(f"/api/devices/{target_mac}/trust")
        self.assertEqual(t1.status_code, 200)
        dev1 = t1.get_json()["device"]
        self.assertTrue(dev1["trusted"])
        self.assertIn("online", dev1)
        self.assertIn("device_type", dev1)

        with db.get_connection(self.db_path) as conn:
            self.assertTrue(db.is_allowlisted(conn, "mac", target_mac))

        t2 = self.client.post(f"/api/devices/{target_mac}/trust")
        self.assertEqual(t2.status_code, 200)
        self.assertFalse(t2.get_json()["device"]["trusted"])

        missing = self.client.post("/api/devices/00:00:00:00:00:00/trust")
        self.assertEqual(missing.status_code, 404)

    def test_alerts_filter_and_ack(self) -> None:
        open_resp = self.client.get("/api/alerts?acknowledged=0")
        self.assertEqual(open_resp.status_code, 200)
        open_alerts = open_resp.get_json()["alerts"]
        self.assertEqual(len(open_alerts), 3)

        all_resp = self.client.get("/api/alerts")
        self.assertEqual(len(all_resp.get_json()["alerts"]), 4)

        high_id = next(a["id"] for a in open_alerts if a["severity"] == "HIGH")
        ack_resp = self.client.post(f"/api/alerts/{high_id}/ack")
        self.assertEqual(ack_resp.status_code, 200)
        self.assertTrue(ack_resp.get_json()["alert"]["acknowledged"])

        summary_after = self.client.get("/api/summary").get_json()
        self.assertEqual(summary_after["open_alerts_24h"], 2)
        self.assertEqual(summary_after["max_risk_score"], 55)

        missing = self.client.post("/api/alerts/999999/ack")
        self.assertEqual(missing.status_code, 404)

    def test_recent_connections_endpoint(self) -> None:
        resp = self.client.get("/api/connections/recent?limit=10")
        self.assertEqual(resp.status_code, 200)
        conns = resp.get_json()["connections"]
        self.assertEqual(len(conns), 10)
        self.assertIn("process_name", conns[0])


if __name__ == "__main__":
    unittest.main()
