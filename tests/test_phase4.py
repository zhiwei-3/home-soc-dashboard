"""Unit tests for Phase 4: offline OUI lookup, UDP Syslog listener, and daily digest."""

from __future__ import annotations

import os
import socket
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import alerter  # noqa: E402
import app as soc_app  # noqa: E402
import db  # noqa: E402
import digest  # noqa: E402
import oui  # noqa: E402
import seed_demo  # noqa: E402
import syslog_listener  # noqa: E402


class TestPhase4Upgrades(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_soc.db")
        db.init_db(self.db_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_oui_lookup_and_randomized_mac(self) -> None:
        self.assertEqual(oui.lookup_vendor("C4-E9-84-12-AA-01"), "TP-Link")
        self.assertEqual(oui.lookup_vendor("b8:27:eb:00:11:22"), "Raspberry Pi")
        self.assertEqual(oui.lookup_vendor("d4:3d:7e:88:c1:90"), "Micro-Star (MSI)")
        self.assertEqual(oui.lookup_vendor("02:aa:bb:cc:dd:ee"), "Private / Randomized")
        self.assertTrue(oui.is_randomized_mac("02:aa:bb:cc:dd:ee"))
        self.assertFalse(oui.is_randomized_mac("c4:e9:84:12:aa:01"))
        self.assertEqual(oui.lookup_vendor("00:fe:ed:11:22:33"), "")
        self.assertEqual(oui.infer_device_type("TP-Link", "", is_gateway=True), "Router / Gateway")
        self.assertEqual(oui.infer_device_type("Google", "pixel-phone"), "Mobile / Tablet")
        self.assertEqual(oui.infer_device_type("Raspberry Pi", "nas-pi"), "Server / NAS")
        self.assertEqual(oui.infer_device_type("Private / Randomized", ""), "Mobile / Private MAC")
        self.assertEqual(oui.infer_device_type("Micro-Star (MSI)", ""), "Computer")

    def test_syslog_parsing_and_escalation(self) -> None:
        rfc3164 = "<131>Dec 23 02:15:01 gateway firewall[412]: Blocked TCP scan from 185.220.101.12"
        p1 = syslog_listener.parse_syslog_message(rfc3164, src_ip="192.168.1.1")
        self.assertEqual(p1["severity"], "HIGH")
        self.assertEqual(p1["hostname"], "gateway")
        self.assertEqual(p1["app_name"], "firewall")
        self.assertIn("Blocked TCP scan", p1["message"])

        rfc5424 = "<164>1 2026-12-23T02:15:01Z router-core hostapd 211 - - Repeated auth fail from client"
        p2 = syslog_listener.parse_syslog_message(rfc5424, src_ip="192.168.1.1")
        self.assertEqual(p2["severity"], "MED")
        self.assertEqual(p2["hostname"], "router-core")
        self.assertEqual(p2["app_name"], "hostapd")

        sent: list[str] = []
        mgr = alerter.AlertManager(
            cooldown_seconds=600,
            min_telegram_severity="HIGH",
            sender=lambda msg: sent.append(msg) or True,
        )
        syslog_listener.process_syslog_datagram(self.db_path, rfc3164, "192.168.1.1", alert_mgr=mgr)
        # Same (ROUTER_SYSLOG, 192.168.1.1) within cooldown -> stored in syslog_events, alert suppressed
        syslog_listener.process_syslog_datagram(self.db_path, rfc5424, "192.168.1.1", alert_mgr=mgr)
        # Different AP source IP with MED severity -> creates alert, below HIGH Telegram threshold
        syslog_listener.process_syslog_datagram(self.db_path, rfc5424, "192.168.1.2", alert_mgr=mgr)

        with db.get_connection(self.db_path) as conn:
            events = db.list_syslog_events(conn)
            self.assertEqual(len(events), 3)
            alerts = db.list_alerts(conn)
            self.assertEqual(len(alerts), 2)
            self.assertEqual(len(sent), 1)  # Only HIGH escalated to Telegram

    def test_syslog_udp_server_live(self) -> None:
        server = syslog_listener.SyslogServer(
            db_path=self.db_path, host="127.0.0.1", port=0, escalate_high=False
        )
        self.assertTrue(server.start_background())
        try:
            assert server.bound_port is not None
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.sendto(
                    b"<134>Dec 23 02:20:00 gateway dnsmasq: DHCPACK 192.168.1.50",
                    ("127.0.0.1", server.bound_port),
                )
            finally:
                sock.close()

            deadline = time.monotonic() + 2.0
            events = []
            while time.monotonic() < deadline:
                with db.get_connection(self.db_path) as conn:
                    events = db.list_syslog_events(conn)
                if events:
                    break
                time.sleep(0.05)

            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["severity"], "LOW")
            self.assertEqual(events[0]["app_name"], "dnsmasq")
        finally:
            server.stop()

    def test_syslog_retention_cleanup(self) -> None:
        old_ts = (datetime.now(timezone.utc) - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with db.get_connection(self.db_path) as conn:
            db.insert_syslog_event(conn, "192.168.1.1", 1, 6, "LOW", "gw", "ntp", "old", timestamp=old_ts)
            db.insert_syslog_event(conn, "192.168.1.1", 1, 6, "LOW", "gw", "ntp", "new")
            deleted = db.cleanup_old_records(conn, retention_days=7)
            self.assertEqual(deleted, 1)
            remaining = db.list_syslog_events(conn)
            self.assertEqual(len(remaining), 1)
            self.assertEqual(remaining[0]["message"], "new")

    def test_daily_digest_and_api_endpoints(self) -> None:
        seed_demo.seed(self.db_path)
        sent: list[str] = []
        result = digest.send_daily_digest(
            db_path=self.db_path,
            hours=24,
            dry_run=False,
            sender=lambda msg: sent.append(msg) or True,
        )
        self.assertTrue(result["sent_telegram"])
        self.assertEqual(len(sent), 1)
        self.assertIn("Daily Digest", result["message"])
        self.assertIn("Top Talking Processes:", result["message"])
        self.assertIn("Router Syslog:", result["message"])
        self.assertGreaterEqual(result["data"]["total_new_devices"], 1)

        flask_app = soc_app.create_app(db_path=self.db_path)
        client = flask_app.test_client()

        sys_resp = client.get("/api/syslog")
        self.assertEqual(sys_resp.status_code, 200)
        self.assertEqual(len(sys_resp.get_json()["events"]), 4)

        dig_resp = client.get("/api/digest?hours=24")
        self.assertEqual(dig_resp.status_code, 200)
        self.assertIn("Daily Digest", dig_resp.get_json()["text"])

    def test_default_upgrades_and_env_bootstrap(self) -> None:
        import config
        import run

        self.assertTrue(config.SYSLOG_ENABLED)
        self.assertTrue(config.DIGEST_ENABLED)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / ".env.example").write_text("SOC_PORT=5000\n", encoding="utf-8")
            self.assertTrue(run.ensure_env_file(base))
            self.assertEqual((base / ".env").read_text(encoding="utf-8"), "SOC_PORT=5000\n")
            # Does not overwrite an existing .env
            (base / ".env").write_text("SOC_PORT=9999\n", encoding="utf-8")
            self.assertFalse(run.ensure_env_file(base))
            self.assertEqual((base / ".env").read_text(encoding="utf-8"), "SOC_PORT=9999\n")


if __name__ == "__main__":
    unittest.main()
