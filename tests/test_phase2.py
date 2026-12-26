"""Unit tests for Phase 2: detection rules, allowlist suppression, and Telegram cooldowns."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import alerter  # noqa: E402
import db  # noqa: E402
from rules import AlertEvent, RuleEngine, calculate_risk_score  # noqa: E402


class TestPhase2Detection(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_soc.db")
        db.init_db(self.db_path)
        self.engine = RuleEngine(gateway_ip="192.168.1.1")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_new_device_and_allowlist(self) -> None:
        with db.get_connection(self.db_path) as conn:
            db.add_allowlist_entry(conn, "mac", "aa:aa:aa:aa:aa:01", "My phone")
            events = self.engine.evaluate_arp_discovery(
                conn,
                [
                    {"mac": "aa:aa:aa:aa:aa:01", "ip": "192.168.1.20", "is_new": True},
                    {"mac": "bb:bb:bb:bb:bb:02", "ip": "192.168.1.99", "is_new": True, "hostname": "unknown-box"},
                ],
            )
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].rule_name, "NEW_DEVICE")
            self.assertEqual(events[0].severity, "HIGH")
            self.assertEqual(events[0].src_ip, "192.168.1.99")

    def test_gateway_mac_flap(self) -> None:
        with db.get_connection(self.db_path) as conn:
            # First sighting establishes baseline
            ev1 = self.engine.evaluate_arp_discovery(
                conn, [{"mac": "10:11:12:13:14:15", "ip": "192.168.1.1", "is_new": True}]
            )
            self.assertEqual([e.rule_name for e in ev1], ["NEW_DEVICE"])

            # Second sighting with a different MAC for the gateway IP triggers GATEWAY_MAC_FLAP
            ev2 = self.engine.evaluate_arp_discovery(
                conn, [{"mac": "de:ad:be:ef:00:01", "ip": "192.168.1.1", "is_new": True}]
            )
            rule_names = {e.rule_name for e in ev2}
            self.assertIn("GATEWAY_MAC_FLAP", rule_names)

    def test_rare_outbound_and_sensitive_listen(self) -> None:
        with db.get_connection(self.db_path) as conn:
            snapshots = [
                # Standard port outbound -> no alert
                {
                    "process_name": "chrome.exe",
                    "local_ip": "192.168.1.50",
                    "local_port": 51000,
                    "remote_ip": "93.184.216.34",
                    "remote_port": 443,
                    "status": "ESTABLISHED",
                },
                # Unknown process connecting externally on non-standard port -> RARE_OUTBOUND_PROC
                {
                    "process_name": "sketchy.exe",
                    "local_ip": "192.168.1.50",
                    "local_port": 51001,
                    "remote_ip": "93.184.216.34",
                    "remote_port": 4444,
                    "status": "ESTABLISHED",
                },
                # Private IP non-standard port -> no alert
                {
                    "process_name": "nas_sync.exe",
                    "local_ip": "192.168.1.50",
                    "local_port": 51002,
                    "remote_ip": "192.168.1.5",
                    "remote_port": 8443,
                    "status": "ESTABLISHED",
                },
                # Listening on 0.0.0.0 -> SENSITIVE_LISTEN
                {
                    "process_name": "python.exe",
                    "local_ip": "0.0.0.0",
                    "local_port": 9000,
                    "remote_ip": "",
                    "remote_port": None,
                    "status": "LISTEN",
                },
            ]
            events = self.engine.evaluate_sockets(conn, snapshots, known_processes=set(), now_mono=100.0)
            by_rule = {e.rule_name: e for e in events}
            self.assertIn("RARE_OUTBOUND_PROC", by_rule)
            self.assertEqual(by_rule["RARE_OUTBOUND_PROC"].src_ip, "93.184.216.34")
            self.assertIn("SENSITIVE_LISTEN", by_rule)
            self.assertEqual(by_rule["SENSITIVE_LISTEN"].severity, "MED")

            # Known process should not re-trigger RARE_OUTBOUND_PROC
            events2 = self.engine.evaluate_sockets(
                conn, snapshots, known_processes={"sketchy.exe"}, now_mono=105.0
            )
            self.assertEqual(events2, [])

    def test_port_scan_burst(self) -> None:
        with db.get_connection(self.db_path) as conn:
            # Outbound browser connections across 16+ ephemeral local ports should NOT alert
            outbound_ephemeral = [
                {
                    "process_name": "chrome.exe",
                    "local_ip": "192.168.1.50",
                    "local_port": 51000 + i,
                    "remote_ip": "142.250.190.46",
                    "remote_port": 443,
                    "status": "ESTABLISHED",
                }
                for i in range(18)
            ]
            fp_events = self.engine.evaluate_sockets(
                conn, outbound_ephemeral, known_processes={"chrome.exe"}, now_mono=40.0
            )
            self.assertEqual(fp_events, [])

            # Inbound SYN_RECV scan across 16 distinct local ports MUST alert
            snaps = [
                {
                    "process_name": "svchost.exe",
                    "local_ip": "192.168.1.50",
                    "local_port": 1000 + i,
                    "remote_ip": "192.168.1.77",
                    "remote_port": 55000 + i,
                    "status": "SYN_RECV",
                }
                for i in range(16)
            ]
            events = self.engine.evaluate_sockets(conn, snaps, known_processes={"svchost.exe"}, now_mono=50.0)
            self.assertEqual([e.rule_name for e in events], ["PORT_SCAN_BURST"])
            self.assertEqual(events[0].src_ip, "192.168.1.77")

    def test_alerter_cooldown_and_severity_threshold(self) -> None:
        sent_messages: list[str] = []
        mgr = alerter.AlertManager(
            cooldown_seconds=600,
            min_telegram_severity="HIGH",
            sender=lambda msg: sent_messages.append(msg) or True,
        )
        high_ev = AlertEvent("NEW_DEVICE", "HIGH", "192.168.1.99", "Unknown MAC joined")
        med_ev = AlertEvent("RARE_OUTBOUND_PROC", "MED", "198.51.100.42", "Port 4444")

        with db.get_connection(self.db_path) as conn:
            r1 = mgr.dispatch(conn, high_ev, now_mono=1000.0)
            self.assertFalse(r1["suppressed"])
            self.assertTrue(r1["sent_telegram"])
            self.assertEqual(len(sent_messages), 1)

            # Within 10-minute cooldown -> suppressed
            r2 = mgr.dispatch(conn, high_ev, now_mono=1200.0)
            self.assertTrue(r2["suppressed"])
            self.assertFalse(r2["sent_telegram"])
            self.assertEqual(len(sent_messages), 1)

            # After cooldown expires -> alerts again
            r3 = mgr.dispatch(conn, high_ev, now_mono=1601.0)
            self.assertFalse(r3["suppressed"])
            self.assertTrue(r3["sent_telegram"])
            self.assertEqual(len(sent_messages), 2)

            # MED alert stored in DB but below HIGH Telegram threshold
            r4 = mgr.dispatch(conn, med_ev, now_mono=1602.0)
            self.assertFalse(r4["suppressed"])
            self.assertFalse(r4["sent_telegram"])
            self.assertEqual(len(sent_messages), 2)

            alerts = db.list_alerts(conn)
            self.assertEqual(len(alerts), 3)
            self.assertEqual(calculate_risk_score(alerts), 90)
            self.assertEqual(calculate_risk_score([]), 0)


if __name__ == "__main__":
    unittest.main()
