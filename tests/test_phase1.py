"""Unit tests for Phase 1: config, db (WAL mode, schema, retention), and collector."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import collector  # noqa: E402
import db  # noqa: E402


class TestPhase1Foundation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_soc.db")
        db.init_db(self.db_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_wal_mode_and_tables_exist(self) -> None:
        with db.get_connection(self.db_path) as conn:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            self.assertTrue({"devices", "connections", "alerts", "allowlist"}.issubset(tables))

    def test_mac_normalization_and_device_upsert(self) -> None:
        self.assertEqual(db.normalize_mac("AA-BB-CC-D-EE-F"), "aa:bb:cc:0d:ee:0f")
        with db.get_connection(self.db_path) as conn:
            is_new, prev = db.upsert_device(conn, "AA-BB-CC-DD-EE-FF", "192.168.1.10", "laptop")
            self.assertTrue(is_new)
            self.assertIsNone(prev)

            is_new2, prev2 = db.upsert_device(conn, "aa:bb:cc:dd:ee:ff", "192.168.1.11")
            self.assertFalse(is_new2)
            self.assertEqual(prev2["ip"], "192.168.1.10")

            devices = db.list_devices(conn)
            self.assertEqual(len(devices), 1)
            self.assertEqual(devices[0]["ip"], "192.168.1.11")
            self.assertEqual(devices[0]["hostname"], "laptop")

            toggled = db.toggle_device_trust(conn, "AA:BB:CC:DD:EE:FF")
            self.assertEqual(toggled["trusted"], 1)
            self.assertTrue(db.is_allowlisted(conn, "mac", "aa:bb:cc:dd:ee:ff"))

            toggled_back = db.toggle_device_trust(conn, "aa:bb:cc:dd:ee:ff")
            self.assertEqual(toggled_back["trusted"], 0)
            self.assertFalse(db.is_allowlisted(conn, "mac", "aa:bb:cc:dd:ee:ff"))

    def test_retention_cleanup(self) -> None:
        old_ts = (datetime.now(timezone.utc) - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        recent_ts = db.utc_now_iso()
        with db.get_connection(self.db_path) as conn:
            db.insert_connections(
                conn,
                [
                    {
                        "timestamp": old_ts,
                        "process_name": "old.exe",
                        "pid": 100,
                        "local_port": 50000,
                        "remote_ip": "1.1.1.1",
                        "remote_port": 443,
                        "status": "ESTABLISHED",
                    },
                    {
                        "timestamp": recent_ts,
                        "process_name": "new.exe",
                        "pid": 200,
                        "local_port": 50001,
                        "remote_ip": "8.8.8.8",
                        "remote_port": 443,
                        "status": "ESTABLISHED",
                    },
                ],
            )
            deleted = db.cleanup_old_records(conn, retention_days=7)
            self.assertEqual(deleted, 1)
            remaining = db.list_recent_connections(conn)
            self.assertEqual(len(remaining), 1)
            self.assertEqual(remaining[0]["process_name"], "new.exe")

    def test_socket_poll_and_persist(self) -> None:
        snapshots = collector.poll_host_sockets()
        self.assertIsInstance(snapshots, list)
        count = collector.persist_socket_results(self.db_path, snapshots)
        self.assertEqual(count, len(snapshots))

    def test_arp_cache_parsers_and_mac_validation(self) -> None:
        proc_sample = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.0.1      0x1         0x2         5a:c3:3c:28:67:08     *        eth0\n"
            "192.168.0.99     0x1         0x0         00:00:00:00:00:00     *        eth0\n"
            "224.0.0.22       0x1         0x2         01:00:5e:00:00:16     *        eth0\n"
            "192.168.0.255    0x1         0x2         ff:ff:ff:ff:ff:ff     *        eth0\n"
        )
        self.assertEqual(
            collector.parse_proc_net_arp(proc_sample),
            [("192.168.0.1", "5a:c3:3c:28:67:08")],
        )

        win_arp = (
            "Interface: 192.168.0.15 --- 0x8\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.0.1           c4-e9-84-12-aa-01     dynamic\n"
            "  192.168.0.255         ff-ff-ff-ff-ff-ff     static\n"
            "  224.0.0.22            01-00-5e-00-00-16     static\n"
        )
        self.assertEqual(
            collector.parse_arp_command_output(win_arp),
            [("192.168.0.1", "c4:e9:84:12:aa:01")],
        )

        mac_arp = "? (192.168.0.2) at a8:66:7f:4c:21:1 on en0 ifscope [ethernet]\n"
        self.assertEqual(
            collector.parse_arp_command_output(mac_arp),
            [("192.168.0.2", "a8:66:7f:4c:21:01")],
        )

    def test_allowlist_case_insensitive_dedup(self) -> None:
        with db.get_connection(self.db_path) as conn:
            db.add_allowlist_entry(conn, "process", "Chrome.exe", "first")
            db.add_allowlist_entry(conn, "process", "chrome.exe", "updated")
            entries = db.get_allowlist(conn)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["value"], "chrome.exe")
            self.assertEqual(entries[0]["note"], "updated")
            self.assertTrue(db.is_allowlisted(conn, "process", "CHROME.EXE"))


if __name__ == "__main__":
    unittest.main()
