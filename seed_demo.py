"""Seed a SQLite database with realistic Home SOC demo data for UI previewing."""

from __future__ import annotations

import argparse
import random
from datetime import datetime, timedelta, timezone

import config
import db
import oui


def seed(db_path: str) -> None:
    db.init_db(db_path)
    now = datetime.now(timezone.utc)

    def ts(minutes_ago: int) -> str:
        return (now - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")

    raw_devices = [
        ("c4:e9:84:12:aa:01", "192.168.1.1", "gateway.lan", 4000, 1, 1),
        ("a8:66:7f:4c:21:10", "192.168.1.14", "workstation-pc", 3800, 1, 1),
        ("f0:18:98:77:b2:05", "192.168.1.22", "pixel-phone", 2900, 1, 1),
        ("b8:27:eb:91:33:44", "192.168.1.30", "nas-pi", 3600, 2, 1),
        ("7c:dd:90:51:8f:21", "192.168.1.48", "living-room-tv", 1500, 14, 0),
        ("d4:3d:7e:88:c1:90", "192.168.1.107", "", 6, 1, 0),
    ]

    connections = []
    procs = [
        ("chrome.exe", 8412, "142.250.190.46", 443, "ESTABLISHED"),
        ("code.exe", 11204, "140.82.121.4", 443, "ESTABLISHED"),
        ("onedrive.exe", 4420, "204.79.197.200", 443, "ESTABLISHED"),
        ("svchost.exe", 1560, "1.1.1.1", 53, "ESTABLISHED"),
        ("python.exe", 16308, "93.184.216.34", 4444, "ESTABLISHED"),
        ("node.exe", 9912, "", None, "LISTEN"),
    ]
    rng = random.Random(42)
    for hour_ago in range(11, -1, -1):
        count = rng.randint(5, 16)
        for _ in range(count):
            proc, pid, rip, rport, status = rng.choice(procs)
            mins_ago = hour_ago * 60 + rng.randint(1, 55) if hour_ago > 0 else rng.randint(0, 1)
            connections.append(
                {
                    "timestamp": ts(mins_ago),
                    "process_name": proc,
                    "pid": pid,
                    "local_port": rng.randint(49152, 65000) if status == "ESTABLISHED" else 3000,
                    "remote_ip": rip,
                    "remote_port": rport,
                    "status": status,
                }
            )

    alerts = [
        (ts(5), "NEW_DEVICE", "HIGH", "192.168.1.107", "Unknown device joined LAN: IP 192.168.1.107, MAC d4:3d:7e:88:c1:90.", 0),
        (ts(42), "RARE_OUTBOUND_PROC", "MED", "93.184.216.34", "New process 'python.exe' connected outbound to 93.184.216.34:4444 (non-standard port).", 0),
        (ts(140), "SENSITIVE_LISTEN", "MED", "0.0.0.0", "Process 'node.exe' opened wildcard listening socket on 0.0.0.0:3000.", 0),
        (ts(320), "NEW_DEVICE", "LOW", "192.168.1.48", "Guest TV re-announced DHCP lease on LAN.", 1),
    ]

    syslog_rows = [
        (ts(3), "192.168.1.1", 1, 6, "LOW", "gateway.lan", "dnsmasq-dhcp", "DHCPACK(br0) 192.168.1.107 d4:3d:7e:88:c1:90"),
        (ts(19), "192.168.1.1", 4, 4, "MED", "gateway.lan", "hostapd", "Repeated auth retry from station 7c:dd:90:51:8f:21"),
        (ts(58), "192.168.1.1", 4, 3, "HIGH", "gateway.lan", "firewall", "Blocked inbound TCP scan probe from 185.220.101.12:22"),
        (ts(125), "192.168.1.1", 1, 6, "LOW", "gateway.lan", "ntp", "Clock synchronized against pool.ntp.org"),
    ]

    with db.get_connection(db_path) as conn:
        for mac, ip, hostname, first_m, last_m, trusted in raw_devices:
            vendor = oui.lookup_vendor(mac)
            conn.execute(
                """
                INSERT OR REPLACE INTO devices (mac, ip, hostname, vendor, first_seen, last_seen, trusted)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (mac, ip, hostname, vendor, ts(first_m), ts(last_m), trusted),
            )
            if trusted:
                db.add_allowlist_entry(conn, "mac", mac, hostname or ip)

        db.insert_connections(conn, connections)

        for at, rule, sev, src, details, ack in alerts:
            conn.execute(
                """
                INSERT INTO alerts (timestamp, rule_name, severity, src_ip, details, acknowledged)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (at, rule, sev, src, details, ack),
            )

        for at, src_ip, fac, sev_code, sev, host, app_name, msg in syslog_rows:
            db.insert_syslog_event(
                conn,
                src_ip=src_ip,
                facility=fac,
                severity_code=sev_code,
                severity=sev,
                hostname=host,
                app_name=app_name,
                message=msg,
                timestamp=at,
            )

    print(f"Seeded demo SOC database at {db_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed demo data for the Home SOC dashboard")
    parser.add_argument("--db", default=config.DB_PATH, help="Target SQLite path")
    args = parser.parse_args()
    seed(args.db)
