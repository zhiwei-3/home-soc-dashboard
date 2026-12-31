"""SQLite storage layer (WAL mode) for the Home SOC Dashboard."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

import config

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT,
    hostname TEXT,
    vendor TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    trusted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    process_name TEXT NOT NULL,
    pid INTEGER,
    local_port INTEGER,
    remote_ip TEXT,
    remote_port INTEGER,
    status TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MED', 'HIGH')),
    src_ip TEXT,
    details TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS allowlist (
    entry_type TEXT NOT NULL CHECK (entry_type IN ('mac', 'process', 'ip')),
    value TEXT NOT NULL,
    note TEXT DEFAULT '',
    PRIMARY KEY (entry_type, value)
);

CREATE TABLE IF NOT EXISTS syslog_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT,
    facility INTEGER,
    severity_code INTEGER,
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MED', 'HIGH')),
    hostname TEXT,
    app_name TEXT,
    message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_connections_timestamp ON connections (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_connections_process ON connections (process_name);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_ack ON alerts (acknowledged);
CREATE INDEX IF NOT EXISTS idx_syslog_timestamp ON syslog_events (timestamp DESC);
"""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (second precision)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to lowercase colon-separated form."""
    cleaned = mac.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) == 6 and all(len(p) <= 2 for p in parts):
        return ":".join(p.zfill(2) for p in parts)
    return cleaned


@contextmanager
def get_connection(
    db_path: str | None = None,
    read_only: bool = False,
) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection with busy timeout and clean commit/close.

    WAL mode is configured once in `init_db()` so concurrent read requests never
    contend on `PRAGMA journal_mode=WAL;` write checks.
    """
    target = db_path or config.DB_PATH
    Path(target).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
        if not read_only and conn.in_transaction:
            conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | None = None) -> str:
    """Initialize soc.db with WAL mode, core tables, and query indexes."""
    target = db_path or config.DB_PATH
    with get_connection(target) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.executescript(SCHEMA_SQL)
    return target


def upsert_device(
    conn: sqlite3.Connection,
    mac: str,
    ip: str | None,
    hostname: str | None = None,
    vendor: str | None = None,
    seen_at: str | None = None,
) -> tuple[bool, dict[str, Any] | None]:
    """Insert or update a LAN device. Returns (is_new, previous_row_or_none)."""
    norm_mac = normalize_mac(mac)
    now = seen_at or utc_now_iso()

    row = conn.execute("SELECT * FROM devices WHERE mac = ?", (norm_mac,)).fetchone()
    if row is None:
        conn.execute(
            """
            INSERT INTO devices (mac, ip, hostname, vendor, first_seen, last_seen, trusted)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (norm_mac, ip, hostname or "", vendor or "", now, now),
        )
        return True, None

    previous = dict(row)
    new_hostname = hostname if hostname else previous.get("hostname", "")
    new_vendor = vendor if vendor else previous.get("vendor", "")
    conn.execute(
        """
        UPDATE devices
        SET ip = ?, hostname = ?, vendor = ?, last_seen = ?
        WHERE mac = ?
        """,
        (ip, new_hostname, new_vendor, now, norm_mac),
    )
    return False, previous


def insert_connections(conn: sqlite3.Connection, rows: list[dict[str, Any]]) -> int:
    """Bulk-insert socket snapshot rows into connections."""
    if not rows:
        return 0
    payload = [
        (
            r.get("timestamp") or utc_now_iso(),
            r.get("process_name") or "unknown",
            r.get("pid"),
            r.get("local_port"),
            r.get("remote_ip") or "",
            r.get("remote_port"),
            r.get("status") or "",
        )
        for r in rows
    ]
    conn.executemany(
        """
        INSERT INTO connections (
            timestamp, process_name, pid, local_port, remote_ip, remote_port, status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        payload,
    )
    return len(payload)


def insert_alert(
    conn: sqlite3.Connection,
    rule_name: str,
    severity: str,
    src_ip: str | None,
    details: str,
    timestamp: str | None = None,
) -> int:
    """Record a triggered alert and return its row ID."""
    sev = severity.upper()
    if sev not in ("LOW", "MED", "HIGH"):
        raise ValueError(f"Invalid severity: {severity}")
    cur = conn.execute(
        """
        INSERT INTO alerts (timestamp, rule_name, severity, src_ip, details, acknowledged)
        VALUES (?, ?, ?, ?, ?, 0)
        """,
        (timestamp or utc_now_iso(), rule_name, sev, src_ip or "", details),
    )
    return int(cur.lastrowid)


def is_allowlisted(conn: sqlite3.Connection, entry_type: str, value: str) -> bool:
    """Check whether a mac, process, or ip is present in the allowlist."""
    val = normalize_mac(value) if entry_type == "mac" else value.strip().lower()
    row = conn.execute(
        "SELECT 1 FROM allowlist WHERE entry_type = ? AND lower(value) = ?",
        (entry_type, val),
    ).fetchone()
    return row is not None


def add_allowlist_entry(
    conn: sqlite3.Connection, entry_type: str, value: str, note: str = ""
) -> None:
    """Add or update an entry in the allowlist table."""
    val = normalize_mac(value) if entry_type == "mac" else value.strip().lower()
    conn.execute(
        """
        INSERT INTO allowlist (entry_type, value, note)
        VALUES (?, ?, ?)
        ON CONFLICT(entry_type, value) DO UPDATE SET note = excluded.note
        """,
        (entry_type, val, note),
    )


def remove_allowlist_entry(
    conn: sqlite3.Connection, entry_type: str, value: str
) -> int:
    """Delete an entry from the allowlist table. Returns affected rows."""
    val = normalize_mac(value) if entry_type == "mac" else value.strip().lower()
    cur = conn.execute(
        "DELETE FROM allowlist WHERE entry_type = ? AND lower(value) = ?",
        (entry_type, val),
    )
    return cur.rowcount


def get_allowlist(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all allowlist entries sorted by type and value."""
    rows = conn.execute(
        "SELECT entry_type, value, note FROM allowlist ORDER BY entry_type, value"
    ).fetchall()
    return [dict(r) for r in rows]


def get_known_processes(conn: sqlite3.Connection) -> set[str]:
    """Return lowercase names of processes previously recorded in connections."""
    rows = conn.execute("SELECT DISTINCT lower(process_name) AS name FROM connections").fetchall()
    return {r["name"] for r in rows if r["name"]}


def get_gateway_mac(conn: sqlite3.Connection, gateway_ip: str) -> str | None:
    """Return the most recently seen MAC address for the given gateway IP."""
    row = conn.execute(
        "SELECT mac FROM devices WHERE ip = ? ORDER BY last_seen DESC LIMIT 1",
        (gateway_ip,),
    ).fetchone()
    return row["mac"] if row else None


def list_devices(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all discovered devices sorted by last_seen DESC."""
    rows = conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
    return [dict(r) for r in rows]


def toggle_device_trust(conn: sqlite3.Connection, mac: str) -> dict[str, Any] | None:
    """Toggle trusted flag (0 <-> 1) for a device and return the updated row."""
    norm_mac = normalize_mac(mac)
    row = conn.execute("SELECT * FROM devices WHERE mac = ?", (norm_mac,)).fetchone()
    if row is None:
        return None
    new_trusted = 0 if row["trusted"] else 1
    conn.execute(
        "UPDATE devices SET trusted = ? WHERE mac = ?",
        (new_trusted, norm_mac),
    )
    if new_trusted == 1:
        add_allowlist_entry(conn, "mac", norm_mac, row["hostname"] or row["ip"] or "Trusted device")
    else:
        remove_allowlist_entry(conn, "mac", norm_mac)
    updated = conn.execute("SELECT * FROM devices WHERE mac = ?", (norm_mac,)).fetchone()
    return dict(updated) if updated else None


def list_alerts(
    conn: sqlite3.Connection,
    limit: int = 50,
    acknowledged: int | None = None,
) -> list[dict[str, Any]]:
    """Return latest alerts, optionally filtered by acknowledged flag (0 or 1)."""
    if acknowledged is None:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM alerts WHERE acknowledged = ? ORDER BY id DESC LIMIT ?",
            (int(acknowledged), limit),
        ).fetchall()
    return [dict(r) for r in rows]


def acknowledge_alert(conn: sqlite3.Connection, alert_id: int) -> dict[str, Any] | None:
    """Mark an alert as acknowledged and return the updated row."""
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        return None
    conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
    updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    return dict(updated) if updated else None


def list_recent_connections(
    conn: sqlite3.Connection, limit: int = 50
) -> list[dict[str, Any]]:
    """Return latest host socket records."""
    rows = conn.execute(
        "SELECT * FROM connections ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def insert_syslog_event(
    conn: sqlite3.Connection,
    src_ip: str | None,
    facility: int | None,
    severity_code: int | None,
    severity: str,
    hostname: str | None,
    app_name: str | None,
    message: str,
    timestamp: str | None = None,
) -> int:
    """Persist a parsed router syslog message and return its row ID."""
    sev = severity.upper()
    if sev not in ("LOW", "MED", "HIGH"):
        sev = "LOW"
    cur = conn.execute(
        """
        INSERT INTO syslog_events (
            timestamp, src_ip, facility, severity_code, severity, hostname, app_name, message
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            timestamp or utc_now_iso(),
            src_ip or "",
            facility,
            severity_code,
            sev,
            hostname or "",
            app_name or "",
            message,
        ),
    )
    return int(cur.lastrowid)


def list_syslog_events(
    conn: sqlite3.Connection, limit: int = 50
) -> list[dict[str, Any]]:
    """Return latest router syslog records."""
    rows = conn.execute(
        "SELECT * FROM syslog_events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def cleanup_old_records(
    conn: sqlite3.Connection,
    retention_days: int | None = None,
    vacuum: bool = False,
) -> int:
    """Delete connection and syslog rows older than retention_days. Returns deleted row count."""
    days = config.RETENTION_DAYS if retention_days is None else retention_days
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur_conn = conn.execute("DELETE FROM connections WHERE timestamp < ?", (cutoff,))
    cur_sys = conn.execute("DELETE FROM syslog_events WHERE timestamp < ?", (cutoff,))
    deleted = cur_conn.rowcount + cur_sys.rowcount
    if vacuum and deleted > 0:
        conn.commit()
        conn.execute("VACUUM;")
    return deleted
