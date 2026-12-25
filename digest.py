"""Phase 4 daily Telegram digest summarizing new devices, top processes, and alerts.

Run standalone (e.g., via Windows Task Scheduler or cron):
    python digest.py
Preview without sending to Telegram:
    python digest.py --dry-run
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import alerter
import config
import db

logger = logging.getLogger("home_soc.digest")


def build_digest_data(conn: Any, hours: int = 24, now: datetime | None = None) -> dict[str, Any]:
    """Aggregate new devices, top talking processes, alerts, and syslog stats."""
    ref_now = now or datetime.now(timezone.utc)
    cutoff = (ref_now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    new_devices = [
        dict(row)
        for row in conn.execute(
            """
            SELECT mac, ip, hostname, vendor, first_seen, trusted
            FROM devices
            WHERE first_seen >= ?
            ORDER BY first_seen DESC
            LIMIT 10
            """,
            (cutoff,),
        ).fetchall()
    ]

    total_new_devices = int(
        conn.execute("SELECT COUNT(*) FROM devices WHERE first_seen >= ?", (cutoff,)).fetchone()[0]
    )

    top_processes = [
        {"process_name": row["process_name"], "connections": int(row["cnt"])}
        for row in conn.execute(
            """
            SELECT process_name, COUNT(*) AS cnt
            FROM connections
            WHERE timestamp >= ?
              AND status = 'ESTABLISHED'
              AND remote_ip != ''
            GROUP BY process_name
            ORDER BY cnt DESC
            LIMIT 5
            """,
            (cutoff,),
        ).fetchall()
    ]

    alert_counts = {"HIGH": 0, "MED": 0, "LOW": 0, "total": 0, "open": 0}
    for row in conn.execute(
        """
        SELECT severity, acknowledged, COUNT(*) AS cnt
        FROM alerts
        WHERE timestamp >= ?
        GROUP BY severity, acknowledged
        """,
        (cutoff,),
    ).fetchall():
        sev = str(row["severity"]).upper()
        cnt = int(row["cnt"])
        if sev in alert_counts:
            alert_counts[sev] += cnt
        alert_counts["total"] += cnt
        if not row["acknowledged"]:
            alert_counts["open"] += cnt

    syslog_stats = {"total": 0, "high": 0}
    try:
        sys_row = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) AS high_cnt
            FROM syslog_events
            WHERE timestamp >= ?
            """,
            (cutoff,),
        ).fetchone()
        if sys_row:
            syslog_stats["total"] = int(sys_row["total"] or 0)
            syslog_stats["high"] = int(sys_row["high_cnt"] or 0)
    except Exception:
        pass

    return {
        "window_hours": hours,
        "generated_at": ref_now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_new_devices": total_new_devices,
        "new_devices": new_devices,
        "top_processes": top_processes,
        "alert_counts": alert_counts,
        "syslog_stats": syslog_stats,
    }


def format_digest_message(data: dict[str, Any]) -> str:
    """Format aggregated digest stats as a concise mobile-friendly Telegram summary."""
    hours = data["window_hours"]
    alerts = data["alert_counts"]
    lines = [
        f"[Home SOC] Daily Digest (last {hours}h)",
        f"Generated: {data['generated_at']}",
        "",
        f"Alerts: {alerts['total']} total ({alerts['open']} open) | "
        f"HIGH {alerts['HIGH']} · MED {alerts['MED']} · LOW {alerts['LOW']}",
        f"New Devices: {data['total_new_devices']}",
    ]

    if data["new_devices"]:
        for dev in data["new_devices"][:5]:
            label = dev.get("hostname") or dev.get("ip") or dev["mac"]
            vendor = f" [{dev['vendor']}]" if dev.get("vendor") else ""
            lines.append(f"  - {label} ({dev['mac']}){vendor}")
        if data["total_new_devices"] > 5:
            lines.append(f"  - …and {data['total_new_devices'] - 5} more")

    lines.append("")
    lines.append("Top Talking Processes:")
    if data["top_processes"]:
        for proc in data["top_processes"]:
            lines.append(f"  - {proc['process_name']}: {proc['connections']} snapshot(s)")
    else:
        lines.append("  - None recorded")

    sys_stats = data.get("syslog_stats", {})
    if sys_stats.get("total", 0) > 0:
        lines.append("")
        lines.append(
            f"Router Syslog: {sys_stats['total']} event(s) ({sys_stats['high']} high-severity)"
        )

    return "\n".join(lines)


def send_daily_digest(
    db_path: str | None = None,
    hours: int = 24,
    dry_run: bool = False,
    sender: Callable[[str], bool] | None = None,
) -> dict[str, Any]:
    """Build and optionally push the daily Home SOC digest via Telegram."""
    target_db = db.init_db(db_path)
    with db.get_connection(target_db) as conn:
        data = build_digest_data(conn, hours=hours)

    message = format_digest_message(data)
    sent = False
    if not dry_run:
        send_fn = sender or alerter.send_telegram_message
        sent = bool(send_fn(message))
        logger.info("Daily digest generated (sent=%s).", sent)

    return {"data": data, "message": message, "sent_telegram": sent}


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    parser = argparse.ArgumentParser(description="Home SOC daily Telegram digest")
    parser.add_argument("--db", default=config.DB_PATH, help="Path to SQLite database")
    parser.add_argument("--hours", type=int, default=24, help="Lookback window in hours")
    parser.add_argument("--dry-run", action="store_true", help="Print digest without sending")
    args = parser.parse_args(argv)

    result = send_daily_digest(db_path=args.db, hours=args.hours, dry_run=args.dry_run)
    print(result["message"])
    if not args.dry_run and not result["sent_telegram"]:
        print("\n(Digest not delivered — check TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
