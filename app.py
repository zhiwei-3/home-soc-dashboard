"""Phase 3 Flask web server and JSON API for the Home SOC Dashboard.

Binds to 127.0.0.1:5000 by default so other devices on the LAN cannot access your
network inventory until authentication is added.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from typing import Any

from flask import Flask, jsonify, render_template, request

import config
import db
import oui
from rules import calculate_risk_score


def _parse_iso_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        cleaned = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _is_online(last_seen: str | None, now: datetime, window_seconds: int) -> bool:
    dt = _parse_iso_utc(last_seen)
    if dt is None:
        return False
    return (now - dt).total_seconds() <= window_seconds


def _build_timeline(
    conn: Any, now: datetime, hours: int = 12
) -> dict[str, list[Any]]:
    """Build hourly connection and alert counts for the last N hours."""
    buckets: list[datetime] = []
    current_hour = now.replace(minute=0, second=0, microsecond=0)
    for offset in range(hours - 1, -1, -1):
        buckets.append(current_hour - timedelta(hours=offset))

    conn_counts = {b.strftime("%Y-%m-%dT%H"): 0 for b in buckets}
    alert_counts = {b.strftime("%Y-%m-%dT%H"): 0 for b in buckets}
    cutoff = buckets[0].strftime("%Y-%m-%dT%H:%M:%SZ")

    for row in conn.execute(
        """
        SELECT substr(timestamp, 1, 13) AS hour_key, COUNT(*) AS cnt
        FROM connections
        WHERE timestamp >= ?
        GROUP BY hour_key
        """,
        (cutoff,),
    ).fetchall():
        key = row["hour_key"]
        if key in conn_counts:
            conn_counts[key] = int(row["cnt"])

    for row in conn.execute(
        """
        SELECT substr(timestamp, 1, 13) AS hour_key, COUNT(*) AS cnt
        FROM alerts
        WHERE timestamp >= ?
        GROUP BY hour_key
        """,
        (cutoff,),
    ).fetchall():
        key = row["hour_key"]
        if key in alert_counts:
            alert_counts[key] = int(row["cnt"])

    return {
        "labels": [b.strftime("%H:00") for b in buckets],
        "connections": [conn_counts[b.strftime("%Y-%m-%dT%H")] for b in buckets],
        "alerts": [alert_counts[b.strftime("%Y-%m-%dT%H")] for b in buckets],
    }


def _enrich_device(dev: dict[str, Any], now: datetime) -> dict[str, Any]:
    """Attach computed display metadata (vendor backfill, gateway, MAC type, device type)."""
    mac = str(dev.get("mac") or "")
    ip = str(dev.get("ip") or "")
    hostname = str(dev.get("hostname") or "")
    vendor = str(dev.get("vendor") or "") or oui.lookup_vendor(mac)
    is_gateway = bool(ip and ip == config.GATEWAY_IP)
    is_rand = oui.is_randomized_mac(mac) if mac else False

    dev["vendor"] = vendor
    dev["online"] = _is_online(dev.get("last_seen"), now, config.ONLINE_WINDOW_SECONDS)
    dev["trusted"] = bool(dev.get("trusted"))
    dev["is_gateway"] = is_gateway
    dev["is_randomized_mac"] = is_rand
    dev["mac_type"] = "Randomized" if is_rand else "Factory"
    dev["device_type"] = oui.infer_device_type(vendor, hostname, is_gateway=is_gateway)
    return dev


def create_app(db_path: str | None = None) -> Flask:
    """Application factory creating a Flask instance wired to the given SQLite DB."""
    app = Flask(__name__)
    target_db = db.init_db(db_path)
    app.config["SOC_DB_PATH"] = target_db

    @app.route("/")
    def index() -> str:
        return render_template(
            "index.html",
            poll_interval_ms=config.DASHBOARD_POLL_MS,
            subnet_cidr=config.SUBNET_CIDR,
            gateway_ip=config.GATEWAY_IP,
        )

    @app.route("/api/summary", methods=["GET"])
    def api_summary() -> Any:
        now = datetime.now(timezone.utc)
        cutoff_24h = (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
        recent_socket_cutoff = (now - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")

        with db.get_connection(app.config["SOC_DB_PATH"], read_only=True) as conn:
            devices = db.list_devices(conn)
            online_devices = sum(
                1 for d in devices if _is_online(d.get("last_seen"), now, config.ONLINE_WINDOW_SECONDS)
            )
            trusted_devices = sum(1 for d in devices if d.get("trusted"))

            # Prefer sockets from the latest minute; fallback to latest timestamp batch
            active_outbound = conn.execute(
                """
                SELECT COUNT(*) FROM connections
                WHERE timestamp >= ?
                  AND status = 'ESTABLISHED'
                  AND remote_ip != ''
                """,
                (recent_socket_cutoff,),
            ).fetchone()[0]

            if active_outbound == 0:
                latest_ts_row = conn.execute(
                    "SELECT MAX(timestamp) AS max_ts FROM connections"
                ).fetchone()
                latest_ts = latest_ts_row["max_ts"] if latest_ts_row else None
                if latest_ts:
                    active_outbound = conn.execute(
                        """
                        SELECT COUNT(*) FROM connections
                        WHERE timestamp = ?
                          AND status = 'ESTABLISHED'
                          AND remote_ip != ''
                        """,
                        (latest_ts,),
                    ).fetchone()[0]

            open_alerts_rows = conn.execute(
                """
                SELECT * FROM alerts
                WHERE acknowledged = 0 AND timestamp >= ?
                ORDER BY id DESC
                """,
                (cutoff_24h,),
            ).fetchall()
            open_alerts = [dict(r) for r in open_alerts_rows]

            severity_counts = {"HIGH": 0, "MED": 0, "LOW": 0}
            for alert in open_alerts:
                sev = str(alert.get("severity", "LOW")).upper()
                if sev in severity_counts:
                    severity_counts[sev] += 1

            timeline = _build_timeline(conn, now, hours=12)

        return jsonify(
            {
                "online_devices": online_devices,
                "total_devices": len(devices),
                "trusted_devices": trusted_devices,
                "untrusted_devices": len(devices) - trusted_devices,
                "active_outbound_sockets": int(active_outbound),
                "open_alerts_24h": len(open_alerts),
                "max_risk_score": calculate_risk_score(open_alerts),
                "severity_counts": severity_counts,
                "timeline": timeline,
                "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )

    @app.route("/api/devices", methods=["GET"])
    def api_devices() -> Any:
        now = datetime.now(timezone.utc)
        with db.get_connection(app.config["SOC_DB_PATH"], read_only=True) as conn:
            devices = db.list_devices(conn)
        for dev in devices:
            _enrich_device(dev, now)
        return jsonify({"devices": devices})

    @app.route("/api/devices/<path:mac>/trust", methods=["POST"])
    def api_toggle_device_trust(mac: str) -> Any:
        now = datetime.now(timezone.utc)
        with db.get_connection(app.config["SOC_DB_PATH"]) as conn:
            updated = db.toggle_device_trust(conn, mac)
        if updated is None:
            return jsonify({"error": "Device not found"}), 404
        _enrich_device(updated, now)
        return jsonify({"device": updated})

    @app.route("/api/alerts", methods=["GET"])
    def api_alerts() -> Any:
        ack_param = request.args.get("acknowledged")
        limit_raw = request.args.get("limit", "50")
        try:
            limit = max(1, min(200, int(limit_raw)))
        except ValueError:
            limit = 50

        ack_filter: int | None = None
        if ack_param in {"0", "1"}:
            ack_filter = int(ack_param)

        with db.get_connection(app.config["SOC_DB_PATH"], read_only=True) as conn:
            alerts = db.list_alerts(conn, limit=limit, acknowledged=ack_filter)
        for alert in alerts:
            alert["acknowledged"] = bool(alert.get("acknowledged"))
        return jsonify({"alerts": alerts})

    @app.route("/api/alerts/<int:alert_id>/ack", methods=["POST"])
    def api_ack_alert(alert_id: int) -> Any:
        with db.get_connection(app.config["SOC_DB_PATH"]) as conn:
            updated = db.acknowledge_alert(conn, alert_id)
        if updated is None:
            return jsonify({"error": "Alert not found"}), 404
        updated["acknowledged"] = bool(updated.get("acknowledged"))
        return jsonify({"alert": updated})

    @app.route("/api/connections/recent", methods=["GET"])
    def api_recent_connections() -> Any:
        limit_raw = request.args.get("limit", "50")
        try:
            limit = max(1, min(200, int(limit_raw)))
        except ValueError:
            limit = 50
        with db.get_connection(app.config["SOC_DB_PATH"], read_only=True) as conn:
            connections = db.list_recent_connections(conn, limit=limit)
        return jsonify({"connections": connections})

    @app.route("/api/allowlist", methods=["GET"])
    def api_allowlist() -> Any:
        with db.get_connection(app.config["SOC_DB_PATH"], read_only=True) as conn:
            entries = db.get_allowlist(conn)
        return jsonify({"allowlist": entries})

    @app.route("/api/syslog", methods=["GET"])
    def api_syslog() -> Any:
        limit_raw = request.args.get("limit", "50")
        try:
            limit = max(1, min(200, int(limit_raw)))
        except ValueError:
            limit = 50
        with db.get_connection(app.config["SOC_DB_PATH"], read_only=True) as conn:
            events = db.list_syslog_events(conn, limit=limit)
        return jsonify({"events": events})

    @app.route("/api/digest", methods=["GET"])
    def api_digest() -> Any:
        from digest import build_digest_data, format_digest_message

        hours_raw = request.args.get("hours", "24")
        try:
            hours = max(1, min(168, int(hours_raw)))
        except ValueError:
            hours = 24
        with db.get_connection(app.config["SOC_DB_PATH"], read_only=True) as conn:
            data = build_digest_data(conn, hours=hours)
        return jsonify({"digest": data, "text": format_digest_message(data)})

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Home SOC Flask Dashboard")
    parser.add_argument("--db", default=config.DB_PATH, help="Path to SQLite database")
    parser.add_argument("--port", type=int, default=config.FLASK_PORT, help="Port to bind on 127.0.0.1")
    args = parser.parse_args()

    app = create_app(db_path=args.db)
    app.run(host=config.FLASK_HOST, port=args.port, debug=False)


if __name__ == "__main__":
    main()
