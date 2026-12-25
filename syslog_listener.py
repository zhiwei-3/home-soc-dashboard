"""Phase 4 optional UDP Syslog listener for router logs (default port 514).

Supports lightweight RFC 3164 and RFC 5424 parsing using only Python stdlib.
Run standalone:
    python syslog_listener.py --port 514
Or embed inside collector.py:
    python collector.py --enable-syslog
"""

from __future__ import annotations

import argparse
import logging
import re
import signal
import socket
import sys
import threading
from typing import Any

import alerter
import config
import db
from rules import AlertEvent

logger = logging.getLogger("home_soc.syslog")

_PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.DOTALL)
_RFC5424_RE = re.compile(
    r"^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", re.DOTALL
)
_RFC3164_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[\d+\])?:\s*(.*)$",
    re.DOTALL,
)
_SECURITY_KEYWORDS = (
    "arp spoof",
    "deauth",
    "brute force",
    "auth fail",
    "login failed",
    "intrusion",
    "port scan",
    "dos attack",
    "syn flood",
)


def map_syslog_severity(severity_code: int | None) -> str:
    """Map RFC 5424 severity code (0=emerg .. 7=debug) to LOW/MED/HIGH."""
    if severity_code is None:
        return "LOW"
    if severity_code <= 3:
        return "HIGH"
    if severity_code == 4:
        return "MED"
    return "LOW"


def parse_syslog_message(raw: bytes | str, src_ip: str = "") -> dict[str, Any]:
    """Parse a raw UDP syslog datagram (RFC 3164, RFC 5424, or plain text)."""
    text = (
        raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    ).strip().replace("\x00", "")

    facility: int | None = None
    severity_code: int | None = None
    hostname = ""
    app_name = ""
    message = text

    pri_match = _PRI_RE.match(text)
    if pri_match:
        pri = int(pri_match.group(1))
        facility = pri >> 3
        severity_code = pri & 0x07
        body = pri_match.group(2).strip()
    else:
        body = text

    rfc5424 = _RFC5424_RE.match(body)
    if rfc5424 and rfc5424.group(1).isdigit() and "T" in rfc5424.group(2):
        hostname = "" if rfc5424.group(3) == "-" else rfc5424.group(3)
        app_name = "" if rfc5424.group(4) == "-" else rfc5424.group(4)
        msg_body = rfc5424.group(7).strip()
        msg_body = re.sub(r"^(?:-\s+|(?:\[[^\]]+\])+\s*)", "", msg_body)
        message = msg_body.strip()
    else:
        rfc3164 = _RFC3164_RE.match(body)
        if rfc3164:
            hostname = rfc3164.group(2)
            app_name = rfc3164.group(3)
            message = rfc3164.group(4).strip()
        else:
            message = body

    severity = map_syslog_severity(severity_code)
    return {
        "timestamp": db.utc_now_iso(),
        "src_ip": src_ip,
        "facility": facility,
        "severity_code": severity_code,
        "severity": severity,
        "hostname": hostname,
        "app_name": app_name,
        "message": message or text,
    }


def _should_escalate(parsed: dict[str, Any]) -> bool:
    """Return True if a router syslog message warrants raising a SOC alert."""
    if parsed.get("severity") == "HIGH":
        return True
    msg_l = str(parsed.get("message", "")).lower()
    return any(keyword in msg_l for keyword in _SECURITY_KEYWORDS)


def process_syslog_datagram(
    db_path: str,
    raw: bytes | str,
    src_ip: str,
    alert_mgr: alerter.AlertManager | None = None,
    escalate_high: bool = True,
) -> dict[str, Any]:
    """Parse, persist, and optionally escalate a single incoming syslog datagram."""
    parsed = parse_syslog_message(raw, src_ip=src_ip)
    with db.get_connection(db_path) as conn:
        event_id = db.insert_syslog_event(
            conn,
            src_ip=parsed["src_ip"],
            facility=parsed["facility"],
            severity_code=parsed["severity_code"],
            severity=parsed["severity"],
            hostname=parsed["hostname"],
            app_name=parsed["app_name"],
            message=parsed["message"],
            timestamp=parsed["timestamp"],
        )
        parsed["id"] = event_id

        if escalate_high and alert_mgr is not None and _should_escalate(parsed):
            prefix = f"{parsed['app_name']}: " if parsed.get("app_name") else ""
            host_label = parsed.get("hostname") or src_ip or "router"
            event = AlertEvent(
                rule_name="ROUTER_SYSLOG",
                severity="HIGH" if parsed["severity"] == "HIGH" else "MED",
                src_ip=src_ip or host_label,
                details=f"[{host_label}] {prefix}{parsed['message'][:220]}",
            )
            alert_mgr.dispatch(conn, event)

    return parsed


class SyslogServer:
    """Threaded UDP Syslog receiver that can run standalone or alongside collector.py."""

    def __init__(
        self,
        db_path: str,
        host: str | None = None,
        port: int | None = None,
        escalate_high: bool | None = None,
        alert_mgr: alerter.AlertManager | None = None,
    ) -> None:
        self.db_path = db.init_db(db_path)
        self.host = config.SYSLOG_HOST if host is None else host
        self.port = config.SYSLOG_PORT if port is None else port
        self.escalate_high = (
            config.SYSLOG_ALERT_ON_HIGH if escalate_high is None else escalate_high
        )
        self.alert_mgr = alert_mgr or alerter.AlertManager()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self.bound_port: int | None = None

    def bind(self) -> bool:
        """Bind the UDP socket. Returns False cleanly if port/privileges fail."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.5)
        try:
            sock.bind((self.host, self.port))
        except PermissionError:
            sock.close()
            logger.warning(
                "Syslog UDP port %d requires elevated privileges (Admin/root). "
                "Try SOC_SYSLOG_PORT=1514 or run elevated.",
                self.port,
            )
            return False
        except OSError as exc:
            sock.close()
            logger.warning("Could not bind Syslog listener on %s:%d: %s", self.host, self.port, exc)
            return False

        self._sock = sock
        self.bound_port = sock.getsockname()[1]
        logger.info("Syslog listener bound to udp://%s:%d", self.host, self.bound_port)
        return True

    def serve_forever(self) -> None:
        """Block and receive UDP syslog packets until stop() is called."""
        if self._sock is None and not self.bind():
            return
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            src_ip = addr[0] if addr else ""
            try:
                process_syslog_datagram(
                    self.db_path,
                    data,
                    src_ip=src_ip,
                    alert_mgr=self.alert_mgr,
                    escalate_high=self.escalate_high,
                )
            except Exception as exc:
                logger.warning("Failed to process syslog packet from %s: %s", src_ip, exc)

    def start_background(self) -> bool:
        """Bind and launch the UDP listener on a daemon thread."""
        if not self.bind():
            return False
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self.serve_forever, name="home-soc-syslog", daemon=True
        )
        self._thread.start()
        return True

    def stop(self) -> None:
        """Signal the listener loop to exit and close the UDP socket."""
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    parser = argparse.ArgumentParser(description="Home SOC UDP Syslog listener")
    parser.add_argument("--db", default=config.DB_PATH, help="Path to SQLite database")
    parser.add_argument("--host", default=config.SYSLOG_HOST, help="Bind interface")
    parser.add_argument("--port", type=int, default=config.SYSLOG_PORT, help="UDP port (default 514)")
    parser.add_argument(
        "--no-alert", action="store_true", help="Store logs without escalating to SOC alerts"
    )
    args = parser.parse_args(argv)

    server = SyslogServer(
        db_path=args.db,
        host=args.host,
        port=args.port,
        escalate_high=not args.no_alert,
    )

    def _stop(_sig: int, _frame: Any) -> None:
        logger.info("Stopping Syslog listener...")
        server.stop()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
