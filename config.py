"""Configuration settings for the Lightweight Home SOC Dashboard."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv_if_present(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from a local .env file without extra dependencies."""
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError:
        pass


_load_dotenv_if_present(BASE_DIR / ".env")

# Storage
_raw_db_path = os.getenv("SOC_DB_PATH", "soc.db")
DB_PATH = str(
    Path(_raw_db_path) if Path(_raw_db_path).is_absolute() else BASE_DIR / _raw_db_path
)

# Network scope
SUBNET_CIDR = os.getenv("SOC_SUBNET_CIDR", "192.168.1.0/24")
GATEWAY_IP = os.getenv("SOC_GATEWAY_IP", "192.168.1.1")

# Collector intervals (seconds)
ARP_SCAN_INTERVAL = int(os.getenv("SOC_ARP_INTERVAL", "60"))
ARP_TIMEOUT = float(os.getenv("SOC_ARP_TIMEOUT", "2.0"))
SOCKET_POLL_INTERVAL = int(os.getenv("SOC_SOCKET_INTERVAL", "10"))
RETENTION_DAYS = int(os.getenv("SOC_RETENTION_DAYS", "7"))
RETENTION_CHECK_INTERVAL = int(os.getenv("SOC_RETENTION_INTERVAL", "86400"))
ONLINE_WINDOW_SECONDS = int(os.getenv("SOC_ONLINE_WINDOW", "180"))

# Detection thresholds
STANDARD_OUTBOUND_PORTS = frozenset({80, 443, 53})
PORT_SCAN_THRESHOLD = int(os.getenv("SOC_PORT_SCAN_THRESHOLD", "15"))
PORT_SCAN_WINDOW_SECONDS = int(os.getenv("SOC_PORT_SCAN_WINDOW", "10"))

# Alerting & Telegram
ALERT_COOLDOWN_SECONDS = int(os.getenv("SOC_ALERT_COOLDOWN", "600"))
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
TELEGRAM_MIN_SEVERITY = os.getenv("TELEGRAM_MIN_SEVERITY", "HIGH").strip().upper()

# Flask dashboard (localhost-only by default for safety)
FLASK_HOST = "127.0.0.1"
FLASK_PORT = int(os.getenv("SOC_PORT", "5000"))
DASHBOARD_POLL_MS = 5000

# Phase 4: Router Syslog listener (enabled by default; UDP 514)
SYSLOG_ENABLED = os.getenv("SOC_SYSLOG_ENABLED", "1").strip().lower() in {"1", "true", "yes"}
SYSLOG_HOST = os.getenv("SOC_SYSLOG_HOST", "0.0.0.0").strip()
SYSLOG_PORT = int(os.getenv("SOC_SYSLOG_PORT", "514"))
SYSLOG_ALERT_ON_HIGH = os.getenv("SOC_SYSLOG_ALERT_ON_HIGH", "1").strip().lower() in {
    "1",
    "true",
    "yes",
}

# Phase 4: Daily Telegram digest (enabled by default; UTC hour 0-23)
DIGEST_ENABLED = os.getenv("SOC_DIGEST_ENABLED", "1").strip().lower() in {"1", "true", "yes"}
DIGEST_HOUR_UTC = int(os.getenv("SOC_DIGEST_HOUR_UTC", "8"))
