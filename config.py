"""Configuration settings for the Lightweight Home SOC Dashboard."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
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


def detect_local_network() -> tuple[str, str | None, str | None]:
    """Detect the active local IPv4 subnet CIDR, interface name, and host IP.

    Returns `(subnet_cidr, interface_name_or_none, host_ip_or_none)`.
    Uses a non-sending UDP route probe + psutil interface lookup so it works
    offline on Windows, macOS, and Linux.
    """
    local_ip: str | None = None
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
    except OSError:
        local_ip = None
    finally:
        sock.close()

    try:
        import psutil

        addrs = psutil.net_if_addrs()
        candidates: list[tuple[str, str, str]] = []
        for iface_name, iface_addrs in addrs.items():
            for addr in iface_addrs:
                if addr.family != socket.AF_INET or not addr.address or not addr.netmask:
                    continue
                if addr.address.startswith("127.") or addr.address.startswith("169.254."):
                    continue
                candidates.append((iface_name, addr.address, addr.netmask))

        # Prefer the interface that matches the default-route local IP
        if local_ip:
            for iface_name, ip, mask in candidates:
                if ip == local_ip:
                    net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                    return str(net), iface_name, ip

        # Fallback: first non-loopback, non-link-local IPv4 interface
        if candidates:
            iface_name, ip, mask = candidates[0]
            net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
            return str(net), iface_name, ip
    except Exception:
        pass

    if local_ip and not local_ip.startswith("127."):
        net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
        return str(net), None, local_ip

    return "192.168.1.0/24", None, None


def detect_default_gateway(subnet_cidr: str) -> str:
    """Detect the IPv4 default gateway across Linux, Windows, and macOS."""
    # Linux: /proc/net/route
    route_file = Path("/proc/net/route")
    if route_file.is_file():
        try:
            for line in route_file.read_text(encoding="utf-8").splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    gw_hex = parts[2]
                    if len(gw_hex) == 8:
                        octets = [str(int(gw_hex[i : i + 2], 16)) for i in (6, 4, 2, 0)]
                        gw = ".".join(octets)
                        if gw != "0.0.0.0":
                            return gw
        except (OSError, ValueError):
            pass

    # Cross-platform fallback via `route` command (Windows / macOS)
    if os.name == "nt":
        try:
            out = subprocess.check_output(
                ["route", "print", "0.0.0.0"], text=True, stderr=subprocess.DEVNULL, timeout=3
            )
            for line in out.splitlines():
                m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    return m.group(1)
        except Exception:
            pass
    else:
        try:
            out = subprocess.check_output(
                ["route", "-n", "get", "default"], text=True, stderr=subprocess.DEVNULL, timeout=3
            )
            m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        except Exception:
            pass

    # Final fallback: first usable host in the subnet (usually .1)
    try:
        net = ipaddress.IPv4Network(subnet_cidr, strict=False)
        first_host = next(net.hosts(), None)
        if first_host:
            return str(first_host)
    except ValueError:
        pass
    return "192.168.1.1"


_load_dotenv_if_present(BASE_DIR / ".env")

# Storage
_raw_db_path = os.getenv("SOC_DB_PATH", "soc.db")
DB_PATH = str(
    Path(_raw_db_path) if Path(_raw_db_path).is_absolute() else BASE_DIR / _raw_db_path
)

# Network scope (auto-detected unless explicitly set in .env)
_detected_subnet, _detected_iface, _detected_ip = detect_local_network()
_raw_subnet = os.getenv("SOC_SUBNET_CIDR", "auto").strip()
SUBNET_CIDR = _detected_subnet if not _raw_subnet or _raw_subnet.lower() == "auto" else _raw_subnet
NETWORK_INTERFACE = _detected_iface
HOST_IP = _detected_ip

_raw_gateway = os.getenv("SOC_GATEWAY_IP", "auto").strip()
GATEWAY_IP = (
    detect_default_gateway(SUBNET_CIDR)
    if not _raw_gateway or _raw_gateway.lower() == "auto"
    else _raw_gateway
)

# Collector intervals (seconds)
ARP_SCAN_INTERVAL = int(os.getenv("SOC_ARP_INTERVAL", "60"))
ARP_TIMEOUT = float(os.getenv("SOC_ARP_TIMEOUT", "2.0"))
RESOLVE_NAMES = os.getenv("SOC_RESOLVE_NAMES", "1").strip().lower() in {"1", "true", "yes"}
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
