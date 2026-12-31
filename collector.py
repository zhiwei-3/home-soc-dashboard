"""Phase 1 telemetry collector: Scapy ARP sweeps and psutil host socket polling.

Run in a dedicated terminal (elevated/Administrator on Windows for full PID & packet access):
    python collector.py
"""

from __future__ import annotations

import argparse
import logging
import re
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

import alerter
import config
import db
import digest
import oui
from rules import RuleEngine

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("home_soc.collector")

_RUNNING = True


def _handle_signal(signum: int, _frame: Any) -> None:
    global _RUNNING
    logger.info("Received signal %s; shutting down collector cleanly...", signum)
    _RUNNING = False


_HOSTNAME_CACHE: dict[str, tuple[float, str]] = {}
_HOSTNAME_HIT_TTL = 1800.0  # 30 minutes
_HOSTNAME_MISS_TTL = 600.0  # 10 minutes


def _reverse_dns_lookup(ip: str) -> str:
    try:
        hostname, _aliases, _addrs = socket.gethostbyaddr(ip)
        return hostname.strip()
    except (socket.herror, socket.gaierror, OSError):
        return ""


def _netbios_lookup(ip: str) -> str:
    """Best-effort NetBIOS name lookup on Windows for LAN PCs without reverse DNS."""
    if sys.platform != "win32":
        return ""
    try:
        output = subprocess.check_output(
            ["nbtstat", "-A", ip],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        for line in output.splitlines():
            match = re.match(r"^\s*([A-Za-z0-9_-]{1,15})\s+<00>\s+UNIQUE", line)
            if match:
                return match.group(1).strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    return ""


def resolve_hostname(ip: str, use_cache: bool = True) -> str:
    """Best-effort cached hostname lookup (reverse DNS, then NetBIOS on Windows)."""
    if not ip:
        return ""
    now = time.monotonic()
    if use_cache and ip in _HOSTNAME_CACHE:
        expires_at, cached_name = _HOSTNAME_CACHE[ip]
        if now < expires_at:
            return cached_name

    hostname = _reverse_dns_lookup(ip)
    if not hostname:
        hostname = _netbios_lookup(ip)

    if use_cache:
        ttl = _HOSTNAME_HIT_TTL if hostname else _HOSTNAME_MISS_TTL
        _HOSTNAME_CACHE[ip] = (now + ttl, hostname)
    return hostname


def _is_valid_unicast_mac(mac: str) -> bool:
    """Return True if mac is a valid non-zero, non-broadcast, non-multicast MAC."""
    norm = db.normalize_mac(mac)
    parts = norm.split(":")
    if len(parts) != 6:
        return False
    if norm in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
        return False
    try:
        first_octet = int(parts[0], 16)
        if any(not (0 <= int(p, 16) <= 255) for p in parts):
            return False
    except ValueError:
        return False
    return (first_octet & 0x01) == 0


def parse_proc_net_arp(text: str) -> list[tuple[str, str]]:
    """Parse Linux /proc/net/arp content into (ip, mac) tuples."""
    entries: list[tuple[str, str]] = []
    lines = text.splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, _hw_type, flags, mac = parts[0], parts[1], parts[2], parts[3]
        if flags == "0x0":
            continue
        norm_mac = db.normalize_mac(mac)
        if _is_valid_unicast_mac(norm_mac):
            entries.append((ip, norm_mac))
    return entries


def parse_arp_command_output(text: str) -> list[tuple[str, str]]:
    """Parse `arp -a` output from Windows, macOS, or Linux into (ip, mac) tuples."""
    entries: list[tuple[str, str]] = []
    # Windows:  192.168.1.1    c4-e9-84-12-aa-01   dynamic
    # macOS/Unix: ? (192.168.1.1) at c4:e9:84:12:aa:1 on en0 ...
    pattern = re.compile(
        r"(?:\()?(\d{1,3}(?:\.\d{1,3}){3})(?:\))?\s+(?:at\s+)?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})"
    )
    for line in text.splitlines():
        match = pattern.search(line)
        if not match:
            continue
        ip, raw_mac = match.group(1), match.group(2)
        norm_mac = db.normalize_mac(raw_mac)
        if _is_valid_unicast_mac(norm_mac):
            entries.append((ip, norm_mac))
    return entries


def read_arp_cache(resolve_names: bool | None = None) -> list[dict[str, str]]:
    """Read online LAN neighbors from the OS ARP table (works without Npcap/Admin)."""
    should_resolve = config.RESOLVE_NAMES if resolve_names is None else resolve_names
    raw_pairs: list[tuple[str, str]] = []

    proc_arp = Path("/proc/net/arp")
    if proc_arp.is_file():
        try:
            raw_pairs = parse_proc_net_arp(proc_arp.read_text(encoding="utf-8"))
        except OSError:
            raw_pairs = []

    if not raw_pairs:
        try:
            output = subprocess.check_output(
                ["arp", "-a"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=4,
            )
            raw_pairs = parse_arp_command_output(output)
        except (OSError, subprocess.SubprocessError):
            raw_pairs = []

    seen_at = db.utc_now_iso()
    deduped: dict[str, dict[str, str]] = {}
    for ip, mac in raw_pairs:
        if mac in deduped:
            continue
        deduped[mac] = {
            "mac": mac,
            "ip": ip,
            "hostname": resolve_hostname(ip) if should_resolve else "",
            "vendor": oui.lookup_vendor(mac),
            "seen_at": seen_at,
        }
    return list(deduped.values())


def discover_devices_arp(
    subnet_cidr: str | None = None,
    timeout: float | None = None,
    resolve_names: bool | None = None,
) -> list[dict[str, str]]:
    """Run an active Scapy ARP sweep, falling back to the OS ARP cache when needed."""
    cidr = subnet_cidr or config.SUBNET_CIDR
    wait = config.ARP_TIMEOUT if timeout is None else timeout
    should_resolve = config.RESOLVE_NAMES if resolve_names is None else resolve_names

    discovered: list[dict[str, str]] = []
    scapy_failed = False

    try:
        from scapy.all import ARP, Ether, conf, srp  # type: ignore

        conf.verb = 0
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
        srp_kwargs: dict[str, Any] = {"timeout": wait, "verbose": False}
        if config.NETWORK_INTERFACE and subnet_cidr is None:
            srp_kwargs["iface"] = config.NETWORK_INTERFACE

        answered, _unanswered = srp(packet, **srp_kwargs)
        seen_at = db.utc_now_iso()
        seen_macs: set[str] = set()
        for _sent, received in answered:
            ip = str(received.psrc)
            mac = db.normalize_mac(str(received.hwsrc))
            if not _is_valid_unicast_mac(mac) or mac in seen_macs:
                continue
            seen_macs.add(mac)
            discovered.append(
                {
                    "mac": mac,
                    "ip": ip,
                    "hostname": resolve_hostname(ip) if should_resolve else "",
                    "vendor": oui.lookup_vendor(mac),
                    "seen_at": seen_at,
                }
            )
    except ImportError as exc:
        scapy_failed = True
        logger.warning("Scapy is not installed (%s). Using OS ARP cache fallback.", exc)
    except PermissionError:
        scapy_failed = True
        logger.warning(
            "ARP sweep requires elevated privileges (Administrator + Npcap on Windows, "
            "or sudo/CAP_NET_RAW on Linux). Using OS ARP cache fallback."
        )
    except (OSError, RuntimeError) as exc:
        scapy_failed = True
        logger.warning("ARP sweep failed on %s: %s. Using OS ARP cache fallback.", cidr, exc)

    if not discovered:
        cached = read_arp_cache(resolve_names=should_resolve)
        if cached:
            source = "OS ARP cache" if scapy_failed else "OS ARP cache (sweep returned 0)"
            logger.info("Discovered %d device(s) via %s.", len(cached), source)
            return cached

    logger.info("ARP sweep on %s discovered %d device(s).", cidr, len(discovered))
    return discovered


def _safe_process_name(pid: int | None, cache: dict[int, str]) -> str:
    """Resolve PID to executable name, handling AccessDenied and exited processes."""
    if pid is None or pid <= 0:
        return "SYSTEM"
    if pid in cache:
        return cache[pid]
    try:
        name = psutil.Process(pid).name() or "unknown"
    except psutil.AccessDenied:
        name = "ACCESS_DENIED"
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        name = "EXITED"
    cache[pid] = name
    return name


def poll_host_sockets() -> list[dict[str, Any]]:
    """Snapshot active TCP/UDP sockets mapped to PIDs and executable names."""
    try:
        raw_conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        logger.warning(
            "psutil.net_connections() raised AccessDenied. Run as Administrator "
            "on Windows for full host socket visibility."
        )
        return []
    except OSError as exc:
        logger.warning("Failed to enumerate sockets: %s", exc)
        return []

    now = db.utc_now_iso()
    pid_cache: dict[int, str] = {}
    snapshots: list[dict[str, Any]] = []

    for conn in raw_conns:
        local_ip = conn.laddr.ip if conn.laddr else ""
        local_port = conn.laddr.port if conn.laddr else None
        remote_ip = conn.raddr.ip if conn.raddr else ""
        remote_port = conn.raddr.port if conn.raddr else None
        status = conn.status if conn.status else ("UDP" if conn.type == socket.SOCK_DGRAM else "")
        process_name = _safe_process_name(conn.pid, pid_cache)

        snapshots.append(
            {
                "timestamp": now,
                "process_name": process_name,
                "pid": conn.pid,
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "status": status,
            }
        )

    return snapshots


def persist_arp_results(
    db_path: str, devices: list[dict[str, str]]
) -> list[dict[str, Any]]:
    """Upsert ARP-discovered devices into SQLite and return metadata for downstream rules."""
    results: list[dict[str, Any]] = []
    if not devices:
        return results
    with db.get_connection(db_path) as conn:
        for dev in devices:
            vendor = dev.get("vendor") or oui.lookup_vendor(dev["mac"])
            is_new, previous = db.upsert_device(
                conn,
                mac=dev["mac"],
                ip=dev["ip"],
                hostname=dev.get("hostname"),
                vendor=vendor,
                seen_at=dev.get("seen_at"),
            )
            results.append(
                {
                    **dev,
                    "vendor": vendor,
                    "is_new": is_new,
                    "previous": previous,
                }
            )
    return results


def persist_socket_results(db_path: str, snapshots: list[dict[str, Any]]) -> int:
    """Persist host socket snapshots into SQLite."""
    if not snapshots:
        return 0
    with db.get_connection(db_path) as conn:
        return db.insert_connections(conn, snapshots)


def run_retention(db_path: str) -> int:
    """Remove connection and syslog records older than config.RETENTION_DAYS."""
    with db.get_connection(db_path) as conn:
        deleted = db.cleanup_old_records(conn, retention_days=config.RETENTION_DAYS)
    if deleted:
        logger.info("Retention cleanup removed %d old row(s).", deleted)
    return deleted


def run_collector(
    db_path: str | None = None,
    once: bool = False,
    skip_arp: bool = False,
    resolve_names: bool = False,
    enable_syslog: bool | None = None,
    syslog_port: int | None = None,
) -> None:
    """Main telemetry collection loop."""
    target_db = db.init_db(db_path)
    logger.info("Initialized database at %s (WAL mode).", target_db)

    engine = RuleEngine()
    alert_mgr = alerter.AlertManager()
    with db.get_connection(target_db) as conn:
        engine.prime_from_db(conn)

    syslog_server = None
    use_syslog = config.SYSLOG_ENABLED if enable_syslog is None else enable_syslog
    if use_syslog and not once:
        from syslog_listener import SyslogServer

        syslog_server = SyslogServer(
            db_path=target_db,
            port=config.SYSLOG_PORT if syslog_port is None else syslog_port,
            alert_mgr=alert_mgr,
        )
        syslog_server.start_background()

    next_arp = 0.0
    next_sockets = 0.0
    next_retention = time.monotonic() + config.RETENTION_CHECK_INTERVAL
    last_digest_date: str | None = None

    try:
        while _RUNNING:
            now_mono = time.monotonic()

            if not skip_arp and now_mono >= next_arp:
                devices = discover_devices_arp(resolve_names=resolve_names)
                results = persist_arp_results(target_db, devices)
                if results:
                    with db.get_connection(target_db) as conn:
                        arp_events = engine.evaluate_arp_discovery(conn, results)
                        alert_mgr.dispatch_many(conn, arp_events, now_mono=now_mono)
                next_arp = now_mono + config.ARP_SCAN_INTERVAL

            if now_mono >= next_sockets:
                snapshots = poll_host_sockets()
                with db.get_connection(target_db) as conn:
                    known_procs = db.get_known_processes(conn)
                    socket_events = engine.evaluate_sockets(
                        conn, snapshots, known_processes=known_procs, now_mono=now_mono
                    )
                    inserted = db.insert_connections(conn, snapshots)
                    alert_mgr.dispatch_many(conn, socket_events, now_mono=now_mono)
                logger.info(
                    "Polled %d host socket(s); stored %d row(s); %d rule event(s).",
                    len(snapshots),
                    inserted,
                    len(socket_events),
                )
                next_sockets = now_mono + config.SOCKET_POLL_INTERVAL

            if now_mono >= next_retention:
                run_retention(target_db)
                next_retention = now_mono + config.RETENTION_CHECK_INTERVAL

            if config.DIGEST_ENABLED and not once:
                utc_now = datetime.now(timezone.utc)
                today_str = utc_now.strftime("%Y-%m-%d")
                if utc_now.hour >= config.DIGEST_HOUR_UTC and last_digest_date != today_str:
                    digest.send_daily_digest(db_path=target_db, hours=24)
                    last_digest_date = today_str

            if once:
                break

            time.sleep(1.0)
    finally:
        if syslog_server is not None:
            syslog_server.stop()

    logger.info("Collector stopped.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Home SOC telemetry collector")
    parser.add_argument("--db", default=config.DB_PATH, help="Path to SQLite database")
    parser.add_argument("--once", action="store_true", help="Run a single collection cycle and exit")
    parser.add_argument("--skip-arp", action="store_true", help="Disable ARP sweep (host sockets only)")
    parser.add_argument(
        "--resolve-names", action="store_true", help="Perform best-effort reverse DNS lookups"
    )
    parser.add_argument(
        "--enable-syslog", action="store_true", help="Start optional UDP Syslog listener thread"
    )
    parser.add_argument(
        "--syslog-port",
        type=int,
        default=config.SYSLOG_PORT,
        help="UDP port for Syslog listener (default from SOC_SYSLOG_PORT / 514)",
    )
    args = parser.parse_args(argv)

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    run_collector(
        db_path=args.db,
        once=args.once,
        skip_arp=args.skip_arp,
        resolve_names=True if args.resolve_names else None,
        enable_syslog=True if args.enable_syslog else None,
        syslog_port=args.syslog_port,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
