"""Phase 2 detection rules and risk-scoring engine for Home SOC."""

from __future__ import annotations

import ipaddress
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

import config
import db

SEVERITY_SCORES = {
    "LOW": 25,
    "MED": 55,
    "HIGH": 90,
}


@dataclass(frozen=True)
class AlertEvent:
    """Normalized alert payload emitted by detection rules."""

    rule_name: str
    severity: str
    src_ip: str
    details: str


def _is_external_ip(ip_str: str | None) -> bool:
    """Return True if ip_str is a public/routable address (not loopback, private, or link-local)."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    )


def calculate_risk_score(alerts: list[dict[str, Any]]) -> int:
    """Compute highest active risk score (0-100) from a list of unacknowledged alerts."""
    if not alerts:
        return 0
    return max(SEVERITY_SCORES.get(str(a.get("severity", "LOW")).upper(), 0) for a in alerts)


class RuleEngine:
    """Stateful rule evaluator tracking gateway MAC history, known processes, and scan bursts."""

    def __init__(
        self,
        gateway_ip: str | None = None,
        standard_ports: frozenset[int] | None = None,
        port_scan_threshold: int | None = None,
        port_scan_window_seconds: int | None = None,
    ) -> None:
        self.gateway_ip = gateway_ip or config.GATEWAY_IP
        self.standard_ports = (
            config.STANDARD_OUTBOUND_PORTS if standard_ports is None else standard_ports
        )
        self.port_scan_threshold = (
            config.PORT_SCAN_THRESHOLD if port_scan_threshold is None else port_scan_threshold
        )
        self.port_scan_window = (
            config.PORT_SCAN_WINDOW_SECONDS
            if port_scan_window_seconds is None
            else port_scan_window_seconds
        )
        # remote_ip -> deque of (monotonic_ts, local_port)
        self._scan_hits: dict[str, deque[tuple[float, int]]] = {}
        # Track already-alerted listening (process_name, local_port) pairs to reduce noise
        self._known_listeners: set[tuple[str, int]] = set()
        self._last_gateway_mac: str | None = None

    def prime_from_db(self, conn: Any) -> None:
        """Load baseline gateway MAC from existing DB state on startup."""
        self._last_gateway_mac = db.get_gateway_mac(conn, self.gateway_ip)

    def evaluate_arp_discovery(
        self,
        conn: Any,
        results: list[dict[str, Any]],
    ) -> list[AlertEvent]:
        """Evaluate NEW_DEVICE and GATEWAY_MAC_FLAP against persisted ARP sweep metadata."""
        events: list[AlertEvent] = []
        if not results:
            return events

        for item in results:
            mac = db.normalize_mac(str(item.get("mac", "")))
            ip = str(item.get("ip", "")).strip()
            is_new = bool(item.get("is_new", False))
            hostname = str(item.get("hostname", "")).strip()

            if not mac:
                continue

            # Rule: GATEWAY_MAC_FLAP (HIGH)
            if ip and ip == self.gateway_ip:
                prev_gw_mac = self._last_gateway_mac
                if prev_gw_mac and prev_gw_mac != mac:
                    events.append(
                        AlertEvent(
                            rule_name="GATEWAY_MAC_FLAP",
                            severity="HIGH",
                            src_ip=ip,
                            details=(
                                f"Gateway {ip} changed MAC from {prev_gw_mac} to {mac} "
                                "(possible ARP spoofing / MITM)."
                            ),
                        )
                    )
                self._last_gateway_mac = mac

            # Rule: NEW_DEVICE (HIGH)
            if is_new:
                if db.is_allowlisted(conn, "mac", mac) or (ip and db.is_allowlisted(conn, "ip", ip)):
                    continue
                label = f" ({hostname})" if hostname else ""
                events.append(
                    AlertEvent(
                        rule_name="NEW_DEVICE",
                        severity="HIGH",
                        src_ip=ip or mac,
                        details=f"Unknown device joined LAN: IP {ip or 'unknown'}, MAC {mac}{label}.",
                    )
                )

        return events

    def evaluate_sockets(
        self,
        conn: Any,
        snapshots: list[dict[str, Any]],
        known_processes: set[str],
        now_mono: float | None = None,
    ) -> list[AlertEvent]:
        """Evaluate RARE_OUTBOUND_PROC, SENSITIVE_LISTEN, and PORT_SCAN_BURST.

        Args:
            conn: Active SQLite connection (used for allowlist lookups).
            snapshots: Current poll of host sockets (including transient local_ip).
            known_processes: Lowercase process names seen BEFORE this poll was persisted.
            now_mono: Optional monotonic timestamp for deterministic testing.
        """
        events: list[AlertEvent] = []
        ts = time.monotonic() if now_mono is None else now_mono
        cutoff = ts - self.port_scan_window
        seen_rare_procs: set[tuple[str, int]] = set()

        for snap in snapshots:
            proc = str(snap.get("process_name") or "unknown")
            proc_l = proc.lower()
            local_ip = str(snap.get("local_ip") or "")
            local_port = snap.get("local_port")
            remote_ip = str(snap.get("remote_ip") or "")
            remote_port = snap.get("remote_port")
            status = str(snap.get("status") or "").upper()

            # Rule: PORT_SCAN_BURST (HIGH)
            # Focus on inbound SYN_RECV or non-ephemeral local ports so normal outbound
            # browser connections to 443 across many ephemeral ports don't false-positive.
            if (
                remote_ip
                and local_port is not None
                and status in {"SYN_RECV", "ESTABLISHED", "TIME_WAIT", "CLOSE_WAIT"}
                and (status == "SYN_RECV" or int(local_port) < 32768)
                and _is_valid_ip(remote_ip)
                and not ipaddress.ip_address(remote_ip).is_loopback
            ):
                bucket = self._scan_hits.setdefault(remote_ip, deque())
                bucket.append((ts, int(local_port)))
                while bucket and bucket[0][0] < cutoff:
                    bucket.popleft()
                distinct_ports = {p for _, p in bucket}
                if len(distinct_ports) > self.port_scan_threshold:
                    events.append(
                        AlertEvent(
                            rule_name="PORT_SCAN_BURST",
                            severity="HIGH",
                            src_ip=remote_ip,
                            details=(
                                f"Host {remote_ip} hit {len(distinct_ports)} distinct local ports "
                                f"within {self.port_scan_window}s."
                            ),
                        )
                    )
                    bucket.clear()

            # Rule: RARE_OUTBOUND_PROC (MED)
            if (
                status == "ESTABLISHED"
                and remote_port is not None
                and int(remote_port) not in self.standard_ports
                and _is_external_ip(remote_ip)
                and proc_l not in known_processes
                and proc_l not in {"system", "access_denied", "exited", "unknown"}
            ):
                dedup_key = (proc_l, int(remote_port))
                if dedup_key not in seen_rare_procs:
                    if not db.is_allowlisted(conn, "process", proc) and not db.is_allowlisted(
                        conn, "ip", remote_ip
                    ):
                        seen_rare_procs.add(dedup_key)
                        events.append(
                            AlertEvent(
                                rule_name="RARE_OUTBOUND_PROC",
                                severity="MED",
                                src_ip=remote_ip,
                                details=(
                                    f"New process '{proc}' connected outbound to "
                                    f"{remote_ip}:{remote_port} (non-standard port)."
                                ),
                            )
                        )

            # Rule: SENSITIVE_LISTEN (MED)
            if (
                status == "LISTEN"
                and local_ip in {"0.0.0.0", "::"}
                and local_port is not None
                and proc_l not in {"system", "access_denied", "exited", "unknown"}
            ):
                listener_key = (proc_l, int(local_port))
                if listener_key not in self._known_listeners:
                    self._known_listeners.add(listener_key)
                    if not db.is_allowlisted(conn, "process", proc):
                        events.append(
                            AlertEvent(
                                rule_name="SENSITIVE_LISTEN",
                                severity="MED",
                                src_ip=local_ip,
                                details=(
                                    f"Process '{proc}' opened wildcard listening socket on "
                                    f"{local_ip}:{local_port}."
                                ),
                            )
                        )

        return events


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
