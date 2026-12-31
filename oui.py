"""Offline OUI (MAC prefix) vendor lookup for Home SOC.

Loads a lightweight local JSON mapping (`oui_db.json`) so vendor resolution works
completely offline with negligible memory footprint. Also detects locally
administered (randomized) MAC addresses common on modern iOS/Android/Windows hosts.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import config
import db

logger = logging.getLogger("home_soc.oui")

_OUI_CACHE: dict[str, str] | None = None


def load_oui_db(path: str | Path | None = None) -> dict[str, str]:
    """Load OUI prefix -> vendor mapping from JSON, caching the default table."""
    global _OUI_CACHE
    target = Path(path) if path is not None else Path(config.BASE_DIR) / "oui_db.json"

    if path is None and _OUI_CACHE is not None:
        return _OUI_CACHE

    mapping: dict[str, str] = {}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            for k, v in raw.items():
                prefix = db.normalize_mac(str(k))[:8]
                if len(prefix) == 8 and v:
                    mapping[prefix] = str(v).strip()
    except FileNotFoundError:
        logger.warning("OUI database not found at %s; vendor lookups disabled.", target)
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Failed to parse OUI database at %s: %s", target, exc)

    if path is None:
        _OUI_CACHE = mapping
    return mapping


def is_randomized_mac(mac: str) -> bool:
    """Return True if the IEEE locally-administered bit (0x02) is set on the first octet."""
    norm = db.normalize_mac(mac)
    parts = norm.split(":")
    if len(parts) < 1:
        return False
    try:
        first_octet = int(parts[0], 16)
    except ValueError:
        return False
    return bool(first_octet & 0x02)


def lookup_vendor(mac: str | None, oui_map: dict[str, str] | None = None) -> str:
    """Resolve a MAC address to a vendor name offline.

    Returns the vendor name if found, `"Private / Randomized"` when the locally
    administered bit is set and no OUI entry matches, or `""` otherwise.
    """
    if not mac:
        return ""
    norm = db.normalize_mac(mac)
    if len(norm) < 8:
        return ""
    prefix = norm[:8]
    table = oui_map if oui_map is not None else load_oui_db()
    if prefix in table:
        return table[prefix]
    if is_randomized_mac(norm):
        return "Private / Randomized"
    return ""


def infer_device_type(
    vendor: str | None,
    hostname: str | None,
    is_gateway: bool = False,
) -> str:
    """Infer a friendly device category from gateway flag, hostname, and vendor."""
    if is_gateway:
        return "Router / Gateway"

    host_l = (hostname or "").lower()
    vendor_l = (vendor or "").lower()

    if any(k in host_l for k in ("router", "gateway", "ap-", "unifi", "deco")):
        return "Router / AP"
    if any(k in host_l for k in ("iphone", "ipad", "android", "pixel", "galaxy", "phone")):
        return "Mobile / Tablet"
    if any(k in host_l for k in ("tv", "roku", "chromecast", "shield", "bravia", "webos", "appletv")):
        return "TV / Media"
    if any(k in host_l for k in ("nas", "synology", "qnap", "raspberry", "pi", "server", "pve")):
        return "Server / NAS"
    if any(k in host_l for k in ("printer", "epson", "canon", "hp-", "brother")):
        return "Printer"
    if any(k in host_l for k in ("esp", "tuya", "hue", "nest", "echo", "cam", "plug", "bulb", "iot")):
        return "IoT / Smart Home"
    if any(k in host_l for k in ("desktop", "laptop", "macbook", "imac", "pc", "workstation", "win-")):
        return "Computer"

    if any(k in vendor_l for k in ("ubiquiti", "tp-link", "efm networks")):
        return "Network"
    if any(k in vendor_l for k in ("espressif", "tuya", "philips hue", "google nest")):
        return "IoT / Smart Home"
    if "lg electronics" in vendor_l:
        return "TV / Media"
    if any(k in vendor_l for k in ("raspberry pi", "qnap", "super micro")):
        return "Server / NAS"
    if any(k in vendor_l for k in ("intel", "dell", "asus", "gigabyte", "asrock", "micro-star", "realtek")):
        return "Computer"
    if any(k in vendor_l for k in ("vmware", "virtualbox", "hyper-v", "xen")):
        return "Virtual Machine"
    if any(k in vendor_l for k in ("private / randomized",)):
        return "Mobile / Private MAC"
    if any(k in vendor_l for k in ("apple", "google", "huawei", "xiaomi", "amazon")):
        return "Personal / Smart"

    return "Unknown"
