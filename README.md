# Lightweight Home SOC Dashboard

A low-RAM, self-hosted Security Operations Center dashboard built with **Python + SQLite (WAL mode) + Flask + Scapy + psutil + Telegram**.

## Quick Start (One Command, No Flags)

**Prerequisite on Windows:** Install **Npcap** (free for personal use; enable *WinPcap API-compatible Mode* if needed).

- **Windows (Command Prompt / Explorer):** Double-click **`start.bat`** (right-click → *Run as administrator* for full ARP, PID, and UDP 514 Syslog visibility).
- **Windows (PowerShell):**
  ```powershell
  .\start.ps1
  ```
- **Linux / macOS:**
  ```bash
  ./start.sh
  ```

On first launch, the launcher automatically:
1. Creates `.venv` and installs `requirements.txt`
2. Copies `.env.example` to `.env` (edit anytime for subnet, gateway, or Telegram credentials)
3. Initializes `soc.db` in WAL mode
4. Starts **both** the collector and the Flask dashboard with **all upgrades enabled by default** — no `--` flags needed:
   - Offline OUI MAC-vendor lookup (`oui_db.json`)
   - Router Syslog listener (UDP `514`, logs cleanly if unprivileged)
   - Daily Telegram digest (`08:00 UTC`, skips sending until Telegram credentials are set)

Open **`http://127.0.0.1:5000`** in your browser. Press **`Ctrl+C`** to stop both processes cleanly.

If you already have `.venv` active, you can simply run:
```bash
python run.py
```

## Configuration (`.env`)

All settings live in `.env` (auto-created from `.env.example` on first run):
- `SOC_SUBNET_CIDR` / `SOC_GATEWAY_IP` — Your local network range and router IP
- `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` — Optional phone push alerts & daily digest
- `SOC_SYSLOG_ENABLED=1` / `SOC_SYSLOG_PORT=514` — Router Syslog listener (`1514` if unprivileged)
- `SOC_DIGEST_ENABLED=1` / `SOC_DIGEST_HOUR_UTC=8` — Daily Telegram summary schedule

## Project Layout

```text
home_soc/
├── run.py              # Single-command launcher (starts collector + dashboard together)
├── start.bat           # Windows one-click setup & run
├── start.ps1           # Windows PowerShell setup & run
├── start.sh            # Linux / macOS setup & run
├── config.py           # Settings loaded from .env (all Phase 4 upgrades ON by default)
├── db.py               # SQLite WAL schema, allowlist & syslog helpers, 7-day retention
├── oui_db.json         # Lightweight offline OUI prefix -> vendor lookup table
├── oui.py              # Offline MAC vendor lookup & randomized-MAC detection
├── rules.py            # 5 detection rules & risk-scoring engine
├── alerter.py          # Telegram Bot sender with per-(rule, src_ip) cooldown suppression
├── syslog_listener.py  # UDP port 514 Syslog receiver for router logs
├── digest.py           # Daily Telegram digest summary generator
├── collector.py        # Background telemetry collector (ARP + sockets + rules + syslog + digest)
├── app.py              # Flask server & JSON API (bound to 127.0.0.1:5000)
├── seed_demo.py        # Optional helper to generate demo data for UI previewing
├── static/styles.css   # Dark-mode stylesheet (vanilla CSS)
├── templates/index.html
└── tests/              # Unit tests for Phases 1–4
```

## Detection Rules

| Rule | Severity | Trigger |
| :--- | :--- | :--- |
| `NEW_DEVICE` | `HIGH` | Unknown MAC address discovered via ARP sweep |
| `GATEWAY_MAC_FLAP` | `HIGH` | Gateway IP maps to a different MAC address |
| `PORT_SCAN_BURST` | `HIGH` | Single remote IP hits >15 distinct local ports within 10s |
| `RARE_OUTBOUND_PROC` | `MED` | Never-seen process connects publicly on a port outside `80`, `443`, `53` |
| `SENSITIVE_LISTEN` | `MED` | Process opens a wildcard listener on `0.0.0.0` or `::` |
| `ROUTER_SYSLOG` | `HIGH`/`MED` | Escalates high-severity or security-keyword router syslog messages |

## Testing

```bash
python -m unittest discover -s tests -p "test_phase*.py" -v
```
