# Lightweight Home SOC Dashboard

A low-RAM, self-hosted Security Operations Center dashboard built with **Python + SQLite (WAL mode) + Flask + Scapy + psutil + Telegram**.

## Project Layout

```text
home_soc/
├── config.py           # Subnet CIDR, gateway IP, intervals, thresholds, Telegram, Syslog & Digest
├── db.py               # SQLite WAL schema, allowlist & syslog helpers, 7-day retention cleanup
├── oui_db.json         # Lightweight offline OUI prefix -> vendor lookup table
├── oui.py              # Offline MAC vendor lookup & randomized-MAC detection
├── rules.py            # 5 detection rules & risk-scoring engine
├── alerter.py          # Telegram Bot sender with per-(rule, src_ip) cooldown suppression
├── syslog_listener.py  # Optional UDP port 514 Syslog receiver for router logs
├── digest.py           # Optional daily Telegram digest summary generator
├── collector.py        # Background process: ARP sweep + host sockets + rules (+ optional syslog/digest)
├── app.py              # Flask server & JSON API (bound to 127.0.0.1:5000)
├── seed_demo.py        # Optional helper to generate realistic demo data for previewing
├── requirements.txt    # Python dependencies
├── .env.example        # Template for local environment variables
├── static/styles.css   # Dark-mode stylesheet (vanilla CSS)
├── templates/index.html
└── tests/
    ├── test_phase1.py
    ├── test_phase2.py
    ├── test_phase3.py
    └── test_phase4.py
```

## Windows Setup

1. **Install Npcap** (free for personal use; enable *WinPcap API-compatible Mode* if needed).
2. **Create `.venv` and install dependencies:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. **Configure environment (optional):**
   Copy `.env.example` to `.env` and set your subnet (`SOC_SUBNET_CIDR`), router IP (`SOC_GATEWAY_IP`), and optional `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID`.
4. **Run the two processes in separate terminals (inside `.venv`):**
   - Terminal 1 (run as **Administrator** for full packet & PID visibility):
     ```powershell
     python collector.py
     ```
   - Terminal 2:
     ```powershell
     python app.py
     ```
5. Open `http://127.0.0.1:5000` in your browser.

## Detection Rules Implemented

| Rule | Severity | Trigger |
| :--- | :--- | :--- |
| `NEW_DEVICE` | `HIGH` | Unknown MAC address discovered via ARP sweep |
| `GATEWAY_MAC_FLAP` | `HIGH` | Gateway IP maps to a different MAC address |
| `PORT_SCAN_BURST` | `HIGH` | Single remote IP hits >15 distinct local ports within 10s |
| `RARE_OUTBOUND_PROC` | `MED` | Never-seen process connects publicly on a port outside `80`, `443`, `53` |
| `SENSITIVE_LISTEN` | `MED` | Process opens a wildcard listener on `0.0.0.0` or `::` |
| `ROUTER_SYSLOG` | `HIGH`/`MED` | Optional escalation when high-severity or security-keyword router syslog arrives |

## Phase 4 Optional Upgrades

- **Offline OUI MAC-Vendor Lookup:** `oui.py` automatically resolves vendors from `oui_db.json` during ARP sweeps and flags locally-administered randomized MAC addresses without any internet calls.
- **Router Syslog Listener (UDP 514):**
  ```powershell
  # Standalone (use --port 1514 if unprivileged)
  python syslog_listener.py --port 514
  # Or embedded inside collector.py
  python collector.py --enable-syslog
  ```
  Allow UDP port `514` through Windows Defender Firewall for your router's LAN IP only.
- **Daily Telegram Digest:**
  ```powershell
  # Preview without sending
  python digest.py --dry-run
  # Send past-24h summary (schedule via Windows Task Scheduler or cron)
  python digest.py
  ```
  Or set `SOC_DIGEST_ENABLED=1` and `SOC_DIGEST_HOUR_UTC=8` in `.env` to send automatically from `collector.py`.

## Testing & Demo Mode

Run all unit tests across Phases 1–4:
```bash
python -m unittest discover -s tests -p "test_phase*.py" -v
```

Preview the dashboard with realistic sample data without affecting `soc.db`:
```bash
python seed_demo.py --db demo_soc.db
python app.py --db demo_soc.db --port 5000
```

Collector utility flags:
- `--once` — execute one telemetry cycle and exit
- `--skip-arp` — host socket polling only (no raw socket privileges required)
- `--resolve-names` — best-effort reverse DNS lookup for discovered LAN IPs
- `--enable-syslog` — run the UDP Syslog listener thread alongside telemetry collection
