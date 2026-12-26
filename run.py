"""One-command launcher for the Home SOC Dashboard.

Starts both the telemetry collector (ARP + host sockets + rules + offline OUI
lookup + UDP Syslog listener + daily Telegram digest) and the Flask dashboard
with a single command:

    python run.py

No CLI flags are required. Configure optional overrides in `.env`.
"""

from __future__ import annotations

import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def ensure_env_file(base_dir: Path = BASE_DIR) -> bool:
    """Copy `.env.example` to `.env` if `.env` does not exist yet.

    Returns True when a new `.env` file was created.
    """
    env_path = base_dir / ".env"
    example_path = base_dir / ".env.example"
    if not env_path.exists() and example_path.is_file():
        shutil.copyfile(example_path, env_path)
        print(f"[setup] Created {env_path.name} from {example_path.name} (edit anytime).")
        return True
    return False


def _stop_processes(procs: list[subprocess.Popen[bytes]]) -> None:
    for proc in procs:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    deadline = time.monotonic() + 5.0
    for proc in procs:
        remaining = max(0.1, deadline - time.monotonic())
        if proc.poll() is None:
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass


def main() -> int:
    ensure_env_file(BASE_DIR)

    # Import after ensure_env_file so newly created .env values are picked up.
    import config
    import db

    db_path = db.init_db(config.DB_PATH)
    url = f"http://{config.FLASK_HOST}:{config.FLASK_PORT}"

    print("=" * 60)
    print("  Home SOC Dashboard")
    print("=" * 60)
    print(f"  Dashboard URL : {url}")
    print(f"  Database      : {db_path} (WAL mode)")
    print(f"  Subnet        : {config.SUBNET_CIDR} (gateway {config.GATEWAY_IP})")
    print(f"  OUI Lookup    : ON (offline oui_db.json)")
    print(
        f"  Syslog        : {'ON' if config.SYSLOG_ENABLED else 'OFF'} "
        f"(udp://{config.SYSLOG_HOST}:{config.SYSLOG_PORT})"
    )
    print(
        f"  Daily Digest  : {'ON' if config.DIGEST_ENABLED else 'OFF'} "
        f"({config.DIGEST_HOUR_UTC:02d}:00 UTC)"
    )
    if not config.TELEGRAM_BOT_TOKEN or not config.TELEGRAM_CHAT_ID:
        print("  Telegram      : Local log only (set token & chat ID in .env for push)")
    else:
        print("  Telegram      : Configured")
    print("=" * 60)
    print("  Press Ctrl+C to stop both collector and dashboard.\n")

    collector_cmd = [sys.executable, str(BASE_DIR / "collector.py")]
    app_cmd = [sys.executable, str(BASE_DIR / "app.py")]

    procs: list[subprocess.Popen[bytes]] = []
    stopping = False

    def _handle_stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, _handle_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop)

    try:
        procs.append(subprocess.Popen(collector_cmd, cwd=str(BASE_DIR)))
        procs.append(subprocess.Popen(app_cmd, cwd=str(BASE_DIR)))

        while not stopping:
            for proc in procs:
                code = proc.poll()
                if code is not None:
                    print(f"\n[home_soc] Process exited (code {code}); shutting down...")
                    return code
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        print("\n[home_soc] Stopping collector and dashboard...")
        _stop_processes(procs)
        print("[home_soc] Stopped cleanly.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
