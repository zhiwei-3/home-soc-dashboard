"""Phase 2 alerting engine: deduplication cooldowns and Telegram Bot push delivery."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Callable

import config
import db
from rules import AlertEvent

logger = logging.getLogger("home_soc.alerter")

SEVERITY_RANK = {"LOW": 1, "MED": 2, "HIGH": 3}


def send_telegram_message(text: str, token: str | None = None, chat_id: str | None = None) -> bool:
    """Send a plain/markdown message via python-telegram-bot. Returns True on success."""
    bot_token = config.TELEGRAM_BOT_TOKEN if token is None else token
    target_chat = config.TELEGRAM_CHAT_ID if chat_id is None else chat_id

    if not bot_token or not target_chat:
        logger.info("Telegram not configured; alert logged locally only.")
        return False

    try:
        from telegram import Bot  # type: ignore
    except ImportError:
        logger.warning("python-telegram-bot is not installed; skipping push delivery.")
        return False

    async def _send() -> None:
        async with Bot(token=bot_token) as bot:
            await bot.send_message(chat_id=target_chat, text=text)

    try:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            # Avoid nested loop errors if called from an async context
            new_loop = asyncio.new_event_loop()
            try:
                new_loop.run_until_complete(_send())
            finally:
                new_loop.close()
        else:
            asyncio.run(_send())
        return True
    except Exception as exc:
        logger.warning("Failed to send Telegram alert: %s", exc)
        return False


def format_alert_message(event: AlertEvent) -> str:
    """Format an AlertEvent cleanly for mobile Telegram notifications."""
    return (
        f"[Home SOC] {event.severity} — {event.rule_name}\n"
        f"Source: {event.src_ip or 'N/A'}\n"
        f"Details: {event.details}"
    )


class AlertManager:
    """Persists alerts to SQLite and dispatches Telegram pushes with cooldown suppression."""

    def __init__(
        self,
        cooldown_seconds: int | None = None,
        min_telegram_severity: str | None = None,
        sender: Callable[[str], bool] | None = None,
    ) -> None:
        self.cooldown_seconds = (
            config.ALERT_COOLDOWN_SECONDS if cooldown_seconds is None else cooldown_seconds
        )
        self.min_telegram_severity = (
            config.TELEGRAM_MIN_SEVERITY
            if min_telegram_severity is None
            else min_telegram_severity.upper()
        )
        self._sender = sender or send_telegram_message
        # (rule_name, src_ip) -> last alert monotonic timestamp
        self._last_sent: dict[tuple[str, str], float] = {}

    def is_on_cooldown(
        self, rule_name: str, src_ip: str, now_mono: float | None = None
    ) -> bool:
        """Return True if (rule_name, src_ip) was alerted within cooldown_seconds."""
        ts = time.monotonic() if now_mono is None else now_mono
        key = (rule_name, src_ip)
        last = self._last_sent.get(key)
        if last is None:
            return False
        return (ts - last) < self.cooldown_seconds

    def dispatch(
        self,
        conn: Any,
        event: AlertEvent,
        now_mono: float | None = None,
    ) -> dict[str, Any]:
        """Deduplicate, store in SQLite, and push to Telegram if severity meets threshold."""
        ts = time.monotonic() if now_mono is None else now_mono
        key = (event.rule_name, event.src_ip)

        if self.is_on_cooldown(event.rule_name, event.src_ip, now_mono=ts):
            logger.debug(
                "Suppressed duplicate alert %s for %s (cooldown %ss).",
                event.rule_name,
                event.src_ip,
                self.cooldown_seconds,
            )
            return {"alert_id": None, "sent_telegram": False, "suppressed": True}

        alert_id = db.insert_alert(
            conn,
            rule_name=event.rule_name,
            severity=event.severity,
            src_ip=event.src_ip,
            details=event.details,
        )
        self._last_sent[key] = ts

        should_push = SEVERITY_RANK.get(event.severity.upper(), 0) >= SEVERITY_RANK.get(
            self.min_telegram_severity, 3
        )
        sent_telegram = False
        if should_push:
            sent_telegram = bool(self._sender(format_alert_message(event)))

        logger.warning(
            "ALERT [%s] %s (%s): %s | telegram=%s",
            event.severity,
            event.rule_name,
            event.src_ip,
            event.details,
            sent_telegram,
        )
        return {
            "alert_id": alert_id,
            "sent_telegram": sent_telegram,
            "suppressed": False,
        }

    def dispatch_many(
        self,
        conn: Any,
        events: list[AlertEvent],
        now_mono: float | None = None,
    ) -> list[dict[str, Any]]:
        """Dispatch a batch of AlertEvents sequentially."""
        return [self.dispatch(conn, ev, now_mono=now_mono) for ev in events]
