"""Notifications for issuance/renewal outcomes.

Two sinks, both optional: SMTP email and a generic JSON webhook (Slack, Teams,
PagerDuty Events, or an internal endpoint). Notifications are best-effort — a
failing notifier logs a warning but never turns a successful renewal into a
failure.
"""

from __future__ import annotations

import json
import logging
import os
import smtplib
import ssl
from email.message import EmailMessage
from typing import List

import requests

from .config import NotificationConfig

log = logging.getLogger("clm.notify")


class Notifier:
    def __init__(self, config: NotificationConfig):
        self.config = config

    def send(self, subject: str, body: str, *, success: bool) -> None:
        cfg = self.config
        if success and not cfg.notify_on_success:
            return
        if not success and not cfg.notify_on_error:
            return
        if cfg.email_enabled:
            self._safe(self._send_email, subject, body)
        if cfg.webhook_enabled:
            self._safe(self._send_webhook, subject, body, success)

    def _safe(self, fn, *args) -> None:
        try:
            fn(*args)
        except Exception:
            log.warning("Notification via %s failed", fn.__name__, exc_info=True)

    def _send_email(self, subject: str, body: str) -> None:
        cfg = self.config
        if not (cfg.smtp_host and cfg.mail_from and cfg.mail_to):
            log.warning("Email enabled but smtp_host/from/to incomplete; skipping")
            return
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = cfg.mail_from
        msg["To"] = ", ".join(cfg.mail_to)
        msg.set_content(body)

        password = os.environ.get(cfg.smtp_password_env) if cfg.smtp_password_env else None
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=30) as server:
            if cfg.smtp_starttls:
                server.starttls(context=ssl.create_default_context())
            if cfg.smtp_user and password:
                server.login(cfg.smtp_user, password)
            server.send_message(msg)
        log.info("Sent notification email to %s", ", ".join(cfg.mail_to))

    def _send_webhook(self, subject: str, body: str, success: bool) -> None:
        payload = {
            "text": f"{subject}\n{body}",
            "subject": subject,
            "body": body,
            "status": "success" if success else "error",
            "source": "clm-automation",
        }
        resp = requests.post(self.config.webhook_url, json=payload, timeout=15)
        resp.raise_for_status()
        log.info("Posted notification to webhook")
