"""Lightweight per-certificate state and account-key persistence.

State is a small JSON file per managed certificate under ``state_dir``,
recording the last successful action and serial. It's advisory (the installed
certificate on disk is the source of truth for renewal decisions) but useful
for reporting and audit. The account key is persisted once and reused so the
CA keeps recognizing the same ACME account.
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
import os
from typing import Dict, Optional

from . import crypto
from .crypto import atomic_write

log = logging.getLogger("clm.state")


class StateStore:
    def __init__(self, state_dir: str):
        self.state_dir = state_dir
        os.makedirs(state_dir, exist_ok=True)

    def _path(self, cert_name: str) -> str:
        safe = cert_name.replace(os.sep, "_")
        return os.path.join(self.state_dir, f"{safe}.state.json")

    def load(self, cert_name: str) -> Dict:
        path = self._path(cert_name)
        if not os.path.exists(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (ValueError, OSError):
            log.warning("Could not read state for %s; ignoring", cert_name)
            return {}

    def record(self, cert_name: str, **fields) -> None:
        data = self.load(cert_name)
        data.update(fields)
        data["updated_at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
        atomic_write(self._path(cert_name), json.dumps(data, indent=2).encode(), mode=0o600)


def load_or_create_account_key(key_path: str, key_type: str = "ec"):
    """Return the persisted ACME account key, generating one on first run."""
    if os.path.exists(key_path):
        with open(key_path, "rb") as fh:
            return crypto.load_private_key(fh.read())
    log.info("Generating new ACME account key at %s", key_path)
    key = crypto.generate_private_key(key_type)
    atomic_write(key_path, crypto.key_to_pem(key), mode=crypto.secure_key_mode())
    return key


def load_installed_cert(fullchain_or_cert_path: Optional[str]) -> Optional["crypto.CertInfo"]:
    """Parse the currently installed certificate, or ``None`` if absent."""
    if not fullchain_or_cert_path or not os.path.exists(fullchain_or_cert_path):
        return None
    try:
        with open(fullchain_or_cert_path, "rb") as fh:
            return crypto.parse_certificate(fh.read())
    except (ValueError, OSError) as exc:
        log.warning("Could not parse installed certificate %s: %s", fullchain_or_cert_path, exc)
        return None
