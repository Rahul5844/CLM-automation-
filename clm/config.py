"""Configuration loading, validation, and defaulting.

The whole tool is driven by a single YAML file so it can be templated by
config management (Ansible/Puppet/Chef/Intune) and rolled out unchanged across
a fleet. Per-certificate settings inherit from a ``defaults`` block, so common
policy (key type, renewal window) is stated once.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import yaml

from .errors import ConfigError

# ---------------------------------------------------------------------------
# Dataclasses describing the resolved configuration
# ---------------------------------------------------------------------------


@dataclass
class AccountConfig:
    directory_url: str
    email: Optional[str]
    key_path: str
    key_type: str = "ec"
    accept_tos: bool = True
    verify_tls: bool = True


@dataclass
class InstallConfig:
    cert_path: Optional[str] = None
    fullchain_path: Optional[str] = None
    chain_path: Optional[str] = None
    key_path: Optional[str] = None
    combined_path: Optional[str] = None  # key + fullchain, for HAProxy-style
    pkcs12_path: Optional[str] = None
    pkcs12_password_env: Optional[str] = None
    pkcs12_friendly_name: Optional[str] = None
    owner: Optional[str] = None
    group: Optional[str] = None


@dataclass
class CertConfig:
    name: str
    domains: List[str]
    solver: Dict[str, Any]
    install: InstallConfig
    key_type: str = "ec"
    ec_curve: str = "P-256"
    rsa_bits: int = 2048
    renew_before_days: int = 30
    reuse_key: bool = False
    deploy_hooks: List[str] = field(default_factory=list)

    @property
    def common_name(self) -> str:
        return self.domains[0]


@dataclass
class NotificationConfig:
    email_enabled: bool = False
    smtp_host: Optional[str] = None
    smtp_port: int = 587
    smtp_user: Optional[str] = None
    smtp_password_env: Optional[str] = None
    smtp_starttls: bool = True
    mail_from: Optional[str] = None
    mail_to: List[str] = field(default_factory=list)
    webhook_enabled: bool = False
    webhook_url: Optional[str] = None
    notify_on_success: bool = False
    notify_on_error: bool = True


@dataclass
class Defaults:
    key_type: str = "ec"
    ec_curve: str = "P-256"
    rsa_bits: int = 2048
    renew_before_days: int = 30
    poll_interval: int = 3
    poll_timeout: int = 180
    reuse_key: bool = False


@dataclass
class Config:
    account: AccountConfig
    defaults: Defaults
    certificates: List[CertConfig]
    notifications: NotificationConfig
    state_dir: str = "/var/lib/clm"
    log_file: Optional[str] = None
    log_level: str = "INFO"


# ---------------------------------------------------------------------------
# Loading and validation
# ---------------------------------------------------------------------------


def _require(mapping: Dict, key: str, where: str):
    if key not in mapping or mapping[key] in (None, ""):
        raise ConfigError(f"Missing required '{key}' in {where}")
    return mapping[key]


def load_config(path: str) -> Config:
    if not os.path.exists(path):
        raise ConfigError(f"Config file not found: {path}")
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    if not isinstance(raw, dict):
        raise ConfigError("Top-level config must be a mapping")

    defaults = _load_defaults(raw.get("defaults") or {})
    account = _load_account(_require(raw, "account", "config"))
    notifications = _load_notifications(raw.get("notifications") or {})

    certs_raw = raw.get("certificates") or []
    if not isinstance(certs_raw, list) or not certs_raw:
        raise ConfigError("'certificates' must be a non-empty list")

    seen = set()
    certificates = []
    for entry in certs_raw:
        cert = _load_cert(entry, defaults)
        if cert.name in seen:
            raise ConfigError(f"Duplicate certificate name: {cert.name}")
        seen.add(cert.name)
        certificates.append(cert)

    return Config(
        account=account,
        defaults=defaults,
        certificates=certificates,
        notifications=notifications,
        state_dir=raw.get("state_dir", "/var/lib/clm"),
        log_file=raw.get("log_file"),
        log_level=str(raw.get("log_level", "INFO")).upper(),
    )


def _load_defaults(raw: Dict) -> Defaults:
    d = Defaults()
    d.key_type = str(raw.get("key_type", d.key_type)).lower()
    d.ec_curve = raw.get("ec_curve", d.ec_curve)
    d.rsa_bits = int(raw.get("rsa_bits", d.rsa_bits))
    d.renew_before_days = int(raw.get("renew_before_days", d.renew_before_days))
    d.poll_interval = int(raw.get("poll_interval", d.poll_interval))
    d.poll_timeout = int(raw.get("poll_timeout", d.poll_timeout))
    d.reuse_key = bool(raw.get("reuse_key", d.reuse_key))
    return d


def _load_account(raw: Dict) -> AccountConfig:
    return AccountConfig(
        directory_url=_require(raw, "directory_url", "account"),
        email=raw.get("email"),
        key_path=_require(raw, "key_path", "account"),
        key_type=str(raw.get("key_type", "ec")).lower(),
        accept_tos=bool(raw.get("accept_tos", True)),
        verify_tls=bool(raw.get("verify_tls", True)),
    )


def _load_notifications(raw: Dict) -> NotificationConfig:
    email = raw.get("email") or {}
    webhook = raw.get("webhook") or {}
    return NotificationConfig(
        email_enabled=bool(email.get("enabled", False)),
        smtp_host=email.get("smtp_host"),
        smtp_port=int(email.get("smtp_port", 587)),
        smtp_user=email.get("smtp_user"),
        smtp_password_env=email.get("smtp_password_env"),
        smtp_starttls=bool(email.get("starttls", True)),
        mail_from=email.get("from"),
        mail_to=list(email.get("to", []) or []),
        webhook_enabled=bool(webhook.get("enabled", False)),
        webhook_url=webhook.get("url"),
        notify_on_success=bool(raw.get("notify_on_success", False)),
        notify_on_error=bool(raw.get("notify_on_error", True)),
    )


def _load_cert(raw: Dict, defaults: Defaults) -> CertConfig:
    name = _require(raw, "name", "certificate entry")
    where = f"certificate '{name}'"
    domains = _require(raw, "domains", where)
    if isinstance(domains, str):
        domains = [domains]
    if not isinstance(domains, list) or not domains:
        raise ConfigError(f"{where}: 'domains' must be a non-empty list")

    solver = _require(raw, "solver", where)
    if not isinstance(solver, dict) or "type" not in solver:
        raise ConfigError(f"{where}: 'solver' must be a mapping with a 'type'")

    install_raw = raw.get("install") or {}
    install = InstallConfig(
        cert_path=install_raw.get("cert_path"),
        fullchain_path=install_raw.get("fullchain_path"),
        chain_path=install_raw.get("chain_path"),
        key_path=install_raw.get("key_path"),
        combined_path=install_raw.get("combined_path"),
        pkcs12_path=install_raw.get("pkcs12_path"),
        pkcs12_password_env=install_raw.get("pkcs12_password_env"),
        pkcs12_friendly_name=install_raw.get("pkcs12_friendly_name", name),
        owner=install_raw.get("owner"),
        group=install_raw.get("group"),
    )
    if not any(
        [install.fullchain_path, install.cert_path, install.combined_path, install.pkcs12_path]
    ):
        raise ConfigError(
            f"{where}: 'install' must define at least one certificate output path"
        )

    return CertConfig(
        name=name,
        domains=list(domains),
        solver=solver,
        install=install,
        key_type=str(raw.get("key_type", defaults.key_type)).lower(),
        ec_curve=raw.get("ec_curve", defaults.ec_curve),
        rsa_bits=int(raw.get("rsa_bits", defaults.rsa_bits)),
        renew_before_days=int(raw.get("renew_before_days", defaults.renew_before_days)),
        reuse_key=bool(raw.get("reuse_key", defaults.reuse_key)),
        deploy_hooks=list(raw.get("deploy_hooks", []) or []),
    )
