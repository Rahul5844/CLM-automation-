"""Install issued certificates to their on-disk destinations.

Given the private key and the CA's full-chain PEM, write whatever outputs the
config asked for — leaf, chain, fullchain, combined key+chain, and/or a
PKCS#12 bundle — using atomic writes with correct permissions, then apply
ownership. Private keys are always written 0600; certificates 0644.
"""

from __future__ import annotations

import grp
import logging
import os
import pwd
from typing import List, Optional

from . import crypto
from .config import InstallConfig
from .errors import InstallError

log = logging.getLogger("clm.installer")


def _resolve_ids(owner: Optional[str], group: Optional[str]):
    uid = gid = -1
    if owner:
        try:
            uid = pwd.getpwnam(owner).pw_uid
        except KeyError as exc:
            raise InstallError(f"Unknown owner '{owner}'") from exc
    if group:
        try:
            gid = grp.getgrnam(group).gr_gid
        except KeyError as exc:
            raise InstallError(f"Unknown group '{group}'") from exc
    return uid, gid


def _chown(path: str, uid: int, gid: int) -> None:
    if uid != -1 or gid != -1:
        try:
            os.chown(path, uid, gid)
        except PermissionError as exc:
            raise InstallError(
                f"Cannot change ownership of {path} (need root?): {exc}"
            ) from exc


def install_certificate(
    install: InstallConfig,
    private_key,
    fullchain_pem: bytes,
) -> List[str]:
    """Write all configured outputs and return the list of paths written."""
    leaf_pem, chain_pem = crypto.split_chain(fullchain_pem)
    key_pem = crypto.key_to_pem(private_key)
    uid, gid = _resolve_ids(install.owner, install.group)

    written: List[str] = []

    def emit(path: Optional[str], data: bytes, mode: int):
        if not path:
            return
        crypto.atomic_write(path, data, mode=mode)
        _chown(path, uid, gid)
        written.append(path)
        log.info("Wrote %s (mode %o)", path, mode)

    emit(install.key_path, key_pem, crypto.secure_key_mode())
    emit(install.cert_path, leaf_pem, 0o644)
    emit(install.chain_path, chain_pem, 0o644)
    emit(install.fullchain_path, fullchain_pem, 0o644)

    if install.combined_path:
        # key first then fullchain (HAProxy/stunnel style bundle) -> 0600.
        emit(install.combined_path, key_pem + fullchain_pem, crypto.secure_key_mode())

    if install.pkcs12_path:
        password = None
        if install.pkcs12_password_env:
            password = os.environ.get(install.pkcs12_password_env)
            if not password:
                log.warning(
                    "PKCS#12 password env '%s' is unset; writing an unencrypted bundle",
                    install.pkcs12_password_env,
                )
        p12 = crypto.build_pkcs12(
            private_key, fullchain_pem, install.pkcs12_friendly_name or "certificate", password
        )
        emit(install.pkcs12_path, p12, crypto.secure_key_mode())

    return written
