"""The lifecycle engine: check -> (issue|renew) -> install -> reload -> notify.

One :class:`Orchestrator` processes the whole config. Each certificate is
handled independently so one failure never blocks the rest, and results are
collected into a summary the CLI turns into an exit code. A single ACME client
(and account) is shared across all certificates.
"""

from __future__ import annotations

import datetime as _dt
import logging
import os
from dataclasses import dataclass, field
from typing import List, Optional

from . import crypto, state
from .acme_client import AcmeClient
from .config import CertConfig, Config
from .deploy import run_hooks
from .errors import ClmError
from .installer import install_certificate
from .notify import Notifier
from .renewal import Action, decide
from .solvers import build_solver

log = logging.getLogger("clm.orchestrator")


@dataclass
class CertResult:
    name: str
    action: str
    ok: bool
    detail: str = ""
    serial: Optional[str] = None


@dataclass
class RunSummary:
    results: List[CertResult] = field(default_factory=list)

    @property
    def changed(self) -> int:
        return sum(1 for r in self.results if r.ok and r.action in ("issue", "renew"))

    @property
    def failed(self) -> int:
        return sum(1 for r in self.results if not r.ok)

    @property
    def skipped(self) -> int:
        return sum(1 for r in self.results if r.ok and r.action == "skip")

    def as_text(self) -> str:
        lines = []
        for r in self.results:
            status = "OK " if r.ok else "ERR"
            lines.append(f"  [{status}] {r.name}: {r.action} - {r.detail}")
        lines.append(
            f"Summary: {self.changed} changed, {self.skipped} unchanged, {self.failed} failed"
        )
        return "\n".join(lines)


class Orchestrator:
    def __init__(self, config: Config, *, dry_run: bool = False):
        self.config = config
        self.dry_run = dry_run
        self.notifier = Notifier(config.notifications)
        self.store = state.StateStore(config.state_dir)
        self._client: Optional[AcmeClient] = None

    def _client_lazy(self) -> AcmeClient:
        if self._client is None:
            account_key = state.load_or_create_account_key(
                self.config.account.key_path, self.config.account.key_type
            )
            emails = [self.config.account.email] if self.config.account.email else []
            self._client = AcmeClient(
                self.config.account.directory_url,
                account_key,
                contact_emails=emails,
                verify_tls=self.config.account.verify_tls,
            )
            if not self.dry_run:
                self._client.register(self.config.account.accept_tos)
        return self._client

    # -- public API ---------------------------------------------------------

    def run(self, only: Optional[List[str]] = None, *, force: bool = False) -> RunSummary:
        summary = RunSummary()
        for cert in self.config.certificates:
            if only and cert.name not in only:
                continue
            summary.results.append(self._process_cert(cert, force=force))
        self._notify_summary(summary)
        return summary

    # -- per-certificate ----------------------------------------------------

    def _process_cert(self, cert: CertConfig, *, force: bool) -> CertResult:
        try:
            probe_path = cert.install.fullchain_path or cert.install.cert_path
            installed = state.load_installed_cert(probe_path)
            decision = decide(installed, cert.domains, cert.renew_before_days, force=force)

            log.info("[%s] %s: %s", cert.name, decision.action.value, decision.reason)

            if decision.action == Action.SKIP:
                return CertResult(cert.name, "skip", True, decision.reason,
                                  serial=installed.serial if installed else None)

            if self.dry_run:
                return CertResult(cert.name, decision.action.value, True,
                                  f"[dry-run] would {decision.action.value}: {decision.reason}")

            fullchain = self._obtain_certificate(cert)
            info = crypto.parse_certificate(fullchain)
            self.store.record(
                cert.name,
                action=decision.action.value,
                serial=info.serial,
                not_after=info.not_after.isoformat(),
                domains=cert.domains,
            )
            return CertResult(cert.name, decision.action.value, True,
                              f"valid until {info.not_after.date()} ({info.days_remaining}d)",
                              serial=info.serial)

        except (ClmError, OSError, ValueError) as exc:
            log.error("[%s] failed: %s", cert.name, exc)
            self.store.record(cert.name, last_error=str(exc),
                              last_error_at=_dt.datetime.now(_dt.timezone.utc).isoformat())
            return CertResult(cert.name, "error", False, str(exc))

    def _obtain_certificate(self, cert: CertConfig) -> bytes:
        private_key = self._key_for(cert)
        csr = crypto.build_csr(private_key, cert.common_name, cert.domains[1:])
        solver = build_solver(cert.solver)
        log.info("[%s] ordering certificate for %s via %s",
                 cert.name, ", ".join(cert.domains), solver.name)

        client = self._client_lazy()
        fullchain_pem = client.issue_certificate(
            cert.domains,
            crypto.csr_to_der(csr),
            solver,
            poll_interval=self.config.defaults.poll_interval,
            poll_timeout=self.config.defaults.poll_timeout,
        ).encode("utf-8")

        written = install_certificate(cert.install, private_key, fullchain_pem)
        log.info("[%s] installed: %s", cert.name, ", ".join(written))
        run_hooks(cert.deploy_hooks, dry_run=self.dry_run)
        return fullchain_pem

    def _key_for(self, cert: CertConfig):
        """Generate a fresh key, or reuse the installed one if configured."""
        if cert.reuse_key and cert.install.key_path and os.path.exists(cert.install.key_path):
            try:
                with open(cert.install.key_path, "rb") as fh:
                    log.info("[%s] reusing existing private key", cert.name)
                    return crypto.load_private_key(fh.read())
            except (ValueError, OSError):
                log.warning("[%s] could not reuse key; generating a new one", cert.name)
        return crypto.generate_private_key(
            cert.key_type, rsa_bits=cert.rsa_bits, ec_curve=cert.ec_curve
        )

    # -- notifications ------------------------------------------------------

    def _notify_summary(self, summary: RunSummary) -> None:
        if not summary.results:
            return
        success = summary.failed == 0
        if summary.changed == 0 and success:
            return  # nothing happened; stay quiet
        subject = (
            f"[CLM] {summary.changed} renewed, {summary.failed} failed"
            if not success
            else f"[CLM] {summary.changed} certificate(s) renewed"
        )
        self.notifier.send(subject, summary.as_text(), success=success)
