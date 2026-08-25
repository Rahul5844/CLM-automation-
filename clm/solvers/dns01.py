"""dns-01 challenge solvers.

dns-01 is the only challenge type that can validate wildcard certificates and
hosts that aren't reachable on port 80. Two variants are provided:

* :class:`Dns01HookSolver` shells out to an auth/cleanup hook script, passing
  the record details via environment variables. Wrap your DNS provider's API
  (Route 53, Azure DNS, Cloudflare, internal BIND/nsupdate, ...) in that hook.
* :class:`Dns01ManualSolver` prints the record and waits for an operator —
  useful for first-run testing, not for unattended org-wide automation.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import time

from .. import jose
from .base import BaseSolver

log = logging.getLogger("clm.solver.dns01")


def _record_name(identifier: str) -> str:
    return f"_acme-challenge.{identifier}"


class Dns01HookSolver(BaseSolver):
    challenge_type = "dns-01"
    name = "dns-01/hook"

    def __init__(self, auth_hook: str, cleanup_hook=None, propagation_seconds: int = 30) -> None:
        super().__init__()
        self.auth_hook = auth_hook
        self.cleanup_hook = cleanup_hook
        self.propagation_seconds = propagation_seconds

    def _env(self, identifier: str, token: str, account_key) -> dict:
        env = dict(os.environ)
        env.update(
            {
                "CLM_DNS_IDENTIFIER": identifier,
                "CLM_DNS_RECORD_NAME": _record_name(identifier),
                "CLM_DNS_RECORD_VALUE": jose.dns_txt_value(token, account_key),
                "CLM_ACME_TOKEN": token,
            }
        )
        return env

    def _run_hook(self, hook: str, env: dict) -> None:
        result = subprocess.run(
            hook, shell=True, env=env, capture_output=True, text=True, timeout=300
        )
        if result.stdout.strip():
            log.debug("hook stdout: %s", result.stdout.strip())
        if result.returncode != 0:
            raise RuntimeError(
                f"DNS hook '{hook}' exited {result.returncode}: {result.stderr.strip()}"
            )

    def _provision(self, identifier: str, token: str, account_key) -> None:
        env = self._env(identifier, token, account_key)
        log.info("Publishing TXT %s via auth hook", _record_name(identifier))
        self._run_hook(self.auth_hook, env)
        if self.propagation_seconds:
            log.info("Waiting %ss for DNS propagation", self.propagation_seconds)
            time.sleep(self.propagation_seconds)

    def _cleanup(self, identifier: str, token: str, account_key) -> None:
        if not self.cleanup_hook:
            return
        self._run_hook(self.cleanup_hook, self._env(identifier, token, account_key))


class Dns01ManualSolver(BaseSolver):
    challenge_type = "dns-01"
    name = "dns-01/manual"

    def _provision(self, identifier: str, token: str, account_key) -> None:
        value = jose.dns_txt_value(token, account_key)
        sys.stderr.write(
            "\n=== MANUAL DNS-01 CHALLENGE ===\n"
            f"  Create TXT record: {_record_name(identifier)}\n"
            f"  With value       : {value}\n"
            "  Press Enter once the record has propagated...\n"
        )
        sys.stderr.flush()
        input()

    def _cleanup(self, identifier: str, token: str, account_key) -> None:
        sys.stderr.write(f"You may now delete TXT {_record_name(identifier)}\n")
        sys.stderr.flush()
