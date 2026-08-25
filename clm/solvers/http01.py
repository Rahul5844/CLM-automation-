"""http-01 challenge solver using a shared webroot.

Writes the key authorization to ``<webroot>/.well-known/acme-challenge/<token>``
so a web server already serving the domain answers the CA's validation GET.
Best for public-facing web servers that terminate HTTP on port 80.
"""

from __future__ import annotations

import logging
import os

from .. import jose
from ..crypto import atomic_write
from .base import BaseSolver

log = logging.getLogger("clm.solver.http01")

_WELL_KNOWN = os.path.join(".well-known", "acme-challenge")


class Http01WebrootSolver(BaseSolver):
    challenge_type = "http-01"
    name = "http-01/webroot"

    def __init__(self, webroot: str) -> None:
        super().__init__()
        self.webroot = webroot

    def _challenge_path(self, token: str) -> str:
        return os.path.join(self.webroot, _WELL_KNOWN, token)

    def _provision(self, identifier: str, token: str, account_key) -> None:
        key_auth = jose.key_authorization(token, account_key)
        path = self._challenge_path(token)
        # World-readable so the web server (any user) can serve it.
        atomic_write(path, key_auth.encode("ascii"), mode=0o644)
        log.debug("Wrote http-01 challenge to %s", path)

    def _cleanup(self, identifier: str, token: str, account_key) -> None:
        path = self._challenge_path(token)
        if os.path.exists(path):
            os.unlink(path)
            log.debug("Removed http-01 challenge %s", path)
