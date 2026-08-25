"""Base class and shared logic for challenge solvers."""

from __future__ import annotations

import logging
from typing import List, Optional

log = logging.getLogger("clm.solver")


class BaseSolver:
    """Interface for provisioning ACME challenges.

    Subclasses implement :meth:`_provision` and :meth:`_cleanup` for one
    challenge type named by :attr:`challenge_type`. The client calls
    :meth:`provision` for each authorization and :meth:`cleanup_all` once the
    order finishes (success or failure), so solvers never leak validation
    records.
    """

    #: ACME challenge ``type`` this solver handles, e.g. ``"http-01"``.
    challenge_type: str = ""
    name: str = "base"

    def __init__(self) -> None:
        self._provisioned: List[tuple] = []

    def select_challenge(self, challenges, *, wildcard: bool = False) -> Optional[dict]:
        """Pick the challenge object matching this solver, if the CA offers it.

        Wildcard identifiers can only be validated with dns-01, so an http-01
        solver returns ``None`` for them and the caller reports the mismatch.
        """
        if wildcard and self.challenge_type != "dns-01":
            return None
        for ch in challenges:
            if ch.get("type") == self.challenge_type:
                return ch
        return None

    def provision(self, identifier: str, challenge: dict, account_key) -> None:
        token = challenge["token"]
        self._provision(identifier, token, account_key)
        self._provisioned.append((identifier, token, account_key))

    def cleanup_all(self) -> None:
        while self._provisioned:
            identifier, token, account_key = self._provisioned.pop()
            try:
                self._cleanup(identifier, token, account_key)
            except Exception:  # cleanup must never mask the real outcome
                log.warning("Cleanup failed for %s", identifier, exc_info=True)

    # -- to implement -------------------------------------------------------

    def _provision(self, identifier: str, token: str, account_key) -> None:
        raise NotImplementedError

    def _cleanup(self, identifier: str, token: str, account_key) -> None:
        raise NotImplementedError
