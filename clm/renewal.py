"""Renewal decision logic.

Kept free of I/O and side effects so it can be unit-tested exhaustively: given
what's currently installed and the policy window, decide whether to act and
why. The orchestrator turns a :class:`RenewalDecision` into ACME calls.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import List, Optional, Sequence

from .crypto import CertInfo


class Action(str, Enum):
    ISSUE = "issue"  # no usable certificate exists yet
    RENEW = "renew"  # exists but inside the renewal window / mismatched
    SKIP = "skip"  # healthy and outside the window


@dataclass
class RenewalDecision:
    action: Action
    reason: str

    @property
    def needs_order(self) -> bool:
        return self.action in (Action.ISSUE, Action.RENEW)


def _domains_covered(cert: CertInfo, required: Sequence[str]) -> bool:
    covered = {name.lower() for name in cert.sans}
    if cert.subject_cn:
        covered.add(cert.subject_cn.lower())
    return all(d.lower() in covered for d in required)


def decide(
    cert: Optional[CertInfo],
    required_domains: Sequence[str],
    renew_before_days: int,
    *,
    force: bool = False,
) -> RenewalDecision:
    """Decide what to do for one managed certificate.

    Order of checks: no cert -> issue; forced -> renew; expired or inside the
    renewal window -> renew; domain set changed -> renew; otherwise skip.
    """
    if cert is None:
        return RenewalDecision(Action.ISSUE, "no existing certificate found")
    if force:
        return RenewalDecision(Action.RENEW, "forced renewal requested")
    if cert.is_expired():
        return RenewalDecision(Action.RENEW, f"certificate expired {abs(cert.days_remaining)}d ago")
    if not _domains_covered(cert, required_domains):
        return RenewalDecision(Action.RENEW, "installed certificate does not cover all required domains")
    if cert.days_remaining <= renew_before_days:
        return RenewalDecision(
            Action.RENEW,
            f"{cert.days_remaining}d remaining is within the {renew_before_days}d renewal window",
        )
    return RenewalDecision(
        Action.SKIP, f"healthy: {cert.days_remaining}d remaining (window {renew_before_days}d)"
    )
