"""Challenge solvers: provision and clean up ACME validation challenges.

A solver knows how to make a single challenge type verifiable by the CA. The
orchestrator builds one from config per managed certificate. Add new solvers
(e.g. a specific DNS provider's API) by subclassing :class:`BaseSolver`.
"""

from .base import BaseSolver
from .http01 import Http01WebrootSolver
from .dns01 import Dns01HookSolver, Dns01ManualSolver


def build_solver(spec: dict) -> BaseSolver:
    """Construct a solver from its config mapping.

    Expected shape::

        {"type": "http-01", "webroot": "/var/www/html"}
        {"type": "dns-01", "hook": "/opt/clm/hooks/route53.sh"}
        {"type": "dns-01", "manual": true}
    """
    stype = (spec.get("type") or "").lower()
    if stype in ("http-01", "http01", "http"):
        return Http01WebrootSolver(webroot=spec["webroot"])
    if stype in ("dns-01", "dns01", "dns"):
        if spec.get("manual"):
            return Dns01ManualSolver()
        return Dns01HookSolver(
            auth_hook=spec["hook"],
            cleanup_hook=spec.get("cleanup_hook"),
            propagation_seconds=int(spec.get("propagation_seconds", 30)),
        )
    raise ValueError(f"Unknown solver type: {spec.get('type')!r}")


__all__ = [
    "BaseSolver",
    "Http01WebrootSolver",
    "Dns01HookSolver",
    "Dns01ManualSolver",
    "build_solver",
]
