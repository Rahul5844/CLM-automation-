"""Run post-install deploy hooks (service reloads, etc.).

After new key material lands on disk, services holding the old certificate in
memory must be told to reload. Hooks are shell commands from config, e.g.
``systemctl reload nginx`` or a PowerShell one-liner that rebinds an IIS site.
Hooks run only when a certificate was actually issued/renewed, never on a
no-op check, so reloads don't happen every scheduler tick.
"""

from __future__ import annotations

import logging
import subprocess
from typing import List

from .errors import DeployHookError

log = logging.getLogger("clm.deploy")


def run_hooks(hooks: List[str], *, dry_run: bool = False, timeout: int = 120) -> None:
    for hook in hooks:
        if dry_run:
            log.info("[dry-run] would run deploy hook: %s", hook)
            continue
        log.info("Running deploy hook: %s", hook)
        try:
            result = subprocess.run(
                hook, shell=True, capture_output=True, text=True, timeout=timeout
            )
        except subprocess.TimeoutExpired as exc:
            raise DeployHookError(f"Deploy hook timed out: {hook}") from exc
        if result.stdout.strip():
            log.debug("hook stdout: %s", result.stdout.strip())
        if result.returncode != 0:
            raise DeployHookError(
                f"Deploy hook failed ({result.returncode}): {hook}\n{result.stderr.strip()}"
            )
