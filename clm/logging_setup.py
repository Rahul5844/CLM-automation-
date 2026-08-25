"""Central logging configuration.

Logs to stderr always (so systemd/journald and cron capture output) and to a
rotating file when configured. Verbosity is set from config or ``--verbose``.
Key material and challenge secrets are never logged above DEBUG.
"""

from __future__ import annotations

import logging
import logging.handlers
import os
import sys
from typing import Optional

_FMT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
_DATEFMT = "%Y-%m-%dT%H:%M:%S%z"


def configure_logging(level: str = "INFO", log_file: Optional[str] = None, verbose: bool = False) -> None:
    root = logging.getLogger("clm")
    root.handlers.clear()
    root.setLevel(logging.DEBUG if verbose else getattr(logging, level.upper(), logging.INFO))

    formatter = logging.Formatter(_FMT, datefmt=_DATEFMT)

    stderr = logging.StreamHandler(sys.stderr)
    stderr.setFormatter(formatter)
    root.addHandler(stderr)

    if log_file:
        os.makedirs(os.path.dirname(os.path.abspath(log_file)), exist_ok=True)
        rotating = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
        rotating.setFormatter(formatter)
        root.addHandler(rotating)

    root.propagate = False
