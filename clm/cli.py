"""Command-line interface for CLM automation.

Subcommands:
    run              check all certs and issue/renew as needed (the scheduled job)
    status           report installed certs and what would happen, no changes
    validate-config  parse and validate the config, then exit
    revoke           revoke an installed certificate
    version          print the version

Exit codes: 0 = success/no changes, 1 = one or more certificates failed,
2 = usage/config error. This makes it friendly to cron/systemd alerting.
"""

from __future__ import annotations

import argparse
import logging
import sys
from typing import List, Optional

from . import __version__
from .config import load_config
from .errors import ClmError, ConfigError
from .logging_setup import configure_logging

log = logging.getLogger("clm.cli")

_DEFAULT_CONFIG = "/etc/clm/clm-config.yaml"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clm", description="Certificate Lifecycle Management automation (ACME)."
    )
    parser.add_argument("-c", "--config", default=_DEFAULT_CONFIG, help="path to config YAML")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="issue/renew certificates that need it")
    p_run.add_argument("--only", nargs="+", metavar="NAME", help="limit to these cert names")
    p_run.add_argument("--force", action="store_true", help="renew even if not due")
    p_run.add_argument("--dry-run", action="store_true", help="report actions, make no changes")

    p_status = sub.add_parser("status", help="show installed certs and pending actions")
    p_status.add_argument("--only", nargs="+", metavar="NAME", help="limit to these cert names")

    sub.add_parser("validate-config", help="validate the config file and exit")

    p_revoke = sub.add_parser("revoke", help="revoke an installed certificate")
    p_revoke.add_argument("name", help="certificate name from the config")
    p_revoke.add_argument("--reason", type=int, default=0, help="RFC 5280 revocation reason code")

    sub.add_parser("version", help="print version and exit")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print(f"clm-automation {__version__}")
        return 0

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        # Logging may not be configured yet; write directly.
        sys.stderr.write(f"config error: {exc}\n")
        return 2

    configure_logging(config.log_level, config.log_file, verbose=args.verbose)

    try:
        return _dispatch(args, config)
    except ClmError as exc:
        log.error("%s", exc)
        return 1
    except KeyboardInterrupt:
        log.error("interrupted")
        return 1


def _dispatch(args, config) -> int:
    # Imported here so 'version'/'validate-config' work without network deps loaded.
    from .orchestrator import Orchestrator

    if args.command == "validate-config":
        print(f"OK: {len(config.certificates)} certificate(s) configured")
        for cert in config.certificates:
            print(f"  - {cert.name}: {', '.join(cert.domains)} "
                  f"[{cert.solver.get('type')}, renew <= {cert.renew_before_days}d]")
        return 0

    if args.command == "status":
        return _cmd_status(config, args.only)

    if args.command == "run":
        orch = Orchestrator(config, dry_run=args.dry_run)
        summary = orch.run(only=args.only, force=args.force)
        print(summary.as_text())
        return 1 if summary.failed else 0

    if args.command == "revoke":
        return _cmd_revoke(config, args.name, args.reason)

    return 2


def _cmd_status(config, only) -> int:
    from . import state
    from .renewal import decide

    print(f"{'NAME':<20} {'STATUS':<8} {'DAYS':>5}  DOMAINS")
    for cert in config.certificates:
        if only and cert.name not in only:
            continue
        probe = cert.install.fullchain_path or cert.install.cert_path
        installed = state.load_installed_cert(probe)
        decision = decide(installed, cert.domains, cert.renew_before_days)
        days = installed.days_remaining if installed else "-"
        print(f"{cert.name:<20} {decision.action.value:<8} {str(days):>5}  {', '.join(cert.domains)}")
    return 0


def _cmd_revoke(config, name, reason) -> int:
    from . import crypto, state
    from .acme_client import AcmeClient

    cert = next((c for c in config.certificates if c.name == name), None)
    if cert is None:
        log.error("No certificate named '%s' in config", name)
        return 2
    probe = cert.install.fullchain_path or cert.install.cert_path
    if not probe:
        log.error("Certificate '%s' has no installed path to revoke", name)
        return 2
    with open(probe, "rb") as fh:
        pem = fh.read()

    account_key = state.load_or_create_account_key(
        config.account.key_path, config.account.key_type
    )
    client = AcmeClient(
        config.account.directory_url, account_key,
        contact_emails=[config.account.email] if config.account.email else [],
        verify_tls=config.account.verify_tls,
    )
    client.register(config.account.accept_tos)
    client.revoke_certificate(pem, reason=reason)
    log.info("Revoked certificate '%s'", name)
    return 0
