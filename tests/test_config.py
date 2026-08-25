"""Tests for config loading, defaulting, and validation."""

import textwrap

import pytest

from clm.config import load_config
from clm.errors import ConfigError
from clm.solvers import build_solver


def _write(tmp_path, body):
    p = tmp_path / "clm.yaml"
    p.write_text(textwrap.dedent(body))
    return str(p)


_MINIMAL = """
    account:
      directory_url: https://acme.example/directory
      email: ops@example.com
      key_path: /tmp/acct.key
    defaults:
      renew_before_days: 21
      key_type: rsa
    certificates:
      - name: web
        domains: [example.com, www.example.com]
        solver:
          type: http-01
          webroot: /var/www/html
        install:
          fullchain_path: /etc/ssl/web.pem
          key_path: /etc/ssl/web.key
"""


def test_load_minimal(tmp_path):
    cfg = load_config(_write(tmp_path, _MINIMAL))
    assert cfg.account.directory_url == "https://acme.example/directory"
    assert len(cfg.certificates) == 1
    cert = cfg.certificates[0]
    assert cert.common_name == "example.com"
    # Inherited from defaults.
    assert cert.renew_before_days == 21
    assert cert.key_type == "rsa"


def test_per_cert_override_beats_defaults(tmp_path):
    body = _MINIMAL + "        renew_before_days: 45\n        key_type: ec\n"
    cfg = load_config(_write(tmp_path, body))
    assert cfg.certificates[0].renew_before_days == 45
    assert cfg.certificates[0].key_type == "ec"


def test_missing_account_rejected(tmp_path):
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, "certificates: []\n"))


def test_empty_certificates_rejected(tmp_path):
    body = """
        account:
          directory_url: https://acme.example/directory
          key_path: /tmp/a.key
        certificates: []
    """
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, body))


def test_duplicate_cert_names_rejected(tmp_path):
    body = """
        account:
          directory_url: https://acme.example/directory
          key_path: /tmp/a.key
        certificates:
          - name: dup
            domains: [a.example.com]
            solver: {type: http-01, webroot: /var/www}
            install: {fullchain_path: /x.pem}
          - name: dup
            domains: [b.example.com]
            solver: {type: http-01, webroot: /var/www}
            install: {fullchain_path: /y.pem}
    """
    with pytest.raises(ConfigError, match="Duplicate"):
        load_config(_write(tmp_path, body))


def test_install_without_output_path_rejected(tmp_path):
    body = """
        account:
          directory_url: https://acme.example/directory
          key_path: /tmp/a.key
        certificates:
          - name: c
            domains: [a.example.com]
            solver: {type: http-01, webroot: /var/www}
            install: {key_path: /only-a-key.pem}
    """
    with pytest.raises(ConfigError, match="at least one certificate output"):
        load_config(_write(tmp_path, body))


def test_build_solver_variants():
    assert build_solver({"type": "http-01", "webroot": "/w"}).challenge_type == "http-01"
    assert build_solver({"type": "dns-01", "hook": "/h"}).challenge_type == "dns-01"
    assert build_solver({"type": "dns-01", "manual": True}).name == "dns-01/manual"
    with pytest.raises(ValueError):
        build_solver({"type": "bogus"})
