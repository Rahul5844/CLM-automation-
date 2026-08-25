"""Tests for the pure renewal decision logic."""

import datetime as dt

from clm.crypto import CertInfo
from clm.renewal import Action, decide


def _cert(days_remaining, sans, cn="example.com"):
    now = dt.datetime.now(dt.timezone.utc)
    return CertInfo(
        subject_cn=cn,
        sans=sans,
        not_before=now - dt.timedelta(days=1),
        not_after=now + dt.timedelta(days=days_remaining),
        serial="abc",
        issuer_cn="Test CA",
    )


def test_issue_when_no_cert():
    d = decide(None, ["example.com"], 30)
    assert d.action == Action.ISSUE
    assert d.needs_order


def test_skip_when_healthy():
    cert = _cert(60, ["example.com"])
    d = decide(cert, ["example.com"], 30)
    assert d.action == Action.SKIP
    assert not d.needs_order


def test_renew_inside_window():
    cert = _cert(20, ["example.com"])
    d = decide(cert, ["example.com"], 30)
    assert d.action == Action.RENEW


def test_renew_on_boundary():
    cert = _cert(30, ["example.com"])
    d = decide(cert, ["example.com"], 30)
    assert d.action == Action.RENEW  # <= window renews


def test_renew_when_expired():
    cert = _cert(-1, ["example.com"])
    d = decide(cert, ["example.com"], 30)
    assert d.action == Action.RENEW
    assert "expired" in d.reason


def test_renew_when_domains_change():
    cert = _cert(60, ["example.com"])
    d = decide(cert, ["example.com", "new.example.com"], 30)
    assert d.action == Action.RENEW
    assert "does not cover" in d.reason


def test_domain_coverage_uses_cn_and_is_case_insensitive():
    cert = _cert(60, ["www.example.com"], cn="Example.COM")
    d = decide(cert, ["example.com", "WWW.example.com"], 30)
    assert d.action == Action.SKIP


def test_force_overrides_healthy():
    cert = _cert(90, ["example.com"])
    d = decide(cert, ["example.com"], 30, force=True)
    assert d.action == Action.RENEW
    assert "forced" in d.reason
