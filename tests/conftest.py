"""Shared test helpers: build throwaway self-signed certs and chains."""

import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def make_self_signed(cn="test.example.com", sans=None, days_valid=90):
    """Return (private_key, pem_bytes) for a self-signed leaf certificate."""
    sans = sans or [cn]
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    not_after = now + dt.timedelta(days=days_valid)
    # Anchor not_before comfortably before not_after so already-expired certs
    # (negative days_valid) are still structurally valid.
    not_before = min(now - dt.timedelta(minutes=1), not_after - dt.timedelta(days=1))
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def self_signed():
    return make_self_signed
