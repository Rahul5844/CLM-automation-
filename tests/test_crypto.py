"""Tests for key/CSR/cert/keystore helpers and safe file writes."""

import os
import stat

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtensionOID

from clm import crypto


def test_generate_ec_and_rsa_keys():
    ec_key = crypto.generate_private_key("ec", ec_curve="P-256")
    rsa_key = crypto.generate_private_key("rsa", rsa_bits=2048)
    assert crypto.key_to_pem(ec_key).startswith(b"-----BEGIN PRIVATE KEY-----")
    assert rsa_key.key_size == 2048


def test_rsa_below_2048_rejected():
    with pytest.raises(ValueError):
        crypto.generate_private_key("rsa", rsa_bits=1024)


def test_build_csr_includes_cn_in_sans():
    key = crypto.generate_private_key("ec")
    csr = crypto.build_csr(key, "example.com", ["www.example.com"])
    assert csr.is_signature_valid
    ext = csr.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    names = ext.value.get_values_for_type(x509.DNSName)
    assert names == ["example.com", "www.example.com"]  # CN first, de-duped


def test_parse_certificate(self_signed):
    _, pem = self_signed(cn="a.example.com", sans=["a.example.com", "b.example.com"], days_valid=42)
    info = crypto.parse_certificate(pem)
    assert info.subject_cn == "a.example.com"
    assert set(info.sans) == {"a.example.com", "b.example.com"}
    assert 40 <= info.days_remaining <= 42
    assert not info.is_expired()


def test_parse_expired_certificate(self_signed):
    _, pem = self_signed(days_valid=-5)
    info = crypto.parse_certificate(pem)
    assert info.is_expired()
    assert info.days_remaining < 0


def test_split_chain(self_signed):
    _, leaf = self_signed(cn="leaf.example.com")
    _, inter = self_signed(cn="intermediate.example.com")
    fullchain = leaf + inter
    got_leaf, got_chain = crypto.split_chain(fullchain)
    assert crypto.parse_certificate(got_leaf).subject_cn == "leaf.example.com"
    assert crypto.parse_certificate(got_chain).subject_cn == "intermediate.example.com"


def test_build_pkcs12_roundtrip(self_signed):
    key, leaf = self_signed(cn="p12.example.com")
    _, inter = self_signed(cn="ca.example.com")
    p12 = crypto.build_pkcs12(key, leaf + inter, "friendly", "secret")
    loaded_key, cert, cas = pkcs12.load_key_and_certificates(p12, b"secret")
    assert loaded_key is not None
    assert cert.subject.rfc4514_string().endswith("p12.example.com")
    assert len(cas) == 1


def test_atomic_write_sets_mode_and_content(tmp_path):
    target = tmp_path / "sub" / "secret.key"
    crypto.atomic_write(str(target), b"hello", mode=crypto.secure_key_mode())
    assert target.read_bytes() == b"hello"
    mode = stat.S_IMODE(os.stat(target).st_mode)
    assert mode == 0o600
    # No leftover temp files in the directory.
    assert [p.name for p in target.parent.iterdir()] == ["secret.key"]


def test_atomic_write_overwrites(tmp_path):
    target = tmp_path / "f.pem"
    crypto.atomic_write(str(target), b"v1", mode=0o644)
    crypto.atomic_write(str(target), b"v2", mode=0o644)
    assert target.read_bytes() == b"v2"
