"""X.509 key, CSR, and certificate helpers built on ``cryptography``.

Everything the lifecycle needs that isn't ACME wire protocol lives here:
generating and loading private keys, building CSRs with SANs, parsing issued
certificates (expiry, SANs, chain), and writing key material to disk safely
(atomic writes, restrictive permissions, optional PKCS#12 bundles for Windows
and Java consumers).
"""

from __future__ import annotations

import datetime as _dt
import os
import stat
import tempfile
from dataclasses import dataclass
from typing import List, Optional, Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtensionOID, NameOID

# ---------------------------------------------------------------------------
# Key generation / loading
# ---------------------------------------------------------------------------

_EC_CURVES = {
    "P-256": ec.SECP256R1,
    "P-384": ec.SECP384R1,
    "P-521": ec.SECP521R1,
}


def generate_private_key(key_type: str = "ec", *, rsa_bits: int = 2048, ec_curve: str = "P-256"):
    """Create a new private key. ``key_type`` is ``"ec"`` or ``"rsa"``."""
    key_type = key_type.lower()
    if key_type == "rsa":
        if rsa_bits < 2048:
            raise ValueError("RSA keys must be at least 2048 bits")
        return rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
    if key_type in ("ec", "ecdsa"):
        curve = _EC_CURVES.get(ec_curve)
        if curve is None:
            raise ValueError(f"Unsupported EC curve: {ec_curve}")
        return ec.generate_private_key(curve())
    raise ValueError(f"Unsupported key type: {key_type}")


def key_to_pem(private_key) -> bytes:
    """Serialize a private key to unencrypted PKCS#8 PEM."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key(pem_bytes: bytes):
    return serialization.load_pem_private_key(pem_bytes, password=None)


# ---------------------------------------------------------------------------
# CSR construction
# ---------------------------------------------------------------------------


def build_csr(private_key, common_name: str, sans: Sequence[str]) -> x509.CertificateSigningRequest:
    """Build a CSR for ``common_name`` covering all DNS ``sans``.

    The CN is always included in the SAN list because modern clients and CAs
    ignore the CN and validate against SANs only.
    """
    all_names = list(dict.fromkeys([common_name, *sans]))  # de-dupe, keep order
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in all_names]),
            critical=False,
        )
    )
    return builder.sign(private_key, hashes.SHA256())


def csr_to_der(csr: x509.CertificateSigningRequest) -> bytes:
    return csr.public_bytes(serialization.Encoding.DER)


# ---------------------------------------------------------------------------
# Certificate parsing
# ---------------------------------------------------------------------------


@dataclass
class CertInfo:
    """Human- and machine-friendly summary of a leaf certificate."""

    subject_cn: Optional[str]
    sans: List[str]
    not_before: _dt.datetime
    not_after: _dt.datetime
    serial: str
    issuer_cn: Optional[str]

    @property
    def days_remaining(self) -> int:
        now = _dt.datetime.now(_dt.timezone.utc)
        return (self._aware(self.not_after) - now).days

    def is_expired(self) -> bool:
        return self.days_remaining < 0

    @staticmethod
    def _aware(value: _dt.datetime) -> _dt.datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=_dt.timezone.utc)
        return value


def _first_cn(name: x509.Name) -> Optional[str]:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else None


def parse_certificate(pem_bytes: bytes) -> CertInfo:
    """Parse the leaf certificate from a PEM blob (chain-safe: uses the first)."""
    cert = x509.load_pem_x509_certificate(_first_pem_cert(pem_bytes))
    sans: List[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        pass
    # not_valid_*_utc exists on modern cryptography; fall back for older ones.
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    return CertInfo(
        subject_cn=_first_cn(cert.subject),
        sans=sans,
        not_before=not_before,
        not_after=not_after,
        serial=format(cert.serial_number, "x"),
        issuer_cn=_first_cn(cert.issuer),
    )


def _first_pem_cert(pem_bytes: bytes) -> bytes:
    """Extract just the first CERTIFICATE block from a possibly-full-chain PEM."""
    marker_begin = b"-----BEGIN CERTIFICATE-----"
    marker_end = b"-----END CERTIFICATE-----"
    start = pem_bytes.find(marker_begin)
    if start == -1:
        raise ValueError("No PEM certificate found")
    end = pem_bytes.find(marker_end, start)
    if end == -1:
        raise ValueError("Malformed PEM certificate")
    return pem_bytes[start : end + len(marker_end)] + b"\n"


def split_chain(fullchain_pem: bytes):
    """Split a fullchain PEM into (leaf_pem, chain_pem) byte blobs."""
    marker = b"-----END CERTIFICATE-----"
    blocks = []
    idx = 0
    while True:
        begin = fullchain_pem.find(b"-----BEGIN CERTIFICATE-----", idx)
        if begin == -1:
            break
        end = fullchain_pem.find(marker, begin)
        if end == -1:
            break
        blocks.append(fullchain_pem[begin : end + len(marker)] + b"\n")
        idx = end + len(marker)
    if not blocks:
        raise ValueError("No certificates found in chain")
    leaf = blocks[0]
    chain = b"".join(blocks[1:])
    return leaf, chain


# ---------------------------------------------------------------------------
# PKCS#12 (for Windows / Java keystores)
# ---------------------------------------------------------------------------


def build_pkcs12(private_key, fullchain_pem: bytes, friendly_name: str, password: Optional[str]) -> bytes:
    leaf_pem, chain_pem = split_chain(fullchain_pem)
    cert = x509.load_pem_x509_certificate(leaf_pem)
    cas = []
    idx = 0
    while True:
        begin = chain_pem.find(b"-----BEGIN CERTIFICATE-----", idx)
        if begin == -1:
            break
        end = chain_pem.find(b"-----END CERTIFICATE-----", begin)
        if end == -1:
            break
        block = chain_pem[begin : end + len(b"-----END CERTIFICATE-----")] + b"\n"
        cas.append(x509.load_pem_x509_certificate(block))
        idx = end + 1
    enc = (
        serialization.BestAvailableEncryption(password.encode())
        if password
        else serialization.NoEncryption()
    )
    return pkcs12.serialize_key_and_certificates(
        name=friendly_name.encode(),
        key=private_key,
        cert=cert,
        cas=cas or None,
        encryption_algorithm=enc,
    )


# ---------------------------------------------------------------------------
# Safe file writes
# ---------------------------------------------------------------------------


def atomic_write(path: str, data: bytes, *, mode: int = 0o644) -> None:
    """Write ``data`` to ``path`` atomically with the given permission bits.

    Writes to a temp file in the same directory, fsyncs, sets the mode, then
    renames over the target so readers never see a partial file.
    """
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".clm-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def secure_key_mode() -> int:
    """Permission bits for private key files (owner read/write only)."""
    return stat.S_IRUSR | stat.S_IWUSR  # 0o600
