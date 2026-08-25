"""JOSE / JWS helpers for the ACME protocol.

ACME (RFC 8555) authenticates every request with a JSON Web Signature. This
module implements the small subset of JOSE that ACME needs, built directly on
``cryptography`` so we don't pull in a heavier JWT dependency:

* JWK representation of the account key (RSA and EC P-256)
* JWK thumbprint (RFC 7638) for building key authorizations
* JWS "flattened" signing with either an embedded ``jwk`` (newAccount) or a
  ``kid`` (all later requests), using RS256 or ES256.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey


def b64url(data: bytes) -> str:
    """Base64url-encode without padding, as required throughout ACME/JOSE."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_bytes(value: int, length: Optional[int] = None) -> bytes:
    if length is None:
        length = (value.bit_length() + 7) // 8 or 1
    return value.to_bytes(length, "big")


def jwk_for_key(private_key) -> Dict[str, Any]:
    """Return the public JWK for an account private key."""
    if isinstance(private_key, RSAPrivateKey):
        numbers = private_key.public_key().public_numbers()
        return {
            "kty": "RSA",
            "e": b64url(_int_to_bytes(numbers.e)),
            "n": b64url(_int_to_bytes(numbers.n)),
        }
    if isinstance(private_key, EllipticCurvePrivateKey):
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise ValueError("Only EC P-256 account keys are supported")
        numbers = private_key.public_key().public_numbers()
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": b64url(_int_to_bytes(numbers.x, 32)),
            "y": b64url(_int_to_bytes(numbers.y, 32)),
        }
    raise ValueError(f"Unsupported account key type: {type(private_key).__name__}")


def jwk_thumbprint(private_key) -> str:
    """RFC 7638 SHA-256 thumbprint of the account key's JWK."""
    jwk = jwk_for_key(private_key)
    # Only the required members, lexicographically ordered, no whitespace.
    if jwk["kty"] == "RSA":
        canonical = {"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}
    else:
        canonical = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    payload = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode()
    return b64url(hashlib.sha256(payload).digest())


def key_authorization(token: str, private_key) -> str:
    """Build the ACME key authorization string for a challenge token."""
    return f"{token}.{jwk_thumbprint(private_key)}"


def dns_txt_value(token: str, private_key) -> str:
    """Value of the ``_acme-challenge`` TXT record for a DNS-01 challenge."""
    digest = hashlib.sha256(key_authorization(token, private_key).encode()).digest()
    return b64url(digest)


def _alg_for_key(private_key) -> str:
    if isinstance(private_key, RSAPrivateKey):
        return "RS256"
    if isinstance(private_key, EllipticCurvePrivateKey):
        return "ES256"
    raise ValueError("Unsupported account key type")


def _sign(private_key, message: bytes) -> bytes:
    if isinstance(private_key, RSAPrivateKey):
        return private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    # ES256: cryptography emits a DER signature; JOSE needs raw R||S (64 bytes).
    der = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return _int_to_bytes(r, 32) + _int_to_bytes(s, 32)


def sign_jws(
    private_key,
    *,
    url: str,
    nonce: str,
    payload: Any,
    kid: Optional[str] = None,
) -> Dict[str, str]:
    """Produce a flattened JWS for an ACME request.

    Exactly one of ``kid`` or the embedded ``jwk`` is included per RFC 8555:
    ``kid`` for account-authenticated requests, ``jwk`` for newAccount and
    key rollover. Pass ``payload=""`` for POST-as-GET requests.
    """
    protected: Dict[str, Any] = {"alg": _alg_for_key(private_key), "nonce": nonce, "url": url}
    if kid:
        protected["kid"] = kid
    else:
        protected["jwk"] = jwk_for_key(private_key)

    protected_b64 = b64url(json.dumps(protected, separators=(",", ":")).encode())
    if payload == "":
        payload_b64 = ""  # POST-as-GET
    else:
        payload_b64 = b64url(json.dumps(payload, separators=(",", ":")).encode())

    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
    signature = _sign(private_key, signing_input)
    return {
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": b64url(signature),
    }
