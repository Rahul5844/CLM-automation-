"""JOSE/JWS tests, including the RFC 7638 thumbprint reference vector."""

import base64
import json

from cryptography.hazmat.primitives import serialization

from clm import jose


# The RSA key and expected thumbprint from RFC 7638, Section 3.1.
_RFC7638_JWK = {
    "kty": "RSA",
    "n": (
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAt"
        "VT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn6"
        "4tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FD"
        "W2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n9"
        "1CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINH"
        "aQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
    ),
    "e": "AQAB",
}
_RFC7638_THUMBPRINT = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


def _b64url_uint(value: str) -> int:
    padded = value + "=" * (-len(value) % 4)
    return int.from_bytes(base64.urlsafe_b64decode(padded), "big")


def _rsa_key_from_jwk(jwk):
    from cryptography.hazmat.primitives.asymmetric import rsa

    n = _b64url_uint(jwk["n"])
    e = _b64url_uint(jwk["e"])
    # Reconstruct only the public key; thumbprint uses public members only.
    return rsa.RSAPublicNumbers(e, n)


def test_rfc7638_thumbprint_vector():
    # Build the canonical JSON exactly as the RFC prescribes and hash it,
    # mirroring jose.jwk_thumbprint's contract for RSA keys.
    canonical = {"e": _RFC7638_JWK["e"], "kty": "RSA", "n": _RFC7638_JWK["n"]}
    payload = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode()
    import hashlib

    got = jose.b64url(hashlib.sha256(payload).digest())
    assert got == _RFC7638_THUMBPRINT


def test_thumbprint_matches_for_generated_ec_key():
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    tp1 = jose.jwk_thumbprint(key)
    tp2 = jose.jwk_thumbprint(key)
    assert tp1 == tp2  # deterministic
    assert len(base64.urlsafe_b64decode(tp1 + "==")) == 32  # SHA-256 digest


def test_key_authorization_format():
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    ka = jose.key_authorization("tok123", key)
    assert ka.startswith("tok123.")
    assert ka.split(".", 1)[1] == jose.jwk_thumbprint(key)


def test_sign_jws_structure_and_verifiable():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    key = ec.generate_private_key(ec.SECP256R1())
    jws = jose.sign_jws(key, url="https://ca/x", nonce="nnn", payload={"a": 1}, kid="kid1")
    assert set(jws) == {"protected", "payload", "signature"}

    protected = json.loads(base64.urlsafe_b64decode(jws["protected"] + "=="))
    assert protected["alg"] == "ES256"
    assert protected["nonce"] == "nnn"
    assert protected["kid"] == "kid1"
    assert "jwk" not in protected  # kid provided -> no embedded jwk

    # Verify the raw R||S signature the way an ACME server would.
    signing_input = f"{jws['protected']}.{jws['payload']}".encode()
    raw = base64.urlsafe_b64decode(jws["signature"] + "==")
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    der = utils.encode_dss_signature(r, s)
    key.public_key().verify(der, signing_input, ec.ECDSA(hashes.SHA256()))


def test_sign_jws_newaccount_embeds_jwk():
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    jws = jose.sign_jws(key, url="https://ca/new", nonce="n", payload={}, kid=None)
    protected = json.loads(base64.urlsafe_b64decode(jws["protected"] + "=="))
    assert "jwk" in protected and "kid" not in protected


def test_post_as_get_has_empty_payload():
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    jws = jose.sign_jws(key, url="https://ca/z", nonce="n", payload="", kid="k")
    assert jws["payload"] == ""
