"""Integration-style test of the ACME client against a fake CA transport.

No network: a stateful fake ``requests.Session`` implements just enough of the
RFC 8555 endpoints to drive a complete http-01 issuance, exercising nonce
rollover, order creation, authorization polling, finalize, and download.
"""

import json
import os

from cryptography.hazmat.primitives.asymmetric import ec

from clm import crypto
from clm.acme_client import AcmeClient
from clm.solvers.http01 import Http01WebrootSolver


class FakeResponse:
    def __init__(self, *, status=200, headers=None, body=None, text=None):
        self.status_code = status
        self.headers = headers or {}
        self._body = body
        self.text = text if text is not None else (json.dumps(body) if body is not None else "")

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise AssertionError(f"HTTP {self.status_code}")


class FakeCA:
    """A minimal, in-memory ACME v2 server addressed by URL."""

    BASE = "https://ca.test"

    def __init__(self):
        self._nonce = 0
        self.finalized_csr = None
        # Serve a plausible full-chain when the cert is downloaded.
        _, leaf = _self_signed("issued.example.com")
        _, inter = _self_signed("Test Intermediate CA")
        self.issued_pem = (leaf + inter).decode()

    def next_nonce(self):
        self._nonce += 1
        return f"nonce-{self._nonce}"

    def _hdr(self, **extra):
        h = {"Replay-Nonce": self.next_nonce()}
        h.update(extra)
        return h

    # requests.Session interface -----------------------------------------
    def get(self, url, **kw):
        assert url == f"{self.BASE}/dir"
        return FakeResponse(body={
            "newNonce": f"{self.BASE}/nonce",
            "newAccount": f"{self.BASE}/acct",
            "newOrder": f"{self.BASE}/order",
            "revokeCert": f"{self.BASE}/revoke",
        })

    def head(self, url, **kw):
        assert url == f"{self.BASE}/nonce"
        return FakeResponse(headers=self._hdr())

    def post(self, url, data=None, **kw):
        payload = json.loads(data)
        # protected header is signed; we only assert it carries a nonce.
        import base64
        protected = json.loads(base64.urlsafe_b64decode(
            payload["protected"] + "=="))
        assert protected.get("nonce", "").startswith("nonce-")

        if url == f"{self.BASE}/acct":
            return FakeResponse(status=201, headers=self._hdr(Location=f"{self.BASE}/acct/1"))
        if url == f"{self.BASE}/order":
            return FakeResponse(status=201, headers=self._hdr(Location=f"{self.BASE}/order/1"),
                                body={"status": "pending",
                                      "authorizations": [f"{self.BASE}/authz/1"],
                                      "finalize": f"{self.BASE}/order/1/finalize"})
        if url == f"{self.BASE}/authz/1":
            return FakeResponse(headers=self._hdr(), body={
                "status": "valid",  # already valid after we POST the challenge
                "identifier": {"type": "dns", "value": "issued.example.com"},
                "challenges": [{"type": "http-01", "url": f"{self.BASE}/chall/1",
                                "token": "tok-abc"}]})
        if url == f"{self.BASE}/chall/1":
            return FakeResponse(headers=self._hdr(), body={"status": "processing"})
        if url == f"{self.BASE}/order/1/finalize":
            self.finalized_csr = payload["payload"]
            return FakeResponse(headers=self._hdr(), body={"status": "processing"})
        if url == f"{self.BASE}/order/1":
            return FakeResponse(headers=self._hdr(), body={
                "status": "valid", "certificate": f"{self.BASE}/cert/1"})
        if url == f"{self.BASE}/cert/1":
            return FakeResponse(headers=self._hdr(), text=self.issued_pem)
        raise AssertionError(f"unexpected POST to {url}")


def _self_signed(cn):
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=90))
            .sign(key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.PEM)


def test_full_issuance_flow(tmp_path):
    account_key = ec.generate_private_key(ec.SECP256R1())
    client = AcmeClient(f"{FakeCA.BASE}/dir", account_key, contact_emails=["ops@test"])
    fake = FakeCA()
    client._session = fake

    webroot = tmp_path / "web"
    webroot.mkdir()
    solver = Http01WebrootSolver(webroot=str(webroot))

    cert_key = crypto.generate_private_key("ec")
    csr = crypto.build_csr(cert_key, "issued.example.com", [])

    pem = client.issue_certificate(["issued.example.com"], crypto.csr_to_der(csr), solver)

    # We got the CA's chain back, and the leaf parses.
    info = crypto.parse_certificate(pem.encode())
    assert info.subject_cn == "issued.example.com"
    # The CSR was actually sent to finalize.
    assert fake.finalized_csr
    # The challenge file was cleaned up after the order completed.
    assert not os.path.exists(os.path.join(str(webroot), ".well-known", "acme-challenge", "tok-abc"))


def test_registration_sets_account_url():
    account_key = ec.generate_private_key(ec.SECP256R1())
    client = AcmeClient(f"{FakeCA.BASE}/dir", account_key)
    client._session = FakeCA()
    url = client.register()
    assert url == f"{FakeCA.BASE}/acct/1"
    assert client.account_url == url
