"""A compact, dependency-light ACME v2 client (RFC 8555).

Supports the full issuance flow against any ACME-compliant CA:

* account registration / reuse via a persisted account key
* new orders for one or more DNS identifiers
* http-01 and dns-01 challenge fulfilment via pluggable solvers
* finalize + certificate download (full chain PEM)
* certificate revocation

It intentionally implements only what a certificate-lifecycle agent needs, so
it stays small enough to audit and to ship org-wide with just ``cryptography``
and ``requests``.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Dict, List, Optional, Sequence

import requests

from . import crypto, jose
from .errors import AcmeError, ChallengeError

log = logging.getLogger("clm.acme")

_JOSE_CT = "application/jose+json"
_USER_AGENT = "clm-automation/1.0 (+acme)"


class AcmeClient:
    def __init__(
        self,
        directory_url: str,
        account_key,
        *,
        contact_emails: Optional[Sequence[str]] = None,
        timeout: int = 30,
        verify_tls: bool = True,
    ):
        self.directory_url = directory_url
        self.account_key = account_key
        self.contact_emails = list(contact_emails or [])
        self.timeout = timeout
        self.verify_tls = verify_tls

        self._session = requests.Session()
        self._session.headers.update({"User-Agent": _USER_AGENT})
        self._directory: Dict[str, str] = {}
        self._nonce: Optional[str] = None
        self.account_url: Optional[str] = None

    # -- low-level plumbing -------------------------------------------------

    def _get_directory(self) -> Dict[str, str]:
        if not self._directory:
            resp = self._session.get(self.directory_url, timeout=self.timeout, verify=self.verify_tls)
            resp.raise_for_status()
            self._directory = resp.json()
        return self._directory

    def _new_nonce(self) -> str:
        url = self._get_directory()["newNonce"]
        resp = self._session.head(url, timeout=self.timeout, verify=self.verify_tls)
        resp.raise_for_status()
        nonce = resp.headers.get("Replay-Nonce")
        if not nonce:
            raise AcmeError("CA did not return a Replay-Nonce")
        return nonce

    def _post(self, url: str, payload, *, kid=None, retries: int = 1):
        """Send a signed POST (or POST-as-GET when ``payload == ""``).

        ``kid`` semantics: ``False`` forces an embedded JWK (newAccount only);
        ``None`` uses the registered account URL; a string uses that URL.
        """
        if self._nonce is None:
            self._nonce = self._new_nonce()

        if kid is False:
            effective_kid = None  # embed the JWK instead of a key id
        else:
            effective_kid = kid or self.account_url

        signed = jose.sign_jws(
            self.account_key, url=url, nonce=self._nonce, payload=payload, kid=effective_kid
        )
        resp = self._session.post(
            url,
            data=json.dumps(signed),
            headers={"Content-Type": _JOSE_CT},
            timeout=self.timeout,
            verify=self.verify_tls,
        )
        # Roll the nonce forward for the next request.
        self._nonce = resp.headers.get("Replay-Nonce", self._nonce)

        if resp.status_code >= 400:
            problem = _safe_json(resp)
            if problem.get("type", "").endswith("badNonce") and retries > 0:
                log.debug("badNonce, retrying with a fresh nonce")
                self._nonce = self._new_nonce()
                return self._post(url, payload, kid=kid, retries=retries - 1)
            raise AcmeError(
                f"ACME request to {url} failed: {problem.get('detail', resp.text)}",
                problem=problem,
                status=resp.status_code,
            )
        return resp

    def _post_kid(self, url: str, payload):
        if not self.account_url:
            raise AcmeError("No account registered; call register() first")
        return self._post(url, payload, kid=self.account_url)

    # -- account ------------------------------------------------------------

    def register(self, accept_tos: bool = True) -> str:
        """Register a new account or recover the existing one for this key."""
        directory = self._get_directory()
        payload = {"termsOfServiceAgreed": bool(accept_tos)}
        if self.contact_emails:
            payload["contact"] = [f"mailto:{e}" for e in self.contact_emails]
        # kid=False forces an embedded jwk (required for newAccount).
        resp = self._post(directory["newAccount"], payload, kid=False)
        self.account_url = resp.headers["Location"]
        log.info("ACME account ready: %s", self.account_url)
        return self.account_url

    # -- issuance -----------------------------------------------------------

    def issue_certificate(
        self,
        domains: Sequence[str],
        csr_der: bytes,
        solver,
        *,
        poll_interval: int = 3,
        poll_timeout: int = 180,
    ) -> str:
        """Run a complete order and return the issued full-chain PEM.

        ``solver`` provisions and cleans up challenges; see ``clm.solvers``.
        """
        if not self.account_url:
            self.register()

        order_url, order = self._new_order(domains)
        order["_url"] = order_url
        try:
            for auth_url in order["authorizations"]:
                self._satisfy_authorization(auth_url, solver, poll_interval, poll_timeout)
            order = self._finalize(order, csr_der, poll_interval, poll_timeout)
        finally:
            solver.cleanup_all()

        cert_url = order.get("certificate")
        if not cert_url:
            raise AcmeError("Order valid but no certificate URL was provided")
        return self._download_certificate(cert_url)

    def _new_order(self, domains: Sequence[str]):
        directory = self._get_directory()
        payload = {"identifiers": [{"type": "dns", "value": d} for d in domains]}
        resp = self._post_kid(directory["newOrder"], payload)
        return resp.headers["Location"], resp.json()

    def _satisfy_authorization(self, auth_url, solver, poll_interval, poll_timeout):
        auth = self._post_kid(auth_url, "").json()
        identifier = auth["identifier"]["value"]
        wildcard = auth.get("wildcard", False)

        if auth["status"] == "valid":
            log.info("Authorization for %s already valid", identifier)
            return

        challenge = solver.select_challenge(auth["challenges"], wildcard=wildcard)
        if challenge is None:
            raise ChallengeError(
                f"No supported challenge type offered for {identifier} "
                f"(solver: {solver.name})"
            )

        log.info("Provisioning %s challenge for %s", challenge["type"], identifier)
        solver.provision(identifier, challenge, self.account_key)

        # Tell the CA the challenge is ready to be validated.
        self._post_kid(challenge["url"], {})
        self._poll_status(
            auth_url, ("valid",), ("invalid",), poll_interval, poll_timeout, what=f"authz {identifier}"
        )
        log.info("Authorization for %s is valid", identifier)

    def _finalize(self, order, csr_der, poll_interval, poll_timeout):
        payload = {"csr": jose.b64url(csr_der)}
        self._post_kid(order["finalize"], payload)
        # The order URL (Location header from newOrder) is the authoritative
        # place to poll for completion.
        order_status_url = order["_url"]
        return self._poll_status(
            order_status_url, ("valid",), ("invalid",), poll_interval, poll_timeout, what="order"
        )

    def _download_certificate(self, cert_url: str) -> str:
        resp = self._post_kid(cert_url, "")
        return resp.text

    def _poll_status(self, url, done_states, fail_states, interval, timeout, *, what):
        deadline = time.monotonic() + timeout
        while True:
            obj = self._post_kid(url, "").json()
            status = obj.get("status")
            if status in done_states:
                obj.setdefault("_url", url)
                return obj
            if status in fail_states:
                raise AcmeError(f"{what} entered '{status}' state", problem=obj)
            if time.monotonic() > deadline:
                raise AcmeError(f"Timed out waiting for {what} (last status: {status})")
            time.sleep(interval)

    # -- revocation ---------------------------------------------------------

    def revoke_certificate(self, cert_pem: bytes, reason: int = 0) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        leaf = x509.load_pem_x509_certificate(crypto._first_pem_cert(cert_pem))
        der = leaf.public_bytes(serialization.Encoding.DER)
        directory = self._get_directory()
        self._post_kid(directory["revokeCert"], {"certificate": jose.b64url(der), "reason": reason})
        log.info("Certificate revoked (reason=%s)", reason)


def _safe_json(resp) -> Dict:
    try:
        return resp.json()
    except ValueError:
        return {"detail": resp.text}
