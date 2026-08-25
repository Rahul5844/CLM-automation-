# CLM Automation

**Certificate Lifecycle Management for organizations** — automated **issuance**,
**renewal**, and **installation** of X.509/TLS certificates using the ACME v2
protocol ([RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555)).

Built for PKI teams that need to roll a single, auditable agent out to an
entire fleet. One YAML file describes the certificates a host owns; a scheduled
job checks them twice a day and issues or renews anything that needs it, installs
the result to the right place with the right permissions, and reloads the
services that use it.

It works against **public CAs** (Let's Encrypt, ZeroSSL, Buypass, Google Trust
Services…) **and internal enterprise ACME CAs** (EJBCA, Smallstep `step-ca`,
Sectigo/DigiCert ACME, Microsoft via an ACME front-end) — just point
`directory_url` at the CA you use.

---

## Why this design

| Requirement | How it's met |
|---|---|
| **Auto issuance** | ACME order → challenge → finalize → download, fully unattended. |
| **Auto renewal** | Twice-daily check; renews inside a configurable window, on domain-set change, or when expired. Idempotent — a no-op when nothing is due. |
| **Auto installation** | Atomic writes of leaf/chain/fullchain/combined/PKCS#12 with correct owner and mode, then deploy hooks reload the consuming services. |
| **Org-wide rollout** | Single templated config, minimal deps (`cryptography`, `requests`, `PyYAML`), systemd/cron/Windows schedulers, fleet load-spreading, per-host state. |
| **Safe by default** | Dry-run mode, staging-first guidance, private keys always `0600`, secrets by env-var reference (never in the config), hardened systemd unit. |

## Architecture

```
                    ┌──────────────────────────────────────────┐
   clm-config.yaml  │              Orchestrator                 │
        │           │  per cert:  decide → order → install →    │
        ▼           │             deploy hooks → notify         │
   ┌─────────┐      └───────┬───────────────┬──────────────┬────┘
   │ config  │              │               │              │
   └─────────┘        ┌─────▼─────┐   ┌──────▼──────┐  ┌────▼─────┐
                      │ AcmeClient│   │  installer  │  │ notifier │
                      │ (RFC 8555)│   │ (disk+perms)│  │ mail/hook│
                      └─────┬─────┘   └─────────────┘  └──────────┘
                     ┌──────▼───────┐
                     │   solvers    │  http-01 (webroot) / dns-01 (hook|manual)
                     └──────────────┘
```

Module map (`clm/`): `jose` (JWS/JWK), `acme_client` (protocol), `solvers/`
(challenge fulfilment), `crypto` (keys/CSR/parse/PKCS12/atomic writes),
`config`, `renewal` (pure decision logic), `installer`, `deploy` (hooks),
`notify`, `state`, `orchestrator`, `cli`.

---

## Install

### Linux (recommended: the bundled installer)

```bash
sudo ./scripts/install.sh
```

This creates a venv under `/opt/clm`, installs a `clm` launcher on `PATH`, lays
down `/etc/clm`, `/var/lib/clm`, `/var/log/clm` with safe permissions, and
enables the `clm.timer` systemd timer.

### Any platform (pip)

```bash
pip install .          # from this repo, or: pip install clm-automation
clm version
```

Requires Python 3.8+ and `cryptography`, `requests`, `PyYAML`.

---

## Configure

Copy `config/clm-config.example.yaml` to `/etc/clm/clm-config.yaml` and edit.
The example is heavily commented and shows three real patterns: a public
web server (http-01), a DNS-validated wildcard (dns-01), and a Windows/IIS
host that consumes a PKCS#12 bundle.

Minimal example:

```yaml
account:
  directory_url: https://acme-staging-v02.api.letsencrypt.org/directory  # STAGING first!
  email: pki-ops@example.com
  key_path: /etc/clm/account.key      # generated automatically on first run

defaults:
  key_type: ec
  renew_before_days: 30

certificates:
  - name: www
    domains: [example.com, www.example.com]
    solver:
      type: http-01
      webroot: /var/www/html
    install:
      fullchain_path: /etc/ssl/certs/example.com.fullchain.pem
      key_path: /etc/ssl/private/example.com.key
    deploy_hooks:
      - systemctl reload nginx
```

**Secrets are referenced by environment-variable name, never inlined** — e.g.
`pkcs12_password_env: CLM_PFX_PASS`. Put the values in `/etc/clm/clm.env`
(`chmod 600`), which the systemd unit loads. This keeps the config safe to
store in Ansible/Puppet/Git.

### Challenge types

- **http-01** — writes `<webroot>/.well-known/acme-challenge/<token>`; the web
  server already serving the domain answers the CA. Needs inbound port 80.
- **dns-01** — required for **wildcards** and for hosts not reachable on port 80.
  Point `hook` at a script that publishes the `_acme-challenge` TXT record via
  your DNS provider's API. CLM passes the record name/value as environment
  variables (`CLM_DNS_RECORD_NAME`, `CLM_DNS_RECORD_VALUE`); see
  `deploy/hooks/route53-auth.sh.example`.

---

## Operate

```bash
clm --config /etc/clm/clm-config.yaml validate-config   # parse & sanity-check
clm --config /etc/clm/clm-config.yaml status            # what's installed / due
clm --config /etc/clm/clm-config.yaml run --dry-run     # decide, change nothing
clm --config /etc/clm/clm-config.yaml run               # issue/renew as needed
clm --config /etc/clm/clm-config.yaml run --only www --force   # force one cert
clm --config /etc/clm/clm-config.yaml revoke www        # revoke an installed cert
```

Exit codes: `0` success/no-op, `1` one or more certs failed, `2` config/usage
error — friendly to cron and systemd alerting.

### Rollout checklist (per host / fleet)

1. **Always start with the CA's staging endpoint.** Production CAs have strict
   rate limits; validate your whole flow against staging first.
2. Template `clm-config.yaml` per host with your config-management tool.
3. Ship secrets to `/etc/clm/clm.env` out-of-band (vault, SSM, etc.).
4. `clm validate-config` then `clm run --dry-run` in CI or a canary group.
5. Enable the scheduler (below). It runs **twice daily** with a **randomized
   delay** so a large fleet doesn't stampede the CA.
6. Switch `directory_url` to production and let the first real run issue certs.

---

## Scheduling

- **systemd** (Linux): `deploy/systemd/clm.service` + `clm.timer`
  (`OnCalendar=*-*-* 03,15:00:00`, `RandomizedDelaySec=3600`). The service is
  hardened (`NoNewPrivileges`, `ProtectSystem=full`, restricted `ReadWritePaths`).
- **cron** (Linux): `deploy/cron/clm.cron` for hosts without systemd.
- **Windows**: `deploy/windows/Register-ClmTask.ps1` registers a twice-daily
  Scheduled Task running as `SYSTEM` with a random delay.

Twice-daily is the ACME-recommended cadence: renewals fire well ahead of the
window and a transient CA/network failure is simply retried on the next tick.

---

## Security model

- Private keys and PKCS#12 bundles are written `0600` via atomic
  rename — readers never see a partial file, and a fresh key is generated per
  renewal unless `reuse_key: true`.
- The ACME account key is generated once and persisted under `state_dir`.
- Secrets are passed by environment-variable **name**; nothing sensitive lives
  in the YAML.
- `verify_tls` defaults to on; disable it only for a lab CA with a self-signed
  endpoint.
- The systemd unit runs least-privilege with an explicit writable-path allowlist.

---

## Development & testing

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
pytest -q          # 32 offline tests: JOSE (incl. RFC 7638 vector), crypto,
                   # renewal logic, config validation, full mocked ACME flow
```

The renewal decision logic is intentionally pure (no I/O) so policy is fully
unit-tested, and the ACME client is covered end-to-end against an in-memory
fake CA — no network required.

## Extending

- **New DNS provider** → write an auth/cleanup hook script (any language) that
  reads the `CLM_DNS_*` env vars. No code change needed.
- **New challenge type or CA backend** → subclass `clm.solvers.base.BaseSolver`
  or add a client; the orchestrator is decoupled from both.
- **New install target** (e.g. a secrets manager or the OS trust store) → extend
  `clm/installer.py`.

## License

MIT.
