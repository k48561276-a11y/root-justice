# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Application audit trail (`root-justice app-audit`)**: a tamper-evident,
  hash-chained ledger for an app's own security events: sign-ins, failed
  sign-ins, role changes, owner/admin actions, webhooks and device-token use.
  - Secrets are redacted before anything is written.
  - An off-site **witness** (`mirror`) re-verifies the app's own chain and
    reports `edited`, `gap`, `fork` and `rewrite`.
  - Detectors cover brute force, password spraying, webhook replay and
    forgery, token misuse, and unusual owner-account activity, including
    owner-lockout attempts. Owner accounts are alerted on and never contained.
  - Alerts are signed with HMAC and sent to a webhook.
  - `export` writes an incident evidence folder with a SHA-256 manifest and
    optional HMAC seal.
  - New modules: `appaudit`, `appdetect`, `appwitness`, `appcli`.
  - Docs: `docs/APP_AUDIT_CHAIN_SPEC.md` (cross-language spec with test
    vectors) and `docs/TARY_PROTECTION_PLAN.md`.

## [0.2.0] - 2026-12-07

### Added

- **`root-justice demo` command** — one-command, 100% offline loopback showcase
  demonstrating benign passthrough, SQLi/path-traversal virtual patching,
  `/.env` canary decoy + containment, `/wp-admin` block, hash-chained ledger
  verification, STIX 2.1 validation, and optional `--keep-alive` `/dashboard`.
- **Release workflow** (`.github/workflows/release.yml`) publishing multi-arch
  (`linux/amd64`, `linux/arm64`) Docker images to `ghcr.io/qanvass/root-justice`
  and verifying Python sdist/wheel builds (with opt-in PyPI OIDC Trusted
  Publishing via `vars.ENABLE_PYPI`).
- **README quickstart & comparison** — 10-second Python/Docker quickstart and
  comparison matrix against Fail2Ban, CrowdSec, and ModSecurity/Coraza.
- **README coverage-matrix sync test** (`tests/test_readme_coverage_sync.py`,
  #8 by `@IshKej`) keeping `README.md` in lockstep with `coverage.py`.
- **GitHub contributor templates** (`.github/ISSUE_TEMPLATE/feature_request.md`
  and `.github/pull_request_template.md`, #6 by `@md1qamar`).

### Changed

- **Consolidated IP validation** into `artex_antidote._netutil` (`valid_ip`,
  `is_valid_ip`) across `origin.py`, `attribution.py`, `intel.py`, and
  `allowlist.py` (#7 by `@IshKej`).
- **Dockerfile** now includes `LICENSE` in build context and standard OCI
  labels.

### Fixed

- Windows binary-mode key-file writes in `signing.generate_key` (`O_BINARY`).

## [0.1.0] - 2026-11-26

First public release. Root Justice (Artex Antidote) is a strictly-defensive,
standard-library-only blue-team package.

### Added

- **Edge shield / detection** — corroborated, multi-signal scoring of autonomous
  scanner and LLM-driven probing, with fail-open behavior so an internal error
  never takes down the protected app. A single spoofable signal (e.g. a
  user-agent) never blocks legitimate traffic.
- **2:1 defensive swarm** — inline containment paired with origin attribution.
- **Origin attribution** — resolved from the unspoofable TCP peer inward,
  honoring a configured trusted-proxy list, with per-hop confidence; low
  (spoofable) confidence origins are held back from any federal bundle.
- **Containment responses** — tarpit, decoy, and a warning banner served only on
  the attacker's own connection (no hack-back).
- **Hash-chained evidence ledger** — append-only, SHA-256 chained records with a
  `verify-evidence` integrity check.
- **Signing** — detached signatures over evidence artifacts for chain-of-custody.
- **Federal reporting** — STIX 2.1 export and FBI IC3 / CISA incident-package
  preparation behind a human review gate (the tool never transmits to
  authorities).
- **TAXII / threat-intel** feeds, domain watch, and fingerprinting helpers.
- **Hardening, posture, health, and host/firmware audit** utilities.
- **Durable registry / retention** for persisted state and evidence lifecycle.
- **CLI** (`root-justice`) and a deployable service (systemd / Windows) that
  starts log-only, bound to localhost, and runs unprivileged.
- **Coverage dashboard** and credential-policy checks.

### Security

- Fail-open design throughout: any internal error allows traffic.
- Strictly defensive scope; no outbound action against third parties.

## Known limitations / tech debt

The following audit items are acknowledged and **deferred** to a later release:

- async -> sync swarm refactor
- `attribution.py` god-module split
- per-record keyed/HMAC chain + sequence numbers
- `DurableRegistry` WAL / pooling
- real RFC-3161 TSA (trusted timestamping)
- structured logging
- CLI dispatch-dict refactor

[0.2.0]: https://github.com/qanvass/root-justice/releases/tag/v0.2.0
[0.1.0]: https://github.com/qanvass/root-justice/releases/tag/v0.1.0
