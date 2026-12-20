<p align="center">
  <img src="assets/root-justice-logo.png" alt="Root Justice" width="320">
</p>

<h1 align="center">Root Justice</h1>

<p align="center">
  <b>Defend your servers against AI-driven hackers — detect, contain, attribute, and build the evidence file.</b>
</p>

<p align="center">
  <a href="https://github.com/qanvass/root-justice/actions/workflows/ci.yml"><img src="https://github.com/qanvass/root-justice/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg" alt="Standard library only">
  <img src="https://img.shields.io/badge/tests-590%2B%20passing-brightgreen.svg" alt="590+ tests passing">
  <a href="https://github.com/qanvass/root-justice/pkgs/container/root-justice"><img src="https://img.shields.io/badge/docker-ghcr.io-2496ED.svg" alt="Docker GHCR"></a>
  <a href="https://github.com/qanvass/root-justice/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="PRs welcome"></a>
  <img src="https://img.shields.io/badge/a11y-WCAG%202.2%20AA-blueviolet.svg" alt="WCAG 2.2 AA">
  <img src="https://img.shields.io/badge/scope-strictly%20defensive-informational.svg" alt="Strictly defensive">
</p>

<p align="center">
  <a href="#operator-dashboard--defense-squad">Dashboard</a> ·
  <a href="#try-it-in-10-seconds">Try in 10s</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#how-root-justice-compares">Compare</a> ·
  <a href="#install-deploy-as-a-service">Install</a> ·
  <a href="#use-cli">CLI</a> ·
  <a href="#defense-coverage-ai-hacking-tool-classes">Defense coverage</a> ·
  <a href="https://github.com/qanvass/root-justice/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22">Contribute</a>
</p>

> **Root Justice** is an open-source, **strictly defensive** blue-team edge shield and
> incident-evidence toolkit. It detects autonomous scanners and **LLM / AI-agent-driven
> probing** (nuclei, sqlmap, ffuf, bbot, and Artex-style AI hacking agents), contains
> them inline with virtual patches, tarpits, and decoys, attributes the true origin from
> the unspoofable TCP peer (RDAP + ASN), and records every event in a **tamper-evident
> (SHA-256 hash-chained)** ledger ready to export as **STIX 2.1 / FBI IC3 / CISA**
> evidence packages for a human to review. Zero hack-back. Fail-open. Stdlib-only.

### Naming

| Layer | Name |
| --- | --- |
| Product | **Root Justice** |
| Python package | `artex_antidote` |
| CLI binary / service | `root-justice` |

> **Legal boundary.** Everything here is defensive and operates only on
> infrastructure you own. There is **no hack-back**: the warning notice is served
> in the response to the attacker's *own* request, never by reaching out to their
> address. Evidence is prepared for authorities by a human reviewer — the tool
> never transmits anything to the FBI/CISA on its own.
>
> **Counsel review.** The warning banner served in `--enforce` mode is legal
> wording shown to third parties. Have your own counsel review it for your
> operating jurisdiction before you enable enforcement.

## Operator Dashboard & Defense Squad

Built for **both businesses and everyday consumers** — zero JavaScript, 100% offline HTML, WCAG 2.2 AA accessible, with a **Plain-English Threat Translator**, **Local AI Host Audit** (Ollama, ComfyUI, Jupyter, Docker & unsafe `.pkl`/`Modelfile` checks), and **9 pure-CSS animated Defense Squad mascots**.

<table>
  <tr>
    <td width="72%" valign="top">
      <p align="center"><b>Desktop Operator View</b></p>
      <img src="assets/dashboard-desktop.png" alt="Root Justice sunlit Desktop Operator Dashboard with Plain-English Threat Translator and 9 Defense Squad mascots" width="100%">
    </td>
    <td width="28%" valign="top">
      <p align="center"><b>Mobile View</b></p>
      <img src="assets/dashboard-mobile.png" alt="Root Justice responsive Mobile Operator Dashboard" width="100%">
    </td>
  </tr>
</table>

- **Everyday consumers (1 command):** `root-justice quickstart` — checks local AI ports (loopback vs LAN-reachable) and opens the sunlit dashboard in your browser.
- **Developers:** `GET /api/v1/stats` (loopback-only JSON API), `root-justice audit-host --ai-ports --model <path>`, `root-justice kev-watch --inventory owned.json --kev-file kev.csv`, and non-root `docker compose up`.
- **Businesses & contributors:** CISA KEV matching for operator-owned inventory ships as `kev-watch`. Open plug-in homes remain for [IdP/EDR Timeline (#42)](https://github.com/qanvass/root-justice/issues/42), [Voice/Screen-Reader CLI (#45)](https://github.com/qanvass/root-justice/issues/45), and [OCSF/SIEM Export (#47)](https://github.com/qanvass/root-justice/issues/47) — browse all [`help wanted` & `good first issue`](https://github.com/qanvass/root-justice/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) tasks.

## How it works

```
request → edge shield (detect) → on detection: contain source + record attribution
             │                          │
       warning banner            tamper-evident (hash-chained) evidence ledger
       (on attacker's                   │
        own connection)         human review gate → STIX 2.1 + IC3/CISA bundle
```

- **Detection** is a corroborated score, never a single spoofable signal. A
  user-agent alone never blocks legitimate traffic (`httpx`, Go, curl pass).
- **Attribution** is resolved from the unspoofable TCP peer inward, honoring a
  configured trusted-proxy list, with per-hop confidence. Low-confidence
  (spoofable) origins are held back from any federal bundle.
- **Evidence** is an append-only, SHA-256 hash-chained ledger (`verify-evidence`
  detects tampering). The chain makes the ledger **tamper-evident**, not a
  "cryptographic chain of custody" in the legal sense.
- **Evidence seal (HMAC).** The optional `--sign-key` seal is an HMAC. It proves
  **integrity-at-rest to whoever holds the key** — anyone with the key can both
  produce and verify it, so it does **not** provide third-party non-repudiation.
  Court-grade, independently verifiable signing (asymmetric Ed25519/RSA plus an
  RFC-3161 trusted timestamp) is a **TODO**, not shipped.
- **Fail-open**: any internal error allows traffic — the shield never takes down
  the app it protects.

## Try it in 10 seconds

**Python (zero external dependencies):**
```bash
pip install git+https://github.com/qanvass/root-justice.git
root-justice demo              # runs a self-contained local simulation against loopback
root-justice demo --keep-alive # keep the shield running to explore the live /dashboard on loopback
```

<p align="center">
  <img src="assets/dashboard-preview.png" alt="Root Justice loopback operator dashboard showing enforcing mode, intact hash-chained evidence ledger, severity breakdown, and blocked IPs" width="820">
</p>

**Docker (loopback-only, log-only by default):**
```bash
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/qanvass/root-justice:latest
```
For a hardened container with a read-only rootfs, dropped capabilities, and a persistent evidence volume, run `docker compose up` (see [Run in Docker](#run-in-docker-log-only-by-default)).

## Install (deploy as a service)

Safe by default: starts **log-only**, bound to `127.0.0.1`.

**Linux (systemd):**
```bash
sudo ./deploy/install.sh
# edit /etc/root-justice/root-justice.env to enforce / set trusted proxies
sudo systemctl restart root-justice
```

**Windows (elevated PowerShell):**
```powershell
.\deploy\windows\Install-RootJustice.ps1            # log-only
.\deploy\windows\Install-RootJustice.ps1 -Enforce -TrustedProxy 10.0.0.0/8
```

The service runs **unprivileged** (systemd `DynamicUser` / Windows virtual
service account). Admin is used only to register it.

## How Root Justice compares

| Capability | Root Justice | Fail2Ban | CrowdSec | ModSecurity / Coraza |
| --- | --- | --- | --- | --- |
| **Runtime dependencies** | Python 3.10+ stdlib only (zero runtime deps) | Python + firewall backend (`iptables`/`nftables`) | Go agent + DB + separate bouncer | C++/Go WAF embedded in Nginx/Apache/Caddy + OWASP CRS |
| **Inline tarpit & decoys** | Built-in (`--enforce`: adaptive tarpit, decoys, virtual patches) | No (out-of-band log bans) | Via bouncers (IP bans / CAPTCHA; no decoys) | Block / drop / redirect via SecLang (no tarpit/decoys) |
| **Unspoofable origin attribution (RDAP/ASN)** | Built-in (TCP peer inward, trusted-proxy check, confidence, RDAP/ASN) | Log IP only | Log IP + community intel & GeoIP/AS | Request-level IP matching only |
| **Tamper-evident STIX 2.1 / IC3 evidence** | Built-in (SHA-256 hash-chained ledger, human-reviewed STIX 2.1 & IC3/CISA bundles, optional HMAC seal) | No (plain logs) | No (alerts/decisions API) | No (audit logs) |
| **Fail-open guarantee** | Yes — internal shield errors always allow traffic | Out-of-band (not inline) | Out-of-band detection; bouncer-dependent | Configurable per host proxy |

Root Justice complements rather than replaces dedicated WAFs or crowd-sourced blocklists — it can export CrowdSec decisions and Coraza/ModSecurity SecLang rules directly (see [Integration points](#integration-points-for-the-gocoraza-core--crowdsec)).

## Use (CLI)

**Run the shield** (log-only by default; `--enforce` to block/tarpit/decoy):
```bash
root-justice serve \
  --enforce \
  --trusted-proxy 10.0.0.0/8 \     # believe XFF only from these proxies
  --upstream http://app:9000 \     # reverse-proxy CLEAN traffic to your app
  --tls-cert cert.pem --tls-key key.pem \   # terminate HTTPS
  --allowlist allow.txt \          # never flag your monitors/CI (IP/CIDR, repeatable)
  --intel blocklist.txt \          # threat-intel feed (file or URL, repeatable)
  --db state.sqlite3 \             # persist blocks/patches across restarts
  --webhook https://hooks.example/… \  # alert on high/critical streams
  --no-decoy --no-tarpit \         # opt OUT of deception (both on by default in enforce)
  --wordpress-canaries \           # opt IN: treat /wp-admin as a honeypot (off by default)
  --luci-admin-canary              # opt IN: treat /cgi-bin/luci as a SOHO probe (off by default)
```
Health/ops endpoints are served automatically: `GET /healthz`, `/readyz`, and
`/dashboard`. **`/dashboard` is loopback-gated and unauthenticated** — it only
answers requests from `127.0.0.1`/`::1` and has no login. Do not expose it to the
network or terminate a proxy in front of it; reach it over an SSH tunnel instead.

**Everything else:**
```bash
root-justice audit-host                                   # local Artex listeners (:8787/:8788)
root-justice audit-host --ai-ports                        # local AI/dev ports + loopback vs LAN bind
root-justice kev-watch --inventory owned.json --kev-file kev.csv   # owned-asset CISA KEV match (offline)
root-justice kev-watch --inventory owned.json --fetch     # opt-in: download the public CISA KEV CSV
root-justice attribute --ip <ip>                          # RDAP + ASN
root-justice verify-evidence --evidence <ledger>          # hash-chain integrity
root-justice export-report --evidence <ledger> --enrich --reviewed-by "Your Name"
root-justice export-report ... --sign-key key.bin         # also sign the STIX bundle
root-justice validate-stix ./out/stix_bundle.json
root-justice sign-bundle <file> --key key.bin [--generate-key]
root-justice verify-bundle <file> --key key.bin
root-justice dashboard --evidence <ledger> --out dash.html
root-justice health                                       # liveness payload
root-justice intel-refresh --intel blocklist.txt          # load/preview feeds
root-justice taxii-push --api-root <url> --collection <id> --token <t> --evidence <ledger>
```

`export-report` refuses to write a federal bundle without `--reviewed-by`, and
excludes low-confidence (spoofable) origins automatically.

**Defensive asset audits** (operator-owned assets only — no third-party probing):
```bash
root-justice firmware-audit <image> [--deep]        # scan your own firmware/binary for leaked secrets (--deep adds REA)
root-justice domain-watch example.com               # enumerate lookalike/homoglyph domains of YOUR brand, flag registered
root-justice cloud-posture --bucket <url> [...]      # probe YOUR S3/GCS/Azure URLs for public exposure (repeatable)
root-justice check-password-policy --hash <h> [...]  # classify stored hashes; --hash-file <file> reads one per line; --breach-check (opt-in) adds a HIBP k-anonymity lookup for unsalted SHA-1
root-justice harden-guide [--endpoint|--wifi] [--markdown] [--quickcheck]   # endpoint/Wi-Fi hardening baselines
root-justice coverage [--markdown]                   # the defense-coverage control matrix below
```
`firmware-audit`, `check-password-policy`, `harden-guide` and `coverage` are
fully offline by default. `domain-watch` uses DNS resolution and `cloud-posture`
makes HTTP(S) probes — both only against the operator's **own** assets. Stored
hashes are never transmitted: classification is purely structural. The opt-in
`--breach-check` flag on `check-password-policy` queries Have I Been Pwned with
k-anonymity — only the first 5 characters of each SHA-1 digest leave the machine.

## Protect your own app: tamper-evident audit trail

`root-justice app-audit` records what happens *inside* an application you own
(sign-ins, failed sign-ins, role changes, admin actions, webhooks, device-token
use) in a hash-chained ledger. Secrets are redacted on the way in. It alerts on
brute force, webhook replay, token misuse and unusual owner-account activity.
The owner is only ever alerted, never blocked.

```bash
root-justice app-audit mirror --url https://app.example/api/security/audit-chain \
    --token-env RJ_APP_AUDIT_TOKEN --ledger audit.jsonl --config detectors.json \
    --webhook https://app.example/api/security/rj-alert --webhook-secret-env RJ_ALERT_SECRET
root-justice app-audit scan   --ledger audit.jsonl --config detectors.json --fail-on critical
root-justice app-audit export --ledger audit.jsonl --out incident/ --prepared-by "Your Name" --sign-key key.bin
```

`mirror` runs off-site as a witness. If someone later edits, deletes or
rewrites history on the app host, it reports `edited`, `gap`, `fork` or
`rewrite`. The app writes its chain to the spec in
[`docs/APP_AUDIT_CHAIN_SPEC.md`](docs/APP_AUDIT_CHAIN_SPEC.md), which includes
a TypeScript reference and test vectors.

## PII & retention

The evidence ledger records personal data about connecting clients. Treat it as
sensitive and govern it under your own privacy obligations.

- **What is stored:** the origin IP address, the `User-Agent` string, and the
  request **path without its query string**, plus detection metadata (score,
  timestamp, matched signals).
- **What is not stored:** query strings are **not persisted** (they are dropped
  before an event is written), nor are request bodies or arbitrary headers.
- **Retention:** there is no automatic expiry — the ledger is append-only. Decide
  a retention window appropriate to your jurisdiction and purpose, and rotate or
  prune the ledger on that schedule. Restrict read access to the evidence path.

## Defense coverage (AI-hacking-tool classes)

Root Justice is mapped, as an auditable matrix, against the reference set of
offensive AI-hacking tool classes. For each class the matrix names the
operator-owned control that answers it and how completely — `neutralized` (fully
defends your own asset), `partial` (meaningful mitigation), or `advisory`
(hardening guidance only, no live block). Run `root-justice coverage` for the
machine-readable JSON (with a status rollup) or `--markdown` for this table:

| ID | Attack | Root Justice control | Status | Note |
| --- | --- | --- | --- | --- |
| exposed_site_files | Exposed site files / directory & backup-file exposure scanning | shield + decoy + tarpit + evidence | neutralized | Probes for .git, backups and stray config on the operator's own edge are blocked by the shield, lured into decoys, slowed by the tarpit, and recorded as evidence — the scan sees nothing real. |
| firmware_secrets | Firmware secret extraction (hard-coded keys/credentials in images) | firmware_audit + REA static analysis | partial | Pre-ship firmware auditing plus REA static analysis surfaces baked-in secrets in the operator's own images before release, but cannot reach firmware already shipped on devices in the field. |
| hash_cracking | Offline password-hash cracking of stolen credential stores | credpolicy + credential-theft-vector detection | partial | Credential-policy checks push strong hashing and high work factors, and theft-vector detection flags exfiltration paths, raising the cost of cracking — but a leaked store can still be attacked offline. |
| cloud_buckets | Cloud object-storage bucket enumeration & exposure | cloud posture audit | partial | A posture audit of the operator's own buckets finds public ACLs and listable objects so they can be locked down, but does not enforce provider-side policy or continuously block new misconfigurations. |
| lookalike_domains | Lookalike / homoglyph phishing-domain registration | domainwatch | partial | Domainwatch monitors for newly registered lookalikes of the operator's brands and raises alerts, but registration and takedown of third-party domains remain outside this package's control. |
| keystroke_injection | USB keystroke-injection (HID) attacks on endpoints | hardening advisory (endpoint) | advisory | Root Justice ships endpoint hardening guidance (USB/HID policy, device allowlisting, screen lock) but performs no live USB enforcement itself. |
| wifi_cracking | Wi-Fi handshake capture & WPA passphrase cracking | hardening advisory (wifi) | advisory | Root Justice advises on Wi-Fi hardening (WPA3, long passphrases, management-frame protection) for the operator's own networks but does not operate the radio or block captures. |
| prompt_injection | Prompt-injection and encoded AI-agent hijack probes | shield signatures + request canonicalization | partial | The edge shield URL-decodes path, body, and selected headers and flags known prompt-injection families, but it cannot see every downstream model prompt or jailbreak phrasing. |
| soho_edge_exploits | SOHO router / gateway exploit-path probing | shield SOHO signatures + opt-in LuCI canary | partial | Known /goform and /HNAP1 exploit paths are scored on the operator's own edge. Real OpenWrt LuCI stays allowed unless the operator opts into the LuCI canary. |
| exposed_ai_ports | LAN/WAN exposure of local AI, MCP, and model-dev ports | host_audit listen-table exposure check | partial | A read-only local listen-table check reports whether Ollama, Langflow, LiteLLM, n8n and similar ports are loopback-only or LAN-reachable. It does not rebind services or scan other hosts. |
| kev_owned_inventory | Unpatched CISA Known Exploited Vulnerabilities on owned assets | kev_watch owned-inventory matcher | advisory | Operators declare the products they own and match them against a local CISA KEV CSV (or an opt-in CISA download). The watch never probes a router or AI server and does not apply patches itself. |

Every control above acts only on assets the operator owns or controls; none
probes, attacks, or reaches out to a third party.

> **Enforcement caveat.** Every `neutralized` status in the matrix applies **only
> under `--enforce`**. In the default log-only mode the shield **detects and
> records** probes but blocks, tarpits, and decoys nothing — the scan still sees
> real responses. `partial` and `advisory` controls are unchanged by the mode.

## Run in Docker (log-only by default)

```bash
docker compose up -d        # builds, runs 'root-justice serve' as non-root, evidence volume mounted
```
The image runs **non-root** with a read-only rootfs and `no-new-privileges`; it stays
log-only until you add `--enforce` to the service command. The process binds
`0.0.0.0` inside the container (required for Docker port forwarding), but
`docker-compose.yml` publishes the port on the **host loopback** (`127.0.0.1`)
only. If you widen that mapping, put the shield behind your own TLS/reverse proxy
and keep the unauthenticated `/dashboard` off the network.

## Test

```bash
python -m unittest discover -s tests -v      # 590+ tests
```

## Integration points (for the Go/Coraza core & CrowdSec)

- `export_crowdsec_decisions()` emits a CrowdSec-bouncer-compatible decisions file.
- `run_rea_static_analysis()` bridges REA for static forensics on captured artifacts.
- Detection emits Coraza/ModSecurity SecLang rules per probe for an inline WAF.

## Status

Alpha. See [`CHANGELOG.md`](CHANGELOG.md) for the feature set and the tracked
roadmap / known limitations (live CrowdSec bouncer, Go inline core, per-record
signing, official `stix2-validator` via the `stix` extra). Contributions welcome —
see [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Contributing & security

This is **defensive** software for protecting systems you own or are authorized to
defend. No offensive "hack-back" features are accepted. Please report vulnerabilities
privately per [`SECURITY.md`](SECURITY.md).

---

<sub><b>Topics:</b> cybersecurity · defensive-security · blue-team · WAF · intrusion-detection ·
scanner &amp; bot detection · honeypot · tarpit · AI / LLM security · agentic-AI defense ·
prompt-injection defense · threat intelligence · incident response · origin attribution (RDAP/ASN) ·
STIX 2.1 · TAXII · FBI IC3 / CISA reporting · chain-of-custody · DFIR · SOC · Python · stdlib-only.</sub>
