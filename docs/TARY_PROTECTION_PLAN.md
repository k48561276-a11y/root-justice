# How Root Justice protects Tary and Quasar

*Written 17 Dec 2026. Covers the Secrettary / Tary backend (`qanvass/secrettary-backend`, api.secrettary.com) and frontend, and Root Justice (`qanvass/root-justice`).*

## The goal

Anyone who tries to break into Tary, or into Quasar's owner account, should:

- leave a record that cannot be quietly erased;
- be noticed within minutes;
- end up in an evidence folder Quasar can hand to someone.

Two rules hold throughout:

- **Quasar is never locked out.** His Google sign-in always keeps full owner, dev and admin access. Root Justice only *alerts* on owner-account events. It never blocks, signs out or demotes the owner, and `owner_safe_actions()` turns any block aimed at him or his known IPs into an alert.
- **The phone path is not touched.** That means Start Call, the camera start path, Vapi/Twilio answering and Tary's voice. Webhook hooks on the Twilio/Vapi routes are phase 2 and need Quasar's go-ahead.

## Where things stand today (backend `origin/master`)

| Area | Today | Gap Root Justice fills |
|---|---|---|
| Sign-in | `UserDB.verifyAuthToken` (src/user-db.ts) checks the Supabase JWT. A failure only goes to `console.error`, with no IP and no route. | No lasting record of failed sign-ins, so no brute-force detection. |
| Owner | `OWNER_EMAILS` (src/user-roles.ts). `ensureOwnerPrivileges` makes any account with that email the owner. The frontend offers Google **and** email/password sign-up (`auth-popup.tsx`). | Owner access depends only on the email. No record when someone signs in as the owner from a new place. |
| Admin actions | `/api/admin/members/:id/approve|deny` and the email-link `/api/approve-user|deny-user`. | Not recorded in any tamper-evident place. |
| Home-device token | One `HOME_CAMERA_BRIDGE_TOKEN` guards about 50 routes. `routes/home_devices.ts` treats it as the owner. Only 3 routes report a bad token (`recordSecuritySignal`). | Most token guessing is a silent 401. Use from a new IP is never noticed. |
| Security signals | `network_security_monitor.ts` counts in memory and isolates an IP after 5 signals. `notifyOwner` / `notifyIntruderAlert` send SMS, email and a spoken home alert. | Counts are lost on restart, and there is no history an attacker can't edit. |
| Webhooks | Covered in `docs/WEBHOOK_AUDIT_2026-12-17.md`, gaps 1–11 (#433, owned by the security session). | Root Justice *detects* replays and forged webhooks. Prevention (dedupe) stays with #433. |
| Audit tables | `tary_settings_audit`, `snl_payment_audit_events` (with an append-only trigger), `lan_security_events`. | None of them are hash-chained, and none are witnessed off Railway. |

## The design: two chains, one witness

```
Tary backend (Railway)                          Quasar's home PC (Root Justice)
──────────────────────                          ───────────────────────────────
security event ─► security_audit.ts             every 5 min:
  (sanitized, seq, prev_hash, entry_hash)        root-justice app-audit mirror
  ─► security_audit_events table                   --url https://api.secrettary.com/api/security/audit-chain
     (append-only trigger)                         ├─ re-verifies every hash
                                                   ├─ compares with what it saw before
GET /api/security/audit-chain ◄─── read token ─────┤   (edited / gap / fork / rewrite)
                                                   ├─ runs the attack detectors
POST /api/security/rj-alert ◄─ HMAC-signed alert ──┘   (brute force, replay, token misuse,
  └─► notifyOwner(urgent) → SMS + email + home speech   owner new IP, lockout attempt)
```

**Why a witness off Railway.** An attacker who gets into Railway or the database can rewrite Tary's own table and recompute every hash. They cannot reach back and change what the home-PC mirror has already seen. The next pull then shows `rewrite`, `gap` or `fork`, and Quasar gets a critical alert.

## Plan items

| # | Item | Lives in | How the two sides connect | Status |
|---|---|---|---|---|
| 1 | **Tamper-evident audit trail**: sign-ins, failed sign-ins, role changes, owner/admin actions, webhook accepted/rejected, token used/rejected | **Both** | Tary writes the chain (spec: `docs/APP_AUDIT_CHAIN_SPEC.md`). Root Justice verifies and stores it (`appaudit.AppAuditLedger`). | Root Justice side **built** (this PR). Tary writer is issue A. |
| 2 | **Off-site witness**: detects edited, deleted or rewritten history | Root Justice, plus a read endpoint in Tary | `app-audit mirror --url … --token-env RJ_APP_AUDIT_TOKEN`. Tary serves `GET /api/security/audit-chain` with a dedicated read-only token. | Root Justice side **built**. Tary endpoint is issue B. |
| 3 | **Alert to Quasar** when the chain breaks or an attack is found | **Both** | Root Justice POSTs alerts signed with HMAC (`X-RJ-Timestamp`, `X-RJ-Signature`). Tary checks the signature and calls `notifyOwner(…, urgent)` for critical alerts. Alerts already sent are remembered (`--state`). | Root Justice side **built**. Tary receiver is issue C. |
| 4 | **Brute-force sign-in** detection: per IP, per account (critical when it is the owner's), password spraying | Root Justice | Reads `auth.sign_in_failed` events. | **Built.** |
| 5 | **Replayed and forged webhooks** | Root Justice detects; Tary prevents (#433) | Reads `webhook.accepted` (same provider + `event_id` twice) and bursts of `webhook.rejected`. | **Built** (detection). Prevention is #433. |
| 6 | **Token misuse**: guessing, a token in a URL, a shared device token used from more than 3 IPs or from an unknown IP | Root Justice | Reads `token.used` / `token.rejected` (with `token_id` labels; never the token). | **Built.** |
| 7 | **Unusual owner activity**: new IP; failed-then-successful sign-in from a new IP (possible takeover); any change to a privileged role; privilege granted to anyone else; admin action by a non-owner; **owner lockout attempt** | Root Justice | Reads `auth.*` and `admin.action`. Config: `owner_user_ids`, `owner_known_ips`, `never_block_ips`. | **Built.** |
| 8 | **Evidence export** for an incident | Root Justice | `app-audit export --since … --until … --prepared-by … --sign-key …` writes verbatim chained events, alerts, a chain check and a SHA-256 manifest, optionally HMAC-sealed. Nothing is sent anywhere. | **Built.** |
| 9 | **Owner access tied to a Google identity, not just an email** | Tary | Log first (`security.signal`), enforce later behind a flag, with a test that Quasar's Google sign-in stays owner. | Issue D. |
| 10 | Webhook dedupe, header-only tokens, per-device tokens, `?token=` to tickets, DNS pin on | Tary | Already tracked in #433 / the webhook audit, gaps 1–11. Root Justice's detectors show whether they work. | **Not duplicated.** Owned by the security session. |

## Root Justice side (shipped in this PR)

- **`artex_antidote/appaudit.py`**
  - `AppAuditLedger`: append, verify, anchor, and `mirror` (the witness).
  - `sanitize_record`: secret-named fields, JWTs, bearer values, API keys and long hex/base64 blobs become `[redacted]`. Query strings are stripped and e-mails become `em_…` fingerprints. Floats are refused.
  - The file format is the same as the evidence ledger, so `verify-evidence` works on it too.
- **`artex_antidote/appdetect.py`**
  - `scan()` runs the detectors.
  - Also: `chain_alert`, `mirror_alerts`, `owner_safe_actions`, `AlertState` and `dispatch`.
- **`artex_antidote/appwitness.py`**
  - `pull_entries`: paged, HTTPS only, token read from an env var and never echoed.
  - `make_alert_poster`: signs alerts with HMAC.
  - `export_incident`.
- **CLI:** `root-justice app-audit verify | append | mirror | scan | export`.
- **`docs/APP_AUDIT_CHAIN_SPEC.md`**: the wire format, a TypeScript reference and two test vectors. Python and Node give the same hashes.
- **Tests:** `tests/test_appaudit.py`, 57 tests.

## Tary side (filed as issues on `qanvass/secrettary-backend`)

- **A. Security audit chain writer.**
  - New `src/services/security_audit.ts` and a proposed migration for an append-only `security_audit_events` table (applied only with Quasar's yes).
  - Hooks: sign-in, failed sign-in, admin actions, owner-privilege changes, home-device token use/reject, `?token=` use, and non-phone webhooks.
  - The writer fails open: it never breaks a request.
- **B. Read-only audit-chain endpoint** for the witness: `GET /api/security/audit-chain`, with a dedicated token sent in the header only.
- **C. Signed alert receiver:** `POST /api/security/rj-alert`. It checks the HMAC and freshness, then calls `notifyOwner`.
- **D. Owner access tied to Google identity.** Log first, enforce behind `OWNER_REQUIRE_GOOGLE_IDENTITY`. Never lock Quasar out.

## Running the witness (after issues A–C ship)

On Quasar's home PC, as a scheduled task every 5 minutes. The two secrets sit in the task's environment and are never typed into chat or printed.

```powershell
root-justice app-audit mirror `
  --url https://api.secrettary.com/api/security/audit-chain `
  --token-env RJ_APP_AUDIT_TOKEN `
  --ledger C:\ProgramData\RootJustice\tary\audit-chain.jsonl `
  --config C:\ProgramData\RootJustice\tary\detectors.json `
  --webhook https://api.secrettary.com/api/security/rj-alert `
  --webhook-secret-env RJ_ALERT_SECRET `
  --state C:\ProgramData\RootJustice\tary\alerts-sent.json
```

`detectors.json` holds:

- Quasar's Supabase user id (`owner_user_ids`);
- his home IP (`owner_known_ips` and `never_block_ips`);
- the home PC's IP for `device_token_known_ips.home_camera_bridge`.

If Railway is down or compromised, the alert cannot reach Tary. The mirror still exits with code 1 and keeps everything in its local ledger. A second, Tary-independent alert channel is listed as a follow-up below.

## Follow-ups not built here

- A second alert channel that does not depend on Tary, so a full Railway compromise still reaches Quasar.
- Phase 2 hooks on the Twilio/Vapi webhook routes, only on Quasar's order and after `scripts/check_start_call_backend_integrity.mjs` passes.
- Asymmetric (Ed25519) signing of incident manifests. This is the existing Root Justice TODO, which needs a non-stdlib dependency.
- Seen during the survey and already belonging to the security session (#433 / phone territory):
  - `OWNER_VERBAL_PASSWORD` has a hard-coded fallback default (src/index.ts, phone path);
  - the shared bridge token counts as the owner in `routes/home_devices.ts`.
