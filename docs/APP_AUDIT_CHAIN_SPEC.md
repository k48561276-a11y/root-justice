# App audit chain: wire format and cross-language spec

This is the contract between an application that writes its own security audit
chain (first user: the Secrettary / Tary backend, Node + TypeScript) and Root
Justice, which verifies and witnesses it (`artex_antidote/appaudit.py`,
`root-justice app-audit`). If both sides follow this page, Root Justice can
recompute every hash the application wrote.

## Entry

One entry per security event:

```json
{"prev_hash": "<64 hex>", "entry_hash": "<64 hex>", "record": { ... }}
```

- The first entry's `prev_hash` is 64 zeros (`GENESIS`).
- Each later entry's `prev_hash` is the previous entry's `entry_hash`.
- `record.seq` is 1 for the first entry and goes up by exactly 1. The hash covers it.

```
entry_hash = lowercase_hex( SHA-256( UTF-8( prev_hash + "\n" + canonical_json(record) ) ) )
```

## canonical_json

- Object keys sorted ascending. **Keys must be ASCII**, so code-unit order (JS) and code-point order (Python) agree.
- No whitespace: separators are `,` and `:`.
- Non-ASCII characters are written as themselves (UTF-8), not `\uXXXX`.
- Escapes are exactly what `JSON.stringify` produces for well-formed strings: `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\u00xx` (lowercase hex) for other control characters.
- Allowed values: string, integer (safe range, |n| < 2^53), `true`, `false`, `null`, arrays, objects. **No floats**, because `1.0` prints as `1` in JS and `1.0` in Python. Send a number with decimals as a string or a scaled integer.
- No lone UTF-16 surrogates in strings.
- At most four levels of nesting.

TypeScript reference:

```ts
import { createHash } from "node:crypto";

export const GENESIS = "0".repeat(64);

export function canonicalJson(v: unknown): string {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("audit records allow safe integers only");
    return String(v);
  }
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    return "{" + Object.keys(o).filter((k) => o[k] !== undefined).sort()
      .map((k) => JSON.stringify(k) + ":" + canonicalJson(o[k])).join(",") + "}";
  }
  throw new Error(`unsupported audit value: ${typeof v}`);
}

export function chainHash(prevHash: string, record: object): string {
  return createHash("sha256").update(prevHash + "\n" + canonicalJson(record), "utf8").digest("hex");
}
```

## Record fields

| Field | Type | Notes |
|---|---|---|
| `seq` | int ≥ 1 | Required. Assigned by the writer, consecutive. |
| `ts` | string | Required. UTC, `YYYY-MM-DDTHH:MM:SS(.fff)Z`. |
| `kind` | string | Required, e.g. `auth.sign_in`. See the kinds below. |
| `ip` | string | Client IP (the real peer after trusted-proxy handling), or `""`. |
| `ua` | string | User-Agent, cut to 512 characters. |
| `route` | string | Path **without** the query string. |
| `outcome` | string | `ok`, `denied` or `error`. |
| `actor` | object | `{user_id, role, email_hash}`: who did it. |
| `target` | object | `{user_id, role_before, role_after, provider}`: who or what it was done to. |
| `provider` | string | Webhook sender: `twilio`, `vapi`, `project_november`, `square`, `instacart`, `home_device`, `lan_security`. |
| `event_id` | string | The provider's id (MessageSid, Vapi toolCallId, order id). Used to spot replays. |
| `token_id` | string | A **label** for a token (`home_camera_bridge`, or `tk_` + the first 12 hex of SHA-256(token)). Never the token itself. |
| `token_in_url` | bool | `true` when the credential came in a query string. |
| `action` | string | For `owner.action` and `admin.action`, e.g. `approve_member`. |
| `severity` | string | Optional: `info`, `low`, `medium`, `high`, `critical`. |
| `detail` | object | Small and free-form. Same rules apply. |

E-mail addresses are stored only as `email_hash` = `em_` + the first 16 hex of SHA-256(lowercased, trimmed email).

**Never put these in a record:** passwords, JWTs, `Bearer …` values, API keys, webhook secrets, device tokens, cookies, OTP codes, message bodies, or full phone numbers. Root Justice redacts anything that looks like a secret when it mirrors the chain, and raises a `secret_logged` alert. A redacted entry's hash can then only be checked for linkage, so get this right on the application side.

### Kinds the detectors read

`auth.sign_in`, `auth.sign_in_failed`, `auth.sign_out`, `auth.role_change`,
`auth.user_disabled`, `auth.identity_unlinked`, `owner.action`, `admin.action`,
`webhook.accepted`, `webhook.rejected`, `token.used`, `token.rejected`,
`security.signal`.

Any other `a.b` kind is stored and chained but not analysed.

## Read endpoint (for the off-site witness)

```
GET <base>?after_seq=<n>&limit=<m>        (m ≤ 500)
Authorization: Bearer <read-only audit token>
200 {"entries": [<entry>, ...], "has_more": <bool>}
```

- Entries are in `seq` order, all with `seq > after_seq`.
- The endpoint is HTTPS only.
- The token is a dedicated read-only secret. It is **not** the owner's JWT and not the home-device token.
- A wrong token gets 401 and is itself logged as `token.rejected`.

`root-justice app-audit mirror --url <base> --token-env RJ_APP_AUDIT_TOKEN`
reads the token from the environment and never prints it.

## Test vectors

Record 1:

```
{"actor":{"role":"owner","user_id":"owner-1"},"ip":"203.0.113.10","kind":"auth.sign_in","outcome":"ok","route":"/api/me","seq":1,"ts":"2026-12-17T16:00:00.000Z"}
```

- prev_hash: `0000000000000000000000000000000000000000000000000000000000000000`
- entry_hash: `beabce936c2f9f66533d0a196dda815f3bdef1736e68c2bd42f06a0e96884d01`

Record 2 (non-ASCII, bool, null, nested):

```
{"detail":{"count":2,"note":"café ✓","retry":false,"tags":["a",null]},"event_id":"SM0001","kind":"webhook.accepted","outcome":"ok","provider":"twilio","route":"/api/twilio/sms-webhook","seq":2,"ts":"2026-12-17T16:00:05.000Z"}
```

- prev_hash: `beabce936c2f9f66533d0a196dda815f3bdef1736e68c2bd42f06a0e96884d01`
- entry_hash: `a46bc1b718cedb57d7b1257c9866df57916827c0f36cca57f29b1be7d85c8852`

`tests/test_appaudit.py::VectorTests` keeps these hashes in sync with the Python
implementation. The application's own test suite should assert the same two
hashes.
