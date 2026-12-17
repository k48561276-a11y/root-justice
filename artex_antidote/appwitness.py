"""Pull an application's audit chain off-site, and export incident evidence.

``pull_entries`` fetches the application's hash-chained audit entries page by
page from an owner-only, read-only endpoint, so :meth:`AppAuditLedger.mirror`
can witness them on a machine the attacker does not control. ``export_incident``
writes a self-describing evidence folder for one incident window.

Endpoint contract (what the application serves)::

    GET <url>?after_seq=<n>&limit=<m>
    Authorization: Bearer <read-only audit token>
    -> 200 {"entries": [{"prev_hash", "entry_hash", "record"}, ...],
            "has_more": true|false}

The token is read from an environment variable named by the caller and is
never printed, logged or written to disk. Plain ``http://`` is refused unless
the host is loopback, so the token cannot travel in clear text.

Network I/O goes through the module-level ``_http_get_json`` seam; tests
replace it, so the suite runs offline.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import signing
from .appaudit import AppAuditLedger
from .appdetect import DetectorConfig, chain_alert, scan

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
MAX_PAGES = 200
PAGE_LIMIT = 500


class PullError(RuntimeError):
    """The audit endpoint could not be read safely."""


def _http_get_json(url: str, headers: Dict[str, str], timeout: float = 15.0) -> Dict[str, Any]:  # pragma: no cover - network
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - URL is operator-supplied
        status = getattr(resp, "status", 200)
        if status != 200:
            raise PullError(f"audit endpoint answered HTTP {status}")
        return json.loads(resp.read(8 * 1024 * 1024).decode("utf-8"))


def check_url(url: str) -> None:
    """Refuse URLs that would send the token in clear text or are malformed."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and (parts.hostname or "") in _LOOPBACK_HOSTS:
        return
    raise PullError("audit URL must be https:// (plain http only for loopback)")


def pull_entries(
    url: str,
    *,
    token_env: str,
    after_seq: int,
    get_json: Optional[Callable[[str, Dict[str, str]], Dict[str, Any]]] = None,
    limit: int = PAGE_LIMIT,
    max_pages: int = MAX_PAGES,
) -> List[Dict[str, Any]]:
    """Fetch every entry with ``seq > after_seq``. Raises :class:`PullError`."""
    check_url(url)
    token = os.environ.get(token_env, "")
    if not token:
        raise PullError(f"environment variable {token_env} is empty or not set")
    fetch = get_json or _http_get_json
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json",
               "User-Agent": "root-justice-app-audit"}
    out: List[Dict[str, Any]] = []
    cursor = after_seq
    for _ in range(max_pages):
        sep = "&" if urllib.parse.urlsplit(url).query else "?"
        page_url = f"{url}{sep}after_seq={cursor}&limit={limit}"
        try:
            body = fetch(page_url, headers)
        except PullError:
            raise
        except Exception as exc:  # never echo headers (they hold the token)
            raise PullError(f"could not read audit endpoint: {type(exc).__name__}") from None
        entries = body.get("entries") if isinstance(body, dict) else None
        if not isinstance(entries, list):
            raise PullError("audit endpoint answer has no 'entries' list")
        out.extend(entries)
        seqs = [e.get("record", {}).get("seq") for e in entries if isinstance(e, dict)]
        seqs = [s for s in seqs if isinstance(s, int)]
        if not body.get("has_more") or not seqs:
            break
        nxt = max(seqs)
        if nxt <= cursor:
            raise PullError("audit endpoint did not advance (has_more with no newer entries)")
        cursor = nxt
    return out


def _http_post_bytes(url: str, body: bytes, headers: Dict[str, str], timeout: float = 6.0) -> int:  # pragma: no cover - network
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - URL is operator-supplied
        return getattr(resp, "status", 200)


def sign_alert_body(secret: str, body: bytes, timestamp: int) -> str:
    """``sha256=<hex>`` HMAC over ``"<timestamp>." + body`` (Stripe-style)."""
    mac = hmac.new(secret.encode("utf-8"), str(timestamp).encode("ascii") + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def make_alert_poster(
    url: str,
    *,
    secret_env: Optional[str] = None,
    post: Optional[Callable[[str, bytes, Dict[str, str]], Any]] = None,
    clock: Callable[[], float] = time.time,
) -> Callable[[Dict[str, Any]], Any]:
    """Return ``post_fn(payload)`` for :func:`appdetect.dispatch`.

    When ``secret_env`` names an environment variable, every alert carries
    ``X-RJ-Timestamp`` and ``X-RJ-Signature`` so the receiver can reject forged
    or replayed alerts (accept only a fresh timestamp, compare in constant
    time). The secret is read once and never printed. The URL must be https
    (plain http only on loopback).
    """
    check_url(url)
    secret = ""
    if secret_env:
        secret = os.environ.get(secret_env, "")
        if not secret:
            raise PullError(f"environment variable {secret_env} is empty or not set")
    send = post or _http_post_bytes

    def post_fn(payload: Dict[str, Any]) -> Any:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "root-justice-app-audit"}
        if secret:
            ts = int(clock())
            headers["X-RJ-Timestamp"] = str(ts)
            headers["X-RJ-Signature"] = sign_alert_body(secret, body, ts)
        return send(url, body, headers)

    return post_fn


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def export_incident(
    ledger_path: str,
    out_dir: str,
    *,
    prepared_by: str,
    since: Optional[str] = None,
    until: Optional[str] = None,
    config: Optional[DetectorConfig] = None,
    sign_key: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """Write an incident evidence folder and return its manifest.

    Files written to ``out_dir``:

    * ``events.jsonl`` -- the chained ledger lines whose ``ts`` is in
      ``[since, until]`` (ISO UTC strings compare correctly as text), verbatim;
    * ``alerts.json`` -- what the detectors find in that window;
    * ``ledger_verification.json`` -- the full-ledger chain check;
    * ``manifest.json`` -- SHA-256 of every file above plus the ledger itself,
      the window, counts and who prepared it;
    * ``manifest.json.sig.json`` -- HMAC seal of the manifest when ``sign_key``
      is given (see :mod:`artex_antidote.signing`).

    Nothing is sent anywhere: handing the folder to anyone is a human step.
    """
    if not prepared_by or not prepared_by.strip():
        raise ValueError("prepared_by is required: an incident export needs a named person")
    ledger = AppAuditLedger(ledger_path)
    if not ledger.path.exists():
        raise FileNotFoundError(f"ledger not found: {ledger_path}")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    verification = ledger.verify()
    selected = []
    for e in ledger.entries():
        if e.get("continuation"):
            continue
        ts = e.get("record", {}).get("ts", "")
        if since and ts < since:
            continue
        if until and ts > until:
            continue
        selected.append(e)
    alerts = [a.to_dict() for a in scan([e["record"] for e in selected], config)]
    brk = chain_alert(verification, ledger.path.name)
    if brk is not None:
        alerts.insert(0, brk.to_dict())

    files = {
        "events.jsonl": "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in selected),
        "alerts.json": json.dumps(alerts, indent=2, ensure_ascii=False),
        "ledger_verification.json": json.dumps(verification, indent=2),
    }
    hashes = {}
    for name, text in files.items():
        p = out / name
        p.write_text(text, encoding="utf-8")
        hashes[name] = _sha256_file(p)

    seqs = [e["record"]["seq"] for e in selected]
    manifest = {
        "kind": "root-justice-app-incident",
        "version": 1,
        "generated_utc": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "prepared_by": prepared_by.strip(),
        "ledger_file": ledger.path.name,
        "ledger_sha256": _sha256_file(ledger.path),
        "ledger_intact": bool(verification.get("intact")),
        "window": {"since": since, "until": until},
        "event_count": len(selected),
        "seq_range": [min(seqs), max(seqs)] if seqs else None,
        "first_entry_prev_hash": selected[0]["prev_hash"] if selected else None,
        "last_entry_hash": selected[-1]["entry_hash"] if selected else None,
        "alert_count": len(alerts),
        "files": hashes,
        "note": (
            "events.jsonl lines are verbatim hash-chained ledger entries: each entry_hash "
            "can be recomputed from prev_hash and record (docs/APP_AUDIT_CHAIN_SPEC.md). "
            "Prepared for human review; nothing was sent to anyone."
        ),
    }
    mpath = out / "manifest.json"
    mpath.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    if sign_key:
        signing.sign_file(str(mpath), sign_key, timestamp=manifest["generated_utc"])
        manifest["signed"] = True
    return manifest
