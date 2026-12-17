"""Tamper-evident audit trail for an application's own security events.

The shield's :mod:`artex_antidote.evidence` ledger records *hostile HTTP
probes*. This module records what happens *inside* an application you own:
sign-ins, failed sign-ins, role changes, owner/admin actions, webhook
deliveries, and uses of shared device tokens. It was built to protect the
Secrettary ("Tary") backend and its owner, but nothing here is specific to it.

Two ways to use it
------------------
1. **Local ledger** -- :class:`AppAuditLedger.append` writes one sanitized,
   hash-chained JSONL entry per event.
2. **Off-site mirror (witness)** -- the application keeps its *own* chain with
   the exact same algorithm (see ``docs/APP_AUDIT_CHAIN_SPEC.md``) and Root
   Justice, running on a different machine, pulls the entries and calls
   :meth:`AppAuditLedger.mirror`. The mirror re-verifies every entry and
   remembers what it has already witnessed, so an attacker who takes over the
   application's host and edits, deletes or rewrites history is detected the
   next time the mirror pulls (``edited``, ``gap``, ``fork``, ``rewrite``).

Wire / chain format
-------------------
Each JSONL line is ``{"prev_hash", "entry_hash", "record"}`` -- byte-for-byte
the same layout as :class:`artex_antidote.evidence.EvidenceStore`, so
``root-justice verify-evidence`` also works on an app-audit ledger. ``record``
always carries an integer ``seq`` (1, 2, 3, ...) that the hash covers.

    entry_hash = sha256_hex(prev_hash + "\\n" + canonical_json(record))
    canonical_json = JSON, keys sorted, separators (",", ":"), UTF-8, no ASCII escaping

Floats are refused in records: their text form differs between Python and
JavaScript, which would make the two chains disagree.

Secrets never enter the ledger
------------------------------
:func:`sanitize_record` replaces the value of any secret-named field
(password, token, secret, authorization, cookie, api_key, ...) and any string
that *looks* like a credential (JWTs, ``Bearer ...``, ``sk-...`` keys, long
hex/base64 blobs) with ``"[redacted]"``, strips query strings from routes, and
turns e-mail addresses into a short SHA-256 fingerprint. A token is referred to
only by a non-secret ``token_id`` label.

When a *mirrored* entry turns out to contain a secret the application should
never have logged, the mirror stores a redacted copy flagged ``"redacted": true``
and reports a ``secret_in_record`` problem. The redacted copy's content can no
longer be re-hashed, so :meth:`AppAuditLedger.verify` checks only its linkage
and counts it in ``redacted_entries``.

Like the evidence ledger, the chain is unkeyed SHA-256: it detects edits,
deletions and reordering, and the off-site mirror is what stops a tamperer on
the application host from quietly recomputing it. Sign exported incident
bundles with :mod:`artex_antidote.signing` for integrity at rest.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ._netutil import is_valid_ip
from .evidence import GENESIS_HASH, _canonical, _chain_hash

REDACTED = "[redacted]"

#: Event kinds the detectors understand. Other kinds that match
#: :data:`_KIND_RE` are accepted (forward compatible) but not analysed.
EVENT_KINDS = frozenset(
    {
        "auth.sign_in",
        "auth.sign_in_failed",
        "auth.sign_out",
        "auth.role_change",
        "auth.user_disabled",
        "auth.identity_unlinked",
        "owner.action",
        "admin.action",
        "webhook.accepted",
        "webhook.rejected",
        "token.used",
        "token.rejected",
        "security.signal",
    }
)

SEVERITIES = ("info", "low", "medium", "high", "critical")

_KIND_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Field names whose *value* is always a secret, whatever it looks like.
# ``token_id`` / ``token_in_url`` / ``token_kind`` are safe labels and allowed.
_SAFE_SECRETISH_KEYS = frozenset({"token_id", "token_in_url", "token_kind", "key_id"})
_SECRET_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|authorization|auth_header|cookie|api[_-]?key|"
    r"private[_-]?key|credential|session[_-]?key|signature|otp|pin_code|jwt)",
    re.IGNORECASE,
)

# Strings that look like credentials even under an innocent field name.
_SECRET_VALUE_RES = (
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),  # JWT
    re.compile(r"\bBearer\s+\S{8,}", re.IGNORECASE),
    re.compile(r"\b(sk|pk|rk)[-_](live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{16,}"),  # API keys
    re.compile(r"\b(ghp|gho|ghs|github_pat|xox[abpr]|AKIA|AIza)[A-Za-z0-9_-]{12,}"),
    re.compile(r"\b[0-9a-fA-F]{40,}\b"),  # long hex secrets (sha1+ length)
)
# Long base64 / url-safe runs: secret only when they mix digits and both cases,
# so long readable route segments and words are left alone.
_BLOB_RE = re.compile(r"[A-Za-z0-9+_-]{40,}={0,2}")
# Values under these key suffixes are digests/labels, not secrets.
_DIGEST_KEY_SUFFIXES = ("hash", "sha256", "digest", "fingerprint")

_MAX_STR = 512
_MAX_DEPTH = 4


class AppAuditError(ValueError):
    """Raised when a record cannot be stored safely (bad shape, float, etc.)."""


def utc_now() -> str:
    """Current UTC time in the ledger's timestamp format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def email_fingerprint(email: str) -> str:
    """Short, stable, non-reversible-in-practice fingerprint of an e-mail address."""
    return "em_" + hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:16]


def token_fingerprint(token: str) -> str:
    """A non-secret label for a token: the first 12 hex chars of its SHA-256.

    Lets the ledger tell two tokens apart (and spot a stolen one being reused)
    without ever storing the token itself.
    """
    return "tk_" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]


def looks_secret(value: str) -> bool:
    """True if ``value`` looks like a credential (JWT, bearer, API key, blob)."""
    if any(rx.search(value) for rx in _SECRET_VALUE_RES):
        return True
    for m in _BLOB_RE.finditer(value):
        blob = m.group(0)
        if (any(c.isdigit() for c in blob) and any(c.islower() for c in blob)
                and any(c.isupper() for c in blob)):
            return True
    return False


def _is_secret_key(key: str) -> bool:
    if key in _SAFE_SECRETISH_KEYS or key == "email_hash":
        return False
    return bool(_SECRET_KEY_RE.search(key))


def _strip_query(route: str) -> str:
    for sep in ("?", "#"):
        if sep in route:
            route = route.split(sep, 1)[0]
    return route


def _sanitize_value(key: str, value: Any, depth: int, found: List[str], path: str) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        raise AppAuditError(
            f"float at {path!r}: floats are not allowed (their text form differs "
            "between Python and JavaScript); send an int or a string"
        )
    if isinstance(value, str):
        if key and _is_secret_key(key):
            if value:
                found.append(path)
                return REDACTED
            return value
        if key in ("route", "path"):
            value = _strip_query(value)
        if key == "email" or key.endswith("_email"):
            return email_fingerprint(value) if value else value
        if _EMAIL_RE.match(value.strip()):
            return email_fingerprint(value)
        if not key.lower().endswith(_DIGEST_KEY_SUFFIXES) and looks_secret(value):
            found.append(path)
            return REDACTED
        if len(value) > _MAX_STR:
            value = value[:_MAX_STR]
        return value
    if depth >= _MAX_DEPTH:
        raise AppAuditError(f"record nested too deeply at {path!r}")
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise AppAuditError(f"non-string key at {path!r}")
            nk = k
            if isinstance(v, str) and (k == "email" or k.endswith("_email")):
                nk = "email_hash" if k == "email" else k + "_hash"
            out[nk] = _sanitize_value(k, v, depth + 1, found, f"{path}.{k}" if path else k)
        return out
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_value(key, v, depth + 1, found, f"{path}[{i}]")
            for i, v in enumerate(list(value)[:100])
        ]
    raise AppAuditError(f"unsupported type {type(value).__name__} at {path!r}")


def sanitize_record(record: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Return ``(clean_record, redacted_paths)``.

    Never mutates ``record``. Raises :class:`AppAuditError` for floats,
    non-string keys, unsupported types or nesting deeper than four levels.
    """
    if not isinstance(record, dict):
        raise AppAuditError("record must be a JSON object")
    found: List[str] = []
    clean = _sanitize_value("", record, 0, found, "")
    return clean, found


def validate_record(record: Dict[str, Any]) -> List[str]:
    """Return a list of problems with a (sanitized) record; empty means valid."""
    problems: List[str] = []
    seq = record.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        problems.append("seq must be an integer >= 1")
    ts = record.get("ts")
    if not isinstance(ts, str) or not _TS_RE.match(ts):
        problems.append("ts must be UTC like 2026-12-17T16:00:00.000Z")
    kind = record.get("kind")
    if not isinstance(kind, str) or not _KIND_RE.match(kind):
        problems.append("kind must look like 'auth.sign_in'")
    ip = record.get("ip")
    if ip not in (None, "") and not (isinstance(ip, str) and is_valid_ip(ip)):
        problems.append("ip must be a valid IP address or empty")
    sev = record.get("severity")
    if sev is not None and sev not in SEVERITIES:
        problems.append(f"severity must be one of {SEVERITIES}")
    return problems


class AppAuditLedger:
    """Append-only, hash-chained JSONL ledger of application security events.

    Thread-safe within one process. The file format is shared with
    :class:`artex_antidote.evidence.EvidenceStore` (see module docstring).
    """

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ read
    def entries(self) -> List[Dict[str, Any]]:
        """Every JSONL line of the ledger (including any continuation header)."""
        if not self.path.exists():
            return []
        out: List[Dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def records(self) -> List[Dict[str, Any]]:
        """Record payloads, in order (continuation headers excluded)."""
        return [e["record"] for e in self.entries() if not e.get("continuation")]

    def anchor(self) -> Tuple[int, str]:
        """``(last_seq, last_entry_hash)``; ``(0, GENESIS_HASH)`` when empty."""
        seq, last = 0, GENESIS_HASH
        for e in self.entries():
            if e.get("continuation"):
                seq = int(e.get("seq_before", 0))
                last = e.get("prev_hash", GENESIS_HASH)
                continue
            seq = int(e["record"]["seq"])
            last = e["entry_hash"]
        return seq, last

    # ----------------------------------------------------------------- write
    def append(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Sanitize, number, chain and append one event. Returns the entry.

        ``ts`` defaults to now and ``seq`` is always assigned by the ledger
        (any caller-supplied ``seq`` is ignored). Raises :class:`AppAuditError`
        when the event is malformed.
        """
        clean, _ = sanitize_record(event)
        clean.setdefault("ts", utc_now())
        with self._lock:
            last_seq, prev = self.anchor()
            clean["seq"] = last_seq + 1
            problems = validate_record(clean)
            if problems:
                raise AppAuditError("; ".join(problems))
            entry = {
                "prev_hash": prev,
                "entry_hash": _chain_hash(prev, clean),
                "record": clean,
            }
            self._write_lines([entry])
        return entry

    def _write_lines(self, items: Iterable[Dict[str, Any]]) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            for item in items:
                fh.write(json.dumps(item, ensure_ascii=False) + "\n")

    # ---------------------------------------------------------------- verify
    def verify(self) -> Dict[str, Any]:
        """Re-walk the chain. Returns ``{"intact", "broken_at_index", "reason", ...}``.

        Checks, for every entry in order: the ``prev_hash`` link, the
        recomputed ``entry_hash`` (skipped for ``redacted`` mirror copies) and
        that ``seq`` goes up by exactly one.
        """
        prev, last_seq = GENESIS_HASH, 0
        count = redacted = 0
        for idx, e in enumerate(self.entries()):
            if e.get("continuation"):
                if idx != 0:
                    return self._broken(idx, "continuation header not at the start", count, redacted)
                prev = e.get("prev_hash", "")
                last_seq = int(e.get("seq_before", 0))
                continue
            rec = e.get("record")
            if not isinstance(rec, dict):
                return self._broken(idx, "entry has no record", count, redacted)
            if e.get("prev_hash") != prev:
                return self._broken(idx, "prev_hash does not link to the entry before", count, redacted)
            if e.get("redacted"):
                redacted += 1
            elif _chain_hash(prev, rec) != e.get("entry_hash"):
                return self._broken(idx, "entry_hash does not match the record (edited)", count, redacted)
            if rec.get("seq") != last_seq + 1:
                return self._broken(idx, f"seq {rec.get('seq')!r} should be {last_seq + 1}", count, redacted)
            prev, last_seq = e["entry_hash"], rec["seq"]
            count += 1
        return {
            "intact": True,
            "broken_at_index": None,
            "reason": None,
            "verified_records": count,
            "redacted_entries": redacted,
            "last_seq": last_seq,
            "last_hash": prev,
        }

    @staticmethod
    def _broken(idx: int, reason: str, count: int, redacted: int) -> Dict[str, Any]:
        return {
            "intact": False,
            "broken_at_index": idx,
            "reason": reason,
            "verified_records": count,
            "redacted_entries": redacted,
        }

    # ---------------------------------------------------------------- mirror
    def mirror(
        self, incoming: Iterable[Dict[str, Any]], *, allow_start_mid_chain: bool = False
    ) -> Dict[str, Any]:
        """Witness entries chained by the application and append the new ones.

        ``incoming`` is a list of ``{"prev_hash", "entry_hash", "record"}``
        entries produced by the application with the shared algorithm. They
        are processed in ``seq`` order. Already-witnessed entries must match
        exactly (else ``rewrite``); the next entry must link to the last
        witnessed hash (else ``fork``) and have the next ``seq`` (else
        ``gap``); every entry's hash must recompute (else ``edited``).

        Mirroring stops at the first chain problem and appends nothing past
        it, so the ledger never holds an unverified entry. A ``secret_in_record``
        problem does not stop mirroring: the entry is stored redacted.

        The very first mirror of an empty ledger must start at ``seq`` 1 from
        genesis unless ``allow_start_mid_chain`` is set, in which case the first
        incoming entry is trusted as the anchor (trust on first use) and a
        continuation header records where the witness began.

        Returns ``{"accepted", "duplicates", "problems", "last_seq", "last_hash"}``.
        """
        problems: List[Dict[str, Any]] = []
        accepted = duplicates = 0
        items = []
        for raw in incoming:
            rec = raw.get("record") if isinstance(raw, dict) else None
            seq = rec.get("seq") if isinstance(rec, dict) else None
            if not isinstance(seq, int) or isinstance(seq, bool):
                problems.append({"type": "bad_entry", "seq": None, "detail": "entry without an integer record.seq"})
                return self._mirror_result(accepted, duplicates, problems)
            items.append(raw)
        items.sort(key=lambda x: x["record"]["seq"])

        with self._lock:
            witnessed = {
                e["record"]["seq"]: e
                for e in self.entries()
                if not e.get("continuation")
            }
            last_seq, last_hash = self.anchor()
            floor = self._witness_floor()
            before_witness = 0
            to_write: List[Dict[str, Any]] = []
            if not witnessed and last_seq == 0 and items:
                first = items[0]
                fseq = first["record"]["seq"]
                if fseq != 1 or first.get("prev_hash") != GENESIS_HASH:
                    if not allow_start_mid_chain:
                        problems.append({
                            "type": "gap",
                            "seq": fseq,
                            "detail": "empty mirror must start at seq 1 from genesis "
                                      "(use allow_start_mid_chain to trust a later anchor)",
                        })
                        return self._mirror_result(accepted, duplicates, problems)
                    header = {
                        "continuation": True,
                        "prev_hash": first.get("prev_hash", ""),
                        "seq_before": fseq - 1,
                        "witness_started_utc": utc_now(),
                    }
                    to_write.append(header)
                    last_seq, last_hash = fseq - 1, header["prev_hash"]
                    floor = last_seq

            for raw in items:
                rec = raw["record"]
                seq = rec["seq"]
                expected = _chain_hash(raw.get("prev_hash", ""), rec)
                if expected != raw.get("entry_hash"):
                    problems.append({"type": "edited", "seq": seq,
                                     "detail": "entry_hash does not match its record"})
                    break
                if seq <= floor and seq not in witnessed:
                    before_witness += 1  # older than where this witness began
                    continue
                if seq <= last_seq:
                    seen = witnessed.get(seq)
                    if seen is not None and seen.get("entry_hash") == raw.get("entry_hash"):
                        duplicates += 1
                        continue
                    problems.append({"type": "rewrite", "seq": seq,
                                     "detail": "history changed after it was witnessed"})
                    break
                if seq != last_seq + 1:
                    problems.append({"type": "gap", "seq": seq,
                                     "detail": f"expected seq {last_seq + 1}; entries are missing"})
                    break
                if raw.get("prev_hash") != last_hash:
                    problems.append({"type": "fork", "seq": seq,
                                     "detail": "prev_hash does not link to the last witnessed entry"})
                    break
                schema = validate_record(rec)
                if schema:
                    problems.append({"type": "bad_entry", "seq": seq, "detail": "; ".join(schema)})
                    break
                try:
                    clean, found = sanitize_record(rec)
                except AppAuditError as exc:
                    problems.append({"type": "bad_entry", "seq": seq, "detail": str(exc)})
                    break
                entry: Dict[str, Any] = {
                    "prev_hash": raw["prev_hash"],
                    "entry_hash": raw["entry_hash"],
                    "record": rec,
                }
                if found or _canonical(clean) != _canonical(rec):
                    entry["record"] = clean
                    entry["redacted"] = True
                    if found:
                        problems.append({"type": "secret_in_record", "seq": seq,
                                         "detail": "the application logged a secret at "
                                                   + ", ".join(found) + "; stored redacted"})
                to_write.append(entry)
                witnessed[seq] = entry
                last_seq, last_hash = seq, raw["entry_hash"]
                accepted += 1
            if to_write:
                self._write_lines(to_write)
        result = self._mirror_result(accepted, duplicates, problems, last_seq, last_hash)
        result["before_witness"] = before_witness
        return result

    def _witness_floor(self) -> int:
        """``seq`` just before the first witnessed entry (0 unless started mid-chain)."""
        for e in self.entries():
            if e.get("continuation"):
                return int(e.get("seq_before", 0))
            break
        return 0

    @staticmethod
    def _mirror_result(
        accepted: int,
        duplicates: int,
        problems: List[Dict[str, Any]],
        last_seq: Optional[int] = None,
        last_hash: Optional[str] = None,
    ) -> Dict[str, Any]:
        return {
            "accepted": accepted,
            "duplicates": duplicates,
            "problems": problems,
            "chain_ok": not any(p["type"] != "secret_in_record" for p in problems),
            "last_seq": last_seq,
            "last_hash": last_hash,
        }


def chain_entries(records: Iterable[Dict[str, Any]], prev_hash: str = GENESIS_HASH) -> List[Dict[str, Any]]:
    """Chain already-numbered records the way the application must.

    Reference implementation of the application-side algorithm, used by the
    test vectors in ``docs/APP_AUDIT_CHAIN_SPEC.md``. Records are not
    sanitized here: the application must not log secrets in the first place.
    """
    out = []
    for rec in records:
        h = _chain_hash(prev_hash, rec)
        out.append({"prev_hash": prev_hash, "entry_hash": h, "record": rec})
        prev_hash = h
    return out
