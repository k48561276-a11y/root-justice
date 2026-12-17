"""Attack detection over an application audit trail (see :mod:`appaudit`).

:func:`scan` reads the sanitized event records of an :class:`AppAuditLedger`
and returns :class:`AppAlert` objects for:

* **brute force** -- many failed sign-ins from one IP, or against one account
  (critical when the account is the owner's);
* **password spraying** -- one IP failing against many different accounts;
* **webhook replay** -- the same provider event id accepted more than once, and
  bursts of rejected (bad-signature) webhooks;
* **token misuse** -- bursts of rejected tokens, a token sent in a URL, a shared
  device token used from too many IPs or from an unknown IP;
* **owner-account activity** -- the owner signing in from a new IP, a failed
  then successful owner sign-in from a new IP (possible takeover), any role
  change on a privileged role, privilege granted to someone who is not the
  owner, admin actions by someone who is not the owner, and anything that
  would lock the owner out (``owner_lockout_attempt``).

The owner is never a containment target
---------------------------------------
Detection here only *alerts*. Every alert carries a ``recommended_action``;
for anything about the owner's own account it is always ``"alert_owner"``,
never a block, lock or sign-out, so nothing built on these alerts can lock the
owner out. :func:`owner_safe_actions` enforces that for callers that automate
responses.

All thresholds live in :class:`DetectorConfig` and can be loaded from JSON
(:meth:`DetectorConfig.from_dict`). :func:`scan` is pure and offline: it never
touches the network and reads no clock (time comes from the records).
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set

from .appaudit import SEVERITIES

_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

#: Actions a detector may recommend. Only the last three ever touch a
#: non-owner subject; none of them is allowed against the owner.
ACTIONS = ("alert_owner", "review", "rotate_token", "block_ip", "disable_token")
_CONTAINMENT = frozenset({"block_ip", "disable_token"})


@dataclass
class DetectorConfig:
    """Who the owner is and how sensitive each detector is."""

    owner_user_ids: Set[str] = field(default_factory=set)
    owner_email_hashes: Set[str] = field(default_factory=set)
    owner_known_ips: Set[str] = field(default_factory=set)
    #: IPs that never get a ``block_ip`` recommendation (the owner's home,
    #: office, monitors). Alerts are still raised.
    never_block_ips: Set[str] = field(default_factory=set)
    privileged_roles: Set[str] = field(default_factory=lambda: {"owner", "admin", "dev"})
    #: token_id -> IPs that are expected to use it (e.g. the home PC).
    device_token_known_ips: Dict[str, Set[str]] = field(default_factory=dict)

    window_seconds: int = 600
    failed_sign_in_per_ip: int = 5
    failed_sign_in_per_account: int = 5
    spray_accounts_per_ip: int = 4
    webhook_rejects_per_ip: int = 10
    token_rejects_per_ip: int = 5
    token_max_ips: int = 3
    token_ip_window_seconds: int = 3600

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DetectorConfig":
        cfg = cls()
        for key, value in (data or {}).items():
            if not hasattr(cfg, key):
                raise ValueError(f"unknown detector setting: {key}")
            current = getattr(cfg, key)
            if isinstance(current, set):
                value = set(value or [])
            elif isinstance(current, dict):
                value = {k: set(v or []) for k, v in (value or {}).items()}
            elif isinstance(current, int):
                value = int(value)
            setattr(cfg, key, value)
        return cfg

    @classmethod
    def load(cls, path: str) -> "DetectorConfig":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


@dataclass
class AppAlert:
    """One finding. ``evidence_seqs`` point back into the ledger."""

    kind: str
    severity: str
    summary: str
    ts: str
    recommended_action: str
    subject: Dict[str, Any] = field(default_factory=dict)
    reasons: List[str] = field(default_factory=list)
    evidence_seqs: List[int] = field(default_factory=list)

    def fingerprint(self) -> str:
        """Stable id so the same finding is not alerted twice across runs."""
        basis = json.dumps(
            [self.kind, self.subject, self.evidence_seqs[:1]], sort_keys=True
        )
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:20]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint()
        return d


def _parse_ts(ts: Any) -> Optional[float]:
    if not isinstance(ts, str):
        return None
    try:
        return datetime.strptime(ts.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except ValueError:
        try:
            return datetime.strptime(ts.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S%z").timestamp()
        except ValueError:
            return None


def _actor(rec: Dict[str, Any]) -> Dict[str, Any]:
    a = rec.get("actor")
    return a if isinstance(a, dict) else {}


def _target(rec: Dict[str, Any]) -> Dict[str, Any]:
    t = rec.get("target")
    return t if isinstance(t, dict) else {}


def _account_key(who: Dict[str, Any]) -> str:
    return str(who.get("user_id") or who.get("email_hash") or "")


class _Detector:
    def __init__(self, cfg: DetectorConfig) -> None:
        self.cfg = cfg
        self.alerts: List[AppAlert] = []

    # ------------------------------------------------------------- helpers
    def is_owner(self, who: Dict[str, Any]) -> bool:
        uid, eh = who.get("user_id"), who.get("email_hash")
        return bool(
            (uid and uid in self.cfg.owner_user_ids)
            or (eh and eh in self.cfg.owner_email_hashes)
            or (who.get("role") == "owner")
        )

    def ip_action(self, ip: str) -> str:
        return "review" if (not ip or ip in self.cfg.never_block_ips
                            or ip in self.cfg.owner_known_ips) else "block_ip"

    def add(self, **kw: Any) -> None:
        self.alerts.append(AppAlert(**kw))

    # ------------------------------------------------------------- detectors
    def run(self, records: Sequence[Dict[str, Any]]) -> List[AppAlert]:
        recs = [r for r in records if isinstance(r, dict)]
        self.brute_force(recs)
        self.webhooks(recs)
        self.tokens(recs)
        self.owner_activity(recs)
        self.alerts.sort(key=lambda a: (-_SEV_RANK.get(a.severity, 0), a.ts))
        return self.alerts

    def _windowed(self, recs, kind_filter: Callable[[Dict[str, Any]], bool], key_fn,
                  threshold: int, window: int, distinct_fn=None):
        """Yield (key, records_in_window) the first time a key crosses threshold."""
        buckets: Dict[str, deque] = defaultdict(deque)
        fired: Set[str] = set()
        for rec in recs:
            if not kind_filter(rec):
                continue
            key = key_fn(rec)
            t = _parse_ts(rec.get("ts"))
            if not key or t is None or key in fired:
                continue
            dq = buckets[key]
            dq.append((t, rec))
            while dq and t - dq[0][0] > window:
                dq.popleft()
            size = len({distinct_fn(r) for _, r in dq} - {""}) if distinct_fn else len(dq)
            if size >= threshold:
                fired.add(key)
                yield key, [r for _, r in dq]

    def brute_force(self, recs) -> None:
        cfg = self.cfg
        failed = lambda r: r.get("kind") == "auth.sign_in_failed"  # noqa: E731
        for ip, hits in self._windowed(recs, failed, lambda r: r.get("ip") or "",
                                       cfg.failed_sign_in_per_ip, cfg.window_seconds):
            self.add(kind="brute_force_ip", severity="high",
                     summary=f"{len(hits)} failed sign-ins from {ip} within {cfg.window_seconds}s",
                     ts=hits[-1].get("ts", ""), recommended_action=self.ip_action(ip),
                     subject={"ip": ip}, reasons=["failed sign-in burst from one address"],
                     evidence_seqs=[h.get("seq") for h in hits])
        for acct, hits in self._windowed(recs, failed, lambda r: _account_key(_target(r) or _actor(r)),
                                         cfg.failed_sign_in_per_account, cfg.window_seconds):
            who = _target(hits[-1]) or _actor(hits[-1])
            owner = self.is_owner(who)
            self.add(kind="brute_force_account", severity="critical" if owner else "high",
                     summary=(f"{len(hits)} failed sign-ins against the OWNER account"
                              if owner else f"{len(hits)} failed sign-ins against account {acct}"),
                     ts=hits[-1].get("ts", ""), recommended_action="alert_owner" if owner else "review",
                     subject={"account": acct, "owner": owner,
                              "ips": sorted({h.get("ip") or "" for h in hits} - {""})},
                     reasons=["someone keeps guessing this account's sign-in"],
                     evidence_seqs=[h.get("seq") for h in hits])
        for ip, hits in self._windowed(recs, failed, lambda r: r.get("ip") or "",
                                       cfg.spray_accounts_per_ip, cfg.window_seconds,
                                       distinct_fn=lambda r: _account_key(_target(r) or _actor(r))):
            accounts = sorted({_account_key(_target(h) or _actor(h)) for h in hits} - {""})
            self.add(kind="password_spray", severity="high",
                     summary=f"{ip} failed sign-in against {len(accounts)} different accounts",
                     ts=hits[-1].get("ts", ""), recommended_action=self.ip_action(ip),
                     subject={"ip": ip, "accounts": accounts},
                     reasons=["one address trying many accounts (credential stuffing / spraying)"],
                     evidence_seqs=[h.get("seq") for h in hits])

    def webhooks(self, recs) -> None:
        cfg = self.cfg
        seen: Dict[tuple, Dict[str, Any]] = {}
        for rec in recs:
            if rec.get("kind") != "webhook.accepted":
                continue
            provider, eid = rec.get("provider") or "", rec.get("event_id") or ""
            if not provider or not eid:
                continue
            key = (provider, eid)
            if key in seen:
                first = seen[key]
                self.add(kind="webhook_replay", severity="high",
                         summary=f"{provider} event {eid} was accepted again (replay or unhandled retry)",
                         ts=rec.get("ts", ""), recommended_action="review",
                         subject={"provider": provider, "event_id": eid,
                                  "ips": sorted({first.get("ip") or "", rec.get("ip") or ""} - {""})},
                         reasons=["the same signed delivery ran twice; add idempotency on this event id"],
                         evidence_seqs=[first.get("seq"), rec.get("seq")])
            else:
                seen[key] = rec
        rejected = lambda r: r.get("kind") == "webhook.rejected"  # noqa: E731
        for ip, hits in self._windowed(recs, rejected, lambda r: r.get("ip") or "",
                                       cfg.webhook_rejects_per_ip, cfg.window_seconds):
            providers = sorted({h.get("provider") or "" for h in hits} - {""})
            self.add(kind="webhook_forgery", severity="high",
                     summary=f"{len(hits)} webhooks with bad signatures from {ip}",
                     ts=hits[-1].get("ts", ""), recommended_action=self.ip_action(ip),
                     subject={"ip": ip, "providers": providers},
                     reasons=["someone is posting forged webhook calls"],
                     evidence_seqs=[h.get("seq") for h in hits])

    def tokens(self, recs) -> None:
        cfg = self.cfg
        rejected = lambda r: r.get("kind") in ("token.rejected", "auth.token_rejected")  # noqa: E731
        for ip, hits in self._windowed(recs, rejected, lambda r: r.get("ip") or "",
                                       cfg.token_rejects_per_ip, cfg.window_seconds):
            self.add(kind="token_guessing", severity="high",
                     summary=f"{len(hits)} rejected tokens from {ip}",
                     ts=hits[-1].get("ts", ""), recommended_action=self.ip_action(ip),
                     subject={"ip": ip, "token_ids": sorted({h.get("token_id") or "" for h in hits} - {""})},
                     reasons=["repeated wrong device/API tokens"],
                     evidence_seqs=[h.get("seq") for h in hits])
        used = [r for r in recs if r.get("kind") == "token.used"]
        url_flagged: Set[str] = set()
        for rec in used:
            tid = rec.get("token_id") or ""
            if rec.get("token_in_url") is True and tid not in url_flagged:
                url_flagged.add(tid)
                self.add(kind="token_in_url", severity="medium",
                         summary=f"token {tid or '(unnamed)'} was sent in a URL on {rec.get('route', '')}",
                         ts=rec.get("ts", ""), recommended_action="review",
                         subject={"token_id": tid, "route": rec.get("route", "")},
                         reasons=["URLs end up in logs, history and Referer headers"],
                         evidence_seqs=[rec.get("seq")])
        for tid, hits in self._windowed(used, lambda r: True, lambda r: r.get("token_id") or "",
                                        cfg.token_max_ips, cfg.token_ip_window_seconds,
                                        distinct_fn=lambda r: r.get("ip") or ""):
            ips = sorted({h.get("ip") or "" for h in hits} - {""})
            self.add(kind="token_shared_ips", severity="high",
                     summary=f"token {tid} used from {len(ips)} different IPs within "
                             f"{cfg.token_ip_window_seconds}s",
                     ts=hits[-1].get("ts", ""), recommended_action="rotate_token",
                     subject={"token_id": tid, "ips": ips},
                     reasons=["a device token in use from more places than its devices"],
                     evidence_seqs=[h.get("seq") for h in hits])
        unknown_flagged: Set[tuple] = set()
        for rec in used:
            tid, ip = rec.get("token_id") or "", rec.get("ip") or ""
            known = cfg.device_token_known_ips.get(tid)
            if known and ip and ip not in known and (tid, ip) not in unknown_flagged:
                unknown_flagged.add((tid, ip))
                self.add(kind="token_unknown_ip", severity="high",
                         summary=f"device token {tid} used from unknown IP {ip}",
                         ts=rec.get("ts", ""), recommended_action="rotate_token",
                         subject={"token_id": tid, "ip": ip},
                         reasons=["this token is only expected from the owner's devices"],
                         evidence_seqs=[rec.get("seq")])

    def owner_activity(self, recs) -> None:
        cfg = self.cfg
        seen_owner_ips: Set[str] = set(cfg.owner_known_ips)
        recent_owner_failures: Dict[str, Dict[str, Any]] = {}
        for rec in recs:
            kind = rec.get("kind")
            actor, target = _actor(rec), _target(rec)
            ip = rec.get("ip") or ""
            if kind == "auth.sign_in_failed" and self.is_owner(target or actor) and ip:
                recent_owner_failures[ip] = rec
            if kind == "auth.sign_in" and self.is_owner(actor):
                if ip and ip not in seen_owner_ips:
                    prior_fail = recent_owner_failures.get(ip)
                    takeover = prior_fail is not None
                    self.add(kind="owner_new_ip_after_failures" if takeover else "owner_new_ip",
                             severity="critical" if takeover else "high",
                             summary=(f"owner account signed in from new IP {ip} right after failed attempts"
                                      if takeover else f"owner account signed in from new IP {ip}"),
                             ts=rec.get("ts", ""), recommended_action="alert_owner",
                             subject={"ip": ip, "owner": True, "ua": rec.get("ua", "")},
                             reasons=(["possible account takeover; confirm it was you"] if takeover
                                      else ["first sign-in from this address; confirm it was you"]),
                             evidence_seqs=[s for s in [prior_fail and prior_fail.get("seq"),
                                                        rec.get("seq")] if s])
                if ip:
                    seen_owner_ips.add(ip)
            if kind in ("auth.role_change", "auth.user_disabled", "auth.identity_unlinked"):
                self._privilege_change(rec, kind, actor, target)
            if kind == "admin.action" and actor and not self.is_owner(actor):
                self.add(kind="admin_action_by_non_owner", severity="critical",
                         summary=f"admin action {rec.get('action') or rec.get('route', '')} by "
                                 f"{_account_key(actor) or 'unknown'}, who is not the owner",
                         ts=rec.get("ts", ""), recommended_action="alert_owner",
                         subject={"actor": _account_key(actor), "ip": ip},
                         reasons=["only the owner is expected to use admin tools"],
                         evidence_seqs=[rec.get("seq")])

    def _privilege_change(self, rec, kind, actor, target) -> None:
        cfg = self.cfg
        before, after = target.get("role_before"), target.get("role_after")
        target_is_owner = self.is_owner({**target, "role": before or target.get("role")})
        priv = cfg.privileged_roles
        reasons: List[str] = []
        if target_is_owner and (kind != "auth.role_change" or after not in priv):
            self.add(kind="owner_lockout_attempt", severity="critical",
                     summary="something tried to take owner access away from the owner account",
                     ts=rec.get("ts", ""), recommended_action="alert_owner",
                     subject={"target": _account_key(target), "actor": _account_key(actor),
                              "change": kind, "role_after": after, "ip": rec.get("ip") or ""},
                     reasons=["the owner must never lose owner, dev or admin access"],
                     evidence_seqs=[rec.get("seq")])
            return
        if kind == "auth.role_change" and after in priv and before not in priv and not target_is_owner:
            reasons.append(f"privilege granted: {before or 'none'} -> {after}")
            self.add(kind="privilege_escalation", severity="critical",
                     summary=f"{_account_key(target) or 'an account'} was given the {after} role",
                     ts=rec.get("ts", ""), recommended_action="alert_owner",
                     subject={"target": _account_key(target), "actor": _account_key(actor),
                              "ip": rec.get("ip") or ""},
                     reasons=reasons, evidence_seqs=[rec.get("seq")])
            return
        if kind == "auth.role_change" and (before in priv or after in priv):
            self.add(kind="privileged_role_change", severity="high",
                     summary=f"privileged role changed for {_account_key(target) or 'an account'}: "
                             f"{before} -> {after}",
                     ts=rec.get("ts", ""), recommended_action="alert_owner",
                     subject={"target": _account_key(target), "actor": _account_key(actor)},
                     reasons=["review every change to owner/admin/dev roles"],
                     evidence_seqs=[rec.get("seq")])


def scan(records: Iterable[Dict[str, Any]], config: Optional[DetectorConfig] = None) -> List[AppAlert]:
    """Run every detector over ``records`` (in ledger order). Pure, offline."""
    return _Detector(config or DetectorConfig()).run(list(records))


def chain_alert(verify_result: Dict[str, Any], ledger_name: str = "") -> Optional[AppAlert]:
    """A critical alert when :meth:`AppAuditLedger.verify` says the chain broke."""
    if verify_result.get("intact"):
        return None
    return AppAlert(
        kind="chain_break", severity="critical",
        summary=f"audit trail {ledger_name} failed verification: {verify_result.get('reason')}",
        ts=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        recommended_action="alert_owner",
        subject={"ledger": ledger_name, "broken_at_index": verify_result.get("broken_at_index")},
        reasons=["someone may have edited or deleted audit history"],
    )


def mirror_alerts(mirror_result: Dict[str, Any], source: str = "") -> List[AppAlert]:
    """Alerts for problems found while mirroring the application's chain."""
    out = []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    for p in mirror_result.get("problems", []):
        secret = p["type"] == "secret_in_record"
        out.append(AppAlert(
            kind="secret_logged" if secret else f"tamper_{p['type']}",
            severity="high" if secret else "critical",
            summary=(f"{source} logged a secret in audit entry {p.get('seq')}" if secret
                     else f"{source} audit history problem at seq {p.get('seq')}: {p.get('detail')}"),
            ts=now, recommended_action="alert_owner",
            subject={"source": source, "seq": p.get("seq")},
            reasons=[p.get("detail", "")],
            evidence_seqs=[p["seq"]] if isinstance(p.get("seq"), int) else [],
        ))
    return out


def owner_safe_actions(alerts: Iterable[AppAlert], config: DetectorConfig) -> List[AppAlert]:
    """Downgrade any containment that could touch the owner to ``alert_owner``.

    A safety net for automation: whatever the detectors decide, a block or
    token disable aimed at an owner account or an owner/never-block IP is
    replaced with an alert. Returns the (possibly modified) alerts.
    """
    protected_ips = set(config.owner_known_ips) | set(config.never_block_ips)
    out = []
    for a in alerts:
        subj = a.subject or {}
        touches_owner = bool(subj.get("owner")) or subj.get("ip") in protected_ips or any(
            ip in protected_ips for ip in subj.get("ips", []) or []
        )
        if a.recommended_action in _CONTAINMENT and touches_owner:
            a.recommended_action = "alert_owner"
        out.append(a)
    return out


def severity_at_least(alerts: Iterable[AppAlert], level: str) -> List[AppAlert]:
    floor = _SEV_RANK[level]
    return [a for a in alerts if _SEV_RANK.get(a.severity, 0) >= floor]


class AlertState:
    """Remembers which alert fingerprints were already sent (JSON file)."""

    def __init__(self, path: Optional[str]) -> None:
        self.path = Path(path) if path else None
        self.sent: Set[str] = set()
        if self.path and self.path.exists():
            self.sent = set(json.loads(self.path.read_text(encoding="utf-8")).get("sent", []))

    def new(self, alerts: Iterable[AppAlert]) -> List[AppAlert]:
        return [a for a in alerts if a.fingerprint() not in self.sent]

    def mark(self, alerts: Iterable[AppAlert]) -> None:
        for a in alerts:
            self.sent.add(a.fingerprint())
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps({"sent": sorted(self.sent)}), encoding="utf-8")


def alert_payload(alert: AppAlert) -> Dict[str, Any]:
    """Compact JSON body for the owner's alert webhook (no secrets by construction)."""
    return {
        "source": "root-justice",
        "kind": "app_security_alert",
        "alert": alert.kind,
        "severity": alert.severity,
        "summary": alert.summary,
        "recommended_action": alert.recommended_action,
        "subject": alert.subject,
        "reasons": alert.reasons[:5],
        "evidence_seqs": alert.evidence_seqs[:20],
        "fingerprint": alert.fingerprint(),
        "timestamp_utc": alert.ts,
    }


def dispatch(alerts: Iterable[AppAlert], post_fn: Callable[[Dict[str, Any]], Any],
             state: Optional[AlertState] = None, min_severity: str = "high") -> Dict[str, int]:
    """Send new alerts at or above ``min_severity`` through ``post_fn``.

    ``post_fn(payload)`` returns truthy / a 2xx status on success. Never raises;
    failed sends are not marked as sent, so they are retried next run.
    """
    eligible = severity_at_least(alerts, min_severity)
    pending = state.new(eligible) if state is not None else eligible
    sent, failed = [], 0
    for a in pending:
        try:
            res = post_fn(alert_payload(a))
            ok = (200 <= res < 300) if isinstance(res, int) and not isinstance(res, bool) else bool(res)
        except Exception:  # alerting must never break the caller
            ok = False
        if ok:
            sent.append(a)
        else:
            failed += 1
    if state is not None:
        state.mark(sent)
    return {"sent": len(sent), "failed": failed, "already_sent": len(eligible) - len(pending)}
