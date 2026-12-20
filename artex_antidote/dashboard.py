"""Operator dashboard + alerting for the Root Justice / Artex Antidote blue-team stack.

This module is purely a *view* onto telemetry that the request path and evidence
store already produced. It performs no detection, takes no enforcement action,
and reaches no third-party machine of its own accord.

Two pieces:

* :func:`render_dashboard` renders a self-contained (no external CSS/JS/fonts),
  localhost-only HTML page summarizing the current posture: event counts, the
  top attributed source IPs, whether the shield is enforcing or log-only, and
  the evidence chain-integrity state. All interpolated values are HTML-escaped,
  so hostile ``User-Agent`` / path / IP strings captured from attackers cannot
  inject markup into the operator's browser.

* :class:`Alerter` POSTs a compact JSON alert to an operator-configured webhook
  (e.g. a Slack/Teams/PagerDuty incoming webhook) when a high-severity event is
  flagged. Network I/O goes through a single swappable seam (``post_fn``,
  defaulting to the module-level :func:`_http_post_json`) so the whole thing is
  unit-testable offline. ``notify`` never raises: a dead webhook must not take
  down the request path that calls it.

Typical wiring::

    html = render_dashboard(build_stats(store, shield, enforce=True))
    Path("dashboard.html").write_text(html, encoding="utf-8")

    alerter = Alerter("https://hooks.example.com/services/XXX")
    if result.flagged and result.severity in ("high", "critical"):
        alerter.notify({
            "stream_id": result.stream_id,
            "attributed_ip": result.attributed_ip,
            "severity": result.severity,
            "reasons": result.reasons,
            "action": result.recommended_action,
        })
"""

from __future__ import annotations

import html
import json
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

__all__ = ["render_dashboard", "build_stats", "Alerter"]


# --------------------------------------------------------------------------- #
# Network seam (single point the tests monkeypatch; keeps the module offline). #
# --------------------------------------------------------------------------- #
def _http_post_json(url: str, payload: Dict[str, Any], timeout: float = 4.0) -> int:
    """POST ``payload`` as JSON to ``url`` and return the HTTP status code.

    This is the ONLY place the module performs outbound network I/O. Tests
    replace it (or pass their own ``post_fn`` to :class:`Alerter`) so the suite
    runs with no network. It is deliberately tiny: no retries, no redirects of
    its own, no following attacker-controlled destinations — the webhook URL is
    always supplied by the operator, never by observed/attacker content.
    """
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "RootJustice-Alerter/0.1"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (operator URL)
        return int(getattr(resp, "status", 0) or resp.getcode())


# --------------------------------------------------------------------------- #
# Stats assembly                                                              #
# --------------------------------------------------------------------------- #
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}


def _parse_utc(ts: Any) -> Optional[datetime]:
    """Parse an ISO-8601 UTC timestamp string safely, returning None on invalid input."""
    if not isinstance(ts, str) or not ts.strip():
        return None
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def build_stats(
    store: Any,
    shield: Any = None,
    enforce: bool = False,
    top_n: int = 10,
    recent_limit: int = 20,
    witness_status: Optional[str] = None,
    refresh_seconds: int = 0,
) -> Dict[str, Any]:
    """Assemble a ``stats`` dict for :func:`render_dashboard` from live objects.

    Convenience helper only — ``render_dashboard`` accepts any dict of the same
    shape, so callers that already have aggregated numbers can skip this.

    * ``store`` is an :class:`evidence.EvidenceStore` (anything exposing
      ``records()`` and ``verify_chain()``).
    * ``shield`` is an optional :class:`shield.ArtexShield`; only its virtual
      patch snapshot is read, for the blocked-IP count.
    * ``enforce`` reflects whether countermeasures are live (``True``) or the
      stack is in log-only / observe mode (``False``).
    * ``recent_limit`` caps how many newest events appear in the timeline.
    * ``witness_status`` is an optional off-site witness summary string.
    * ``refresh_seconds`` enables pure-HTML meta refresh when ``> 0``.
    """
    records: List[Dict[str, Any]] = list(store.records())
    chain = store.verify_chain()
    now_utc = datetime.now(timezone.utc)

    severities = Counter(r.get("severity", "none") for r in records)
    ip_counts: Counter[str] = Counter()
    reason_counts: Counter[str] = Counter()
    ip_meta: Dict[str, Dict[str, Any]] = {}

    win_1h = 0
    win_24h = 0
    win_7d = 0

    for r in records:
        sev = str(r.get("severity", "none") or "none")
        ip = str(r.get("attributed_ip") or "")
        if ip:
            ip_counts[ip] += 1
            meta = ip_meta.setdefault(
                ip,
                {
                    "ip": ip,
                    "count": 0,
                    "peak_severity": "none",
                    "confidence": "",
                    "asn": "",
                    "org": "",
                },
            )
            meta["count"] += 1
            if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(meta["peak_severity"], 0):
                meta["peak_severity"] = sev
            if r.get("attributed_confidence") and not meta["confidence"]:
                meta["confidence"] = str(r.get("attributed_confidence"))
            if r.get("asn") and not meta["asn"]:
                meta["asn"] = str(r.get("asn"))
            if r.get("org") and not meta["org"]:
                meta["org"] = str(r.get("org"))

        raw_reasons = r.get("reasons") or []
        if isinstance(raw_reasons, str):
            raw_reasons = [raw_reasons]
        for reason in raw_reasons:
            rs = str(reason).strip()
            if rs:
                reason_counts[rs] += 1

        dt = _parse_utc(r.get("timestamp_utc"))
        if dt is not None:
            age_s = (now_utc - dt).total_seconds()
            if age_s <= 3600:
                win_1h += 1
            if age_s <= 86400:
                win_24h += 1
            if age_s <= 7 * 86400:
                win_7d += 1

    blocked_ips = 0
    if shield is not None:
        try:
            blocked_ips = len(shield.patches.snapshot().get("blocked_ips", {}))
        except Exception:  # pragma: no cover - defensive; shield shape may vary
            blocked_ips = 0

    recent_events: List[Dict[str, Any]] = []
    for r in reversed(records[-max(0, int(recent_limit)) :] if recent_limit > 0 else []):
        raw_reasons = r.get("reasons") or []
        if isinstance(raw_reasons, str):
            raw_reasons = [raw_reasons]
        recent_events.append(
            {
                "timestamp_utc": str(r.get("timestamp_utc") or ""),
                "severity": str(r.get("severity", "none") or "none"),
                "method": str(r.get("method") or ""),
                "path": str(r.get("path") or ""),
                "attributed_ip": str(r.get("attributed_ip") or ""),
                "attributed_confidence": str(r.get("attributed_confidence") or ""),
                "action": str(
                    r.get("action_taken")
                    or r.get("action")
                    or r.get("recommended_action")
                    or ("enforce" if enforce and r.get("severity", "none") != "none" else "log")
                ),
                "reasons": [str(x) for x in list(raw_reasons)[:8]],
                "is_reportable": bool(r.get("is_reportable")),
            }
        )

    chain_head_hash = ""
    if records:
        last = records[-1]
        chain_head_hash = str(last.get("record_hash") or last.get("hash") or last.get("entry_hash") or "")

    reportable_events = sum(1 for r in records if r.get("is_reportable"))
    top_ip_list = ip_counts.most_common(top_n)
    ip_attribution = [ip_meta[ip] for ip, _ in top_ip_list if ip in ip_meta]

    return {
        "total_events": len(records),
        "flagged_events": sum(1 for r in records if r.get("severity", "none") != "none"),
        "reportable_events": reportable_events,
        "severity_counts": dict(severities),
        "top_ips": top_ip_list,
        "ip_attribution": ip_attribution,
        "reason_counts": dict(reason_counts.most_common(top_n)),
        "recent_events": recent_events,
        "window_counts": {
            "last_1h": win_1h,
            "last_24h": win_24h,
            "last_7d": win_7d,
            "all_time": len(records),
        },
        "blocked_ips": blocked_ips,
        "enforce": bool(enforce),
        "chain_integrity": chain,
        "chain_head_hash": chain_head_hash,
        "witness_status": witness_status or "not configured",
        "bundle_ready": reportable_events > 0,
        "refresh_seconds": max(0, int(refresh_seconds or 0)),
        "generated_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
    }


# --------------------------------------------------------------------------- #
# HTML rendering                                                             #
# --------------------------------------------------------------------------- #
def _e(value: Any) -> str:
    """HTML-escape any value (attacker-controlled strings land here)."""
    return html.escape(str(value), quote=True)


def _top_ip_pairs(stats: Dict[str, Any]) -> List[Tuple[str, int]]:
    """Normalize ``top_ips`` (list of pairs OR a {ip: count} mapping)."""
    raw = stats.get("top_ips", [])
    if isinstance(raw, dict):
        return sorted(raw.items(), key=lambda kv: kv[1], reverse=True)
    pairs: List[Tuple[str, int]] = []
    for item in raw:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            pairs.append((str(item[0]), int(item[1])))
    return pairs


def _sev_badge(sev: Any) -> str:
    s = str(sev or "none").lower()
    cls = s if s in ("critical", "high", "medium", "low", "none") else "none"
    return f'<span class="sev sev-{cls}">{_e(s)}</span>'


def _explain_reason(rule: str) -> Tuple[str, str]:
    """Translate a technical detection rule into a plain-English (title, explanation) pair."""
    low = str(rule or "").lower()
    if "wp-admin" in low or "wp-login" in low:
        return (
            "WordPress Admin Probe",
            "Probed a WordPress admin path that this shield is treating as a honeypot.",
        )
    if "canary" in low or ".env" in low or "secret" in low or "credential" in low:
        return (
            "Secret Password / API-Key Thief",
            "Tried to read hidden password or API-key files (like .env) on your server.",
        )
    if "sql" in low or "sqli" in low:
        return (
            "Database Break-In Attempt",
            "Tried to trick your website into leaking user accounts or database records.",
        )
    if "traversal" in low or "passwd" in low or "lfi" in low:
        return (
            "Server File Break-In",
            "Tried to jump outside your website folder to read private system files.",
        )
    if "ai_agent" in low or "burst" in low or "llm" in low or "artex" in low:
        return (
            "Automated AI Hacking Bot",
            "An automated bot rapidly probed multiple pages looking for security weak spots.",
        )
    if "xss" in low or "script" in low:
        return (
            "Malicious Script Injection",
            "Tried to sneak harmful code into a page to hijack visitor sessions.",
        )
    if "ssti" in low or "template" in low or "jinja" in low:
        return (
            "AI / Server Template Injection",
            "Tried to inject template code (like Jinja2) to break out of a web app and run commands.",
        )
    if "soho" in low or "goform" in low or "hnap" in low or "router" in low:
        return (
            "Home Router / Edge Exploit Probe",
            "Probed known home-router or network-gateway exploit paths (like /goform/ or /HNAP1).",
        )
    if "prompt_injection" in low or "prompt" in low:
        return (
            "AI Agent Prompt-Injection Attempt",
            "Hid override instructions inside a request to try hijacking a downstream AI assistant.",
        )
    if "ssrf" in low or "metadata" in low:
        return (
            "Internal Network Probe",
            "Tried to trick your server into exposing internal cloud or private network data.",
        )
    if "rce" in low or "cmd" in low or "shell" in low or "exec" in low:
        return (
            "Remote Takeover Attempt",
            "Tried to run unauthorized commands directly on your server.",
        )
    if "exploit_probe_pattern" in low:
        return (
            "Exploit Payload Probe",
            "Sent a known attack payload that the shield decoded and matched.",
        )
    if "brute" in low or "login" in low or "auth" in low:
        return (
            "Password Guessing Attack",
            "Repeatedly tried logins to break into an account.",
        )
    if "exploit" in low or "scanner" in low or "probe" in low:
        return (
            "Automated Vulnerability Scanner",
            "Scanned your site for known software weaknesses.",
        )
    return (
        "Suspicious Automated Activity",
        f"Triggered defensive rule ({rule}).",
    )


def _explain_action(action: str) -> str:
    """Translate an internal containment action into plain English."""
    low = str(action or "").lower().strip()
    mapping = {
        "block": "Blocked completely",
        "blocked": "Blocked completely",
        "tarpit": "Trapped & slowed down",
        "decoy": "Fed fake decoy data",
        "enforce": "Stopped automatically",
        "warn": "Served legal warning",
        "log": "Watched only (not blocked)",
    }
    return mapping.get(low, action or "Watched only")


def _build_plain_summary(
    *,
    flagged: int,
    reportable: int,
    blocked: int,
    enforce: bool,
    intact: bool,
    reason_items: List[Tuple[str, Any]],
) -> Tuple[str, str, str, str, List[str]]:
    """Return (css_class, headline, subline, next_step, plain_bullets)."""
    if not intact:
        cls = "verdict-danger"
        headline = "ACTION NEEDED — Evidence log integrity check failed"
        subline = "One or more saved security records were modified after being written."
        next_step = "Inspect your server immediately and preserve backups before rotating keys."
    elif flagged == 0:
        cls = "verdict-safe"
        headline = "ALL CLEAR — No active attacks detected"
        subline = "Your server is quiet and Root Justice is standing guard."
        next_step = "No action needed. Everything is running normally."
    elif enforce:
        cls = "verdict-protected"
        headline = f"PROTECTED — {flagged} automated attack{'s' if flagged != 1 else ''} stopped"
        subline = (
            f"Automated scanners or bots probed your site, and Root Justice blocked/contained them automatically "
            f"({blocked} source IP{'s' if blocked != 1 else ''} currently blocked)."
        )
        next_step = (
            "No panic needed — attacks were contained automatically. "
            + (
                f"{reportable} high-confidence event{'s are' if reportable != 1 else ' is'} sealed and ready if you want to report repeat attackers to your host or FBI IC3."
                if reportable > 0
                else "Keep monitoring; no report needed yet."
            )
        )
    else:
        cls = "verdict-warn"
        headline = f"WATCH-ONLY WARNING — {flagged} suspicious probe{'s' if flagged != 1 else ''} detected (not blocked yet)"
        subline = "Root Justice caught suspicious traffic, but is currently running in Log-Only mode so requests were only recorded."
        next_step = "Restart Root Justice with --enforce if you want it to automatically block and trap these attackers."

    bullets: List[Tuple[str, Any, str]] = []
    seen_titles = set()
    for rule, count in reason_items[:4]:
        title, desc = _explain_reason(str(rule))
        if title in seen_titles:
            continue
        seen_titles.add(title)
        bullets.append((title, count, desc))
    return cls, headline, subline, next_step, bullets


def _threat_icon_cls(title: str) -> Tuple[str, str]:
    """Return (icon_bg_class, inline_svg) for a plain-English threat card."""
    low = title.lower()
    if "password" in low or "key" in low:
        return (
            "ti-rose",
            '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>',
        )
    if "bot" in low or "scanner" in low:
        return (
            "ti-amber",
            '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="10" rx="2"/><circle cx="12" cy="5" r="2"/><path d="M12 7v4"/><path d="M8 16h.01M16 16h.01"/></svg>',
        )
    if "file" in low:
        return (
            "ti-coral",
            '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9l-2-3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>',
        )
    return (
        "ti-sky",
        '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></svg>',
    )


def _build_mascot_squad(
    *,
    blocked: int,
    flagged: int,
    verified: int,
    intact: bool,
    witness_status: str,
    recent_events: List[Dict[str, Any]],
    reason_items: List[Tuple[str, Any]],
    host_audit_data: Optional[Dict[str, Any]] = None,
    correlated_chains: Optional[List[Dict[str, Any]]] = None,
    kev_alerts: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Compute live active/standby status and custom inline-SVG avatar heads for all 9 defenders."""
    actions = [str(ev.get("action") or "").lower() for ev in recent_events if isinstance(ev, dict)]
    reason_keys = " ".join(str(r).lower() for r, _ in reason_items)

    shield_hits = blocked + sum(1 for a in actions if a in ("block", "blocked", "enforce"))
    tarpit_hits = sum(1 for a in actions if a == "tarpit")
    decoy_hits = sum(1 for a in actions if a == "decoy")
    swarm_hits = sum(
        int(c or 0)
        for r, c in reason_items
        if any(k in str(r).lower() for k in ("swarm", "burst", "ai_agent", "scanner", "bot", "prompt_injection"))
    )
    detect_hits = flagged
    witness_active = bool(intact and (verified > 0 or "anchor" in witness_status.lower() or "ok" in witness_status.lower()))

    ha = host_audit_data if isinstance(host_audit_data, dict) else {}
    ha_ports = [p for p in (ha.get("ports") or []) if isinstance(p, dict)]
    ha_open = sum(
        1
        for p in ha_ports
        if str(p.get("exposure") or "") == "lan_or_wan"
        or (p.get("listening") and not p.get("exposure"))
    )
    ha_models = [m for m in (ha.get("models") or []) if isinstance(m, dict)]
    ha_unsafe_models = sum(1 for m in ha_models if not m.get("safe_format", True))
    ha_alerts = ha_open + ha_unsafe_models
    ha_checked = len(ha_ports) + len(ha_models)

    chains = [c for c in (correlated_chains or []) if isinstance(c, dict)]
    kevs = [k for k in (kev_alerts or []) if isinstance(k, dict)]

    return [
        {
            "module": "shield.py",
            "name": "Captain Bulwark",
            "role": "Blocks bad IPs at the door",
            "active": shield_hits > 0,
            "status": f"Blocking ({blocked} IPs)" if shield_hits > 0 else "Standing guard",
            "anim": "anim-shield",
            "tone": "ms-emerald",
            "svg": (
                '<svg viewBox="0 0 64 64" width="54" height="54" aria-hidden="true">'
                '<path d="M32 6 L54 14 V32 C54 46 44 55 32 59 C20 55 10 46 10 32 V14 Z" fill="#10B981" stroke="#065F46" stroke-width="2.5"/>'
                '<path d="M32 11 L49 17 V31 C49 42 41 49 32 53 C23 49 15 42 15 31 V17 Z" fill="#D1FAE5"/>'
                '<circle cx="25" cy="30" r="3.2" fill="#064E3B"/><circle cx="39" cy="30" r="3.2" fill="#064E3B"/>'
                '<circle cx="26" cy="29" r="1" fill="#fff"/><circle cx="40" cy="29" r="1" fill="#fff"/>'
                '<path d="M26 39 Q32 44 38 39" fill="none" stroke="#065F46" stroke-width="2.8" stroke-linecap="round"/>'
                '<path d="M24 18 H40" stroke="#059669" stroke-width="3" stroke-linecap="round"/>'
                '</svg>'
            ),
        },
        {
            "module": "tarpit.py",
            "name": "Sticky Goo",
            "role": "Traps & slows bots in honey",
            "active": tarpit_hits > 0,
            "status": f"Trapping ({tarpit_hits} caught)" if tarpit_hits > 0 else "Ready to trap",
            "anim": "anim-tarpit",
            "tone": "ms-amber",
            "svg": (
                '<svg viewBox="0 0 64 64" width="54" height="54" aria-hidden="true">'
                '<path d="M12 38 C12 22 20 12 32 12 C44 12 52 22 52 38 C52 49 46 54 39 52 C36 56 28 56 25 52 C18 54 12 49 12 38 Z" fill="#F59E0B" stroke="#92400E" stroke-width="2.5"/>'
                '<ellipse cx="22" cy="22" rx="4" ry="2.2" fill="#FEF3C7" transform="rotate(-25 22 22)"/>'
                '<circle cx="24" cy="34" r="3.4" fill="#451A03"/><circle cx="40" cy="34" r="3.4" fill="#451A03"/>'
                '<circle cx="25" cy="33" r="1.1" fill="#fff"/><circle cx="41" cy="33" r="1.1" fill="#fff"/>'
                '<path d="M27 42 Q32 46 37 42" fill="none" stroke="#451A03" stroke-width="2.6" stroke-linecap="round"/>'
                '<circle cx="48" cy="54" r="3.5" fill="#FBBF24" stroke="#92400E" stroke-width="1.5"/>'
                '</svg>'
            ),
        },
        {
            "module": "decoy.py",
            "name": "Trickster Fox",
            "role": "Feeds hackers fake decoys",
            "active": decoy_hits > 0,
            "status": f"Fooling ({decoy_hits} decoyed)" if decoy_hits > 0 else "Hiding decoys",
            "anim": "anim-decoy",
            "tone": "ms-coral",
            "svg": (
                '<svg viewBox="0 0 64 64" width="54" height="54" aria-hidden="true">'
                '<polygon points="14,12 26,24 14,32" fill="#F97316" stroke="#9A3412" stroke-width="2.4" stroke-linejoin="round"/>'
                '<polygon points="50,12 38,24 50,32" fill="#F97316" stroke="#9A3412" stroke-width="2.4" stroke-linejoin="round"/>'
                '<path d="M14 28 C14 20 22 18 32 18 C42 18 50 20 50 28 C50 42 40 54 32 56 C24 54 14 42 14 28 Z" fill="#FB923C" stroke="#9A3412" stroke-width="2.4"/>'
                '<path d="M18 35 Q32 45 46 35 Q40 52 32 54 Q24 52 18 35 Z" fill="#FFF7ED"/>'
                '<circle cx="24" cy="33" r="3" fill="#431407"/><path d="M36 33 Q40 30 44 33" fill="none" stroke="#431407" stroke-width="2.6" stroke-linecap="round"/>'
                '<polygon points="29,43 35,43 32,47" fill="#431407"/>'
                '</svg>'
            ),
        },
        {
            "module": "swarm.py",
            "name": "Scout Bee",
            "role": "Spots coordinated bot swarms",
            "active": swarm_hits > 0 or ("burst" in reason_keys),
            "status": f"Tracking ({swarm_hits} bursts)" if swarm_hits > 0 else "Scanning sky",
            "anim": "anim-swarm",
            "tone": "ms-gold",
            "svg": (
                '<svg viewBox="0 0 64 64" width="54" height="54" aria-hidden="true">'
                '<ellipse cx="18" cy="24" rx="10" ry="6" fill="#E0F2FE" stroke="#0284C7" stroke-width="2" transform="rotate(-25 18 24)"/>'
                '<ellipse cx="46" cy="24" rx="10" ry="6" fill="#E0F2FE" stroke="#0284C7" stroke-width="2" transform="rotate(25 46 24)"/>'
                '<circle cx="32" cy="36" r="18" fill="#FACC15" stroke="#713F12" stroke-width="2.5"/>'
                '<path d="M16 32 H48 M16 40 H48" stroke="#422006" stroke-width="4"/>'
                '<circle cx="26" cy="29" r="2.8" fill="#1C1917"/><circle cx="38" cy="29" r="2.8" fill="#1C1917"/>'
                '<path d="M25 18 Q22 11 18 11 M39 18 Q42 11 46 11" fill="none" stroke="#713F12" stroke-width="2.2" stroke-linecap="round"/>'
                '<circle cx="18" cy="11" r="2.2" fill="#F59E0B"/><circle cx="46" cy="11" r="2.2" fill="#F59E0B"/>'
                '</svg>'
            ),
        },
        {
            "module": "appdetect.py",
            "name": "Inspector Owl",
            "role": "Catches break-in payloads",
            "active": detect_hits > 0,
            "status": f"Caught {detect_hits} probes" if detect_hits > 0 else "Watching traffic",
            "anim": "anim-detect",
            "tone": "ms-sky",
            "svg": (
                '<svg viewBox="0 0 64 64" width="54" height="54" aria-hidden="true">'
                '<circle cx="32" cy="35" r="20" fill="#0EA5E9" stroke="#075985" stroke-width="2.5"/>'
                '<polygon points="15,20 23,14 24,24" fill="#0284C7" stroke="#075985" stroke-width="2" stroke-linejoin="round"/>'
                '<polygon points="49,20 41,14 40,24" fill="#0284C7" stroke="#075985" stroke-width="2" stroke-linejoin="round"/>'
                '<circle cx="24" cy="33" r="7.5" fill="#FFF" stroke="#075985" stroke-width="2.2"/>'
                '<circle cx="40" cy="33" r="8.5" fill="#E0F2FE" stroke="#F59E0B" stroke-width="2.8"/>'
                '<circle cx="25" cy="33" r="3" fill="#0C4A6E"/><circle cx="40" cy="33" r="3.4" fill="#0C4A6E"/>'
                '<polygon points="29,41 35,41 32,46" fill="#F59E0B" stroke="#92400E" stroke-width="1.5"/>'
                '</svg>'
            ),
        },
        {
            "module": "appwitness.py",
            "name": "Notary Seal",
            "role": "Locks tamper-proof receipts",
            "active": witness_active,
            "status": f"Sealed ({verified} recs)" if witness_active else "Awaiting records",
            "anim": "anim-witness",
            "tone": "ms-violet",
            "svg": (
                '<svg viewBox="0 0 64 64" width="54" height="54" aria-hidden="true">'
                '<circle cx="32" cy="32" r="20" fill="#8B5CF6" stroke="#4C1D95" stroke-width="2.5"/>'
                '<circle cx="32" cy="32" r="14.5" fill="#EDE9FE" stroke="#7C3AED" stroke-width="1.8" stroke-dasharray="3 2"/>'
                '<circle cx="26" cy="29" r="2.6" fill="#4C1D95"/><circle cx="38" cy="29" r="2.6" fill="#4C1D95"/>'
                '<path d="M26 37 Q32 42 38 37" fill="none" stroke="#4C1D95" stroke-width="2.5" stroke-linecap="round"/>'
                '<circle cx="47" cy="47" r="8" fill="#10B981" stroke="#065F46" stroke-width="2"/>'
                '<path d="M43.5 47 L46 49.5 L51 44.5" fill="none" stroke="#fff" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/>'
                '</svg>'
            ),
        },
        {
            "module": "host_audit.py",
            "name": "Radar Hound",
            "role": "Audits local AI ports & model files",
            "active": ha_alerts > 0 or ha_checked > 0,
            "status": (
                f"Flagged ({ha_alerts} exposed)"
                if ha_alerts > 0
                else (f"Clean ({ha_checked} checked)" if ha_checked > 0 else "Ready for local scan")
            ),
            "anim": "anim-host",
            "tone": "ms-teal",
            "svg": (
                '<svg viewBox="0 0 64 64" width="54" height="54" aria-hidden="true">'
                '<path d="M12 24 C10 14 16 10 22 18 L18 32 Z" fill="#0D9488" stroke="#115E59" stroke-width="2.2" stroke-linejoin="round"/>'
                '<path d="M52 24 C54 14 48 10 42 18 L46 32 Z" fill="#0D9488" stroke="#115E59" stroke-width="2.2" stroke-linejoin="round"/>'
                '<circle cx="32" cy="36" r="18" fill="#2DD4BF" stroke="#115E59" stroke-width="2.4"/>'
                '<ellipse cx="32" cy="42" rx="10" ry="7" fill="#CCFBF1"/>'
                '<circle cx="25" cy="32" r="2.8" fill="#134E4A"/><circle cx="39" cy="32" r="2.8" fill="#134E4A"/>'
                '<ellipse cx="32" cy="39" rx="3.5" ry="2.4" fill="#134E4A"/>'
                '<path d="M26 12 Q32 6 38 12" fill="none" stroke="#0F766E" stroke-width="2.2" stroke-linecap="round"/>'
                '</svg>'
            ),
        },
        {
            "module": "correlate.py",
            "name": "Chain Lynx",
            "role": "Links web, app, IdP & EDR timelines",
            "active": len(chains) > 0,
            "status": f"Linked ({len(chains)} chains)" if chains else "Open home · Issue #42",
            "anim": "anim-correlate",
            "tone": "ms-rose",
            "svg": (
                '<svg viewBox="0 0 64 64" width="54" height="54" aria-hidden="true">'
                '<polygon points="15,10 25,22 14,28" fill="#F43F5E" stroke="#881337" stroke-width="2.3" stroke-linejoin="round"/>'
                '<polygon points="49,10 39,22 50,28" fill="#F43F5E" stroke="#881337" stroke-width="2.3" stroke-linejoin="round"/>'
                '<circle cx="32" cy="36" r="18" fill="#FB7185" stroke="#881337" stroke-width="2.4"/>'
                '<rect x="19" y="29" width="26" height="9" rx="4.5" fill="#FFF1F2" stroke="#9F1239" stroke-width="2"/>'
                '<circle cx="26" cy="33.5" r="2.5" fill="#881337"/><circle cx="38" cy="33.5" r="2.5" fill="#881337"/>'
                '<path d="M29 33.5 H35" stroke="#E11D48" stroke-width="2.2"/>'
                '<path d="M27 44 Q32 47 37 44" fill="none" stroke="#881337" stroke-width="2.2" stroke-linecap="round"/>'
                '</svg>'
            ),
        },
        {
            "module": "kev_watch.py",
            "name": "Patch Badger",
            "role": "Tracks CISA KEV active exploits",
            "active": len(kevs) > 0,
            "status": f"Flagged ({len(kevs)} KEVs)" if kevs else "Ready (CISA KEV)",
            "anim": "anim-kev",
            "tone": "ms-indigo",
            "svg": (
                '<svg viewBox="0 0 64 64" width="54" height="54" aria-hidden="true">'
                '<circle cx="17" cy="20" r="6" fill="#4F46E5" stroke="#312E81" stroke-width="2.2"/>'
                '<circle cx="47" cy="20" r="6" fill="#4F46E5" stroke="#312E81" stroke-width="2.2"/>'
                '<circle cx="32" cy="36" r="19" fill="#E0E7FF" stroke="#312E81" stroke-width="2.4"/>'
                '<path d="M20 22 C23 28 24 38 22 46" fill="none" stroke="#3730A3" stroke-width="5.5" stroke-linecap="round"/>'
                '<path d="M44 22 C41 28 40 38 42 46" fill="none" stroke="#3730A3" stroke-width="5.5" stroke-linecap="round"/>'
                '<circle cx="23" cy="34" r="2.6" fill="#FFFFFF"/><circle cx="41" cy="34" r="2.6" fill="#FFFFFF"/>'
                '<circle cx="23" cy="34" r="1.2" fill="#1E1B4B"/><circle cx="41" cy="34" r="1.2" fill="#1E1B4B"/>'
                '<ellipse cx="32" cy="43" rx="4" ry="2.6" fill="#312E81"/>'
                '</svg>'
            ),
        },
    ]


def render_dashboard(stats: Dict[str, Any]) -> str:
    """Render a self-contained HTML operator dashboard from a ``stats`` dict.

    Recognized keys (all optional; missing numbers render as ``0``/empty):

    * ``total_events``, ``flagged_events``, ``reportable_events``, ``blocked_ips`` (ints)
    * ``severity_counts``: ``{severity: count}``
    * ``top_ips``: list of ``(ip, count)`` pairs, or ``{ip: count}`` mapping
    * ``ip_attribution``: optional list of dicts with ``ip``, ``count``, ``confidence``,
      ``asn``, ``org``, ``peak_severity``
    * ``reason_counts``: ``{rule_or_technique: count}``
    * ``recent_events``: list of recent event dicts (timestamp, severity, method, path,
      attributed_ip, attributed_confidence, action, reasons)
    * ``window_counts``: ``{"last_1h", "last_24h", "last_7d", "all_time"}``
    * ``chain_integrity``: ``{"intact": bool, "broken_at_index": int|None,
      "verified_records": int}``
    * ``chain_head_hash``, ``witness_status``, ``bundle_ready``
    * ``refresh_seconds``: positive int emits ``<meta http-equiv="refresh">``
    * ``enforce``: ``True`` -> "ENFORCING", ``False`` -> "LOG-ONLY"
    * ``generated_utc``: timestamp string

    The returned string is a complete standalone HTML document with inline CSS
    and no network references, safe to write to disk and open from ``file://``
    or serve from ``127.0.0.1``. Nothing is fetched and no script runs.
    """
    total = int(stats.get("total_events", 0) or 0)
    flagged = int(stats.get("flagged_events", 0) or 0)
    reportable = int(stats.get("reportable_events", 0) or 0)
    blocked = int(stats.get("blocked_ips", 0) or 0)
    enforce = bool(stats.get("enforce", False))
    generated = stats.get("generated_utc") or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.000Z"
    )
    refresh_s = int(stats.get("refresh_seconds", 0) or 0)
    refresh_meta = (
        f'<meta http-equiv="refresh" content="{refresh_s}">\n' if refresh_s > 0 else ""
    )

    mode_label = "ENFORCING" if enforce else "LOG-ONLY"
    mode_class = "mode-enforce" if enforce else "mode-logonly"

    chain = stats.get("chain_integrity") or {}
    intact = bool(chain.get("intact", True))
    verified = int(chain.get("verified_records", 0) or 0)
    broken_at = chain.get("broken_at_index")
    if intact:
        chain_label = f"INTACT ({verified} records verified)"
        chain_class = "chain-ok"
    else:
        chain_label = f"BROKEN at index {broken_at} ({verified} verified before break)"
        chain_class = "chain-bad"

    bundle_ready = bool(stats.get("bundle_ready", reportable > 0))
    bundle_label = "STIX/IC3 BUNDLE: READY FOR HUMAN REVIEW" if bundle_ready else "STIX/IC3 BUNDLE: NO REPORTABLE EVENTS"
    bundle_class = "bundle-ready" if bundle_ready else "bundle-idle"

    chain_head = str(stats.get("chain_head_hash") or "")
    chain_head_short = (chain_head[:16] + "...") if len(chain_head) > 16 else (chain_head or "—")
    witness_status = str(stats.get("witness_status") or "not configured")

    # Metric cards (value, label, icon_cls, svg) — numbers the tests assert are present.
    cards = [
        (total, "Total Events", "ki-sky", '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>'),
        (flagged, "Flagged Events", "ki-amber", '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" x2="4" y1="22" y2="15"/></svg>'),
        (reportable, "Reportable Events", "ki-coral", '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>'),
        (blocked, "Blocked IPs", "ki-emerald", '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>'),
    ]
    card_html = "\n".join(
        f'      <div class="card"><div class="card-copy"><div class="metric-label">{_e(label)}</div>'
        f'<div class="metric">{_e(value)}</div></div>'
        f'<div class="kpi-icon {icls}">{isvg}</div></div>'
        for value, label, icls, isvg in cards
    )

    # Time window counts bar.
    windows = stats.get("window_counts") or {}
    w_1h = int(windows.get("last_1h", 0) or 0)
    w_24h = int(windows.get("last_24h", 0) or 0)
    w_7d = int(windows.get("last_7d", 0) or 0)
    w_all = int(windows.get("all_time", total) or 0)
    refresh_note = f"Auto-refresh: {refresh_s}s" if refresh_s > 0 else "Snapshot (manual refresh)"

    # Severity breakdown with colorful bars.
    sev_counts: Dict[str, Any] = stats.get("severity_counts", {}) or {}
    sev_order = ["critical", "high", "medium", "low", "none"]
    sev_items = sorted(
        sev_counts.items(),
        key=lambda kv: (sev_order.index(kv[0]) if kv[0] in sev_order else len(sev_order), kv[0]),
    )
    max_sev = max((int(c or 0) for _, c in sev_items), default=1) or 1
    if sev_items:
        sev_rows = "\n".join(
            f'        <div class="meter-row">'
            f'<div class="meter-head">{_sev_badge(sev)}<span class="meter-val">{_e(count)}</span></div>'
            f'<div class="bar-bg"><div class="bar-fill bar-{_e(sev if sev in sev_order else "none")}" '
            f'style="width:{max(8, int(round(int(count or 0) / max_sev * 100)))}%"></div></div></div>'
            for sev, count in sev_items
        )
    else:
        sev_rows = '        <div class="empty">No events recorded.</div>'

    # Top attributed IPs (merges ip_attribution details with top_ips fallback) — table + mobile cards.
    attr_by_ip = {
        str(a.get("ip")): a
        for a in (stats.get("ip_attribution") or [])
        if isinstance(a, dict) and a.get("ip")
    }
    top_ips = _top_ip_pairs(stats)
    if top_ips:
        ip_row_list = []
        ip_mob_list = []
        for ip, count in top_ips:
            meta = attr_by_ip.get(ip, {})
            conf = meta.get("confidence") or "—"
            asn_org = " · ".join(x for x in (meta.get("asn"), meta.get("org")) if x) or "—"
            peak = meta.get("peak_severity")
            peak_cell = _sev_badge(peak) if peak else '<span class="muted">—</span>'
            ip_row_list.append(
                f'        <tr><td class="mono strong">{_e(ip)}</td>'
                f'<td><span class="chip">{_e(conf)}</span></td>'
                f'<td class="muted">{_e(asn_org)}</td>'
                f'<td>{peak_cell}</td>'
                f'<td class="num strong">{_e(count)}</td></tr>'
            )
            ip_mob_list.append(
                f'        <div class="m-card">'
                f'<div class="m-head"><span class="mono strong">{_e(ip)}</span>{peak_cell}</div>'
                f'<div class="m-meta"><span class="chip">{_e(conf)}</span> <span class="muted">{_e(asn_org)}</span></div>'
                f'<div class="m-foot">Events: <b>{_e(count)}</b></div></div>'
            )
        ip_rows = "\n".join(ip_row_list)
        ip_mobile = "\n".join(ip_mob_list)
    else:
        ip_rows = '        <tr><td colspan="5" class="empty">No attributed sources yet.</td></tr>'
        ip_mobile = '        <div class="empty">No attributed sources yet.</div>'

    # Detection rules / techniques breakdown with colorful bars.
    reason_counts = stats.get("reason_counts") or {}
    if isinstance(reason_counts, dict):
        reason_items = sorted(reason_counts.items(), key=lambda kv: (-int(kv[1] or 0), str(kv[0])))
    else:
        reason_items = []
    max_reason = max((int(c or 0) for _, c in reason_items), default=1) or 1
    rule_bar_palette = ["bar-critical", "bar-medium", "bar-high", "bar-low", "bar-none"]
    if reason_items:
        reason_rows = "\n".join(
            f'        <div class="meter-row">'
            f'<div class="meter-head"><span class="rule-chip mono">{_e(rule)}</span><span class="meter-val">{_e(c)}</span></div>'
            f'<div class="bar-bg"><div class="bar-fill {rule_bar_palette[i % len(rule_bar_palette)]}" '
            f'style="width:{max(8, int(round(int(c or 0) / max_reason * 100)))}%"></div></div></div>'
            for i, (rule, c) in enumerate(reason_items)
        )
    else:
        reason_rows = '        <div class="empty">No detection rules triggered yet.</div>'

    # Recent events timeline — table + mobile cards.
    recent_events = stats.get("recent_events") or []
    if recent_events:
        ev_rows_list = []
        ev_mob_list = []
        for ev in recent_events:
            if not isinstance(ev, dict):
                continue
            ts = str(ev.get("timestamp_utc") or "—")
            sev = ev.get("severity") or "none"
            method = str(ev.get("method") or "")
            path = str(ev.get("path") or "—")
            req_str = f"{method} {path}".strip()
            ip = str(ev.get("attributed_ip") or "—")
            conf = str(ev.get("attributed_confidence") or "")
            ip_label = f"{ip} ({conf})" if conf else ip
            action = str(ev.get("action") or "log")
            action_plain = _explain_action(action)
            reasons = ev.get("reasons") or []
            if isinstance(reasons, str):
                reasons = [reasons]
            reasons_str = ", ".join(str(x) for x in reasons) or "—"
            ev_rows_list.append(
                f'        <tr><td class="mono muted">{_e(ts)}</td>'
                f'<td>{_sev_badge(sev)}</td>'
                f'<td class="mono">{_e(req_str)}</td>'
                f'<td class="mono">{_e(ip_label)}</td>'
                f'<td>{_e(reasons_str)}</td>'
                f'<td><span class="act">{_e(action_plain)}</span></td></tr>'
            )
            ev_mob_list.append(
                f'        <div class="m-card" tabindex="0">'
                f'<div class="m-head">{_sev_badge(sev)}<span class="act">{_e(action_plain)}</span></div>'
                f'<div class="mono strong m-req">{_e(req_str)}</div>'
                f'<div class="m-meta mono">{_e(ip_label)} &middot; {_e(ts)}</div>'
                f'<div class="m-foot muted">{_e(reasons_str)}</div></div>'
            )
        event_rows = "\n".join(ev_rows_list) if ev_rows_list else '        <tr><td colspan="6" class="empty">No recent events recorded.</td></tr>'
        event_mobile = "\n".join(ev_mob_list) if ev_mob_list else '        <div class="empty">No recent events recorded.</div>'
    else:
        event_rows = '        <tr><td colspan="6" class="empty">No recent events recorded.</td></tr>'
        event_mobile = '        <div class="empty">No recent events recorded.</div>'

    verdict_cls, verdict_head, verdict_sub, verdict_next, plain_bullets = _build_plain_summary(
        flagged=flagged,
        reportable=reportable,
        blocked=blocked,
        enforce=enforce,
        intact=intact,
        reason_items=reason_items,
    )
    if plain_bullets:
        threat_cards = []
        for t_title, t_count, t_desc in plain_bullets:
            t_cls, t_svg = _threat_icon_cls(t_title)
            threat_cards.append(
                f'      <div class="threat-item">'
                f'<div class="threat-head"><span class="threat-ic {t_cls}">{t_svg}</span>'
                f'<span class="threat-title">{_e(t_title)} ({_e(t_count)}&times;)</span></div>'
                f'<div class="threat-desc">{_e(t_desc)}</div></div>'
            )
        plain_list_html = '<div class="threat-grid">\n' + "\n".join(threat_cards) + "\n    </div>"
    else:
        plain_list_html = ""

    shield_svg = '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>'

    host_audit_data = stats.get("host_audit") if isinstance(stats.get("host_audit"), dict) else {}
    correlated_chains = stats.get("correlated_chains") if isinstance(stats.get("correlated_chains"), list) else []
    kev_alerts = stats.get("kev_alerts") if isinstance(stats.get("kev_alerts"), list) else []

    mascots = _build_mascot_squad(
        blocked=blocked,
        flagged=flagged,
        verified=verified,
        intact=intact,
        witness_status=witness_status,
        recent_events=recent_events,
        reason_items=reason_items,
        host_audit_data=host_audit_data,
        correlated_chains=correlated_chains,
        kev_alerts=kev_alerts,
    )

    ha_ports = [p for p in (host_audit_data.get("ports") or []) if isinstance(p, dict)]
    ha_models = [m for m in (host_audit_data.get("models") or []) if isinstance(m, dict)]
    ha_open = [p for p in ha_ports if p.get("listening")]
    ha_lan = [p for p in ha_ports if str(p.get("exposure") or "") == "lan_or_wan"]
    ha_unsafe = [m for m in ha_models if not m.get("safe_format", True)]
    if ha_lan:
        host_audit_summary = (
            f"Attention: {len(ha_lan)} LAN/WAN-reachable AI/dev port(s), "
            f"{len(ha_unsafe)} risky model file(s)"
        )
    elif ha_open or ha_unsafe:
        host_audit_summary = f"Attention: {len(ha_open)} open local AI/dev port(s), {len(ha_unsafe)} risky model file(s)"
    elif ha_ports or ha_models:
        host_audit_summary = f"Clean ({len(ha_ports)} ports + {len(ha_models)} model files checked)"
    else:
        host_audit_summary = "Ready (run host_audit.py to scan Ollama/ComfyUI/Jupyter/Docker & model files)"

    correlate_summary = (
        f"Active: {len(correlated_chains)} correlated incident chain(s)"
        if correlated_chains
        else "Not connected — contributor home ready (Issue #42 · IdP/EDR timeline)"
    )
    kev_summary = (
        f"Active: {len(kev_alerts)} CISA KEV match(es) needing patch review"
        if kev_alerts
        else "Not connected — run root-justice kev-watch with your owned inventory"
    )
    brief_summary = "WCAG 2.2 AA dashboard active · CLI voice narrator home ready (Issue #45)"
    mascot_cards_html = "\n".join(
        f'      <div class="mascot-card {m["tone"]} {"is-active" if m["active"] else "is-idle"}" '
        f'tabindex="0" aria-label="{_e(m["name"])} ({_e(m["module"])}): {_e(m["status"])} — {_e(m["role"])}">'
        f'<div class="mascot-av {m["anim"]}" aria-hidden="true">{m["svg"]}</div>'
        f'<div class="mascot-name">{_e(m["name"])}</div>'
        f'<div class="mascot-mod mono">{_e(m["module"])}</div>'
        f'<div class="mascot-role">{_e(m["role"])}</div>'
        f'<div class="mascot-stat"><span class="m-dot" aria-hidden="true"></span>{_e(m["status"])}</div>'
        f'</div>'
        for m in mascots
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{refresh_meta}<title>Root Justice Operator Dashboard</title>
<style>
  :root {{
    --bg-canvas: #FFFBF4;
    --bg-surface: #FFFFFF;
    --bg-warm: #FFF6E8;
    --ink: #1C1917;
    --ink-2: #57534E;
    --sand: #E7DFD1;
    --emerald: #047857;
    --emerald-bg: #D1FAE5;
    --emerald-ink: #064E3B;
    --amber-bg: #FEF3C7;
    --amber-ink: #78350F;
    --coral-bg: #FFEDD5;
    --coral-ink: #9A3412;
    --rose-bg: #FFE4E6;
    --rose-ink: #9F1239;
    --sky-bg: #E0F2FE;
    --sky-ink: #075985;
    --shadow: 0 2px 12px rgba(28, 25, 23, 0.05), 0 1px 2px rgba(28, 25, 23, 0.03);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 0;
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg-canvas); color: var(--ink); font-size: 14px; line-height: 1.5;
  }}
  .shell {{ max-width: 1380px; margin: 0 auto; padding: 20px 20px 36px; display: flex; flex-direction: column; gap: 18px; }}
  .topbar {{
    background: var(--bg-surface); border: 1px solid var(--sand); border-radius: 16px;
    padding: 16px 22px; box-shadow: var(--shadow);
    display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;
  }}
  .brand {{ display: flex; align-items: center; gap: 14px; }}
  .brand-mark {{
    width: 44px; height: 44px; border-radius: 12px; color: #fff; flex-shrink: 0;
    background: linear-gradient(135deg, #059669 0%, #10B981 100%);
    display: flex; align-items: center; justify-content: center;
    box-shadow: 0 4px 12px rgba(16, 185, 129, 0.25);
  }}
  h1 {{ font-size: 20px; font-weight: 800; letter-spacing: -0.015em; margin: 0; }}
  .sub {{ color: var(--ink-2); font-size: 13px; margin: 2px 0 0; }}
  .banners {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .banner {{
    display: inline-flex; align-items: center; padding: 6px 13px; border-radius: 9999px;
    font-weight: 700; letter-spacing: .02em; font-size: 11.5px; border: 1px solid transparent;
  }}
  .mode-enforce {{ background: var(--emerald-bg); color: var(--emerald-ink); border-color: #A7F3D0; }}
  .mode-logonly {{ background: var(--amber-bg); color: var(--amber-ink); border-color: #FDE68A; }}
  .chain-ok {{ background: var(--sky-bg); color: var(--sky-ink); border-color: #BAE6FD; }}
  .chain-bad {{ background: var(--rose-bg); color: var(--rose-ink); border-color: #FECDD3; }}
  .bundle-ready {{ background: var(--amber-bg); color: var(--amber-ink); border-color: #FDE68A; }}
  .bundle-idle {{ background: #F5F5F4; color: var(--ink-2); border-color: var(--sand); }}

  /* Hero Verdict Card */
  .verdict {{
    position: relative; overflow: hidden; border-radius: 20px; padding: 24px 26px;
    border: 1.5px solid #A7F3D0; box-shadow: 0 10px 28px rgba(4, 120, 87, 0.08), 0 2px 6px rgba(245, 158, 11, 0.06);
    display: flex; flex-direction: column; gap: 16px;
  }}
  .verdict-safe, .verdict-protected {{ background: linear-gradient(135deg, #ECFDF5 0%, #FFFDF7 55%, #FFF3DB 100%); border-color: #A7F3D0; }}
  .verdict-warn {{ background: linear-gradient(135deg, #FFFBEB 0%, #FFFDF7 55%, #FFEDD5 100%); border-color: #FCD34D; }}
  .verdict-danger {{ background: linear-gradient(135deg, #FFF1F2 0%, #FFFDF7 60%, #FFE4E6 100%); border-color: #FDA4AF; }}
  .confetti {{ position: absolute; top: 0; right: 0; width: 320px; height: 150px; pointer-events: none; }}
  .cd {{ position: absolute; border-radius: 9999px; opacity: 0.55; }}
  .c1 {{ width: 13px; height: 13px; background: #10B981; top: 20px; right: 38px; }}
  .c2 {{ width: 10px; height: 10px; background: #F59E0B; top: 52px; right: 92px; }}
  .c3 {{ width: 8px; height: 8px; background: #F43F5E; top: 18px; right: 138px; }}
  .c4 {{ width: 11px; height: 11px; background: #0EA5E9; top: 72px; right: 28px; border-radius: 3px; transform: rotate(45deg); }}
  .c5 {{ width: 15px; height: 5px; background: #10B981; top: 88px; right: 124px; transform: rotate(-22deg); }}
  .c6 {{ width: 13px; height: 5px; background: #F97316; top: 28px; right: 210px; transform: rotate(18deg); }}
  .hero-top {{ position: relative; display: flex; align-items: flex-start; gap: 14px; }}
  .hero-ic {{
    width: 48px; height: 48px; border-radius: 14px; background: var(--emerald); color: #fff;
    display: flex; align-items: center; justify-content: center; flex-shrink: 0;
    box-shadow: 0 6px 14px rgba(4, 120, 87, 0.25);
  }}
  .verdict-warn .hero-ic {{ background: #D97706; }}
  .verdict-danger .hero-ic {{ background: #E11D48; }}
  .verdict-title {{ font-size: 22px; font-weight: 800; letter-spacing: -0.02em; color: var(--emerald-ink); line-height: 1.2; }}
  .verdict-warn .verdict-title {{ color: var(--amber-ink); }}
  .verdict-danger .verdict-title {{ color: var(--rose-ink); }}
  .verdict-sub {{ font-size: 14px; color: #374151; margin-top: 4px; }}
  .threat-grid {{ position: relative; display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }}
  .threat-item {{
    background: rgba(255, 255, 255, 0.92); border: 1px solid var(--sand); border-radius: 14px;
    padding: 13px 15px; display: flex; flex-direction: column; gap: 6px; box-shadow: var(--shadow);
  }}
  .threat-head {{ display: flex; align-items: center; gap: 9px; }}
  .threat-ic {{ width: 30px; height: 30px; border-radius: 9px; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }}
  .ti-rose {{ background: var(--rose-bg); color: var(--rose-ink); }}
  .ti-amber {{ background: var(--amber-bg); color: var(--amber-ink); }}
  .ti-coral {{ background: var(--coral-bg); color: var(--coral-ink); }}
  .ti-sky {{ background: var(--sky-bg); color: var(--sky-ink); }}
  .threat-title {{ font-size: 13px; font-weight: 800; color: var(--ink); line-height: 1.25; }}
  .threat-desc {{ font-size: 12.5px; color: var(--ink-2); line-height: 1.4; }}
  .verdict-next {{
    position: relative; font-size: 13px; color: var(--amber-ink);
    background: #FFFBEB; border: 1px solid #FDE68A; padding: 11px 14px; border-radius: 12px;
  }}

  /* Window bar & KPI Cards */
  .window-bar {{
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    background: var(--bg-surface); border: 1px solid var(--sand); border-radius: 14px;
    padding: 10px 16px; font-size: 12.5px; color: var(--ink-2); box-shadow: var(--shadow);
  }}
  .w-pill {{ background: var(--bg-warm); border: 1px solid var(--sand); border-radius: 9999px; padding: 4px 12px; color: var(--ink); }}
  .w-pill.active {{ background: var(--emerald-bg); border-color: #A7F3D0; color: var(--emerald-ink); font-weight: 700; }}
  .window-bar .right {{ margin-left: auto; color: var(--emerald); font-weight: 600; }}
  .cards {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; }}
  .card {{
    background: var(--bg-surface); border: 1px solid var(--sand); border-radius: 16px;
    padding: 16px 20px; box-shadow: var(--shadow); display: flex; align-items: center; justify-content: space-between; gap: 10px;
  }}
  .metric-label {{ color: var(--ink-2); font-size: 12px; font-weight: 600; margin-bottom: 4px; }}
  .metric {{ font-size: 30px; font-weight: 800; letter-spacing: -0.02em; color: var(--ink); line-height: 1.1; }}
  .kpi-icon {{ width: 40px; height: 40px; border-radius: 12px; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }}
  .ki-sky {{ background: var(--sky-bg); color: var(--sky-ink); }}
  .ki-amber {{ background: var(--amber-bg); color: var(--amber-ink); }}
  .ki-coral {{ background: var(--coral-bg); color: var(--coral-ink); }}
  .ki-emerald {{ background: var(--emerald-bg); color: var(--emerald-ink); }}

  /* Panels, Meters, Tables */
  .grid {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px; }}
  section {{
    background: var(--bg-surface); border: 1px solid var(--sand); border-radius: 16px;
    padding: 18px 20px; box-shadow: var(--shadow);
  }}
  section h2 {{ font-size: 15px; font-weight: 800; margin: 0 0 14px; color: var(--ink); }}
  .meter-row {{ margin-bottom: 12px; }}
  .meter-row:last-child {{ margin-bottom: 0; }}
  .meter-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }}
  .meter-val {{ font-weight: 800; font-variant-numeric: tabular-nums; color: var(--ink); }}
  .rule-chip {{ background: var(--bg-warm); border: 1px solid var(--sand); border-radius: 8px; padding: 2px 9px; font-size: 12px; }}
  .bar-bg {{ width: 100%; height: 9px; background: #F5EFE6; border-radius: 9999px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 9999px; }}
  .bar-critical {{ background: linear-gradient(90deg, #E11D48, #FB7185); }}
  .bar-high {{ background: linear-gradient(90deg, #EA580C, #FB923C); }}
  .bar-medium {{ background: linear-gradient(90deg, #D97706, #FBBF24); }}
  .bar-low {{ background: linear-gradient(90deg, #0284C7, #38BDF8); }}
  .bar-none {{ background: linear-gradient(90deg, #059669, #34D399); }}

  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid #F1EAE0; vertical-align: middle; }}
  th {{ color: var(--ink-2); font-weight: 700; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }}
  .strong {{ font-weight: 700; color: var(--ink); }}
  .muted {{ color: var(--ink-2); }}
  .empty {{ color: var(--ink-2); font-style: italic; padding: 6px 0; }}
  .chip {{ display: inline-block; padding: 2px 9px; border-radius: 8px; background: var(--bg-warm); border: 1px solid var(--sand); font-size: 12px; color: var(--ink); }}
  .sev {{ display: inline-block; padding: 3px 10px; border-radius: 9999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .sev-critical {{ background: var(--rose-bg); color: var(--rose-ink); }}
  .sev-high {{ background: var(--coral-bg); color: var(--coral-ink); }}
  .sev-medium {{ background: var(--amber-bg); color: var(--amber-ink); }}
  .sev-low {{ background: var(--sky-bg); color: var(--sky-ink); }}
  .sev-none {{ background: var(--emerald-bg); color: var(--emerald-ink); }}
  .act {{ display: inline-block; padding: 3px 10px; border-radius: 8px; background: var(--sky-bg); color: var(--sky-ink); font-size: 11.5px; font-weight: 700; }}
  .posture-kv {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; font-size: 13px; }}
  .kv-box {{ background: var(--bg-warm); border: 1px solid var(--sand); border-radius: 12px; padding: 12px 14px; }}
  .kv-k {{ color: var(--ink-2); font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; margin-bottom: 4px; }}
  footer {{ color: var(--ink-2); font-size: 11.5px; text-align: center; padding-top: 4px; }}

  /* Mobile stacked cards (cell phone friendly, zero horizontal scroll) */
  .mobile-list {{ display: none; flex-direction: column; gap: 10px; }}
  .m-card {{ background: var(--bg-warm); border: 1px solid var(--sand); border-radius: 12px; padding: 12px 14px; display: flex; flex-direction: column; gap: 6px; }}
  .m-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .m-req {{ word-break: break-all; font-size: 13px; }}
  .m-meta {{ font-size: 12px; color: var(--ink-2); word-break: break-word; }}
  .m-foot {{ font-size: 12px; }}

  /* Animated Defender Mascot Squad (pure CSS @keyframes, zero JS) */
  .mascot-grid {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }}
  .mascot-card {{
    background: var(--bg-warm); border: 1.5px solid var(--sand); border-radius: 16px;
    padding: 14px 10px 12px; text-align: center; display: flex; flex-direction: column; align-items: center; gap: 5px;
    transition: transform 0.2s ease;
  }}
  .mascot-card.is-active {{ background: #FFFFFF; box-shadow: 0 6px 18px rgba(28, 25, 23, 0.07); }}
  .mascot-card.is-active.ms-emerald {{ border-color: #34D399; }}
  .mascot-card.is-active.ms-amber {{ border-color: #FBBF24; }}
  .mascot-card.is-active.ms-coral {{ border-color: #FB923C; }}
  .mascot-card.is-active.ms-gold {{ border-color: #FACC15; }}
  .mascot-card.is-active.ms-sky {{ border-color: #38BDF8; }}
  .mascot-card.is-active.ms-violet {{ border-color: #A78BFA; }}
  .mascot-card.is-active.ms-teal {{ border-color: #2DD4BF; }}
  .mascot-card.is-active.ms-rose {{ border-color: #FB7185; }}
  .mascot-card.is-active.ms-indigo {{ border-color: #818CF8; }}
  .mascot-av {{ width: 60px; height: 60px; display: flex; align-items: center; justify-content: center; }}
  .mascot-name {{ font-size: 13px; font-weight: 800; color: var(--ink); line-height: 1.2; }}
  .mascot-mod {{ font-size: 11px; color: var(--ink-2); background: var(--bg-warm); border: 1px solid var(--sand); border-radius: 6px; padding: 1px 6px; }}
  .mascot-role {{ font-size: 11.5px; color: var(--ink-2); line-height: 1.3; min-height: 30px; }}
  .mascot-stat {{ display: inline-flex; align-items: center; gap: 5px; font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 9999px; background: #F5F5F4; color: var(--ink-2); }}
  .is-active .mascot-stat {{ background: var(--emerald-bg); color: var(--emerald-ink); }}
  .m-dot {{ width: 7px; height: 7px; border-radius: 9999px; background: #A8A29E; }}
  .is-active .m-dot {{ background: #10B981; animation: m-pulse 1.4s ease-in-out infinite; }}

  @keyframes m-pulse {{ 0%, 100% {{ transform: scale(1); opacity: 1; }} 50% {{ transform: scale(1.45); opacity: 0.55; }} }}
  @keyframes m-shield {{ 0%, 100% {{ transform: translateY(0) scale(1); }} 40% {{ transform: translateY(-6px) scale(1.06); }} 70% {{ transform: translateY(-2px) scale(1.02); }} }}
  @keyframes m-tarpit {{ 0%, 100% {{ transform: scale(1, 1); }} 35% {{ transform: scale(1.1, 0.9); }} 70% {{ transform: scale(0.94, 1.07); }} }}
  @keyframes m-decoy {{ 0%, 100% {{ transform: rotate(0deg); }} 25% {{ transform: rotate(-12deg) translateY(-3px); }} 65% {{ transform: rotate(12deg) translateY(-3px); }} }}
  @keyframes m-swarm {{ 0%, 100% {{ transform: translate(0, 0) rotate(0deg); }} 25% {{ transform: translate(-4px, -5px) rotate(-6deg); }} 50% {{ transform: translate(4px, -7px) rotate(6deg); }} 75% {{ transform: translate(-2px, -3px) rotate(-4deg); }} }}
  @keyframes m-detect {{ 0%, 100% {{ transform: rotate(0deg) scale(1); }} 30% {{ transform: rotate(-10deg) scale(1.05); }} 70% {{ transform: rotate(10deg) scale(1.05); }} }}
  @keyframes m-witness {{ 0%, 100% {{ transform: translateY(0) rotate(0deg); }} 35% {{ transform: translateY(-4px) rotate(5deg); }} 70% {{ transform: translateY(0) rotate(-3deg); }} }}
  @keyframes m-host {{ 0%, 100% {{ transform: scale(1) rotate(0deg); }} 35% {{ transform: scale(1.06) rotate(-5deg); }} 70% {{ transform: scale(1.06) rotate(5deg); }} }}
  @keyframes m-correlate {{ 0%, 100% {{ transform: translateY(0) scale(1); }} 50% {{ transform: translateY(-5px) scale(1.05); }} }}
  @keyframes m-kev {{ 0%, 100% {{ transform: translateY(0) rotate(0deg); }} 40% {{ transform: translateY(-4px) rotate(-4deg); }} 80% {{ transform: translateY(-2px) rotate(4deg); }} }}

  .is-active .anim-shield {{ animation: m-shield 1.8s ease-in-out infinite; }}
  .is-active .anim-tarpit {{ animation: m-tarpit 2.1s ease-in-out infinite; }}
  .is-active .anim-decoy {{ animation: m-decoy 2.2s ease-in-out infinite; }}
  .is-active .anim-swarm {{ animation: m-swarm 1.3s ease-in-out infinite; }}
  .is-active .anim-detect {{ animation: m-detect 2.4s ease-in-out infinite; }}
  .is-active .anim-witness {{ animation: m-witness 2.5s ease-in-out infinite; }}
  .is-active .anim-host {{ animation: m-host 2.0s ease-in-out infinite; }}
  .is-active .anim-correlate {{ animation: m-correlate 1.9s ease-in-out infinite; }}
  .is-active .anim-kev {{ animation: m-kev 2.2s ease-in-out infinite; }}

  @media (prefers-reduced-motion: reduce) {{
    .is-active .mascot-av, .is-active .m-dot {{ animation: none !important; }}
  }}
  .skip-link {{
    position: absolute; left: -9999px; top: 8px; z-index: 100;
    background: #1C1917; color: #FFFFFF; padding: 8px 14px; border-radius: 8px;
    font-size: 13px; font-weight: 700; text-decoration: none;
  }}
  .skip-link:focus {{ left: 12px; }}
  :focus-visible {{ outline: 3px solid #D97706; outline-offset: 2px; border-radius: 6px; }}
  main {{ display: flex; flex-direction: column; gap: 18px; }}

  @media (max-width: 1120px) {{
    .mascot-grid {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
  }}
  @media (max-width: 900px) {{
    .cards {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .grid {{ grid-template-columns: 1fr; }}
  }}
  @media (max-width: 720px) {{
    .shell {{ padding: 12px 12px 28px; gap: 14px; }}
    .topbar, .verdict, section {{ padding: 14px 16px; border-radius: 14px; }}
    .verdict-title {{ font-size: 19px; }}
    .window-bar .right {{ margin-left: 0; width: 100%; }}
    .mascot-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .desktop-table {{ display: none; }}
    .mobile-list {{ display: flex; }}
  }}
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to security summary</a>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <div class="brand-mark" aria-hidden="true">{shield_svg}</div>
      <div>
        <h1>Root Justice &mdash; Operator Dashboard</h1>
        <div class="sub">Blue-team / purple-team defensive posture overview (localhost view, read-only).</div>
      </div>
    </div>
    <div class="banners">
      <span class="banner {mode_class}">MODE: {_e(mode_label)}</span>
      <span class="banner {chain_class}">EVIDENCE CHAIN: {_e(chain_label)}</span>
      <span class="banner {bundle_class}">{_e(bundle_label)}</span>
    </div>
  </header>

  <main id="main-content">
  <div class="verdict {verdict_cls}" role="status" aria-live="polite" aria-atomic="true">
    <div class="confetti" aria-hidden="true"><span class="cd c1"></span><span class="cd c2"></span><span class="cd c3"></span><span class="cd c4"></span><span class="cd c5"></span><span class="cd c6"></span></div>
    <div class="hero-top">
      <div class="hero-ic" aria-hidden="true">{shield_svg}</div>
      <div>
        <div class="verdict-title">{_e(verdict_head)}</div>
        <div class="verdict-sub">{_e(verdict_sub)}</div>
      </div>
    </div>
    {plain_list_html}
    <div class="verdict-next"><b>What you should do next:</b> {_e(verdict_next)}</div>
  </div>

  <section>
    <h2>Defense Squad &mdash; Live Mascots</h2>
    <div class="mascot-grid">
{mascot_cards_html}
    </div>
  </section>

  <div class="window-bar">
    <b>WINDOW ACTIVITY</b>
    <span class="w-pill active">Last 1h: <b>{_e(w_1h)}</b></span>
    <span class="w-pill">Last 24h: <b>{_e(w_24h)}</b></span>
    <span class="w-pill">Last 7d: <b>{_e(w_7d)}</b></span>
    <span class="w-pill">All Time: <b>{_e(w_all)}</b></span>
    <span class="right">{_e(refresh_note)}</span>
  </div>

  <div class="cards">
{card_html}
  </div>

  <div class="grid">
    <section>
      <h2>Severity Breakdown</h2>
{sev_rows}
    </section>

    <section>
      <h2>Detection Rules &amp; Techniques Triggered</h2>
{reason_rows}
    </section>
  </div>

  <section>
    <h2>Top Attributed Source IPs</h2>
    <table class="desktop-table">
      <thead><tr><th>Origin IP</th><th>Confidence</th><th>ASN / Org</th><th>Peak Severity</th><th class="num">Events</th></tr></thead>
      <tbody>
{ip_rows}
      </tbody>
    </table>
    <div class="mobile-list">
{ip_mobile}
    </div>
  </section>

  <section>
    <h2>Recent Security Events (Timeline)</h2>
    <table class="desktop-table">
      <thead><tr><th>Timestamp (UTC)</th><th>Severity</th><th>Request</th><th>Attributed Source</th><th>Triggered Rules</th><th>Action</th></tr></thead>
      <tbody>
{event_rows}
      </tbody>
    </table>
    <div class="mobile-list">
{event_mobile}
    </div>
  </section>

  <section>
    <h2>Local AI Host Audit &amp; Telemetry Homes</h2>
    <div class="posture-kv">
      <div class="kv-box" tabindex="0"><div class="kv-k">Local AI Ports &amp; Model Safety (host_audit.py)</div><div class="strong">{_e(host_audit_summary)}</div></div>
      <div class="kv-box" tabindex="0"><div class="kv-k">Cross-Layer IdP / EDR Timeline (correlate.py)</div><div class="strong">{_e(correlate_summary)}</div></div>
      <div class="kv-box" tabindex="0"><div class="kv-k">CISA KEV Patch Watch (kev_watch.py)</div><div class="strong">{_e(kev_summary)}</div></div>
      <div class="kv-box" tabindex="0"><div class="kv-k">Accessibility &amp; Voice Briefing (a11y / brief)</div><div class="strong">{_e(brief_summary)}</div></div>
    </div>
  </section>

  <section>
    <h2>Evidence &amp; Witness Posture</h2>
    <div class="posture-kv">
      <div class="kv-box"><div class="kv-k">Chain Head Hash (SHA-256)</div><div class="mono strong">{_e(chain_head_short)}</div></div>
      <div class="kv-box"><div class="kv-k">Off-Site Witness</div><div class="strong">{_e(witness_status)}</div></div>
      <div class="kv-box"><div class="kv-k">Human-Review Bundle Status</div><div class="strong">{_e("Ready for STIX 2.1 / IC3 export" if bundle_ready else "Idle (0 reportable events)")}</div></div>
    </div>
  </section>
  </main>

  <footer>Generated {_e(generated)} &middot; Strictly defensive &middot; No outbound action taken from this page.</footer>
</div>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# Alerting                                                                    #
# --------------------------------------------------------------------------- #
class Alerter:
    """POST a compact JSON alert to an operator-configured webhook.

    The webhook URL is supplied by the operator (never by observed/attacker
    content). ``post_fn`` is the swappable network seam; it defaults to the
    module-level :func:`_http_post_json` and takes ``(url, payload)`` and
    returns an HTTP status code (or any truthy/2xx-ish value). Tests pass their
    own ``post_fn`` to capture the payload and to simulate failures.

    :meth:`notify` NEVER raises. A webhook that is down, slow, or misconfigured
    returns ``False`` and is otherwise ignored, so alerting can be called
    inline on the request path without risk of taking it down.
    """

    def __init__(
        self,
        webhook_url: str,
        post_fn: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
    ) -> None:
        self.webhook_url = webhook_url
        self._post_fn = post_fn or _http_post_json
        self.sent_count = 0
        self.failure_count = 0
        self.last_error: Optional[str] = None

    def build_payload(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Build the compact alert payload from a detection event dict.

        Pulls a stable, minimal field set so alerts stay small and consistent
        regardless of extra keys on the source event. Reasons are capped to the
        first few to keep the alert compact.
        """
        reasons = event.get("reasons") or []
        if isinstance(reasons, str):
            reasons = [reasons]
        return {
            "source": "root-justice",
            "kind": "attack_flagged",
            "severity": event.get("severity", "unknown"),
            "attributed_ip": event.get("attributed_ip", ""),
            "stream_id": event.get("stream_id", ""),
            "action": event.get("action") or event.get("recommended_action", ""),
            "reasons": list(reasons)[:5],
            "timestamp_utc": event.get("timestamp_utc")
            or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        }

    def notify(self, event: Dict[str, Any]) -> bool:
        """Send a compact JSON alert for ``event``. Returns success; never raises.

        Success is defined as the seam returning without raising and, when it
        returns an HTTP-style status code, that code being a 2xx. A non-numeric
        truthy return is also treated as success (lets simple test stubs return
        ``True``).
        """
        payload = self.build_payload(event)
        try:
            result = self._post_fn(self.webhook_url, payload)
        except Exception as exc:  # defensive: alerting must not break the caller
            self.failure_count += 1
            self.last_error = str(exc)
            return False

        ok = self._is_ok(result)
        if ok:
            self.sent_count += 1
        else:
            self.failure_count += 1
            self.last_error = f"non-success response: {result!r}"
        return ok

    @staticmethod
    def _is_ok(result: Any) -> bool:
        if isinstance(result, bool):
            return result
        if isinstance(result, int):
            return 200 <= result < 300
        return bool(result)
