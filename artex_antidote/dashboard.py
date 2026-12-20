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
                "action": str(r.get("action") or r.get("recommended_action") or ("enforce" if enforce and r.get("severity", "none") != "none" else "log")),
                "reasons": [str(x) for x in list(raw_reasons)[:3]],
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

    bullets: List[str] = []
    seen_titles = set()
    for rule, count in reason_items[:4]:
        title, desc = _explain_reason(str(rule))
        if title in seen_titles:
            continue
        seen_titles.add(title)
        bullets.append(f"<b>{_e(title)} ({_e(count)}&times;):</b> {_e(desc)}")
    return cls, headline, subline, next_step, bullets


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

    # Metric cards (value, label) — numbers the tests assert are present.
    cards = [
        (total, "Total Events"),
        (flagged, "Flagged Events"),
        (reportable, "Reportable Events"),
        (blocked, "Blocked IPs"),
    ]
    card_html = "\n".join(
        f'      <div class="card"><div class="metric">{_e(value)}</div>'
        f'<div class="metric-label">{_e(label)}</div></div>'
        for value, label in cards
    )

    # Time window counts bar.
    windows = stats.get("window_counts") or {}
    w_1h = int(windows.get("last_1h", 0) or 0)
    w_24h = int(windows.get("last_24h", 0) or 0)
    w_7d = int(windows.get("last_7d", 0) or 0)
    w_all = int(windows.get("all_time", total) or 0)
    refresh_note = f"Auto-refresh: {refresh_s}s" if refresh_s > 0 else "Snapshot (manual refresh)"

    # Severity breakdown.
    sev_counts: Dict[str, Any] = stats.get("severity_counts", {}) or {}
    sev_order = ["critical", "high", "medium", "low", "none"]
    sev_items = sorted(
        sev_counts.items(),
        key=lambda kv: (sev_order.index(kv[0]) if kv[0] in sev_order else len(sev_order), kv[0]),
    )
    if sev_items:
        sev_rows = "\n".join(
            f"        <tr><td>{_sev_badge(sev)}</td><td class=\"num\">{_e(count)}</td></tr>"
            for sev, count in sev_items
        )
    else:
        sev_rows = '        <tr><td colspan="2" class="empty">No events recorded.</td></tr>'

    # Top attributed IPs (merges ip_attribution details with top_ips fallback).
    attr_by_ip = {
        str(a.get("ip")): a
        for a in (stats.get("ip_attribution") or [])
        if isinstance(a, dict) and a.get("ip")
    }
    top_ips = _top_ip_pairs(stats)
    if top_ips:
        ip_row_list = []
        for ip, count in top_ips:
            meta = attr_by_ip.get(ip, {})
            conf = meta.get("confidence") or "—"
            asn_org = " · ".join(x for x in (meta.get("asn"), meta.get("org")) if x) or "—"
            peak = meta.get("peak_severity")
            peak_cell = _sev_badge(peak) if peak else '<span class="muted">—</span>'
            ip_row_list.append(
                f'        <tr><td class="mono">{_e(ip)}</td>'
                f'<td>{_e(conf)}</td>'
                f'<td class="muted">{_e(asn_org)}</td>'
                f'<td>{peak_cell}</td>'
                f'<td class="num">{_e(count)}</td></tr>'
            )
        ip_rows = "\n".join(ip_row_list)
    else:
        ip_rows = '        <tr><td colspan="5" class="empty">No attributed sources yet.</td></tr>'

    # Detection rules / techniques breakdown.
    reason_counts = stats.get("reason_counts") or {}
    if isinstance(reason_counts, dict):
        reason_items = sorted(reason_counts.items(), key=lambda kv: (-int(kv[1] or 0), str(kv[0])))
    else:
        reason_items = []
    max_reason = max((int(c or 0) for _, c in reason_items), default=1) or 1
    if reason_items:
        reason_rows = "\n".join(
            f'        <tr><td class="mono">{_e(rule)}</td>'
            f'<td><div class="bar-bg"><div class="bar-fill" style="width:{max(6, int(round(int(c or 0) / max_reason * 100)))}%"></div></div></td>'
            f'<td class="num">{_e(c)}</td></tr>'
            for rule, c in reason_items
        )
    else:
        reason_rows = '        <tr><td colspan="3" class="empty">No detection rules triggered yet.</td></tr>'

    # Recent events timeline.
    recent_events = stats.get("recent_events") or []
    if recent_events:
        ev_rows_list = []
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
        event_rows = "\n".join(ev_rows_list) if ev_rows_list else '        <tr><td colspan="6" class="empty">No recent events recorded.</td></tr>'
    else:
        event_rows = '        <tr><td colspan="6" class="empty">No recent events recorded.</td></tr>'

    verdict_cls, verdict_head, verdict_sub, verdict_next, plain_bullets = _build_plain_summary(
        flagged=flagged,
        reportable=reportable,
        blocked=blocked,
        enforce=enforce,
        intact=intact,
        reason_items=reason_items,
    )
    plain_list_html = (
        '<ul class="plain-list">' + "".join(f"<li>{b}</li>" for b in plain_bullets) + "</ul>"
        if plain_bullets
        else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{refresh_meta}<title>Root Justice Operator Dashboard</title>
<style>
  :root {{ color-scheme: light dark; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px;
    font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    background: #0f1419; color: #e6edf3; line-height: 1.5;
  }}
  h1 {{ font-size: 20px; margin: 0 0 4px; }}
  .sub {{ color: #8b949e; font-size: 13px; margin-bottom: 16px; }}
  .banners {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }}
  .banner {{
    display: inline-block; padding: 6px 14px; border-radius: 6px;
    font-weight: 700; letter-spacing: .5px; font-size: 12px;
  }}
  .mode-enforce {{ background: #1f6feb; color: #fff; }}
  .mode-logonly {{ background: #3d2d00; color: #e3b341; }}
  .chain-ok {{ background: #132d1a; color: #3fb950; }}
  .chain-bad {{ background: #3d1416; color: #f85149; }}
  .bundle-ready {{ background: #1f2a44; color: #79c0ff; }}
  .bundle-idle {{ background: #21262d; color: #8b949e; }}
  .window-bar {{
    display: flex; flex-wrap: wrap; gap: 16px; align-items: center;
    background: #161b22; border: 1px solid #30363d; border-radius: 8px;
    padding: 10px 14px; font-size: 12px; color: #c9d1d9; margin-bottom: 18px;
  }}
  .window-bar b {{ color: #fff; }}
  .window-bar .right {{ margin-left: auto; color: #8b949e; }}
  .cards {{ display: flex; flex-wrap: wrap; gap: 14px; margin: 0 0 20px; }}
  .card {{
    background: #161b22; border: 1px solid #30363d; border-radius: 10px;
    padding: 16px 20px; min-width: 150px; flex: 1 1 150px;
  }}
  .metric {{ font-size: 30px; font-weight: 700; }}
  .metric-label {{ color: #8b949e; font-size: 12px; text-transform: uppercase; letter-spacing: .4px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 20px; margin-bottom: 20px; }}
  section {{ background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 16px 18px; margin-bottom: 20px; }}
  .grid section {{ margin-bottom: 0; }}
  section h2 {{ font-size: 14px; margin: 0 0 12px; color: #c9d1d9; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #21262d; vertical-align: middle; }}
  th {{ color: #8b949e; font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: .3px; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  td.mono, .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  td.empty {{ color: #8b949e; font-style: italic; }}
  .muted {{ color: #8b949e; }}
  .sev {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .sev-critical {{ background: #3d1416; color: #ff7b72; }}
  .sev-high {{ background: #3d2200; color: #ffa657; }}
  .sev-medium {{ background: #3d2d00; color: #e3b341; }}
  .sev-low {{ background: #12263a; color: #79c0ff; }}
  .sev-none {{ background: #21262d; color: #8b949e; }}
  .act {{ display: inline-block; padding: 2px 8px; border-radius: 4px; background: #21262d; color: #c9d1d9; font-size: 11px; font-weight: 600; }}
  .bar-bg {{ width: 100%; min-width: 70px; height: 8px; background: #21262d; border-radius: 4px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: #1f6feb; border-radius: 4px; }}
  .posture-kv {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; font-size: 12.5px; }}
  .kv-box {{ background: #0f1419; border: 1px solid #21262d; border-radius: 8px; padding: 10px 12px; }}
  .kv-k {{ color: #8b949e; font-size: 11px; text-transform: uppercase; letter-spacing: .4px; margin-bottom: 4px; }}
  .verdict {{ border-radius: 10px; padding: 16px 18px; margin-bottom: 16px; border: 1px solid #30363d; }}
  .verdict-safe {{ background: #102418; border-color: #238636; }}
  .verdict-protected {{ background: #112238; border-color: #1f6feb; }}
  .verdict-warn {{ background: #2c2208; border-color: #d29922; }}
  .verdict-danger {{ background: #331317; border-color: #f85149; }}
  .verdict-title {{ font-size: 16px; font-weight: 800; margin-bottom: 4px; color: #fff; }}
  .verdict-sub {{ font-size: 13px; color: #c9d1d9; margin-bottom: 10px; }}
  .plain-list {{ margin: 0 0 10px 18px; padding: 0; font-size: 13px; color: #e6edf3; }}
  .plain-list li {{ margin-bottom: 4px; }}
  .verdict-next {{ font-size: 12.5px; color: #9ecbff; background: rgba(15, 20, 25, 0.55); padding: 8px 12px; border-radius: 6px; }}
  footer {{ color: #6e7681; font-size: 11px; margin-top: 8px; }}
</style>
</head>
<body>
  <h1>Root Justice &mdash; Operator Dashboard</h1>
  <div class="sub">Blue-team / purple-team defensive posture overview (localhost view, read-only).</div>

  <div class="banners">
    <span class="banner {mode_class}">MODE: {_e(mode_label)}</span>
    <span class="banner {chain_class}">EVIDENCE CHAIN: {_e(chain_label)}</span>
    <span class="banner {bundle_class}">{_e(bundle_label)}</span>
  </div>

  <div class="verdict {verdict_cls}">
    <div class="verdict-title">{_e(verdict_head)}</div>
    <div class="verdict-sub">{_e(verdict_sub)}</div>
    {plain_list_html}
    <div class="verdict-next"><b>What you should do next:</b> {_e(verdict_next)}</div>
  </div>

  <div class="window-bar">
    <span>Window Activity:</span>
    <span>Last 1h: <b>{_e(w_1h)}</b></span>
    <span>Last 24h: <b>{_e(w_24h)}</b></span>
    <span>Last 7d: <b>{_e(w_7d)}</b></span>
    <span>All Time: <b>{_e(w_all)}</b></span>
    <span class="right">{_e(refresh_note)}</span>
  </div>

  <div class="cards">
{card_html}
  </div>

  <div class="grid">
    <section>
      <h2>Severity Breakdown</h2>
      <table>
        <thead><tr><th>Severity</th><th class="num">Count</th></tr></thead>
        <tbody>
{sev_rows}
        </tbody>
      </table>
    </section>

    <section>
      <h2>Detection Rules &amp; Techniques Triggered</h2>
      <table>
        <thead><tr><th>Rule / Signature</th><th>Volume</th><th class="num">Hits</th></tr></thead>
        <tbody>
{reason_rows}
        </tbody>
      </table>
    </section>
  </div>

  <section>
    <h2>Top Attributed Source IPs</h2>
    <table>
      <thead><tr><th>Origin IP</th><th>Confidence</th><th>ASN / Org</th><th>Peak Severity</th><th class="num">Events</th></tr></thead>
      <tbody>
{ip_rows}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Recent Security Events (Timeline)</h2>
    <table>
      <thead><tr><th>Timestamp (UTC)</th><th>Severity</th><th>Request</th><th>Attributed Source</th><th>Triggered Rules</th><th>Action</th></tr></thead>
      <tbody>
{event_rows}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Evidence &amp; Witness Posture</h2>
    <div class="posture-kv">
      <div class="kv-box"><div class="kv-k">Chain Head Hash (SHA-256)</div><div class="mono">{_e(chain_head_short)}</div></div>
      <div class="kv-box"><div class="kv-k">Off-Site Witness</div><div>{_e(witness_status)}</div></div>
      <div class="kv-box"><div class="kv-k">Human-Review Bundle Status</div><div>{_e("Ready for STIX 2.1 / IC3 export" if bundle_ready else "Idle (0 reportable events)")}</div></div>
    </div>
  </section>

  <footer>Generated {_e(generated)} &middot; Strictly defensive &middot; No outbound action taken from this page.</footer>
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
