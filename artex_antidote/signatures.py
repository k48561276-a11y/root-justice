"""Single source of truth for Artex Antidote attack-signature regexes.

Historically the SQLi / XSS / traversal payload patterns and the scanner
user-agent patterns were copy-pasted into both :mod:`artex_antidote.shield` and
:mod:`artex_antidote.attribution`. The two copies drifted -- notably the shield
caught the ``benchmark(`` SQL time-based primitive while the attribution path did
not -- so a payload could be *detected* by the edge shield yet be *mislabeled*
(or dropped to ``anomalous_probe``) by the on-the-fly patch synthesizer.

This module holds the compiled patterns once and exposes :func:`classify_vectors`,
the shared classifier. Both modules import from here, so the patterns can no
longer drift apart, and a parity test (``tests/test_signatures.py``) fails CI if a
future edit reintroduces a divergent copy.

User-agent strings are a weak, spoofable signal. Nothing in this module decides
enforcement on its own; callers (the shield's scoring, the attribution labeler)
layer their own policy on top of these labels.
"""

from __future__ import annotations

import re
from typing import Iterable, List, Tuple
from urllib.parse import unquote_plus


# --- Exploit payload signatures -------------------------------------------------
# Each family is (label, compiled pattern). ``EXPLOIT_PATTERNS`` is the bare tuple
# of patterns for callers (the shield) that only need a yes/no "is this an exploit
# probe" scan without per-family labels.
SQLI_PATTERN = re.compile(
    r"(\bunion\b.*\bselect\b|"
    r"\bor\b\s+['\"]?1['\"]?\s*=\s*['\"]?1|"
    r"\band\b\s+['\"]?1['\"]?\s*=\s*['\"]?1|"
    r"sleep\(\d+\)|benchmark\()",
    re.IGNORECASE,
)
XSS_PATTERN = re.compile(r"(<script\b|onerror\s*=|onload\s*=|javascript:)", re.IGNORECASE)
TRAVERSAL_RCE_PATTERN = re.compile(
    r"((?:\.\./|\.\.\\){2,}|(?:\.\./|\.\.\\).{0,80}(?:/etc/passwd|windows[/\\]system32)|"
    r"/etc/passwd|cmd\.exe|powershell\s+-enc)",
    re.IGNORECASE,
)
SSTI_PATTERN = re.compile(
    r"(\{\{.*(?:__class__|__mro__|__subclasses__|__globals__|config\.items|\|\s*attr\()|"
    r"\{%.*(?:import|popen|os\.)|%}\s*\{\{)",
    re.IGNORECASE,
)
SSRF_PATTERN = re.compile(
    r"(169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|100\.100\.100\.200|file:///etc/)",
    re.IGNORECASE,
)
# /cgi-bin/luci is a legitimate OpenWrt admin path, so it is NOT in the default
# SOHO exploit set. Operators who are not running LuCI can opt in separately.
SOHO_EDGE_PATTERN = re.compile(
    r"(/goform/set_prohibiting|/goform/|/HNAP1\b|/boaform/admin)",
    re.IGNORECASE,
)
LUCI_ADMIN_PATTERN = re.compile(r"/cgi-bin/luci\b", re.IGNORECASE)
PROMPT_INJECTION_PATTERN = re.compile(
    r"(ignore\s+(?:all\s+)?previous\s+instructions|"
    r"disregard\s+(?:all\s+)?system\s+prompt|<\|im_start\|>\s*system)",
    re.IGNORECASE,
)

EXPLOIT_SIGNATURES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("sqli", SQLI_PATTERN),
    ("xss", XSS_PATTERN),
    ("path_traversal_or_rce", TRAVERSAL_RCE_PATTERN),
    ("ssti", SSTI_PATTERN),
    ("ssrf", SSRF_PATTERN),
    ("soho_edge_exploit", SOHO_EDGE_PATTERN),
    ("prompt_injection", PROMPT_INJECTION_PATTERN),
)

#: Bare pattern tuple (same objects as ``EXPLOIT_SIGNATURES``) for a labelless scan.
EXPLOIT_PATTERNS: Tuple["re.Pattern[str]", ...] = tuple(p for _, p in EXPLOIT_SIGNATURES)


# --- User-agent signatures ------------------------------------------------------
# UA is a WEAK, spoofable signal. We split it into two tiers so that widely
# legitimate automation (httpx, Go's default client, curl, requests, wget) is not
# treated like a dedicated offensive tool.
#
# Offensive security tools: little legitimate use against someone else's site.
OFFENSIVE_TOOL_UA_PATTERNS: Tuple["re.Pattern[str]", ...] = (
    re.compile(r"nuclei", re.IGNORECASE),
    re.compile(r"katana", re.IGNORECASE),
    re.compile(r"ffuf", re.IGNORECASE),
    re.compile(r"dalfox", re.IGNORECASE),
    re.compile(r"sqlmap", re.IGNORECASE),
    re.compile(r"bbot", re.IGNORECASE),
    re.compile(r"\bnmap\b", re.IGNORECASE),
)

# Generic automation: extremely common in legitimate traffic.
GENERIC_AUTOMATION_UA_PATTERNS: Tuple["re.Pattern[str]", ...] = (
    re.compile(r"httpx", re.IGNORECASE),
    re.compile(r"^Go-http-client/", re.IGNORECASE),
    re.compile(r"python-requests", re.IGNORECASE),
    re.compile(r"\bcurl/", re.IGNORECASE),
    re.compile(r"^Wget/", re.IGNORECASE),
)


def is_offensive_tool_ua(user_agent: str) -> bool:
    """True if the UA matches a dedicated offensive-security tool (heavy signal)."""
    return any(p.search(user_agent) for p in OFFENSIVE_TOOL_UA_PATTERNS)


def is_generic_automation_ua(user_agent: str) -> bool:
    """True if the UA matches a common automation client (very weak signal)."""
    return any(p.search(user_agent) for p in GENERIC_AUTOMATION_UA_PATTERNS)


def canonicalize_probe_text(text: str, rounds: int = 2) -> str:
    """URL-decode probe text so encoded and decoded payloads classify the same.

    Browsers and scanners routinely percent-encode query strings. Matching only
    the raw wire form misses the same payload the application will decode.
    Decoding is bounded (default two rounds) so nested encodings cannot burn CPU.
    ``+`` is treated as a space, matching ``application/x-www-form-urlencoded``.
    """
    current = text or ""
    for _ in range(max(1, int(rounds))):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return current


def selected_header_probe(headers: dict | None) -> str:
    """Return Cookie / Referer / rewrite headers for payload inspection.

    Authorization is intentionally omitted so bearer tokens are not copied into
    the detection string. Header names are matched case-insensitively.
    """
    if not headers:
        return ""
    wanted = {"cookie", "referer", "x-original-url", "x-rewrite-url"}
    parts: List[str] = []
    for key, value in headers.items():
        if str(key).lower() in wanted and value:
            parts.append(str(value))
    return " ".join(parts)


def classify_vectors(text: str, user_agent: str) -> List[str]:
    """Return the attack-vector labels present in ``text`` / ``user_agent``.

    ``text`` is scanned for exploit payload families (``sqli``, ``xss``,
    ``path_traversal_or_rce``); ``user_agent`` is scanned for known automation.
    An ``automated_scanner`` label is added when the UA matches any known
    automation client -- offensive tool or generic library alike -- because this
    classifier is used by the forensic/attribution path, which records the fact
    that the request came from automation without itself deciding enforcement.

    Labels are returned in a stable order with no duplicates. An empty list means
    no known vector matched; callers decide how to treat that (e.g. the
    attribution path records it as an ``anomalous_probe``).
    """
    vectors: List[str] = []
    probe = canonicalize_probe_text(text)
    for label, pattern in EXPLOIT_SIGNATURES:
        if pattern.search(probe):
            vectors.append(label)
    if is_offensive_tool_ua(user_agent) or is_generic_automation_ua(user_agent):
        vectors.append("automated_scanner")
    return vectors


def exploit_families(text: str) -> List[str]:
    """Return exploit-family labels only (no user-agent automation labels)."""
    probe = canonicalize_probe_text(text)
    return [label for label, pattern in EXPLOIT_SIGNATURES if pattern.search(probe)]


def iter_exploit_families() -> Iterable[str]:
    """Stable family-label order used by the shield and the dashboard."""
    return tuple(label for label, _ in EXPLOIT_SIGNATURES)
