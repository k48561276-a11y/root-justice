"""Safe Local Host Audit: detect unauthorized listeners, exposed AI/dev ports, and unsafe model files.

Strictly read-only and local. Never unpickles or executes model files; never scans remote networks.
Listen-table reads stay on this host (``/proc/net/tcp`` on Linux, ``netstat`` on Windows/macOS).
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple


ARTEX_DEFAULT_PORTS: Tuple[int, ...] = (8787, 8788)

LOCAL_AI_DEV_PORTS: Tuple[Tuple[int, str, str], ...] = (
    (11434, "Ollama Local LLM API", "Ensure bound to 127.0.0.1 only and never exposed to LAN/WAN without auth."),
    (8188, "ComfyUI Web Server", "Verify authentication and loopback-only binding to prevent unauthenticated workflows."),
    (8888, "Jupyter Notebook / Lab", "Confirm token auth is enabled and port is not forwarded on the home router."),
    (2375, "Unencrypted Docker Daemon", "CRITICAL if listening: unencrypted Docker TCP grants root-equivalent container escape."),
    (7860, "Langflow / Gradio-style UI", "Unauthenticated flow builders on this port are a common 2026 exposure."),
    (4000, "LiteLLM Proxy", "Confirm the proxy is loopback-only; MCP gateways on this port must require real auth."),
    (5678, "n8n Automation", "Workflow UIs on this port often hold cloud credentials; keep them off the LAN."),
    (3000, "Open WebUI / Flowise", "Chat/flow UIs on this port should not be published without authentication."),
    (8000, "vLLM / model HTTP server", "Confirm the model server is loopback-only or authenticated."),
    (1234, "LM Studio local server", "Keep the local OpenAI-compatible server bound to loopback."),
)

UNSAFE_PICKLE_EXTENSIONS = frozenset({".pkl", ".pickle", ".dill", ".joblib"})
SUSPICIOUS_MODELFILE_RE = re.compile(
    r"(\bcurl\b|\bwget\b|\bpowershell\b|\bcmd\.exe\b|/bin/sh|bash\s+-c|__reduce__|os\.system|subprocess\.)",
    re.IGNORECASE,
)

_LOOPBACK_HOSTS = frozenset(
    {"127.0.0.1", "::1", "localhost", "0:0:0:0:0:0:0:1"}
)
_WILDCARD_HOSTS = frozenset({"0.0.0.0", "::", "*", "[::]"})


def check_local_ports(
    ports: tuple[int, ...] = ARTEX_DEFAULT_PORTS, host: str = "127.0.0.1"
) -> List[Dict[str, object]]:
    """Read-only TCP connect check for default Artex Web UI (:8787) and MITM Proxy (:8788) ports."""
    findings: List[Dict[str, object]] = []
    for port in ports:
        is_open = _tcp_open(host, port)
        findings.append(
            {
                "host": host,
                "port": port,
                "listening": is_open,
                "service_guess": "ARTEX Web UI" if port == 8787 else "ARTEX MITM Proxy",
            }
        )
    return findings


def check_exposed_ai_ports(
    ports: Sequence[Tuple[int, str, str]] = LOCAL_AI_DEV_PORTS,
    host: str = "127.0.0.1",
) -> List[Dict[str, object]]:
    """Read-only check for local AI/dev ports, including bind address and exposure.

    ``listening`` stays backward-compatible: True when the port accepts a local
    TCP connect *or* appears in the local listen table. ``exposure`` is the
    consumer-facing answer:

    * ``loopback_only`` — bound only to 127.0.0.1 / ::1
    * ``lan_or_wan`` — bound to a wildcard or non-loopback address
    * ``not_listening`` — nothing accepted a local connect and the listen table
      has no entry
    * ``unknown`` — the port is reachable locally but the listen table could
      not be read
    """
    listeners = local_listeners()
    findings: List[Dict[str, object]] = []
    for port, service_name, risk_note in ports:
        binds = list(listeners.get(int(port), ()))
        ipv4_open = _tcp_open(host, port, family=socket.AF_INET)
        ipv6_open = _tcp_open("::1", port, family=socket.AF_INET6)
        listening = bool(binds) or ipv4_open or ipv6_open
        exposure = _exposure_for(binds, listening=listening, table_available=listeners is not None)
        findings.append(
            {
                "host": host,
                "port": port,
                "listening": listening,
                "ipv4_loopback": ipv4_open,
                "ipv6_loopback": ipv6_open,
                "bind_addresses": binds,
                "exposure": exposure,
                "service_guess": service_name,
                "risk_note": _risk_note_for(risk_note, exposure),
            }
        )
    return findings


def local_listeners() -> Dict[int, List[str]]:
    """Return ``{port: [bind_host, ...]}`` from the local listen table.

    Isolated as a module-level seam so tests can stub it. Never contacts a
    remote address. Returns an empty dict when the table cannot be read.
    """
    try:
        if os.name == "nt" or sys_platform_is_darwin():
            return _parse_netstat(_run_netstat())
        proc = Path("/proc/net/tcp")
        if proc.is_file():
            merged: Dict[int, List[str]] = {}
            for path, ipv6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
                p = Path(path)
                if p.is_file():
                    _merge_listeners(merged, _parse_proc_net(p.read_text(encoding="utf-8", errors="replace"), ipv6=ipv6))
            return merged
        return _parse_netstat(_run_netstat())
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}


def sys_platform_is_darwin() -> bool:
    return os.uname().sysname.lower() == "darwin" if hasattr(os, "uname") else False


def audit_model_file_safety(path: str | Path) -> Dict[str, object]:
    """Static, read-only supply-chain check for downloaded AI model files and Modelfiles.

    Never executes or unpickles the target file. Flags raw pickle formats (prefer ``.safetensors``)
    and inspects plain-text ``Modelfile`` configs for shell-execution or remote-download directives.
    Comment-only lines are ignored so documentation that mentions ``curl`` does not trip the check.
    """
    target = Path(path)
    suffix = target.suffix.lower()
    name_lower = target.name.lower()
    reasons: List[str] = []
    risk = "low"

    if suffix in UNSAFE_PICKLE_EXTENSIONS:
        risk = "high"
        reasons.append(
            f"unsafe_pickle_format:{suffix} (can execute arbitrary code on load; prefer .safetensors)"
        )
    elif suffix in (".pt", ".pth", ".bin"):
        risk = "medium"
        reasons.append(
            f"potential_pickle_archive:{suffix} (verify trusted source or convert to .safetensors)"
        )
    elif name_lower == "modelfile" or suffix == ".modelfile":
        if target.is_file():
            try:
                text = target.read_text(encoding="utf-8", errors="ignore")[:65536]
            except OSError:
                text = ""
            live = "\n".join(
                line for line in text.splitlines() if line.strip() and not line.strip().startswith("#")
            )
            if SUSPICIOUS_MODELFILE_RE.search(live):
                risk = "high"
                reasons.append("suspicious_modelfile_directive (shell or remote fetch pattern detected)")

    return {
        "path": str(target),
        "safe_format": risk == "low",
        "risk": risk,
        "reasons": reasons,
    }


def _tcp_open(host: str, port: int, family: int = socket.AF_INET) -> bool:
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            return sock.connect_ex((host, int(port))) == 0
    except OSError:
        return False


def _exposure_for(binds: Sequence[str], *, listening: bool, table_available: bool) -> str:
    if not listening:
        return "not_listening"
    if not binds:
        return "unknown" if table_available else "unknown"
    normalized = [_normalize_bind(b) for b in binds]
    if any(b in _WILDCARD_HOSTS or (b not in _LOOPBACK_HOSTS and b) for b in normalized):
        return "lan_or_wan"
    if all(b in _LOOPBACK_HOSTS for b in normalized):
        return "loopback_only"
    return "unknown"


def _risk_note_for(base: str, exposure: str) -> str:
    if exposure == "lan_or_wan":
        return f"LAN/WAN reachable. {base}"
    if exposure == "loopback_only":
        return f"Loopback only. {base}"
    return base


def _normalize_bind(host: str) -> str:
    text = (host or "").strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if text.startswith("::ffff:"):
        text = text.split("::ffff:", 1)[1]
    return text


def _run_netstat() -> str:
    cmd = ["netstat", "-an"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
    return proc.stdout or ""


def _parse_netstat(text: str) -> Dict[int, List[str]]:
    listeners: Dict[int, List[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        upper = line.upper()
        if "LISTEN" not in upper:
            continue
        parts = line.split()
        local = ""
        for part in parts:
            upper = part.upper()
            if upper.startswith("TCP") or upper.startswith("UDP"):
                continue
            if part in ("*.*", "*:*", "*.*", "*"):
                continue
            if part.count(":") >= 1 or (part.count(".") >= 1 and part[-1:].isdigit()):
                local = part
                break
        host, port = _split_host_port(local)
        if port is None:
            continue
        listeners.setdefault(port, [])
        if host not in listeners[port]:
            listeners[port].append(host)
    return listeners


def _parse_proc_net(text: str, *, ipv6: bool) -> Dict[int, List[str]]:
    listeners: Dict[int, List[str]] = {}
    for raw in text.splitlines()[1:]:
        parts = raw.split()
        if len(parts) < 4:
            continue
        # 0A is TCP_LISTEN
        if parts[3] != "0A":
            continue
        local = parts[1]
        if ":" not in local:
            continue
        addr_hex, port_hex = local.split(":", 1)
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        host = _decode_proc_addr(addr_hex, ipv6=ipv6)
        listeners.setdefault(port, [])
        if host not in listeners[port]:
            listeners[port].append(host)
    return listeners


def _decode_proc_addr(addr_hex: str, *, ipv6: bool) -> str:
    try:
        raw = bytes.fromhex(addr_hex)
    except ValueError:
        return addr_hex
    if ipv6:
        if len(raw) != 16:
            return addr_hex
        # /proc/net/tcp6 stores each 32-bit word little-endian.
        words = [raw[i : i + 4][::-1] for i in range(0, 16, 4)]
        packed = b"".join(words)
        return socket.inet_ntop(socket.AF_INET6, packed)
    if len(raw) != 4:
        return addr_hex
    return socket.inet_ntoa(raw[::-1])


def _split_host_port(local: str) -> Tuple[str, int | None]:
    text = (local or "").strip()
    if not text:
        return "", None
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return text, None
        host = text[1:end]
        rest = text[end + 1 :]
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:
                return host, None
        return host, None
    # macOS IPv6 listen addresses use a trailing dotted port: ::1.11434 or ::.4000
    if ":" in text and "." in text:
        host, port_s = text.rsplit(".", 1)
        try:
            return host, int(port_s)
        except ValueError:
            pass
    if text.count(":") == 1:
        host, port_s = text.rsplit(":", 1)
        try:
            return host, int(port_s)
        except ValueError:
            return host, None
    # IPv6 without brackets: last colon separates the port.
    if ":" in text:
        host, port_s = text.rsplit(":", 1)
        try:
            return host, int(port_s)
        except ValueError:
            return host, None
    # macOS netstat uses dots: 127.0.0.1.11434 or *.11434
    if "." in text:
        host, port_s = text.rsplit(".", 1)
        try:
            return host, int(port_s)
        except ValueError:
            return host, None
    return text, None


def _merge_listeners(dest: Dict[int, List[str]], src: Dict[int, List[str]]) -> None:
    for port, hosts in src.items():
        bucket = dest.setdefault(port, [])
        for host in hosts:
            if host not in bucket:
                bucket.append(host)


def summarize_ai_port_exposure(findings: Iterable[Dict[str, object]]) -> Dict[str, int]:
    """Count listen/exposure states for quickstart copy."""
    listening = 0
    lan = 0
    loopback = 0
    for item in findings:
        if item.get("listening"):
            listening += 1
        exposure = str(item.get("exposure") or "")
        if exposure == "lan_or_wan":
            lan += 1
        elif exposure == "loopback_only":
            loopback += 1
    return {"listening": listening, "lan_or_wan": lan, "loopback_only": loopback}
