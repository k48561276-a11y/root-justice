"""Safe Local Host Audit: detect unauthorized listeners, exposed AI/dev ports, and unsafe model files.

Strictly read-only and local. Never unpickles or executes model files; never scans remote networks.
"""

from __future__ import annotations

import re
import socket
from pathlib import Path
from typing import Dict, List, Sequence, Tuple


ARTEX_DEFAULT_PORTS: Tuple[int, ...] = (8787, 8788)

LOCAL_AI_DEV_PORTS: Tuple[Tuple[int, str, str], ...] = (
    (11434, "Ollama Local LLM API", "Ensure bound to 127.0.0.1 only and never exposed to LAN/WAN without auth."),
    (8188, "ComfyUI Web Server", "Verify authentication and loopback-only binding to prevent unauthenticated RCE/workflows."),
    (8888, "Jupyter Notebook / Lab", "Confirm token auth is enabled and port is not forwarded on the home router."),
    (2375, "Unencrypted Docker Daemon", "CRITICAL if listening: unencrypted Docker TCP grants root-equivalent container escape."),
)

UNSAFE_PICKLE_EXTENSIONS = frozenset({".pkl", ".pickle", ".dill", ".joblib"})
SUSPICIOUS_MODELFILE_RE = re.compile(
    r"(\bcurl\b|\bwget\b|\bpowershell\b|\bcmd\.exe\b|/bin/sh|bash\s+-c|__reduce__|os\.system|subprocess\.)",
    re.IGNORECASE,
)


def check_local_ports(
    ports: tuple[int, ...] = ARTEX_DEFAULT_PORTS, host: str = "127.0.0.1"
) -> List[Dict[str, object]]:
    """Read-only TCP connect check for default Artex Web UI (:8787) and MITM Proxy (:8788) ports."""
    findings: List[Dict[str, object]] = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            is_open = sock.connect_ex((host, port)) == 0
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
    """Read-only TCP connect check for commonly exposed local AI runners and developer services."""
    findings: List[Dict[str, object]] = []
    for port, service_name, risk_note in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            is_open = sock.connect_ex((host, port)) == 0
        findings.append(
            {
                "host": host,
                "port": port,
                "listening": is_open,
                "service_guess": service_name,
                "risk_note": risk_note,
            }
        )
    return findings


def audit_model_file_safety(path: str | Path) -> Dict[str, object]:
    """Static, read-only supply-chain check for downloaded AI model files and Modelfiles.

    Never executes or unpickles the target file. Flags raw pickle formats (prefer ``.safetensors``)
    and inspects plain-text ``Modelfile`` configs for shell-execution or remote-download directives.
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
            if SUSPICIOUS_MODELFILE_RE.search(text):
                risk = "high"
                reasons.append("suspicious_modelfile_directive (shell or remote fetch pattern detected)")

    return {
        "path": str(target),
        "safe_format": risk == "low",
        "risk": risk,
        "reasons": reasons,
    }
