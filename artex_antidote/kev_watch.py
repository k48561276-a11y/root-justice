"""Owned-asset CISA KEV watch: match declared inventory against the KEV catalog.

Strictly defensive and operator-scoped. This module never probes a router,
firewall, or AI server. The operator supplies the products they own; Root
Justice compares that list to a local CISA Known Exploited Vulnerabilities
JSON or CSV snapshot (or, only when the operator opts in, downloads the public
CISA feed).

Supports version-aware suppression when an asset is marked patched or carries a
version >= a declared/catalog fixedVersion, and flags stale KEV snapshots (>7d)
with an explicit ``kev_feed_stale`` warning.
"""

from __future__ import annotations

import csv
import io
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

CISA_KEV_CSV_URL = (
    "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"
)
CISA_KEV_JSON_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
DEFAULT_STALE_DAYS = 7
_HTTP_TIMEOUT = 15.0
_VERSION_PART_RE = re.compile(r"\d+")


def _http_get(url: str, timeout: float = _HTTP_TIMEOUT) -> str:
    """Fetch ``url`` as text. Tests monkeypatch this seam so CI stays offline."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"refusing to fetch non-HTTP(S) URL: {url!r}")
    req = urllib.request.Request(url, headers={"User-Agent": "root-justice-kev-watch/1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        charset = resp.headers.get_content_charset() or "utf-8"
        return resp.read().decode(charset, errors="replace")


def parse_kev_snapshot(text: str) -> Tuple[List[Dict[str, str]], Optional[str]]:
    """Parse a CISA KEV JSON or CSV payload into ``(rows, date_released)``."""
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(stripped)
        released: Optional[str] = None
        if isinstance(data, dict):
            raw_rel = data.get("dateReleased") or data.get("date_released")
            if raw_rel:
                released = str(raw_rel).strip()
            vulns = data.get("vulnerabilities") or data.get("kev") or []
        elif isinstance(data, list):
            vulns = data
        else:
            vulns = []
        rows: List[Dict[str, str]] = []
        for item in vulns:
            if not isinstance(item, dict):
                continue
            row = {str(k).strip(): str(v or "").strip() for k, v in item.items() if k}
            if row.get("cveID"):
                rows.append(row)
        return rows, released

    reader = csv.DictReader(io.StringIO(text))
    rows = []
    for raw in reader:
        if not raw:
            continue
        row = {str(k).strip(): str(v or "").strip() for k, v in raw.items() if k}
        if row.get("cveID"):
            rows.append(row)
    return rows, None


def load_kev_rows(text: str) -> List[Dict[str, str]]:
    """Parse a CISA KEV JSON or CSV payload into row dicts."""
    rows, _ = parse_kev_snapshot(text)
    return rows


def load_kev_file(path: str | Path) -> List[Dict[str, str]]:
    return load_kev_rows(Path(path).read_text(encoding="utf-8", errors="replace"))


def fetch_kev_catalog(url: str = CISA_KEV_CSV_URL) -> List[Dict[str, str]]:
    """Download the public CISA KEV catalog (CSV or JSON). Operator opt-in only."""
    return load_kev_rows(_http_get(url))


def load_inventory(path: str | Path) -> List[Dict[str, Any]]:
    """Load operator inventory from JSON (list or ``{"assets": [...]}``) or CSV."""
    target = Path(path)
    text = target.read_text(encoding="utf-8", errors="replace")
    suffix = target.suffix.lower()
    if suffix == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("assets") or data.get("inventory") or []
        if not isinstance(data, list):
            raise ValueError("inventory JSON must be a list or an object with assets/inventory")
        return [_normalize_asset(item) for item in data]
    reader = csv.DictReader(io.StringIO(text))
    return [_normalize_asset(row) for row in reader]


def match_inventory(
    inventory: Sequence[Dict[str, Any]],
    kev_rows: Sequence[Dict[str, str]],
) -> List[Dict[str, Any]]:
    """Return KEV rows whose vendor+product match a declared owned asset.

    Suppresses alerts when the operator marks an asset ``status: "patched"``,
    lists the CVE in ``patched_cves``, or declares a ``version`` at or above a
    known ``fixedVersion`` / ``fixed_version``.
    """
    alerts: List[Dict[str, Any]] = []
    seen = set()
    for asset in inventory:
        if str(asset.get("status", "")).strip().lower() == "patched":
            continue
        vendor = _norm(str(asset.get("vendor", "")))
        product = _norm(str(asset.get("product", "")))
        if not vendor and not product:
            continue
        patched_cves = {c.upper() for c in (asset.get("patched_cves") or []) if c}
        asset_ver = str(asset.get("version", "")).strip()
        for row in kev_rows:
            cve_id = row.get("cveID", "")
            if cve_id.upper() in patched_cves:
                continue
            kev_vendor = _norm(row.get("vendorProject", ""))
            kev_product = _norm(row.get("product", ""))
            if not _field_match(vendor, kev_vendor):
                continue
            if product and not _field_match(product, kev_product):
                continue
            fixed_ver = str(row.get("fixedVersion") or row.get("fixed_version") or asset.get("fixed_version") or "").strip()
            if asset_ver and fixed_ver and _version_at_least(asset_ver, fixed_ver):
                continue
            key = (cve_id, asset.get("vendor"), asset.get("product"))
            if key in seen:
                continue
            seen.add(key)
            alerts.append(
                {
                    "cve": cve_id,
                    "vendor": row.get("vendorProject", ""),
                    "product": row.get("product", ""),
                    "name": row.get("vulnerabilityName", ""),
                    "date_added": row.get("dateAdded", ""),
                    "due_date": row.get("dueDate", ""),
                    "required_action": row.get("requiredAction", ""),
                    "ransomware": row.get("knownRansomwareCampaignUse", ""),
                    "asset_vendor": asset.get("vendor", ""),
                    "asset_product": asset.get("product", ""),
                    "asset_version": asset_ver,
                    "match": "vendor_product",
                    "note": (
                        "Declared inventory matched a CISA KEV vendor/product. "
                        "Confirm the installed version and patch or isolate; "
                        "this check does not probe the device."
                    ),
                }
            )
    alerts.sort(
        key=lambda item: (
            0 if str(item.get("ransomware", "")).lower() == "known" else 1,
            item.get("due_date") or "9999",
            item.get("cve") or "",
        )
    )
    return alerts


def watch(
    inventory_path: str | Path,
    *,
    kev_file: str | Path | None = None,
    fetch: bool = False,
    kev_rows: Optional[Sequence[Dict[str, str]]] = None,
    stale_days: int = DEFAULT_STALE_DAYS,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Match owned inventory against a local KEV JSON/CSV file or an opt-in CISA fetch."""
    inventory = load_inventory(inventory_path)
    released_dt: Optional[datetime] = None
    released_str = ""

    if kev_rows is None:
        if kev_file:
            kf = Path(kev_file)
            text = kf.read_text(encoding="utf-8", errors="replace")
            kev_rows, parsed_rel = parse_kev_snapshot(text)
            if parsed_rel:
                released_str = parsed_rel
                released_dt = _parse_utc(parsed_rel)
            if released_dt is None and kf.is_file():
                released_dt = datetime.fromtimestamp(kf.stat().st_mtime, tz=timezone.utc)
                released_str = released_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        elif fetch:
            kev_rows, parsed_rel = parse_kev_snapshot(_http_get(CISA_KEV_CSV_URL))
            if parsed_rel:
                released_str = parsed_rel
                released_dt = _parse_utc(parsed_rel)
        else:
            raise ValueError(
                "provide --kev-file for offline matching, or pass --fetch to download the CISA KEV catalog"
            )

    catalog = list(kev_rows)
    alerts = match_inventory(inventory, catalog)
    ref_now = now_utc or datetime.now(timezone.utc)
    stale = False
    warnings: List[str] = []
    if released_dt is not None and stale_days >= 0:
        if (ref_now - released_dt) > timedelta(days=stale_days):
            stale = True
            warnings.append("kev_feed_stale")

    return {
        "inventory_count": len(inventory),
        "kev_count": len(catalog),
        "match_count": len(alerts),
        "alerts": alerts,
        "source": "cisa-kev-fetch" if fetch and not kev_file else "local-kev-file",
        "catalog_released_utc": released_str,
        "kev_feed_stale": stale,
        "warnings": warnings,
    }


def _normalize_asset(item: Any) -> Dict[str, Any]:
    if isinstance(item, str):
        parts = [p.strip() for p in item.split(",", 1)]
        vendor = parts[0]
        product = parts[1] if len(parts) > 1 else ""
        return {"vendor": vendor, "product": product, "version": "", "status": "", "patched_cves": []}
    if not isinstance(item, dict):
        return {"vendor": "", "product": "", "version": "", "status": "", "patched_cves": []}
    raw_patched = item.get("patched_cves") or []
    if isinstance(raw_patched, str):
        patched_list = [p.strip() for p in raw_patched.split(",") if p.strip()]
    elif isinstance(raw_patched, list):
        patched_list = [str(p).strip() for p in raw_patched if str(p).strip()]
    else:
        patched_list = []
    return {
        "vendor": str(item.get("vendor") or item.get("vendorProject") or "").strip(),
        "product": str(item.get("product") or "").strip(),
        "version": str(item.get("version") or "").strip(),
        "fixed_version": str(item.get("fixed_version") or item.get("fixedVersion") or "").strip(),
        "status": str(item.get("status") or "").strip(),
        "patched_cves": patched_list,
    }


def _parse_utc(value: str) -> Optional[datetime]:
    raw = (value or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _version_tuple(version: str) -> Tuple[int, ...]:
    return tuple(int(p) for p in _VERSION_PART_RE.findall(version or ""))


def _version_at_least(current: str, fixed: str) -> bool:
    cur = _version_tuple(current)
    fix = _version_tuple(fixed)
    if not cur or not fix:
        return False
    width = max(len(cur), len(fix))
    cur_pad = cur + (0,) * (width - len(cur))
    fix_pad = fix + (0,) * (width - len(fix))
    return cur_pad >= fix_pad


def _norm(value: str) -> str:
    return " ".join((value or "").lower().replace("_", " ").replace("-", " ").split())


def _field_match(declared: str, catalog: str) -> bool:
    if not declared:
        return True
    if not catalog:
        return False
    return declared == catalog or declared in catalog or catalog in declared
