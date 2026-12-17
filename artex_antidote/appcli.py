"""``root-justice app-audit ...``: CLI for the application audit trail.

Subcommands
-----------
verify   re-walk a ledger's hash chain (exit 1 when broken)
append   add one event (JSON) to a local ledger
mirror   witness an application's chain from a JSONL file or its HTTPS endpoint
scan     run the attack detectors; optionally alert the owner's webhook
export   write a signed-capable incident evidence folder

Exit codes: 0 ok, 1 chain broken / tamper found / ``--fail-on`` reached,
2 bad input.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

from .appaudit import AppAuditError, AppAuditLedger
from .appdetect import (
    AlertState,
    DetectorConfig,
    chain_alert,
    dispatch,
    mirror_alerts,
    owner_safe_actions,
    scan,
    severity_at_least,
)
from .appwitness import PullError, export_incident, make_alert_poster, pull_entries


def register(sub: "argparse._SubParsersAction") -> None:
    app = sub.add_parser("app-audit", help="Tamper-evident audit trail + attack alerts for your own app")
    asub = app.add_subparsers(dest="app_cmd", required=True)

    v = asub.add_parser("verify", help="Verify an app-audit ledger's hash chain")
    v.add_argument("--ledger", required=True)

    a = asub.add_parser("append", help="Append one event (JSON object) to a ledger")
    a.add_argument("--ledger", required=True)
    a.add_argument("--event", required=True, help="JSON object, or @file.json")

    m = asub.add_parser("mirror", help="Witness an app's chain (file or HTTPS endpoint) into a local ledger")
    m.add_argument("--ledger", required=True)
    src = m.add_mutually_exclusive_group(required=True)
    src.add_argument("--from-file", help="JSONL of chained entries exported by the app")
    src.add_argument("--url", help="App audit endpoint (https)")
    m.add_argument("--token-env", default="RJ_APP_AUDIT_TOKEN",
                   help="Environment variable holding the read-only audit token (never printed)")
    m.add_argument("--start-mid-chain", action="store_true",
                   help="Trust the first pulled entry as the anchor when the ledger is empty")
    _alert_args(m)

    s = asub.add_parser("scan", help="Detect attacks in a ledger; optionally alert the owner")
    s.add_argument("--ledger", required=True)
    s.add_argument("--fail-on", choices=["medium", "high", "critical"], default=None,
                   help="Exit 1 when any alert is at least this severe")
    _alert_args(s)

    e = asub.add_parser("export", help="Write an incident evidence folder")
    e.add_argument("--ledger", required=True)
    e.add_argument("--out", required=True)
    e.add_argument("--prepared-by", required=True)
    e.add_argument("--since", default=None, help="ISO UTC, e.g. 2026-12-17T00:00:00.000Z")
    e.add_argument("--until", default=None)
    e.add_argument("--config", default=None, help="Detector config JSON")
    e.add_argument("--sign-key", default=None, help="HMAC key file to seal manifest.json")


def _alert_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", default=None, help="Detector config JSON (owner ids, known IPs, thresholds)")
    p.add_argument("--webhook", default=None, help="Owner alert webhook URL (https)")
    p.add_argument("--webhook-secret-env", default=None,
                   help="Environment variable holding the HMAC secret that signs each alert")
    p.add_argument("--state", default=None, help="JSON file remembering alerts already sent")
    p.add_argument("--min-severity", choices=["medium", "high", "critical"], default="high")


def _config(path: str | None) -> DetectorConfig:
    return DetectorConfig.load(path) if path else DetectorConfig()


def _send(alerts, args) -> Dict[str, int] | None:
    if not args.webhook:
        return None
    post_fn = make_alert_poster(args.webhook, secret_env=args.webhook_secret_env)
    return dispatch(alerts, post_fn, state=AlertState(args.state), min_severity=args.min_severity)


def _read_jsonl(path: str) -> List[Dict[str, Any]]:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def run(args: argparse.Namespace) -> None:
    try:
        _run(args)
    except PullError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)


def _run(args: argparse.Namespace) -> None:
    cmd = args.app_cmd
    if cmd == "verify":
        res = AppAuditLedger(args.ledger).verify()
        print(json.dumps(res, indent=2))
        if not res["intact"]:
            raise SystemExit(1)
        return

    if cmd == "append":
        raw = args.event
        if raw.startswith("@"):
            raw = Path(raw[1:]).read_text(encoding="utf-8")
        try:
            entry = AppAuditLedger(args.ledger).append(json.loads(raw))
        except AppAuditError as exc:
            print(f"error: {exc}", file=sys.stderr)
            raise SystemExit(2)
        print(json.dumps({"seq": entry["record"]["seq"], "entry_hash": entry["entry_hash"]}))
        return

    if cmd == "mirror":
        ledger = AppAuditLedger(args.ledger)
        cfg = _config(args.config)
        if args.from_file:
            incoming = _read_jsonl(args.from_file)
            source = Path(args.from_file).name
        else:
            last_seq, _ = ledger.anchor()
            try:
                incoming = pull_entries(args.url, token_env=args.token_env, after_seq=last_seq)
            except PullError as exc:
                print(f"error: {exc}", file=sys.stderr)
                raise SystemExit(2)
            source = "app"
        res = ledger.mirror(incoming, allow_start_mid_chain=args.start_mid_chain)
        alerts = mirror_alerts(res, source)
        brk = chain_alert(ledger.verify(), ledger.path.name)
        if brk is not None:
            alerts.insert(0, brk)
        alerts += scan(ledger.records(), cfg)
        alerts = owner_safe_actions(alerts, cfg)
        out = {"mirror": res, "alerts": [a.to_dict() for a in alerts]}
        sent = _send(alerts, args)
        if sent is not None:
            out["alerts_sent"] = sent
        print(json.dumps(out, indent=2))
        if not res["chain_ok"] or brk is not None:
            raise SystemExit(1)
        return

    if cmd == "scan":
        ledger = AppAuditLedger(args.ledger)
        cfg = _config(args.config)
        verification = ledger.verify()
        alerts = scan(ledger.records(), cfg)
        brk = chain_alert(verification, ledger.path.name)
        if brk is not None:
            alerts.insert(0, brk)
        alerts = owner_safe_actions(alerts, cfg)
        out: Dict[str, Any] = {"chain": verification, "alerts": [a.to_dict() for a in alerts]}
        sent = _send(alerts, args)
        if sent is not None:
            out["alerts_sent"] = sent
        print(json.dumps(out, indent=2))
        if brk is not None or (args.fail_on and severity_at_least(alerts, args.fail_on)):
            raise SystemExit(1)
        return

    if cmd == "export":
        try:
            manifest = export_incident(
                args.ledger, args.out, prepared_by=args.prepared_by,
                since=args.since, until=args.until,
                config=_config(args.config), sign_key=args.sign_key,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            raise SystemExit(2)
        print(json.dumps(manifest, indent=2))
        if not manifest["ledger_intact"]:
            raise SystemExit(1)
        return
