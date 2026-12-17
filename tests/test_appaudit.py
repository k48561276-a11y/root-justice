"""Tests for the application audit trail (appaudit / appdetect / appwitness / appcli)."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from artex_antidote import appcli, cli, signing
from artex_antidote.appaudit import (
    REDACTED,
    AppAuditError,
    AppAuditLedger,
    chain_entries,
    email_fingerprint,
    looks_secret,
    sanitize_record,
    token_fingerprint,
)
from artex_antidote.appdetect import (
    AlertState,
    AppAlert,
    DetectorConfig,
    chain_alert,
    dispatch,
    mirror_alerts,
    owner_safe_actions,
    scan,
)
from artex_antidote import appwitness
from artex_antidote.appwitness import (
    PullError, check_url, export_incident, make_alert_poster, pull_entries, sign_alert_body,
)
from artex_antidote.evidence import GENESIS_HASH, EvidenceStore

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


def ts(sec: int) -> str:
    m, s = divmod(sec, 60)
    h, m = divmod(m, 60)
    return f"2026-12-17T{h:02d}:{m:02d}:{s:02d}.000Z"


def recs(*events):
    """Number events 1..n like a ledger would."""
    out = []
    for i, e in enumerate(events, 1):
        r = dict(e)
        r["seq"] = i
        r.setdefault("ts", ts(i))
        out.append(r)
    return out


class _Tmp(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name)
        self.path = str(self.dir / "app.jsonl")

    def tearDown(self):
        self._td.cleanup()


# --------------------------------------------------------------------------- #
# Ledger
# --------------------------------------------------------------------------- #
class LedgerTests(_Tmp):
    def _fill(self, n=3):
        led = AppAuditLedger(self.path)
        for i in range(n):
            led.append({"kind": "auth.sign_in", "ip": "198.51.100.7", "ts": ts(i)})
        return led

    def test_append_numbers_and_chains(self):
        led = self._fill(3)
        entries = led.entries()
        self.assertEqual([e["record"]["seq"] for e in entries], [1, 2, 3])
        self.assertEqual(entries[0]["prev_hash"], GENESIS_HASH)
        self.assertEqual(entries[1]["prev_hash"], entries[0]["entry_hash"])
        res = led.verify()
        self.assertTrue(res["intact"])
        self.assertEqual(res["verified_records"], 3)
        self.assertEqual(led.anchor(), (3, entries[-1]["entry_hash"]))

    def test_caller_seq_is_ignored(self):
        led = AppAuditLedger(self.path)
        e = led.append({"kind": "auth.sign_in", "seq": 99})
        self.assertEqual(e["record"]["seq"], 1)

    def test_evidence_store_can_verify_same_file(self):
        self._fill(2)
        self.assertTrue(EvidenceStore(self.path).verify_chain()["intact"])

    def _rewrite(self, fn):
        lines = Path(self.path).read_text(encoding="utf-8").splitlines()
        Path(self.path).write_text("\n".join(fn(lines)) + "\n", encoding="utf-8")

    def test_edit_detected(self):
        led = self._fill(3)
        self._rewrite(lambda ls: [ls[0], ls[1].replace("198.51.100.7", "198.51.100.8"), ls[2]])
        res = led.verify()
        self.assertFalse(res["intact"])
        self.assertEqual(res["broken_at_index"], 1)
        self.assertIn("edited", res["reason"])

    def test_delete_detected(self):
        led = self._fill(3)
        self._rewrite(lambda ls: [ls[0], ls[2]])
        self.assertFalse(led.verify()["intact"])

    def test_reorder_detected(self):
        led = self._fill(3)
        self._rewrite(lambda ls: [ls[1], ls[0], ls[2]])
        self.assertFalse(led.verify()["intact"])

    def test_bad_event_rejected(self):
        led = AppAuditLedger(self.path)
        with self.assertRaises(AppAuditError):
            led.append({"kind": "Not A Kind"})
        with self.assertRaises(AppAuditError):
            led.append({"kind": "auth.sign_in", "ip": "not-an-ip"})
        with self.assertRaises(AppAuditError):
            led.append({"kind": "auth.sign_in", "severity": "apocalyptic"})
        with self.assertRaises(AppAuditError):
            led.append({"kind": "auth.sign_in", "ts": "yesterday"})
        self.assertEqual(led.entries(), [])

    def test_unknown_but_wellformed_kind_accepted(self):
        led = AppAuditLedger(self.path)
        led.append({"kind": "billing.plan_change"})
        self.assertTrue(led.verify()["intact"])

    def test_concurrent_appends_keep_chain(self):
        import threading
        led = AppAuditLedger(self.path)
        threads = [threading.Thread(target=lambda: [led.append({"kind": "token.used"}) for _ in range(10)])
                   for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        res = led.verify()
        self.assertTrue(res["intact"])
        self.assertEqual(res["verified_records"], 40)


# --------------------------------------------------------------------------- #
# Sanitizing: secrets never enter the ledger
# --------------------------------------------------------------------------- #
class SanitizeTests(unittest.TestCase):
    def test_secret_named_fields_redacted(self):
        clean, found = sanitize_record({
            "kind": "auth.sign_in", "password": "hunter2", "detail": {"api_key": "abc", "Authorization": "x"},
            "token_id": "home_camera_bridge", "token_in_url": True,
        })
        self.assertEqual(clean["password"], REDACTED)
        self.assertEqual(clean["detail"]["api_key"], REDACTED)
        self.assertEqual(clean["detail"]["Authorization"], REDACTED)
        self.assertEqual(clean["token_id"], "home_camera_bridge")
        self.assertIs(clean["token_in_url"], True)
        self.assertEqual(sorted(found), ["detail.Authorization", "detail.api_key", "password"])

    def test_secret_looking_values_redacted_anywhere(self):
        for value in (JWT, "Bearer abcdefgh12345678", "sk-ant-api03-abcdefghijklmnopqrstuv",
                      "ghp_abcdefghijklmnopqrstuvwxyz", "a" * 20 + "0123456789abcdef" * 2,
                      "Q2xhdWRlUm9vdEp1c3RpY2VUZXN0U2VjcmV0VmFsdWUxMjM0NTY3OA"):
            clean, found = sanitize_record({"kind": "x.y", "note": f"got {value}"})
            self.assertEqual(clean["note"], REDACTED, value)
            self.assertEqual(found, ["note"])

    def test_innocent_values_kept(self):
        long_route = "/api/member-cameras/helper/pair/confirm-device-registration-step"
        rec = {"kind": "x.y", "route": long_route,
               "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
               "body_sha256": "ab" * 32, "detail": {"payload_hash": "cd" * 32}}
        clean, found = sanitize_record(rec)
        self.assertEqual(found, [])
        self.assertEqual(clean["route"], long_route)
        self.assertEqual(clean["body_sha256"], "ab" * 32)
        self.assertFalse(looks_secret("averyveryverylongwordwithoutanydigitsatallinsideittoday"))

    def test_query_string_stripped_and_email_fingerprinted(self):
        clean, _ = sanitize_record({"kind": "x.y", "route": "/api/spatial/cctv?token=abc#frag",
                                    "actor": {"email": "Quasar@Example.com"},
                                    "target": {"user_email": "m@example.com"}, "note": "a@b.co"})
        self.assertEqual(clean["route"], "/api/spatial/cctv")
        self.assertNotIn("email", clean["actor"])
        self.assertEqual(clean["actor"]["email_hash"], email_fingerprint("quasar@example.com"))
        self.assertEqual(clean["target"]["user_email_hash"], email_fingerprint("m@example.com"))
        self.assertEqual(clean["note"], email_fingerprint("a@b.co"))

    def test_floats_and_bad_shapes_refused(self):
        with self.assertRaises(AppAuditError):
            sanitize_record({"kind": "x.y", "score": 1.5})
        with self.assertRaises(AppAuditError):
            sanitize_record({"a": {"b": {"c": {"d": {"e": 1}}}}})
        with self.assertRaises(AppAuditError):
            sanitize_record({"kind": "x.y", "obj": object()})
        with self.assertRaises(AppAuditError):
            sanitize_record(["not", "a", "dict"])

    def test_original_not_mutated_and_strings_capped(self):
        rec = {"kind": "x.y", "password": "p", "ua": "u" * 2000}
        clean, _ = sanitize_record(rec)
        self.assertEqual(rec["password"], "p")
        self.assertEqual(len(clean["ua"]), 512)

    def test_token_fingerprint_is_label_not_secret(self):
        fp = token_fingerprint("super-secret-device-token")
        self.assertTrue(fp.startswith("tk_"))
        self.assertNotIn("secret", fp)
        self.assertFalse(looks_secret(fp))


# --------------------------------------------------------------------------- #
# Cross-language test vectors (docs/APP_AUDIT_CHAIN_SPEC.md)
# --------------------------------------------------------------------------- #
VECTOR_RECORDS = [
    {"seq": 1, "ts": "2026-12-17T16:00:00.000Z", "kind": "auth.sign_in", "ip": "203.0.113.10",
     "actor": {"user_id": "owner-1", "role": "owner"}, "route": "/api/me", "outcome": "ok"},
    {"seq": 2, "ts": "2026-12-17T16:00:05.000Z", "kind": "webhook.accepted", "provider": "twilio",
     "event_id": "SM0001", "route": "/api/twilio/sms-webhook", "outcome": "ok",
     "detail": {"note": "café ✓", "retry": False, "count": 2, "tags": ["a", None]}},
]


class VectorTests(unittest.TestCase):
    def test_vectors_match_spec(self):
        entries = chain_entries(VECTOR_RECORDS)
        got = [e["entry_hash"] for e in entries]
        spec = (Path(__file__).resolve().parent.parent / "docs" / "APP_AUDIT_CHAIN_SPEC.md").read_text(
            encoding="utf-8")
        for h in got:
            self.assertIn(h, spec, "spec test vectors are out of date")
        self.assertEqual(entries[1]["prev_hash"], got[0])


# --------------------------------------------------------------------------- #
# Mirror (off-site witness)
# --------------------------------------------------------------------------- #
class MirrorTests(_Tmp):
    def _app_chain(self, n=4):
        return chain_entries(recs(*[{"kind": "auth.sign_in", "ip": "203.0.113.1"} for _ in range(n)]))

    def test_mirror_fresh_then_incremental_and_duplicates(self):
        chain = self._app_chain(4)
        led = AppAuditLedger(self.path)
        r1 = led.mirror(chain[:2])
        self.assertEqual((r1["accepted"], r1["problems"], r1["last_seq"]), (2, [], 2))
        r2 = led.mirror(chain)  # overlap: 1-2 duplicates, 3-4 new
        self.assertEqual((r2["accepted"], r2["duplicates"]), (2, 2))
        self.assertTrue(r2["chain_ok"])
        self.assertTrue(led.verify()["intact"])
        # mirror lines are byte-identical to the app's entries
        self.assertEqual(led.entries(), chain)

    def test_unordered_input_is_sorted(self):
        chain = self._app_chain(3)
        led = AppAuditLedger(self.path)
        self.assertEqual(led.mirror(list(reversed(chain)))["accepted"], 3)

    def test_gap_detected(self):
        chain = self._app_chain(4)
        led = AppAuditLedger(self.path)
        led.mirror(chain[:2])
        res = led.mirror([chain[3]])
        self.assertEqual(res["problems"][0]["type"], "gap")
        self.assertFalse(res["chain_ok"])
        self.assertEqual(led.anchor()[0], 2)

    def test_edited_detected(self):
        chain = self._app_chain(2)
        chain[1]["record"]["ip"] = "203.0.113.99"
        res = AppAuditLedger(self.path).mirror(chain)
        self.assertEqual(res["accepted"], 1)
        self.assertEqual(res["problems"][0]["type"], "edited")

    def test_rewrite_of_witnessed_history_detected(self):
        chain = self._app_chain(3)
        led = AppAuditLedger(self.path)
        led.mirror(chain)
        # attacker rewrites seq 2 and recomputes the whole chain on the app host
        forged_recs = [dict(e["record"]) for e in chain]
        forged_recs[1]["ip"] = "198.51.100.66"
        forged = chain_entries(forged_recs)
        res = led.mirror(forged)
        self.assertEqual(res["problems"][0]["type"], "rewrite")
        self.assertEqual(res["problems"][0]["seq"], 2)

    def test_fork_detected(self):
        chain = self._app_chain(2)
        led = AppAuditLedger(self.path)
        led.mirror(chain)
        other = chain_entries(recs(*[{"kind": "x.y"} for _ in range(3)]), prev_hash="f" * 64)
        # seq 3 entry chained from a different history
        res = led.mirror([other[2]])
        self.assertEqual(res["problems"][0]["type"], "fork")

    def test_empty_mirror_must_start_at_genesis_unless_allowed(self):
        chain = self._app_chain(5)
        led = AppAuditLedger(self.path)
        res = led.mirror(chain[2:])
        self.assertEqual(res["problems"][0]["type"], "gap")
        self.assertEqual(led.entries(), [])
        res = led.mirror(chain[2:], allow_start_mid_chain=True)
        self.assertEqual(res["accepted"], 3)
        v = led.verify()
        self.assertTrue(v["intact"])
        self.assertEqual(v["last_seq"], 5)
        self.assertEqual(led.anchor(), (5, chain[4]["entry_hash"]))
        again = led.mirror(chain)
        self.assertEqual((again["duplicates"], again["before_witness"], again["problems"]), (3, 2, []))

    def test_secret_in_record_is_stored_redacted(self):
        records = recs({"kind": "auth.sign_in"}, {"kind": "token.used", "detail": {"auth": JWT}},
                       {"kind": "auth.sign_out"})
        chain = chain_entries(records)
        led = AppAuditLedger(self.path)
        res = led.mirror(chain)
        self.assertEqual(res["accepted"], 3)
        self.assertTrue(res["chain_ok"])
        self.assertEqual(res["problems"][0]["type"], "secret_in_record")
        self.assertNotIn(JWT, Path(self.path).read_text(encoding="utf-8"))
        v = led.verify()
        self.assertTrue(v["intact"])
        self.assertEqual(v["redacted_entries"], 1)
        alerts = mirror_alerts(res, "tary")
        self.assertEqual(alerts[0].kind, "secret_logged")

    def test_bad_entries_refused(self):
        led = AppAuditLedger(self.path)
        res = led.mirror([{"record": {"kind": "x.y"}}])
        self.assertEqual(res["problems"][0]["type"], "bad_entry")
        bad = chain_entries([{"seq": 1, "ts": "nope", "kind": "x.y"}])
        self.assertEqual(led.mirror(bad)["problems"][0]["type"], "bad_entry")
        floaty = chain_entries([{"seq": 1, "ts": ts(1), "kind": "x.y", "n": 0.5}])
        self.assertEqual(led.mirror(floaty)["problems"][0]["type"], "bad_entry")
        self.assertEqual(led.entries(), [])

    def test_mirror_alerts_are_critical_for_tamper(self):
        alerts = mirror_alerts({"problems": [{"type": "rewrite", "seq": 4, "detail": "x"}]}, "tary")
        self.assertEqual((alerts[0].kind, alerts[0].severity), ("tamper_rewrite", "critical"))


# --------------------------------------------------------------------------- #
# Detectors
# --------------------------------------------------------------------------- #
OWNER = {"user_id": "owner-1", "role": "owner"}


def kinds(alerts):
    return [a.kind for a in alerts]


class DetectTests(unittest.TestCase):
    def cfg(self, **kw):
        base = {"owner_user_ids": ["owner-1"], "owner_known_ips": ["203.0.113.10"]}
        base.update(kw)
        return DetectorConfig.from_dict(base)

    def test_brute_force_by_ip_and_owner_account(self):
        events = [{"kind": "auth.sign_in_failed", "ip": "198.51.100.5", "target": OWNER} for _ in range(5)]
        alerts = scan(recs(*events), self.cfg())
        by = {a.kind: a for a in alerts}
        self.assertEqual(by["brute_force_ip"].severity, "high")
        self.assertEqual(by["brute_force_ip"].recommended_action, "block_ip")
        self.assertEqual(by["brute_force_account"].severity, "critical")
        self.assertEqual(by["brute_force_account"].recommended_action, "alert_owner")
        self.assertEqual(by["brute_force_ip"].evidence_seqs, [1, 2, 3, 4, 5])

    def test_spread_out_failures_do_not_fire(self):
        events = [{"kind": "auth.sign_in_failed", "ip": "198.51.100.5", "ts": ts(i * 700)} for i in range(6)]
        self.assertEqual(scan(recs(*events), self.cfg()), [])

    def test_fires_once_per_subject(self):
        events = [{"kind": "auth.sign_in_failed", "ip": "198.51.100.5"} for _ in range(12)]
        self.assertEqual(kinds(scan(recs(*events), self.cfg())).count("brute_force_ip"), 1)

    def test_password_spray(self):
        events = [{"kind": "auth.sign_in_failed", "ip": "198.51.100.9", "target": {"user_id": f"u{i}"}}
                  for i in range(4)]
        self.assertIn("password_spray", kinds(scan(recs(*events), self.cfg())))

    def test_owner_ip_is_never_blocked(self):
        events = [{"kind": "auth.sign_in_failed", "ip": "203.0.113.10", "target": {"user_id": "u2"}}
                  for _ in range(5)]
        a = [x for x in scan(recs(*events), self.cfg()) if x.kind == "brute_force_ip"][0]
        self.assertEqual(a.recommended_action, "review")
        events = [{"kind": "auth.sign_in_failed", "ip": "192.0.2.1"} for _ in range(5)]
        a = [x for x in scan(recs(*events), self.cfg(never_block_ips=["192.0.2.1"]))
             if x.kind == "brute_force_ip"][0]
        self.assertEqual(a.recommended_action, "review")

    def test_webhook_replay_and_forgery(self):
        events = [{"kind": "webhook.accepted", "provider": "vapi", "event_id": "call_1"},
                  {"kind": "webhook.accepted", "provider": "vapi", "event_id": "call_2"},
                  {"kind": "webhook.accepted", "provider": "vapi", "event_id": "call_1", "ip": "198.51.100.3"},
                  {"kind": "webhook.accepted", "provider": "twilio", "event_id": "call_1"}]
        events += [{"kind": "webhook.rejected", "provider": "twilio", "ip": "198.51.100.4"} for _ in range(10)]
        alerts = scan(recs(*events), self.cfg())
        replay = [a for a in alerts if a.kind == "webhook_replay"]
        self.assertEqual(len(replay), 1)
        self.assertEqual(replay[0].evidence_seqs, [1, 3])
        self.assertIn("webhook_forgery", kinds(alerts))

    def test_token_detectors(self):
        events = [{"kind": "token.rejected", "ip": "198.51.100.20", "token_id": "home_bridge"} for _ in range(5)]
        events += [{"kind": "token.used", "token_id": "owner_jwt", "token_in_url": True,
                    "route": "/api/spatial/cctv/home-still", "ip": "203.0.113.10"}] * 2
        events += [{"kind": "token.used", "token_id": "home_bridge", "ip": f"198.51.100.{30 + i}"} for i in range(3)]
        cfg = self.cfg(device_token_known_ips={"home_bridge": ["203.0.113.10"]})
        k = kinds(scan(recs(*events), cfg))
        self.assertIn("token_guessing", k)
        self.assertEqual(k.count("token_in_url"), 1)
        self.assertIn("token_shared_ips", k)
        self.assertEqual(k.count("token_unknown_ip"), 3)

    def test_owner_new_ip_and_takeover(self):
        events = [{"kind": "auth.sign_in", "ip": "203.0.113.10", "actor": OWNER},
                  {"kind": "auth.sign_in", "ip": "198.51.100.50", "actor": OWNER},
                  {"kind": "auth.sign_in", "ip": "198.51.100.50", "actor": OWNER},
                  {"kind": "auth.sign_in_failed", "ip": "192.0.2.77", "target": OWNER},
                  {"kind": "auth.sign_in", "ip": "192.0.2.77", "actor": OWNER}]
        alerts = scan(recs(*events), self.cfg())
        self.assertEqual(kinds(alerts).count("owner_new_ip"), 1)
        takeover = [a for a in alerts if a.kind == "owner_new_ip_after_failures"][0]
        self.assertEqual(takeover.severity, "critical")
        self.assertEqual(takeover.evidence_seqs, [4, 5])
        self.assertTrue(all(a.recommended_action == "alert_owner" for a in alerts))

    def test_owner_lockout_attempts(self):
        for ev in ({"kind": "auth.role_change", "target": {"user_id": "owner-1", "role_before": "owner",
                                                           "role_after": "member"}},
                   {"kind": "auth.user_disabled", "target": {"user_id": "owner-1"}},
                   {"kind": "auth.identity_unlinked", "target": {"user_id": "owner-1", "provider": "google"}},
                   {"kind": "auth.role_change", "target": {"user_id": "x", "role_before": "owner",
                                                           "role_after": "member"}}):
            alerts = scan(recs(ev), self.cfg())
            self.assertEqual(kinds(alerts), ["owner_lockout_attempt"], ev)
            self.assertEqual(alerts[0].severity, "critical")
            self.assertEqual(alerts[0].recommended_action, "alert_owner")

    def test_privilege_changes(self):
        esc = {"kind": "auth.role_change", "actor": OWNER,
               "target": {"user_id": "m1", "role_before": "member", "role_after": "admin"}}
        self.assertEqual(kinds(scan(recs(esc), self.cfg())), ["privilege_escalation"])
        demote = {"kind": "auth.role_change", "target": {"user_id": "m1", "role_before": "admin",
                                                         "role_after": "member"}}
        self.assertEqual(kinds(scan(recs(demote), self.cfg())), ["privileged_role_change"])
        plain = {"kind": "auth.role_change", "target": {"user_id": "m1", "role_before": "member",
                                                        "role_after": "case_client"}}
        self.assertEqual(scan(recs(plain), self.cfg()), [])
        keep = {"kind": "auth.role_change", "target": {"user_id": "owner-1", "role_before": "owner",
                                                       "role_after": "owner"}}
        self.assertNotIn("owner_lockout_attempt", kinds(scan(recs(keep), self.cfg())))

    def test_admin_action_by_non_owner(self):
        events = [{"kind": "admin.action", "actor": OWNER, "action": "approve_member"},
                  {"kind": "admin.action", "actor": {"user_id": "m9", "role": "member"}, "action": "deny_member"}]
        alerts = scan(recs(*events), self.cfg())
        self.assertEqual(kinds(alerts), ["admin_action_by_non_owner"])

    def test_alerts_sorted_most_severe_first(self):
        events = [{"kind": "token.used", "token_id": "t", "token_in_url": True},
                  {"kind": "auth.user_disabled", "target": {"user_id": "owner-1"}}]
        self.assertEqual(scan(recs(*events), self.cfg())[0].severity, "critical")

    def test_owner_safe_actions_never_contain_owner(self):
        cfg = self.cfg(never_block_ips=["192.0.2.9"])
        alerts = [AppAlert("x", "high", "s", ts(1), "block_ip", subject={"ip": "203.0.113.10"}),
                  AppAlert("x", "high", "s", ts(1), "block_ip", subject={"ips": ["192.0.2.9"]}),
                  AppAlert("x", "high", "s", ts(1), "disable_token", subject={"owner": True}),
                  AppAlert("x", "high", "s", ts(1), "block_ip", subject={"ip": "198.51.100.1"})]
        out = owner_safe_actions(alerts, cfg)
        self.assertEqual([a.recommended_action for a in out],
                         ["alert_owner", "alert_owner", "alert_owner", "block_ip"])

    def test_config_rejects_unknown_keys_and_loads_file(self):
        with self.assertRaises(ValueError):
            DetectorConfig.from_dict({"owner_ids": ["x"]})
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "c.json"
            p.write_text(json.dumps({"failed_sign_in_per_ip": "3", "owner_known_ips": ["1.2.3.4"]}))
            cfg = DetectorConfig.load(str(p))
            self.assertEqual(cfg.failed_sign_in_per_ip, 3)
            self.assertEqual(cfg.owner_known_ips, {"1.2.3.4"})

    def test_chain_alert(self):
        self.assertIsNone(chain_alert({"intact": True}))
        a = chain_alert({"intact": False, "reason": "edited", "broken_at_index": 3}, "tary.jsonl")
        self.assertEqual((a.kind, a.severity), ("chain_break", "critical"))

    def test_scan_tolerates_junk(self):
        self.assertEqual(scan([None, "x", {"kind": "auth.sign_in_failed"}, {"ts": "bad"}]), [])


class DispatchTests(unittest.TestCase):
    def _alerts(self):
        return [AppAlert("a", "critical", "s", ts(1), "alert_owner", subject={"n": 1}, evidence_seqs=[1]),
                AppAlert("b", "medium", "s", ts(2), "review", subject={"n": 2}, evidence_seqs=[2])]

    def test_min_severity_and_state_dedupe(self):
        sent = []
        with tempfile.TemporaryDirectory() as td:
            state_path = str(Path(td) / "s.json")
            r1 = dispatch(self._alerts(), lambda p: sent.append(p) or 200, AlertState(state_path))
            r2 = dispatch(self._alerts(), lambda p: sent.append(p) or 200, AlertState(state_path))
        self.assertEqual(r1, {"sent": 1, "failed": 0, "already_sent": 0})
        self.assertEqual(r2, {"sent": 0, "failed": 0, "already_sent": 1})
        self.assertEqual(sent[0]["alert"], "a")
        self.assertEqual(sent[0]["kind"], "app_security_alert")

    def test_failures_are_retried_next_time(self):
        with tempfile.TemporaryDirectory() as td:
            state = str(Path(td) / "s.json")

            def boom(_):
                raise OSError("down")
            self.assertEqual(dispatch(self._alerts(), boom, AlertState(state))["failed"], 1)
            self.assertEqual(dispatch(self._alerts(), lambda p: 500, AlertState(state))["failed"], 1)
            self.assertEqual(dispatch(self._alerts(), lambda p: True, AlertState(state))["sent"], 1)


# --------------------------------------------------------------------------- #
# Pull + incident export
# --------------------------------------------------------------------------- #
class WitnessTests(_Tmp):
    def test_url_rules(self):
        check_url("https://api.example.com/api/security/audit-chain")
        check_url("http://127.0.0.1:8080/x")
        for bad in ("http://api.example.com/x", "ftp://x/y", "https:///nohost", "file:///etc/passwd"):
            with self.assertRaises(PullError):
                check_url(bad)

    def test_pull_paginates_and_sends_token_header(self):
        chain = chain_entries(recs(*[{"kind": "x.y"} for _ in range(5)]))
        calls = []

        def fake(url, headers):
            calls.append((url, headers))
            after = int(url.split("after_seq=")[1].split("&")[0])
            page = [e for e in chain if e["record"]["seq"] > after][:2]
            return {"entries": page, "has_more": page and page[-1]["record"]["seq"] < 5}

        with mock.patch.dict(os.environ, {"RJ_T": "tok-value"}):
            got = pull_entries("https://app.example/audit", token_env="RJ_T", after_seq=0, get_json=fake, limit=2)
        self.assertEqual([e["record"]["seq"] for e in got], [1, 2, 3, 4, 5])
        self.assertEqual(calls[0][1]["Authorization"], "Bearer tok-value")
        self.assertIn("after_seq=2", calls[1][0])

    def test_pull_errors_never_echo_token(self):
        with mock.patch.dict(os.environ, {"RJ_T": "tok-SECRET-value"}):
            def boom(url, headers):
                raise RuntimeError(f"failed with {headers}")
            with self.assertRaises(PullError) as cm:
                pull_entries("https://app.example/a", token_env="RJ_T", after_seq=0, get_json=boom)
            self.assertNotIn("tok-SECRET-value", str(cm.exception))
            with self.assertRaises(PullError):
                pull_entries("https://app.example/a", token_env="RJ_T", after_seq=0,
                             get_json=lambda u, h: {"nope": 1})
            stuck = chain_entries(recs({"kind": "x.y"}))
            with self.assertRaises(PullError):
                pull_entries("https://app.example/a", token_env="RJ_T", after_seq=5,
                             get_json=lambda u, h: {"entries": stuck, "has_more": True})
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(PullError):
                pull_entries("https://app.example/a", token_env="RJ_MISSING", after_seq=0, get_json=lambda u, h: {})

    def test_alert_poster_signs_and_refuses_bad_setup(self):
        sent = []
        with mock.patch.dict(os.environ, {"RJ_S": "k"}):
            post = make_alert_poster("https://api.example/rj-alert", secret_env="RJ_S",
                                     post=lambda u, b, h: sent.append((b, h)) or 204, clock=lambda: 1700000000)
        self.assertEqual(post({"alert": "x"}), 204)
        body, headers = sent[0]
        self.assertEqual(headers["X-RJ-Timestamp"], "1700000000")
        self.assertEqual(headers["X-RJ-Signature"], sign_alert_body("k", body, 1700000000))
        self.assertNotEqual(headers["X-RJ-Signature"], sign_alert_body("k", body, 1700000001))
        unsigned = make_alert_poster("http://127.0.0.1:9/x", post=lambda u, b, h: sent.append((b, h)) or 200)
        unsigned({"alert": "y"})
        self.assertNotIn("X-RJ-Signature", sent[1][1])
        with self.assertRaises(PullError):
            make_alert_poster("http://hooks.example/x")
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(PullError):
                make_alert_poster("https://hooks.example/x", secret_env="RJ_NOPE")

    def _ledger(self):
        led = AppAuditLedger(self.path)
        led.append({"kind": "auth.sign_in", "ts": "2026-12-17T10:00:00.000Z", "actor": OWNER, "ip": "203.0.113.10"})
        for i in range(5):
            led.append({"kind": "auth.sign_in_failed", "ts": f"2026-12-17T12:00:0{i}.000Z",
                        "ip": "198.51.100.5", "target": OWNER})
        led.append({"kind": "auth.sign_out", "ts": "2026-12-17T20:00:00.000Z"})
        return led

    def test_export_incident_window_hashes_and_seal(self):
        self._ledger()
        key = str(self.dir / "k.bin")
        signing.generate_key(key)
        out = self.dir / "incident"
        m = export_incident(self.path, str(out), prepared_by="Quasar Alexander",
                            since="2026-12-17T11:00:00.000Z", until="2026-12-17T13:00:00.000Z",
                            config=DetectorConfig.from_dict({"owner_user_ids": ["owner-1"]}),
                            sign_key=key, timestamp="2026-12-17T21:00:00.000Z")
        self.assertEqual(m["event_count"], 5)
        self.assertEqual(m["seq_range"], [2, 6])
        self.assertTrue(m["ledger_intact"])
        self.assertTrue(m["signed"])
        for name, digest in m["files"].items():
            import hashlib
            self.assertEqual(hashlib.sha256((out / name).read_bytes()).hexdigest(), digest)
        alerts = json.loads((out / "alerts.json").read_text(encoding="utf-8"))
        self.assertIn("brute_force_account", [a["kind"] for a in alerts])
        self.assertTrue(signing.verify_file(str(out / "manifest.json"),
                                            str(out / "manifest.json.sig.json"), key))
        # events.jsonl lines re-verify against their own hashes
        from artex_antidote.evidence import _chain_hash
        for line in (out / "events.jsonl").read_text(encoding="utf-8").splitlines():
            e = json.loads(line)
            self.assertEqual(_chain_hash(e["prev_hash"], e["record"]), e["entry_hash"])

    def test_export_requires_person_and_flags_broken_ledger(self):
        self._ledger()
        with self.assertRaises(ValueError):
            export_incident(self.path, str(self.dir / "o"), prepared_by="  ")
        with self.assertRaises(FileNotFoundError):
            export_incident(str(self.dir / "missing.jsonl"), str(self.dir / "o"), prepared_by="Q")
        lines = Path(self.path).read_text(encoding="utf-8").splitlines()
        lines[2] = lines[2].replace("198.51.100.5", "198.51.100.6")
        Path(self.path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        m = export_incident(self.path, str(self.dir / "o"), prepared_by="Q")
        self.assertFalse(m["ledger_intact"])
        alerts = json.loads((self.dir / "o" / "alerts.json").read_text(encoding="utf-8"))
        self.assertEqual(alerts[0]["kind"], "chain_break")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
class CliTests(_Tmp):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch.object(sys, "argv", ["root-justice", *argv]), redirect_stdout(out), redirect_stderr(err):
            try:
                cli.main()
            except SystemExit as exc:
                code = exc.code or 0
        return code, out.getvalue(), err.getvalue()

    def test_append_verify_and_tamper_exit_code(self):
        code, out, _ = self.run_cli("app-audit", "append", "--ledger", self.path,
                                    "--event", json.dumps({"kind": "auth.sign_in", "password": "x"}))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["seq"], 1)
        self.assertNotIn('"x"', Path(self.path).read_text(encoding="utf-8"))
        self.assertEqual(self.run_cli("app-audit", "verify", "--ledger", self.path)[0], 0)
        Path(self.path).write_text(Path(self.path).read_text(encoding="utf-8").replace("sign_in", "sign_up"),
                                   encoding="utf-8")
        self.assertEqual(self.run_cli("app-audit", "verify", "--ledger", self.path)[0], 1)

    def test_append_bad_event_exit_2_and_event_file(self):
        self.assertEqual(self.run_cli("app-audit", "append", "--ledger", self.path,
                                      "--event", '{"kind": "x.y", "n": 1.5}')[0], 2)
        ev = self.dir / "ev.json"
        ev.write_text('{"kind": "auth.sign_out"}', encoding="utf-8")
        self.assertEqual(self.run_cli("app-audit", "append", "--ledger", self.path, "--event", f"@{ev}")[0], 0)

    def test_mirror_from_file_then_tamper(self):
        chain = chain_entries(recs(*[{"kind": "auth.sign_in_failed", "ip": "198.51.100.5"} for _ in range(5)]))
        src = self.dir / "app.export.jsonl"
        src.write_text("".join(json.dumps(e) + "\n" for e in chain), encoding="utf-8")
        mirror = str(self.dir / "mirror.jsonl")
        code, out, _ = self.run_cli("app-audit", "mirror", "--ledger", mirror, "--from-file", str(src))
        self.assertEqual(code, 0)
        res = json.loads(out)
        self.assertEqual(res["mirror"]["accepted"], 5)
        self.assertIn("brute_force_ip", [a["kind"] for a in res["alerts"]])
        forged_recs = [dict(e["record"]) for e in chain]
        forged_recs[0]["ip"] = "192.0.2.1"
        src.write_text("".join(json.dumps(e) + "\n" for e in chain_entries(forged_recs)), encoding="utf-8")
        code, out, _ = self.run_cli("app-audit", "mirror", "--ledger", mirror, "--from-file", str(src))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["alerts"][0]["kind"], "tamper_rewrite")

    def test_mirror_url_refuses_plain_http(self):
        code, _, err = self.run_cli("app-audit", "mirror", "--ledger", self.path, "--url", "http://evil.example/a")
        self.assertEqual(code, 2)
        self.assertIn("https", err)

    def test_scan_fail_on_and_webhook(self):
        led = AppAuditLedger(self.path)
        led.append({"kind": "auth.user_disabled", "target": {"user_id": "owner-1"}})
        cfgp = self.dir / "cfg.json"
        cfgp.write_text(json.dumps({"owner_user_ids": ["owner-1"]}), encoding="utf-8")
        posted = []
        fake = lambda url, body, headers: posted.append((url, body, headers)) or 200  # noqa: E731
        with mock.patch.object(appwitness, "_http_post_bytes", fake), \
                mock.patch.dict(os.environ, {"RJ_ALERT_SECRET": "s3cret-value"}):
            code, out, _ = self.run_cli("app-audit", "scan", "--ledger", self.path, "--config", str(cfgp),
                                        "--fail-on", "critical", "--webhook", "https://hooks.example/x",
                                        "--webhook-secret-env", "RJ_ALERT_SECRET",
                                        "--state", str(self.dir / "st.json"))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["alerts_sent"]["sent"], 1)
        self.assertNotIn("s3cret-value", out)
        url, body, headers = posted[0]
        self.assertEqual(json.loads(body)["alert"], "owner_lockout_attempt")
        self.assertEqual(headers["X-RJ-Signature"],
                         sign_alert_body("s3cret-value", body, int(headers["X-RJ-Timestamp"])))
        code, _, err = self.run_cli("app-audit", "scan", "--ledger", self.path,
                                    "--webhook", "http://hooks.example/x")
        self.assertEqual(code, 2)
        self.assertEqual(self.run_cli("app-audit", "scan", "--ledger", self.path, "--config", str(cfgp))[0], 0)

    def test_export_cli(self):
        AppAuditLedger(self.path).append({"kind": "auth.sign_in"})
        code, out, _ = self.run_cli("app-audit", "export", "--ledger", self.path, "--out",
                                    str(self.dir / "inc"), "--prepared-by", "Quasar")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["event_count"], 1)
        self.assertEqual(self.run_cli("app-audit", "export", "--ledger", self.path, "--out",
                                      str(self.dir / "inc2"), "--prepared-by", " ")[0], 2)


if __name__ == "__main__":
    unittest.main()
