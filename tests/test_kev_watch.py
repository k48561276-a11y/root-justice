"""Dedicated offline tests for CISA KEV JSON/CSV matching, patched-version quietness & staleness."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from artex_antidote import kev_watch


SAMPLE_KEV_JSON = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.01",
    "dateReleased": "2026-12-01T00:00:00Z",
    "vulnerabilities": [
        {
            "cveID": "CVE-2025-29635",
            "vendorProject": "D-Link",
            "product": "DIR-823X",
            "vulnerabilityName": "D-Link DIR-823X Command Injection",
            "dateAdded": "2025-05-01",
            "dueDate": "2025-05-22",
            "requiredAction": "Apply mitigations or discontinue use if EoL.",
            "knownRansomwareCampaignUse": "Known",
            "fixedVersion": "2.0.0",
        },
        {
            "cveID": "CVE-2026-24858",
            "vendorProject": "Fortinet",
            "product": "FortiOS",
            "vulnerabilityName": "Fortinet FortiOS Auth Bypass",
            "dateAdded": "2026-01-15",
            "dueDate": "2026-01-18",
            "requiredAction": "Upgrade to patched firmware.",
            "knownRansomwareCampaignUse": "Unknown",
            "fixedVersion": "7.4.5",
        },
    ],
}


class TestKevWatchJsonStaleAndQuiet(unittest.TestCase):
    def test_matches_local_kev_json_and_prioritizes_ransomware(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kev_json = root / "kev.json"
            kev_json.write_text(json.dumps(SAMPLE_KEV_JSON), encoding="utf-8")
            inv = root / "inventory.json"
            inv.write_text(
                json.dumps(
                    {
                        "assets": [
                            {"vendor": "Fortinet", "product": "FortiOS", "version": "7.4.1"},
                            {"vendor": "D-Link", "product": "DIR-823X", "version": "1.0.4"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            res = kev_watch.watch(
                inv,
                kev_file=kev_json,
                now_utc=datetime(2026, 12, 3, tzinfo=timezone.utc),
            )
            self.assertEqual(res["match_count"], 2)
            self.assertFalse(res["kev_feed_stale"])
            self.assertEqual(res["warnings"], [])
            # Known ransomware campaign item sorts first
            self.assertEqual(res["alerts"][0]["cve"], "CVE-2025-29635")
            self.assertEqual(res["alerts"][1]["cve"], "CVE-2026-24858")

    def test_patched_versions_and_patched_cves_stay_quiet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kev_json = root / "kev.json"
            kev_json.write_text(json.dumps(SAMPLE_KEV_JSON), encoding="utf-8")
            inv = root / "inventory.json"
            inv.write_text(
                json.dumps(
                    {
                        "assets": [
                            # Patched by version >= fixedVersion (7.4.6 >= 7.4.5)
                            {"vendor": "Fortinet", "product": "FortiOS", "version": "7.4.6"},
                            # Patched explicitly by CVE list
                            {
                                "vendor": "D-Link",
                                "product": "DIR-823X",
                                "version": "1.0.4",
                                "patched_cves": ["CVE-2025-29635"],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            res = kev_watch.watch(
                inv,
                kev_file=kev_json,
                now_utc=datetime(2026, 12, 3, tzinfo=timezone.utc),
            )
            self.assertEqual(res["match_count"], 0)
            self.assertEqual(res["alerts"], [])

    def test_stale_kev_snapshot_triggers_explicit_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kev_json = root / "kev.json"
            kev_json.write_text(json.dumps(SAMPLE_KEV_JSON), encoding="utf-8")
            inv = root / "inventory.json"
            inv.write_text(json.dumps({"assets": []}), encoding="utf-8")

            # 18 days after 2026-12-01 (> 7 day default)
            res = kev_watch.watch(
                inv,
                kev_file=kev_json,
                now_utc=datetime(2026, 12, 19, tzinfo=timezone.utc),
            )
            self.assertTrue(res["kev_feed_stale"])
            self.assertIn("kev_feed_stale", res["warnings"])


if __name__ == "__main__":
    unittest.main()
