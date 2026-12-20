"""Tests for Developer JSON API (/api/v1/stats), CLI audit-host AI flags, and Consumer quickstart."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.request
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from artex_antidote import cli
from artex_antidote.server import ShieldEngine, make_handler


class TestDeveloperStatsApi(unittest.TestCase):
    def test_api_v1_stats_returns_json_on_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ev_path = str(Path(tmp) / "evidence.jsonl")
            engine = ShieldEngine(evidence_path=ev_path, enforce=False)
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(engine))
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/stats", timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn("application/json", resp.headers.get("Content-Type", ""))
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertIn("total_events", data)
                    self.assertIn("flagged_events", data)
                    self.assertIn("chain_integrity", data)
                    self.assertFalse(data["enforce"])
            finally:
                httpd.shutdown()
                httpd.server_close()


class TestCliHostAuditAndQuickstart(unittest.TestCase):
    def test_audit_host_with_ai_ports_and_model_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkl = Path(tmp) / "demo.pkl"
            pkl.write_bytes(b"synthetic")
            buf = io.StringIO()
            with (
                patch("artex_antidote.cli.check_local_ports", return_value=[{"port": 8787, "listening": False}]),
                patch(
                    "artex_antidote.cli.check_exposed_ai_ports",
                    return_value=[{"port": 11434, "listening": False, "service_guess": "Ollama Local LLM API"}],
                ),
                patch.object(sys, "argv", ["root-justice", "audit-host", "--ai-ports", "--model", str(pkl)]),
                redirect_stdout(buf),
            ):
                cli.main()
            payload = json.loads(buf.getvalue())
            self.assertIn("artex_ports", payload)
            self.assertIn("ai_dev_ports", payload)
            self.assertEqual(len(payload["model_files"]), 1)
            self.assertEqual(payload["model_files"][0]["risk"], "high")

    def test_quickstart_renders_offline_dashboard_without_opening_browser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ev_path = Path(tmp) / "evidence.jsonl"
            out_html = Path(tmp) / "dash.html"
            buf = io.StringIO()
            with (
                patch(
                    "artex_antidote.cli.check_exposed_ai_ports",
                    return_value=[{"port": 11434, "listening": False, "service_guess": "Ollama Local LLM API"}],
                ),
                patch.object(
                    sys,
                    "argv",
                    [
                        "root-justice",
                        "quickstart",
                        "--evidence",
                        str(ev_path),
                        "--out",
                        str(out_html),
                        "--no-open",
                    ],
                ),
                redirect_stdout(buf),
            ):
                cli.main()
            self.assertTrue(out_html.is_file())
            html_text = out_html.read_text(encoding="utf-8")
            self.assertIn("Root Justice", html_text)
            self.assertIn("Radar Hound", html_text)
            self.assertIn("Local AI Host Audit &amp; Telemetry Homes", html_text)
            self.assertNotIn("<script", html_text.lower())
            self.assertIn("Quickstart check complete", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
