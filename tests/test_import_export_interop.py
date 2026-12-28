"""Cross-pillar interoperability tests: SARIF 2.1.0, SHEARWALL, BORESIGHT, and Bounty Report Studio."""

from __future__ import annotations

import json
import os
import unittest
from typing import Any

from _helpers import _can_create_symlink, _HermeticTestCase, fill_dossier, mm


class SarifAndShearwallImportTests(_HermeticTestCase):
    def test_import_intel_from_real_ironforge_and_shearwall_sarif(self) -> None:
        tmp = self.make_tmp_dir()
        d = tmp / "dos"
        self.assertEqual(self.run_cli(["init", str(d), "--name", "sarif-hunt"])[0], 0)

        sarif_doc: dict[str, Any] = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "IRONFORGE",
                            "semanticVersion": "0.4.0",
                            "rules": [
                                {
                                    "id": "TR39_BIDI_OVERRIDE",
                                    "fullDescription": {
                                        "text": "Trojan Source BiDi override (CVE-2021-42574, CWE-94)."
                                    },
                                    "defaultConfiguration": {"level": "error"},
                                    "properties": {"security-severity": "9.5", "tags": ["security"]},
                                },
                                {
                                    "id": "LOW_INFO_RULE",
                                    "defaultConfiguration": {"level": "note"},
                                    "properties": {"security-severity": "2.0"},
                                },
                                {
                                    "id": "ZERO_SCORE_RULE",
                                    "properties": {"security-severity": "0.0"},
                                },
                                {
                                    "id": "EXPLICIT_SEV_RULE",
                                    "properties": {"problem.severity": "high"},
                                },
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "TR39_BIDI_OVERRIDE",
                            "level": "error",
                            "message": {"text": "BiDi control detected in parser"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/auth.rs"},
                                        "region": {"startLine": 42},
                                    }
                                }
                            ],
                        },
                        {
                            # Reference rule strictly by ruleIndex (no ruleId) + logicalLocation only
                            "ruleIndex": 1,
                            "level": "note",
                            "message": {"text": "Low note via ruleIndex"},
                            "locations": [
                                {
                                    "logicalLocations": [
                                        {"name": "mod", "fullyQualifiedName": "app/mod/config"}
                                    ]
                                }
                            ],
                        },
                        {
                            "ruleId": "ZERO_SCORE_RULE",
                            "message": {"text": "Informational zero score"},
                        },
                        {
                            "ruleId": "EXPLICIT_SEV_RULE",
                            "message": {"text": "Explicit high severity finding"},
                        },
                        {
                            # Suppressed finding -> must be skipped
                            "ruleId": "TR39_BIDI_OVERRIDE",
                            "suppressions": [{"kind": "inSource"}],
                            "message": {"text": "Suppressed finding"},
                        },
                        {
                            # Non-fail kind -> must be skipped
                            "ruleId": "TR39_BIDI_OVERRIDE",
                            "kind": "pass",
                            "message": {"text": "Passed check"},
                        },
                    ],
                },
                {
                    "tool": {
                        "driver": {
                            "name": "SHEARWALL",
                            "version": "0.1.0",
                            "rules": [
                                {
                                    "id": "SW-KERN-001",
                                    "help": {"markdown": "Set sysctl kernel.kptr_restrict=2"},
                                    "properties": {
                                        "security-severity": "9.5",
                                        "kevPriority": True,
                                        "tags": ["security", "cisa-kev"],
                                    },
                                },
                                {
                                    "id": "SW-MANUAL-002",
                                    "properties": {"security-severity": "9.5"},
                                },
                                {
                                    "id": "SW-FALLBACK-003",
                                    "defaultConfiguration": {"level": "warning"},
                                },
                                {
                                    "id": "SW-NONE-004",
                                    "defaultConfiguration": {"level": "none"},
                                },
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "SW-KERN-001",
                            "level": "error",
                            "message": {"text": "Kernel pointer exposure linked to CVE-2024-1086"},
                            "properties": {"cveId": "CVE-2024-1086", "cweIds": ["CWE-200"]},
                        },
                        {
                            # kind="review" MUST be downgraded so manual checks don't seed fake criticals!
                            "ruleId": "SW-MANUAL-002",
                            "kind": "review",
                            "level": "note",
                            "message": {"text": "Manual verification needed"},
                        },
                        {
                            "ruleId": "SW-FALLBACK-003",
                            "message": {"text": "Warning fallback"},
                        },
                        {
                            "ruleId": "SW-NONE-004",
                            "message": {"text": "None level fallback"},
                        },
                        {
                            # Missing ruleId & ruleIndex -> synthetic ID + level fallback
                            "level": "error",
                            "message": {"text": "Unruled error finding"},
                        },
                    ],
                },
            ],
        }
        sarif_path = tmp / "combined.sarif"
        sarif_path.write_text(json.dumps(sarif_doc), encoding="utf-8")

        rc, out, _ = self.run_cli(["import-intel", str(d), "--from-sarif", str(sarif_path), "--json"])
        self.assertEqual(rc, 0)
        rep = json.loads(out)
        self.assertEqual(rep["source_schema"], "sarif-2.1.0")
        self.assertEqual(rep["skipped_suppressed"], 1)
        self.assertEqual(rep["skipped_non_fail"], 1)
        self.assertEqual(rep["review_results"], 1)
        self.assertEqual(rep["cve_matches_added"], 2)
        self.assertEqual(rep["kev_matches"], 1)
        self.assertGreater(rep["surfaces_added"], 0)
        self.assertGreater(rep["hypotheses_added"], 0)

        cmap = json.loads((d / "cve-map.json").read_text(encoding="utf-8"))
        cve_ids = {m["id"] for m in cmap["matches"]}
        self.assertEqual(cve_ids, {"CVE-2021-42574", "CVE-2024-1086"})
        self.assertEqual(cmap["kev_sweep"]["matches"], ["CVE-2024-1086"])

        # Re-importing in text mode deduplicates cleanly and prints summary.
        rc2, out2, _ = self.run_cli(["import-intel", str(d), "--from-sarif", str(sarif_path)])
        self.assertEqual(rc2, 0)
        self.assertIn("+0 CVE(s)", out2)

        # SARIF with zero CVEs records no_match cleanly.
        d2 = tmp / "dos_nocve"
        self.run_cli(["init", str(d2), "--name", "nocve"])
        nocve_sarif = tmp / "nocve.sarif"
        nocve_sarif.write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "Scanner", "rules": ["bad-rule"]}},
                            "results": [
                                "bad-result",
                                {
                                    "ruleId": "R1",
                                    "properties": {"security-severity": "not-a-num", "severity": "medium"},
                                    "message": {"text": "Medium finding without CVE"},
                                },
                            ],
                        },
                        "bad-run",
                    ],
                }
            ),
            encoding="utf-8",
        )
        rc_nc, _, _ = self.run_cli(["import-intel", str(d2), "--from-sarif", str(nocve_sarif)])
        self.assertEqual(rc_nc, 0)
        self.assertTrue({r["gate"]: r["ok"] for r in mm.check_dossier(d2, strict=False)}["intel"])

    def test_import_intel_from_shearwall_agent_report_and_errors(self) -> None:
        tmp = self.make_tmp_dir()
        d = tmp / "sw_dos"
        self.run_cli(["init", str(d), "--name", "sw-hunt"])

        sw_report = {
            "schema_version": "shearwall.agent-report/v1",
            "generated_at": "2026-12-28T12:00:00Z",
            "tool_version": "0.1.0",
            "tier": "t2-workstation-server",
            "profile": "strict",
            "posture_score": 74.5,
            "grade": "C",
            "priority_queue": [
                "ignored-non-dict",
                {"control_id": ""},
                {
                    "priority_rank": 1,
                    "control_id": "SW-KERN-001",
                    "title": "Restrict eBPF unprivileged access (CVE-2024-1086)",
                    "domain": "kernel",
                    "severity": "critical",
                    "observed": "kernel.unprivileged_bpf_disabled=0",
                    "expected": "kernel.unprivileged_bpf_disabled=1",
                    "source_refs": [{"id": "ref1", "cve": "CVE-2024-1086"}],
                },
                {
                    "priority_rank": 2,
                    "control_id": "SW-SSH-002",
                    "title": "Disable SSH password auth",
                    "domain": "ssh",
                    "severity": "high",
                    "observed": "PasswordAuthentication yes",
                    "expected": "PasswordAuthentication no",
                },
                {
                    "priority_rank": 3,
                    "control_id": "SW-LOG-003",
                    "title": "Enable auditd immutable mode",
                    "domain": "logging",
                    "severity": "low",
                    "observed": "mutable",
                    "expected": "-e 2",
                },
            ],
        }
        sw_path = tmp / "agent-report.json"
        sw_path.write_text(json.dumps(sw_report), encoding="utf-8")

        rc, out, _ = self.run_cli(["import-intel", str(d), "--from-shearwall", str(sw_path), "--json"])
        self.assertEqual(rc, 0)
        rep = json.loads(out)
        self.assertEqual(rep["source_schema"], "shearwall.agent-report/v1")
        self.assertEqual(rep["controls_imported"], 3)
        self.assertEqual(rep["cve_matches_added"], 1)
        self.assertEqual(rep["hypotheses_added"], 2)

        # Text output + dedup on second import.
        rc2, out2, _ = self.run_cli(["import-intel", str(d), "--from-shearwall", str(sw_path)])
        self.assertEqual(rc2, 0)
        self.assertIn("Grade C", out2)

        # Empty CVE shearwall report writes no_match.
        d_nocve = tmp / "sw_nocve"
        self.run_cli(["init", str(d_nocve), "--name", "sw-nocve"])
        sw_nocve = tmp / "sw_nocve.json"
        sw_nocve.write_text(
            json.dumps(
                {
                    "schema_version": "shearwall.agent-report/v1",
                    "tier": "t1",
                    "profile": "base",
                    "grade": "B",
                    "priority_queue": [
                        {"control_id": "SW-1", "title": "Fix perms", "severity": "low", "observed": "777", "expected": "600"}
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(["import-intel", str(d_nocve), "--from-shearwall", str(sw_nocve)])[0], 0)

        # Error handling: non-dossier, missing file, bad JSON, wrong schema, empty runs, non-list queue, symlink.
        self.assertEqual(
            self.run_cli_exit(["import-intel", str(tmp / "nope"), "--from-sarif", str(sw_path)])[0], 2
        )
        self.assertEqual(
            self.run_cli_exit(["import-intel", str(tmp / "nope"), "--from-shearwall", str(sw_path)])[0], 2
        )
        self.assertEqual(
            self.run_cli_exit(["import-intel", str(d), "--from-sarif", str(tmp / "missing.sarif")])[0], 2
        )
        bad_sarif = tmp / "bad.sarif"
        bad_sarif.write_text('{"runs": []}', encoding="utf-8")
        self.assertEqual(
            self.run_cli_exit(["import-intel", str(d), "--from-sarif", str(bad_sarif)])[0], 2
        )
        bad_sw = tmp / "bad_sw.json"
        bad_sw.write_text('{"schema_version": "wrong"}', encoding="utf-8")
        self.assertEqual(
            self.run_cli_exit(["import-intel", str(d), "--from-shearwall", str(bad_sw)])[0], 2
        )
        bad_sw2 = tmp / "bad_sw2.json"
        bad_sw2.write_text('{"schema_version": "shearwall.agent-report/v1", "priority_queue": "bad"}', encoding="utf-8")
        self.assertEqual(
            self.run_cli_exit(["import-intel", str(d), "--from-shearwall", str(bad_sw2)])[0], 2
        )
        bad_json = tmp / "broken.json"
        bad_json.write_text("{broken", encoding="utf-8")
        self.assertEqual(
            self.run_cli_exit(["import-intel", str(d), "--from-sarif", str(bad_json)])[0], 2
        )
        non_obj = tmp / "arr.json"
        non_obj.write_text("[1,2]", encoding="utf-8")
        self.assertEqual(
            self.run_cli_exit(["import-intel", str(d), "--from-sarif", str(non_obj)])[0], 2
        )
        if _can_create_symlink():
            sym = tmp / "sym.sarif"
            os.symlink(sw_path, sym)
            self.assertEqual(
                self.run_cli_exit(["import-intel", str(d), "--from-sarif", str(sym)])[0], 2
            )

        # Direct cmd_import_intel error when neither or multiple flags are passed.
        import contextlib
        import io
        import types

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            mm.cmd_import_intel(
                types.SimpleNamespace(dir=str(d), from_boresight=None, from_sarif=None, from_shearwall=None)
            )
        self.assertEqual(caught.exception.code, 2)


class ExportInteropEdgeTests(_HermeticTestCase):
    def test_bounty_report_studio_vector_mappings_epss_and_fallbacks(self) -> None:
        tmp = self.make_tmp_dir()
        for prof, cwe_id, expected_vec in (
            ("binary", "CWE-121", "re_hw"),
            ("generic", "CWE-327", "crypto"),
            ("ai", "CWE-94", "ai"),
            ("web", "CWE-89", "offsec"),
        ):
            with self.subTest(prof=prof, cwe=cwe_id):
                d = fill_dossier(tmp / f"brs_{prof}_{cwe_id}")
                manifest = json.loads((d / "dossier.json").read_text(encoding="utf-8"))
                manifest["profile"] = prof
                (d / "dossier.json").write_text(json.dumps(manifest), encoding="utf-8")
                cve = json.loads((d / "cve-request.json").read_text(encoding="utf-8"))
                cve["containers"]["cna"]["title"] = "Short"  # forces >=10 char title padding
                cve["containers"]["cna"]["problemTypes"] = [
                    {"descriptions": [{"lang": "en", "cweId": cwe_id, "description": "test"}]}
                ]
                (d / "cve-request.json").write_text(json.dumps(cve), encoding="utf-8")
                cmap = json.loads((d / "cve-map.json").read_text(encoding="utf-8"))
                cmap["matches"][0]["epss"] = 87.5  # percent -> 0.875
                cmap["matches"][0]["kev"] = True
                (d / "cve-map.json").write_text(json.dumps(cmap), encoding="utf-8")
                mm.append_memory(d, "note", "confirmed in lab", source="test")
                mm.append_memory(d, "note", "", source="test")

                brs = mm.export_dossier(d, "bounty-report-studio")
                self.assertEqual(brs["vector"], expected_vec)
                self.assertGreaterEqual(len(brs["title"]), 10)
                self.assertAlmostEqual(brs["epss"], 0.875)
                self.assertTrue(brs["kev"])
                self.assertGreaterEqual(len(brs["timeline"]), 2)

        # Minimal scaffolded dossier (no CVSS4 vector, no regressions) exports valid BRS & Shearwall!
        d_min = tmp / "min_exp"
        self.run_cli(["init", str(d_min), "--name", "min-exp"])
        brs_min = mm.export_dossier(d_min, "bounty-report-studio")
        self.assertEqual(brs_min["programId"], "hackerone")
        self.assertEqual(brs_min["cvss4"], "")
        self.assertEqual(set(brs_min["cvss"]), {"AV", "AC", "PR", "UI", "S", "C", "I", "A"})
        sw_min = mm.export_dossier(d_min, "shearwall")
        self.assertEqual(sw_min["schema"], "xonoxitron.shearwall.hardening-controls.v1")


if __name__ == "__main__":
    unittest.main()
