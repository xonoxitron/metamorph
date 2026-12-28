"""Tests for dossier initialization, profiles, gates, chain, hypotheses, audit, verify, score, render, memory."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import types
import unittest
from typing import Any
from unittest import mock

from _helpers import REPO, _HermeticTestCase, fill_dossier, mm


class InitValidateTests(_HermeticTestCase):
    def test_version_long_and_short(self) -> None:
        rc, out, _ = self.run_cli(["--version"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), f"metamorph {mm.VERSION}")
        rc_short, out_short, _ = self.run_cli(["-V"])
        self.assertEqual(rc_short, 0)
        self.assertEqual(out_short.strip(), f"metamorph {mm.VERSION}")

    def test_init_scaffolds_and_validate_fails(self) -> None:
        d = self.make_tmp_dir() / "acme"
        rc, out, _ = self.run_cli(["init", str(d), "--name", "acme"])
        self.assertEqual(rc, 0)
        self.assertIn("templates:", out)
        for rel in (
            "dossier.json",
            "00-scope.md",
            "detection/detection.md",
            "disclosure/advisory.md",
            "retro.md",
        ):
            self.assertTrue((d / rel).exists(), f"missing {rel}")

        results = mm.check_dossier(d, strict=True)
        self.assertEqual(len(results), 16)
        self.assertEqual([r["gate"] for r in results if r["ok"]], ["manifest"])

        v_rc, v_out, _ = self.run_cli(["validate", str(d), "--strict"])
        self.assertEqual(v_rc, 1)
        self.assertIn("1/16 gates passed", v_out)

        vj_rc, vj_out, _ = self.run_cli(["validate", str(d), "--strict", "--json"])
        self.assertEqual(vj_rc, 1)
        vrep = json.loads(vj_out)
        self.assertEqual(vrep["schema"], "metamorph/validate-report@1")
        self.assertFalse(vrep["pass"])
        self.assertEqual(vrep["passed"], 1)
        self.assertEqual(vrep["total"], 16)

        a_rc, a_out, _ = self.run_cli(["audit", str(d), "--json"])
        self.assertEqual(a_rc, 1)
        audit = json.loads(a_out)
        self.assertEqual(audit["score"], 0)
        self.assertEqual(audit["total"], 100)
        self.assertFalse(audit["pass"])

    def test_init_profiles_and_target_prefill(self) -> None:
        with mock.patch("os.fsync", lambda _fd: None):
            for profile in ("generic", "web", "binary", "kernel", "cloud", "api"):
                with self.subTest(profile=profile):
                    d = self.make_tmp_dir() / f"prof-{profile}"
                    rc, out, _ = self.run_cli(
                        ["init", str(d), "--name", f"camp-{profile}", "--target", "TargetApp", "--profile", profile]
                    )
                    self.assertEqual(rc, 0)
                    self.assertIn(f"profile: {profile}", out)
                    manifest = json.loads((d / "dossier.json").read_text(encoding="utf-8"))
                    self.assertEqual(manifest["profile"], profile)
                    self.assertEqual(manifest["target"]["name"], "TargetApp")
                    tmap = json.loads((d / "target-map.json").read_text(encoding="utf-8"))
                    if profile == "kernel":
                        self.assertIn("kaslr", tmap.get("mitigations", {}))
                    elif profile in ("web", "api"):
                        self.assertIn("waf", tmap.get("mitigations", {}))
                    elif profile == "cloud":
                        self.assertIn("imdsv2", tmap.get("mitigations", {}))
                    elif profile == "binary":
                        self.assertEqual(tmap["surfaces"][0]["kind"], "binary")
                    # Known manifest vars like {{name}} are substituted while REPLACE remains.
                    adv = (d / "disclosure" / "advisory.md").read_text(encoding="utf-8")
                    self.assertNotIn("{{name}}", adv)
                    self.assertIn(f"camp-{profile}", adv)

        # Unknown profile rejected (argparse or cmd_init guard).
        code_bad, _, _ = self.run_cli_exit(
            ["init", str(self.make_tmp_dir() / "badp"), "--profile", "mars"]
        )
        self.assertEqual(code_bad, 2)

        from metamorph_lib import dossier as dossier_mod

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            dossier_mod.cmd_init(
                types.SimpleNamespace(
                    dir=str(self.make_tmp_dir() / "badp2"),
                    name="x",
                    target=None,
                    profile="invalid",
                    force=False,
                )
            )
        self.assertEqual(caught.exception.code, 2)

    def test_validate_explain_all_16_gates_and_errors(self) -> None:
        self.assertEqual(len(mm.GATE_EXPLANATIONS), 16)
        for idx, gate in enumerate(sorted(mm.GATE_EXPLANATIONS)):
            with self.subTest(gate=gate):
                if idx == 0:
                    rc_j, out_j, _ = self.run_cli(["validate", "--explain", gate, "--json"])
                else:
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc_j = mm.cmd_validate(
                            types.SimpleNamespace(explain=gate, json=True, dir=None, strict=False)
                        )
                    out_j = buf.getvalue()
                self.assertEqual(rc_j, 0)
                info = json.loads(out_j)
                self.assertEqual(info["gate"], gate)
                self.assertTrue(info["checks"])
                self.assertTrue(info["minimal_snippet"])

        rc_txt, out_txt, _ = self.run_cli(["validate", "--explain", "cvss"])
        self.assertEqual(rc_txt, 0)
        self.assertIn("gate:   cvss", out_txt)
        self.assertIn("minimal passing snippet:", out_txt)

        code_unk, _, err_unk = self.run_cli_exit(["validate", "--explain", "no-such-gate"])
        self.assertEqual(code_unk, 2)
        self.assertIn("unknown gate", err_unk)

        code_nodir, _, err_nodir = self.run_cli_exit(["validate"])
        self.assertEqual(code_nodir, 2)
        self.assertIn("requires a dossier", err_nodir)

    def test_init_non_empty_file_and_force_guards(self) -> None:
        tmp = self.make_tmp_dir()
        existing_file = tmp / "notadir"
        existing_file.write_text("x", encoding="utf-8")
        self.assertEqual(self.run_cli_exit(["init", str(existing_file)])[0], 1)

        d = tmp / "d"
        self.assertEqual(self.run_cli(["init", str(d), "--name", "d"])[0], 0)
        self.assertEqual(self.run_cli_exit(["init", str(d), "--name", "d"])[0], 1)
        self.assertEqual(self.run_cli(["init", str(d), "--name", "d", "--force"])[0], 0)

    def test_complete_dossier_passes_strict_and_validate_returns_int(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "acme")
        results = mm.check_dossier(d, strict=True)
        self.assertEqual(len(results), 16)
        self.assertEqual([r for r in results if not r["ok"]], [])
        rc, out, _ = self.run_cli(["validate", str(d), "--strict"])
        self.assertEqual(rc, 0)
        self.assertIn("16/16 gates passed", out)

        rc_j, out_j, _ = self.run_cli(["validate", str(d), "--strict", "--json"])
        self.assertEqual(rc_j, 0)
        self.assertTrue(json.loads(out_j)["pass"])

    def test_all_16_gates_fail_closed(self) -> None:
        def break_manifest(d: Any) -> None:
            (d / "dossier.json").write_text("{corrupt", encoding="utf-8")

        def break_scope(d: Any) -> None:
            (d / "00-scope.md").write_text("# Scope\n\nno auth line\n", encoding="utf-8")

        def break_map(d: Any) -> None:
            (d / "target-map.json").write_text(json.dumps({"components": []}), encoding="utf-8")

        def break_intel(d: Any) -> None:
            (d / "cve-map.json").write_text(
                json.dumps({"matches": [{"id": "CVE-2025-0001"}], "kev_sweep": {"checked": False}}),
                encoding="utf-8",
            )

        def break_provenance(d: Any) -> None:
            (d / "poc-provenance.json").write_text(
                json.dumps({"artifacts": [{"sha256": "not-a-hash", "source_url": ""}]}),
                encoding="utf-8",
            )

        def break_rootcause(d: Any) -> None:
            (d / "root-cause.md").write_text(
                "# Root cause\n\n## Statement\n\nREPLACE\n", encoding="utf-8"
            )

        def break_hypotheses(d: Any) -> None:
            (d / "hypotheses.json").write_text(json.dumps({"hypotheses": []}), encoding="utf-8")

        def break_validation(d: Any) -> None:
            (d / "lab-validation.md").write_text(
                "# Lab\n\n## Environment\n\nonly env\n", encoding="utf-8"
            )

        def break_novelty(d: Any) -> None:
            (d / "novelty-dossier.md").write_text(
                "# Novelty\n\n- Result: novel\n\n## Search log\n\n| # | Source | Query |\n"
                "|---|---|---|\n| 1 | NVD | x |\n",
                encoding="utf-8",
            )

        def break_disclosure(d: Any) -> None:
            (d / "cve-request.json").write_text(
                json.dumps({"cveMetadata": {"cveId": ""}, "containers": {"cna": {"affected": []}}}),
                encoding="utf-8",
            )

        def break_harden(d: Any) -> None:
            (d / "90-regression" / "test.sh").unlink()

        def break_weapon(d: Any) -> None:
            (d / "weaponization.md").write_text(
                "# Weaponization\n\n## ATT&CK map\n\n| Tactic | Technique |\n|---|---|\n\n"
                "## Burn list\n\n| Artifact | Removed by |\n|---|---|\n",
                encoding="utf-8",
            )

        def break_reliability(d: Any) -> None:
            (d / "lab-validation.md").write_text(
                "# Lab\n\n## Environment\n\nLinux\n\n## Reproducer\n\n`./run`\n\n"
                "## Reliability\n\nSuccess rate: 5/5\n",
                encoding="utf-8",
            )

        def break_cvss(d: Any) -> None:
            data = json.loads((d / "cve-request.json").read_text(encoding="utf-8"))
            del data["containers"]["cna"]["metrics"][0]["cvssV4_0"]["baseScore"]
            (d / "cve-request.json").write_text(json.dumps(data), encoding="utf-8")

        def break_chain(d: Any) -> None:
            (d / "chain.json").unlink()

        def break_traps(d: Any) -> None:
            tmap = json.loads((d / "target-map.json").read_text(encoding="utf-8"))
            tmap["url"] = "https://target.example"
            (d / "target-map.json").write_text(json.dumps(tmap), encoding="utf-8")

        breakers = [
            ("manifest", break_manifest),
            ("scope", break_scope),
            ("map", break_map),
            ("intel", break_intel),
            ("provenance", break_provenance),
            ("rootcause", break_rootcause),
            ("hypotheses", break_hypotheses),
            ("validation", break_validation),
            ("novelty", break_novelty),
            ("disclosure", break_disclosure),
            ("harden", break_harden),
            ("weapon", break_weapon),
            ("reliability", break_reliability),
            ("cvss", break_cvss),
            ("chain", break_chain),
            ("traps", break_traps),
        ]
        self.assertEqual(len(breakers), 16)
        tmp_base = self.make_tmp_dir()
        for gate_name, mutate in breakers:
            with self.subTest(gate=gate_name):
                d = fill_dossier(tmp_base / gate_name)
                mutate(d)
                by_gate = {r["gate"]: r["ok"] for r in mm.check_dossier(d, strict=True)}
                self.assertIn(gate_name, by_gate)
                self.assertFalse(by_gate[gate_name], f"expected gate {gate_name} to fail closed")

    def test_gate_boundary_failures_novelty_harden_weapon_advisory_cvss(self) -> None:
        from metamorph_lib import dossier as dossier_mod

        # Novelty boundary: 5 rows / 3 sources fails; 6 rows / 2 sources fails.
        for rows_n, srcs in ((5, ["NVD", "OSV", "GHSA"]), (6, ["NVD", "OSV"])):
            with self.subTest(novelty_boundary=(rows_n, len(srcs))):
                d = fill_dossier(self.make_tmp_dir() / f"nov_{rows_n}_{len(srcs)}")
                tbl = "\n".join(
                    f"| {i} | {srcs[i % len(srcs)]} | q{i} | 2026-01-01T00:00:00Z | 0 | ok |"
                    for i in range(rows_n)
                )
                (d / "novelty-dossier.md").write_text(
                    "# Novelty\n\n- Result: novel\n\n## Search log\n\n"
                    "| # | Source | Query | Timestamp | Hits | Notes |\n"
                    "|---|---|---|---|---|---|\n" + tbl + "\n",
                    encoding="utf-8",
                )
                by_gate = {r["gate"]: r["ok"] for r in mm.check_dossier(d, strict=True)}
                self.assertFalse(by_gate["novelty"])

        # Harden gate: placeholder-only regression file fails; missing detection file fails.
        d_reg_ph = fill_dossier(self.make_tmp_dir() / "reg_ph")
        (d_reg_ph / "90-regression" / "test.sh").write_text("#!/bin/sh\n# REPLACE\n", encoding="utf-8")
        self.assertFalse({r["gate"]: r["ok"] for r in mm.check_dossier(d_reg_ph, strict=True)}["harden"])

        d_det_empty = fill_dossier(self.make_tmp_dir() / "det_empty")
        (d_det_empty / "detection" / "sigma.yml").unlink()
        self.assertFalse({r["gate"]: r["ok"] for r in mm.check_dossier(d_det_empty, strict=True)}["harden"])

        # Weapon gate: partial sections (missing Burn list or placeholder TBD/N/A cells) fail.
        d_wpart = fill_dossier(self.make_tmp_dir() / "wpart")
        (d_wpart / "weaponization.md").write_text(
            "# Weaponization\n\n## ATT&CK map\n\n| Tactic | Technique |\n|---|---|\n"
            "| Execution | T1059 |\n\n## Burn list\n\n| Artifact | Removed by |\n|---|---|\n"
            "| TBD | N/A |\n",
            encoding="utf-8",
        )
        self.assertFalse({r["gate"]: r["ok"] for r in mm.check_dossier(d_wpart, strict=True)}["weapon"])

        # Disclosure gate: placeholder advisory.md fails; clean disclosure/advisory.md passes.
        d_adv = fill_dossier(self.make_tmp_dir() / "adv")
        (d_adv / "disclosure").mkdir(exist_ok=True)
        (d_adv / "disclosure" / "advisory.md").write_text("# Advisory\n\nREPLACE\n", encoding="utf-8")
        self.assertFalse({r["gate"]: r["ok"] for r in mm.check_dossier(d_adv, strict=True)}["disclosure"])
        (d_adv / "disclosure" / "advisory.md").write_text("# Advisory\n\nPatched in 4.2.2.\n", encoding="utf-8")
        self.assertTrue({r["gate"]: r["ok"] for r in mm.check_dossier(d_adv, strict=True)}["disclosure"])

        # CVSS 4.0 edge cases: NaN, out-of-range, bool, missing/mismatched baseSeverity, short vector.
        valid_vec = "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        bad_cvss_cases: list[dict[str, Any]] = [
            {"vectorString": "CVSS:4.0/AV:N", "baseScore": 8.6, "baseSeverity": "HIGH"},
            {"vectorString": valid_vec, "baseScore": True, "baseSeverity": "HIGH"},
            {"vectorString": valid_vec, "baseScore": float("nan"), "baseSeverity": "HIGH"},
            {"vectorString": valid_vec, "baseScore": 0.0, "baseSeverity": "LOW"},
            {"vectorString": valid_vec, "baseScore": 10.5, "baseSeverity": "CRITICAL"},
            {"vectorString": valid_vec, "baseScore": 8.6},
            {"vectorString": valid_vec, "baseScore": 8.6, "baseSeverity": "CRITICAL"},
            {"vectorString": valid_vec, "baseScore": 9.8, "baseSeverity": "HIGH"},
            {"vectorString": valid_vec, "baseScore": 5.0, "baseSeverity": "LOW"},
            {"vectorString": valid_vec, "baseScore": 2.0, "baseSeverity": "MEDIUM"},
        ]
        for idx, bad_cvss in enumerate(bad_cvss_cases):
            with self.subTest(cvss_case=idx):
                cve_obj = {"containers": {"cna": {"metrics": [{"cvssV4_0": bad_cvss}]}}}
                ok, _ = dossier_mod._has_valid_cvss4(cve_obj, "{}")
                self.assertFalse(ok)
        # Valid LOW / MEDIUM / HIGH / CRITICAL bands with matching FIRST.org CVSS 4.0 vectors pass,
        # while claiming inflated scores (e.g. 9.8 CRITICAL on a 1.0 LOW vector) fails closed!
        band_vectors = (
            ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0, "LOW"),
            ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 5.1, "MEDIUM"),
            ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.6, "HIGH"),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0, "CRITICAL"),
        )
        for vec_str, score, sev in band_vectors:
            cve_ok = {
                "containers": {
                    "cna": {
                        "metrics": [
                            {"cvssV4_0": {"vectorString": vec_str, "baseScore": score, "baseSeverity": sev}}
                        ]
                    }
                }
            }
            self.assertTrue(dossier_mod._has_valid_cvss4(cve_ok, "{}")[0])

        # Score inflation bypass is strictly rejected: 1.0 LOW vector claiming 9.8 CRITICAL fails!
        inflated = {
            "containers": {
                "cna": {
                    "metrics": [
                        {
                            "cvssV4_0": {
                                "vectorString": "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
                                "baseScore": 9.8,
                                "baseSeverity": "CRITICAL",
                            }
                        }
                    ]
                }
            }
        }
        ok_inf, msg_inf = dossier_mod._has_valid_cvss4(inflated, "{}")
        self.assertFalse(ok_inf)
        self.assertIn("disagrees with computed MacroVector score 1.0", msg_inf)

    def test_reliability_invalid_ratios_fail(self) -> None:
        for bad_rate in ("0/20", "25/20", "19/19"):
            with self.subTest(rate=bad_rate):
                d = fill_dossier(self.make_tmp_dir() / "rel")
                (d / "lab-validation.md").write_text(
                    f"# Lab\n\n## Environment\n\nLinux\n\n## Reproducer\n\n`./x`\n\n"
                    f"## Reliability\n\nSuccess rate: {bad_rate}\n",
                    encoding="utf-8",
                )
                by_gate = {r["gate"]: r["ok"] for r in mm.check_dossier(d, strict=True)}
                self.assertFalse(by_gate["reliability"])

    def test_backtick_tolerance_and_audit_rung_fallback(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "bt", rung=0)
        (d / "lab-validation.md").write_text(
            "# Lab\n\n## Environment\n\nLinux\n\n## Reproducer\n\n`./x`\n\n"
            "## Reliability\n\n- Rung: `3`\n- Success rate: `20/20`\n",
            encoding="utf-8",
        )
        nov = (d / "novelty-dossier.md").read_text(encoding="utf-8").replace(
            "Confidence: medium", "Confidence: `high`"
        )
        (d / "novelty-dossier.md").write_text(nov, encoding="utf-8")
        by_gate = {r["gate"]: r["ok"] for r in mm.check_dossier(d, strict=True)}
        self.assertTrue(by_gate["reliability"])

        rc, out, _ = self.run_cli(["audit", str(d), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["score"], 100)

        s_rc, s_out, _ = self.run_cli(["score", str(d)])
        self.assertEqual(s_rc, 0)
        scored = json.loads(s_out)
        self.assertEqual(scored["novelty_confidence"], "high")
        self.assertAlmostEqual(scored["reliability"], 1.0)

    def test_dossier_artifact_sha256_verified_and_malformed_rejected(self) -> None:
        from metamorph_lib import dossier as dossier_mod

        d = fill_dossier(self.make_tmp_dir() / "art")
        ev = d / "evidence"
        ev.mkdir()
        payload = b"ASAN crash trace\n"
        (ev / "asan.txt").write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        manifest = json.loads((d / "dossier.json").read_text(encoding="utf-8"))
        manifest["artifacts"] = [{"path": "evidence/asan.txt", "sha256": digest}]
        (d / "dossier.json").write_text(json.dumps(manifest), encoding="utf-8")
        by_gate = {r["gate"]: r for r in mm.check_dossier(d, strict=True)}
        self.assertTrue(by_gate["manifest"]["ok"])

        # Dossier-name prefix path form (`art/evidence/asan.txt`) also resolves safely.
        self.assertTrue(
            dossier_mod._verify_manifest_artifacts(
                d, {"artifacts": [{"path": "art/evidence/asan.txt", "sha256": digest}]}
            )[0]
        )

        # Malformed/escaping/missing artifact entries fail closed.
        for bad_arts in (
            "not-a-list",
            ["not-an-object"],
            [{"path": "", "sha256": digest}],
            [{"path": "evidence/asan.txt", "sha256": "short"}],
            [{"path": "../../outside.txt", "sha256": digest}],
            [{"path": "evidence/missing.txt", "sha256": digest}],
        ):
            with self.subTest(bad_arts=bad_arts):
                self.assertFalse(dossier_mod._verify_manifest_artifacts(d, {"artifacts": bad_arts})[0])

        (ev / "asan.txt").write_bytes(b"modified trace\n")
        by_gate_bad = {r["gate"]: r for r in mm.check_dossier(d, strict=True)}
        self.assertFalse(by_gate_bad["manifest"]["ok"])
        self.assertIn("SHA-256 mismatch", by_gate_bad["manifest"]["detail"])

    def test_disclosure_gate_enforces_cve51_datatype_and_version(self) -> None:
        for field, bad_val in (("dataType", "NOT_CVE_RECORD"), ("dataVersion", "5.0")):
            with self.subTest(field=field, bad_val=bad_val):
                d = fill_dossier(self.make_tmp_dir() / f"disc_{field}")
                cve = json.loads((d / "cve-request.json").read_text(encoding="utf-8"))
                cve[field] = bad_val
                (d / "cve-request.json").write_text(json.dumps(cve), encoding="utf-8")
                by_gate = {r["gate"]: r["ok"] for r in mm.check_dossier(d, strict=True)}
                self.assertFalse(by_gate["disclosure"])

    def test_hypotheses_jsonl_overrides_untouched_scaffold_hypotheses_json(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "hyp_jsonl")
        (d / "hypotheses.json").write_text(
            json.dumps({"hypotheses": [{"id": "H-000", "statement": "REPLACE"}]}),
            encoding="utf-8",
        )
        (d / "hypotheses.jsonl").write_text(
            json.dumps(
                {
                    "id": "H-101",
                    "statement": "frame_len integer overflow reaches stack buffer",
                    "primitive": "oob_write",
                    "probability": 0.9,
                    "impact": 4,
                    "reliability": 1.0,
                    "cost_hours": 1,
                    "status": "confirmed",
                    "evidence": ["evidence/asan.txt"],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        by_gate = {r["gate"]: r["ok"] for r in mm.check_dossier(d, strict=True)}
        self.assertTrue(by_gate["hypotheses"])

        rc, out, _ = self.run_cli(["audit", str(d), "--json"])
        self.assertEqual(rc, 0)
        audit = json.loads(out)
        self.assertEqual(audit["score"], 100)
        self.assertTrue(audit["pass"])

    def test_table_has_filled_row_resets_header_rejects_placeholders_and_fences(self) -> None:
        from metamorph_lib import dossier as dossier_mod

        two_empty_tables = (
            "| Tactic | Technique |\n"
            "|---|---|\n"
            "\n"
            "Notes between tables.\n"
            "\n"
            "| Artifact | Removed by |\n"
            "|---|---|\n"
        )
        self.assertFalse(dossier_mod._table_has_filled_row(two_empty_tables))

        # Placeholder / single-cell / fenced tables rejected.
        self.assertFalse(
            dossier_mod._table_has_filled_row("| A | B |\n|---|---|\n| - | foo |\n| TBD | N/A |\n")
        )
        self.assertFalse(
            dossier_mod._table_has_filled_row("```\n| A | B |\n|---|---|\n| real | row |\n```\n")
        )

        second_filled = two_empty_tables + "| payload.bin | process exit |\n"
        self.assertTrue(dossier_mod._table_has_filled_row(second_filled))


class AuditScoreCampaignTests(_HermeticTestCase):
    def test_complete_dossier_passes_audit_json_and_text(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "aud", rung=3)
        rc, out, _ = self.run_cli(["audit", str(d), "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(out)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["total"], 100)
        self.assertTrue(report["pass"])

        rc_txt, out_txt, _ = self.run_cli(["audit", str(d)])
        self.assertEqual(rc_txt, 0)
        self.assertIn("score 100/100", out_txt)

    def test_missing_weaponization_and_crash_only_fail_audit(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "w", rung=3)
        (d / "weaponization.md").unlink()
        self.assertEqual(self.run_cli(["audit", str(d)])[0], 1)

        d_crash = fill_dossier(self.make_tmp_dir() / "crash", rung=0)
        rc_c, out_c, _ = self.run_cli(["audit", str(d_crash), "--min-score", "90", "--json"])
        self.assertEqual(rc_c, 1)
        self.assertEqual(json.loads(out_c)["score"], 85)

    def test_score_missing_dossier_and_reliability_clamping(self) -> None:
        missing = self.make_tmp_dir() / "missing"
        self.assertEqual(self.run_cli_exit(["score", str(missing)])[0], 1)

        d = fill_dossier(self.make_tmp_dir() / "clamp")
        (d / "lab-validation.md").write_text(
            "# Lab\n\n## Environment\n\nLinux\n\n## Reproducer\n\n`./x`\n\n"
            "## Reliability\n\nSuccess rate: 25/20\n",
            encoding="utf-8",
        )
        rc, out, _ = self.run_cli(["score", str(d)])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["reliability"], 1.0)
        self.assertLessEqual(data["score"], 100.0)

    def test_status_next_and_run_all_advance_and_block_persistence(self) -> None:
        tmp = self.make_tmp_dir()
        d_fresh = tmp / "fresh"
        self.run_cli(["init", str(d_fresh), "--name", "fresh"])
        st_rc, st_out, _ = self.run_cli(["status", str(d_fresh), "--json"])
        self.assertEqual(st_rc, 0)
        rows = json.loads(st_out)
        self.assertEqual(rows[0]["key"], "M")
        self.assertIn("scope", rows[0]["missing"])
        self.assertEqual(self.run_cli(["status", str(d_fresh)])[0], 0)
        self.assertEqual(self.run_cli(["next", str(d_fresh)])[0], 1)

        # cmd_run on blocked dossier persists "blocked" status in dossier.json.
        rc_blk, out_blk, _ = self.run_cli(["run", str(d_fresh)])
        self.assertEqual(rc_blk, 1)
        self.assertIn("blocked by:", out_blk)
        fresh_manifest = json.loads((d_fresh / "dossier.json").read_text(encoding="utf-8"))
        self.assertEqual(fresh_manifest["stages"]["M"], "blocked")

        d_ok = fill_dossier(tmp / "ok")
        self.assertEqual(self.run_cli(["next", str(d_ok)])[0], 0)
        self.assertEqual(self.run_cli(["run", str(d_ok), "--dry-run"])[0], 0)
        self.assertEqual(self.run_cli(["run", str(d_ok), "--all"])[0], 0)
        manifest = json.loads((d_ok / "dossier.json").read_text(encoding="utf-8"))
        self.assertTrue(all(v == "complete" for v in manifest["stages"].values()))
        self.assertEqual(len(manifest["history"]), len(mm.STAGES))

        # Already complete dossier reports "all stages complete" in both next & run.
        rc_nd, out_nd, _ = self.run_cli(["next", str(d_ok)])
        self.assertEqual(rc_nd, 0)
        self.assertIn("all stages complete", out_nd)
        rc_rd, out_rd, _ = self.run_cli(["run", str(d_ok)])
        self.assertEqual(rc_rd, 0)
        self.assertIn("all stages complete", out_rd)

    def test_corrupt_dossier_never_overwritten(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "corrupt")
        corrupt_raw = '{"name": "acme", broken'
        (d / "dossier.json").write_text(corrupt_raw, encoding="utf-8")
        self.assertEqual(self.run_cli_exit(["run", str(d)])[0], 2)
        self.assertEqual((d / "dossier.json").read_text(encoding="utf-8"), corrupt_raw)
        with self.assertRaises(ValueError):
            mm.mark_stage_complete(d, "M")
        self.assertEqual((d / "dossier.json").read_text(encoding="utf-8"), corrupt_raw)

    def test_render_substitution_out_alias_json_escaping_and_traversal_blocked(self) -> None:
        tmp = self.make_tmp_dir()
        d = tmp / "d"
        d.mkdir()
        self.assertEqual(self.run_cli_exit(["render", str(d), "--template", "advisory"])[0], 1)

        (d / "dossier.json").write_text(
            json.dumps(
                {
                    "name": "acme",
                    "created": "2026-12-24T00:00:00Z",
                    "tags": ["web", "rce"],
                    "note": None,
                    "target": {"name": 'Acme "GW"\nline2', "build": "4.2.1"},
                }
            ),
            encoding="utf-8",
        )
        # Default output respects TEMPLATE_SUBDIRS (disclosure/advisory.md).
        self.assertEqual(self.run_cli(["render", str(d), "--template", "advisory"])[0], 0)
        self.assertTrue((d / "disclosure" / "advisory.md").is_file())

        # --out alias works identically to --output.
        out_md = d / "out.md"
        self.assertEqual(
            self.run_cli(["render", str(d), "--template", "advisory", "--out", str(out_md)])[0],
            0,
        )
        text = out_md.read_text(encoding="utf-8")
        self.assertIn("acme", text)
        self.assertNotIn("{{name}}", text)

        out_json = d / "cve-out.json"
        self.assertEqual(
            self.run_cli(
                ["render", str(d), "--template", "cve-request.json", "--output", str(out_json)]
            )[0],
            0,
        )
        parsed = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(parsed["containers"]["cna"]["affected"][0]["product"], 'Acme "GW"\nline2')

        # Unknown template & traversal blocked.
        self.assertEqual(self.run_cli_exit(["render", str(d), "--template", "nonexistent.md"])[0], 1)
        for bad_tmpl in ("/etc/passwd", "../../../etc/passwd", "../advisory.md", "sub/advisory.md"):
            with self.subTest(template=bad_tmpl):
                self.assertEqual(self.run_cli_exit(["render", str(d), "--template", bad_tmpl])[0], 2)


class ChainTests(_HermeticTestCase):
    @staticmethod
    def _mk_link(lid: str, rel: float = 0.9) -> dict[str, Any]:
        return {
            "id": lid,
            "layer": "L5",
            "boundary": "b",
            "primitive": "p",
            "consumer": "c",
            "detection": "d",
            "reliability": rel,
            "mitigations": [{"name": "ASLR", "status": "bypassed"}],
        }

    def test_valid_chain_and_cli_out_nowrite_flags(self) -> None:
        data = {"schema": "metamorph/chain@1", "links": [self._mk_link("L1")], "edges": []}
        errors, rel = mm.validate_chain(data)
        self.assertEqual(errors, [])
        self.assertAlmostEqual(rel, 0.9)

        d = fill_dossier(self.make_tmp_dir() / "ch")
        # --no-write skips chain-report.json creation.
        rc_nw, out_nw, _ = self.run_cli(["chain", str(d), "--no-write"])
        self.assertEqual(rc_nw, 0)
        self.assertIn("PASS:", out_nw)
        self.assertFalse((d / "chain-report.json").exists())

        # --out writes to custom path only.
        custom = self.make_tmp_dir() / "custom-chain.json"
        rc_out, out_j, _ = self.run_cli(["chain", str(d), "--out", str(custom), "--json"])
        self.assertEqual(rc_out, 0)
        self.assertTrue(json.loads(out_j)["pass"])
        self.assertTrue(custom.is_file())
        self.assertFalse((d / "chain-report.json").exists())

        # Default writes chain-report.json.
        rc_def, _, _ = self.run_cli(["chain", str(d), "--json"])
        self.assertEqual(rc_def, 0)
        self.assertTrue((d / "chain-report.json").exists())

        # Empty --out and mutual exclusion rejected.
        self.assertEqual(self.run_cli_exit(["chain", str(d), "--out", "   "])[0], 2)
        self.assertEqual(self.run_cli_exit(["chain", str(d), "--out", str(custom), "--no-write"])[0], 2)

        # Missing chain.json prints REJECT text and exits 1.
        (d / "chain.json").unlink()
        rc_miss, out_miss, _ = self.run_cli(["chain", str(d), "--no-write"])
        self.assertEqual(rc_miss, 1)
        self.assertIn("REJECT", out_miss)

    def test_unhandled_mitigation_cycle_duplicate_ids_and_invalid_edges(self) -> None:
        # Non-dict / wrong schema / empty links.
        self.assertTrue(mm.validate_chain("not-dict")[0])
        self.assertTrue(mm.validate_chain({"schema": "bad", "links": []})[0])

        # Duplicate link ID, non-dict link, missing fields, non-list/non-dict mitigations, bad edges.
        bad_chain: dict[str, Any] = {
            "schema": "wrong/schema",
            "links": [
                "not-a-dict",
                {
                    "id": "L1",
                    "layer": "L5",
                    "boundary": "",
                    "primitive": "p",
                    "consumer": "c",
                    "detection": "d",
                    "reliability": 0.8,
                    "mitigations": ["not-obj", {"name": "", "status": "unknown"}],
                },
                {
                    "id": "L1",
                    "layer": "L5",
                    "boundary": "b",
                    "primitive": "p",
                    "consumer": "c",
                    "detection": "d",
                    "reliability": 0.8,
                    "mitigations": "not-list",
                },
            ],
            "edges": "not-a-list",
        }
        errs, _ = mm.validate_chain(bad_chain)
        joined = "\n".join(errs)
        self.assertIn("schema must be", joined)
        self.assertIn("not an object", joined)
        self.assertIn("duplicate link id: L1", joined)
        self.assertIn("missing boundary", joined)
        self.assertIn("mitigation missing name", joined)
        self.assertIn("unhandled", joined)
        self.assertIn("no mitigations list", joined)
        self.assertIn("edges is not a list", joined)

        # Cycle + invalid edge + low reliability.
        cyc = {
            "schema": "metamorph/chain@1",
            "links": [self._mk_link("L1", 0.8), self._mk_link("L2", 0.8)],
            "edges": [["L1", "L2"], ["L2", "L1"], ["L1", "GHOST"], ["only-one"]],
        }
        cyc_errs, _ = mm.validate_chain(cyc)
        self.assertTrue(any("cycle" in e for e in cyc_errs))
        self.assertTrue(any("invalid edge" in e for e in cyc_errs))

        low = {"schema": "metamorph/chain@1", "links": [self._mk_link("L1", 0.2)], "edges": []}
        self.assertTrue(any("below minimum" in e for e in mm.validate_chain(low)[0]))

    def test_deep_2500_node_chain_iterative_dfs_no_recursion_error(self) -> None:
        n = 2500
        links = [self._mk_link(f"L{i}", 1.0) for i in range(n)]
        edges = [[f"L{i}", f"L{i + 1}"] for i in range(n - 1)]
        errs, prod = mm.validate_chain(
            {"schema": "metamorph/chain@1", "links": links, "edges": edges}
        )
        self.assertEqual(errs, [])
        self.assertAlmostEqual(prod, 1.0)

        # Adding back-edge creates cycle detected cleanly without RecursionError.
        edges.append([f"L{n - 1}", "L0"])
        cyc_errs, _ = mm.validate_chain(
            {"schema": "metamorph/chain@1", "links": links, "edges": edges}
        )
        self.assertTrue(any("cycle" in e for e in cyc_errs))

    def test_null_fields_disconnected_and_invalid_reliabilities_rejected(self) -> None:
        null_chain = {
            "schema": "metamorph/chain@1",
            "links": [
                {
                    "id": None,
                    "layer": None,
                    "boundary": None,
                    "primitive": None,
                    "consumer": None,
                    "detection": None,
                    "reliability": 0.9,
                    "mitigations": [{"name": None, "status": "bypassed"}],
                }
            ],
            "edges": [],
        }
        self.assertTrue(mm.validate_chain(null_chain)[0])

        no_edges = {
            "schema": "metamorph/chain@1",
            "links": [self._mk_link("L1"), self._mk_link("L2")],
            "edges": [],
        }
        self.assertTrue(any("no edges" in e for e in mm.validate_chain(no_edges)[0]))

        partial = {
            "schema": "metamorph/chain@1",
            "links": [self._mk_link("L1"), self._mk_link("L2"), self._mk_link("L3")],
            "edges": [["L1", "L2"]],
        }
        self.assertTrue(any("disconnected" in e and "L3" in e for e in mm.validate_chain(partial)[0]))

        for bad_rel in (-0.9, 1.5, float("nan"), float("inf"), True, "high"):
            with self.subTest(reliability=bad_rel):
                chain_bad = {
                    "schema": "metamorph/chain@1",
                    "links": [self._mk_link("L1", bad_rel)],  # type: ignore[arg-type]
                    "edges": [],
                }
                errs, prod = mm.validate_chain(chain_bad)
                self.assertTrue(errs)
                self.assertEqual(prod, 0.0)


class PortfolioTests(_HermeticTestCase):
    def test_ev_ranking_finiteness_and_empty_jsonl_fallback(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "hyp")
        (d / "hypotheses.json").write_text(
            json.dumps(
                {
                    "hypotheses": [
                        {
                            "id": "H-low",
                            "statement": "cheap",
                            "status": "open",
                            "probability": 0.2,
                            "impact": 2,
                            "reliability": 0.5,
                            "cost_hours": 8,
                        },
                        {
                            "id": "H-high",
                            "statement": "valuable",
                            "status": "confirmed",
                            "probability": 0.9,
                            "impact": 5,
                            "reliability": 0.9,
                            "cost_hours": 1,
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        (d / "hypotheses.jsonl").write_text("", encoding="utf-8")
        rows = mm.load_hypotheses(d)
        self.assertEqual(max(rows, key=mm.hypothesis_ev)["id"], "H-high")

        # Non-finite, negative, boolean, and non-numeric EV inputs return 0.0 safely.
        for bad_h in (
            {"probability": float("nan")},
            {"impact": float("inf")},
            {"probability": -0.5},
            {"reliability": True},
            {"cost_hours": "bad"},
        ):
            with self.subTest(bad_h=bad_h):
                self.assertEqual(mm.hypothesis_ev(bad_h), 0.0)

    def test_hypotheses_cli_filter_text_and_empty_error(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "hyp_cli")
        (d / "hypotheses.json").write_text(
            json.dumps(
                {
                    "hypotheses": [
                        {
                            "id": "H-1",
                            "statement": "a",
                            "status": "open",
                            "probability": 0.1,
                            "impact": 1,
                            "reliability": 0.5,
                            "cost_hours": 5,
                        },
                        {
                            "id": "H-2",
                            "statement": "b",
                            "status": "confirmed",
                            "probability": 0.9,
                            "impact": 5,
                            "reliability": 0.9,
                            "cost_hours": 1,
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        rc, out, _ = self.run_cli(["hypotheses", str(d), "--json", "--top", "1"])
        self.assertEqual(rc, 0)
        self.assertEqual([h["id"] for h in json.loads(out)], ["H-2"])
        rc_f, out_f, _ = self.run_cli(["hypotheses", str(d), "--status", "open", "--json"])
        self.assertEqual(rc_f, 0)
        self.assertEqual([h["id"] for h in json.loads(out_f)], ["H-1"])
        rc_t, out_t, _ = self.run_cli(["hypotheses", str(d)])
        self.assertEqual(rc_t, 0)
        self.assertIn("H-2", out_t)

        empty_d = self.make_tmp_dir()
        self.assertEqual(self.run_cli_exit(["hypotheses", str(empty_d)])[0], 2)


class VerifyTests(_HermeticTestCase):
    def test_complete_dossier_passes_verifier(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "v")
        rc, out, _ = self.run_cli(["verify", str(d), "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(out)
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["vetoes"], [])
        self.assertTrue((d / "verifier-report.json").exists())

    def test_missing_chain_rejects(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "vc")
        (d / "chain.json").unlink()
        self.assertEqual(self.run_cli(["verify", str(d)])[0], 1)

    def test_veto_confirmed_hypothesis_missing_evidence(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "ve")
        hyps = json.loads((d / "hypotheses.json").read_text(encoding="utf-8"))
        hyps["hypotheses"][0]["evidence"] = []
        (d / "hypotheses.json").write_text(json.dumps(hyps), encoding="utf-8")
        rc, out, _ = self.run_cli(["verify", str(d), "--json"])
        self.assertEqual(rc, 1)
        report = json.loads(out)
        self.assertEqual(report["verdict"], "REJECT")
        self.assertTrue(any(v["gate"] == "hypothesis evidence" for v in report["vetoes"]))

    def test_veto_missing_nearest_prior_art(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "vp")
        nov = (d / "novelty-dossier.md").read_text(encoding="utf-8")
        nov = nov.replace("## Nearest prior art\n\nnone\n", "## Nearest prior art\n\n")
        (d / "novelty-dossier.md").write_text(nov, encoding="utf-8")
        rc, out, _ = self.run_cli(["verify", str(d), "--json"])
        self.assertEqual(rc, 1)
        report = json.loads(out)
        self.assertEqual(report["verdict"], "REJECT")
        self.assertTrue(any(v["gate"] == "prior art" for v in report["vetoes"]))

    def test_verify_min_reliability_below_half(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "vr")
        chain = json.loads((d / "chain.json").read_text(encoding="utf-8"))
        chain["links"][0]["reliability"] = 0.4
        chain["links"][1]["reliability"] = 1.0
        (d / "chain.json").write_text(json.dumps(chain), encoding="utf-8")
        self.assertEqual(self.run_cli(["verify", str(d)])[0], 1)
        rc, out, _ = self.run_cli(["verify", str(d), "--min-reliability", "0.3", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["verdict"], "PASS")

    def test_verify_no_write_out_and_mutual_exclusion_flags(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "vflags")
        report_default = d / "verifier-report.json"

        rc_nw, out_nw, _ = self.run_cli(["verify", str(d), "--no-write"])
        self.assertEqual(rc_nw, 0)
        self.assertIn("verdict: PASS", out_nw)
        self.assertIn("all adversarial checks passed", out_nw)
        self.assertFalse(report_default.exists())

        nested_out = self.make_tmp_dir() / "deep" / "nested" / "report.json"
        rc_out, out_json, _ = self.run_cli(["verify", str(d), "--out", str(nested_out), "--json"])
        self.assertEqual(rc_out, 0)
        self.assertTrue(nested_out.is_file())
        self.assertEqual(json.loads(nested_out.read_text(encoding="utf-8"))["verdict"], "PASS")
        self.assertEqual(json.loads(out_json)["verdict"], "PASS")
        self.assertFalse(report_default.exists())

        for bad_out in ("", "   "):
            with self.subTest(bad_out=bad_out):
                code, _, err = self.run_cli_exit(["verify", str(d), "--out", bad_out])
                self.assertEqual(code, 2)
                self.assertIn("empty", err.lower())
        self.assertFalse(report_default.exists())

        code_mx, _, _ = self.run_cli_exit(
            ["verify", str(d), "--out", str(nested_out), "--no-write"]
        )
        self.assertEqual(code_mx, 2)

        from metamorph_lib import dossier as dossier_mod

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf), self.assertRaises(SystemExit) as caught:
            dossier_mod.cmd_verify(
                types.SimpleNamespace(
                    dir=str(d),
                    min_reliability=0.5,
                    json=False,
                    out=str(nested_out),
                    no_write=True,
                )
            )
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("mutually exclusive", err_buf.getvalue())

    def test_verify_vetoes_empty_or_whitespace_evidence(self) -> None:
        tmp_base = self.make_tmp_dir()
        for idx, bad_evidence in enumerate(([""], ["   "], "   ", [None], 123)):
            with self.subTest(evidence=bad_evidence):
                d = fill_dossier(tmp_base / f"ve_blank_{idx}")
                hyps = json.loads((d / "hypotheses.json").read_text(encoding="utf-8"))
                hyps["hypotheses"][0]["evidence"] = bad_evidence
                (d / "hypotheses.json").write_text(json.dumps(hyps), encoding="utf-8")
                report = mm.run_verify(d)
                self.assertEqual(report["verdict"], "REJECT")
                self.assertTrue(
                    any(v["gate"] == "hypothesis evidence" for v in report["vetoes"]),
                    f"expected hypothesis evidence veto for {bad_evidence!r}",
                )

        for idx, good_evidence in enumerate(("evidence/asan.txt", {"file": "evidence/asan.txt"})):
            with self.subTest(good_evidence=good_evidence):
                d_ok = fill_dossier(tmp_base / f"ve_ok_{idx}")
                hyps = json.loads((d_ok / "hypotheses.json").read_text(encoding="utf-8"))
                hyps["hypotheses"][0]["evidence"] = good_evidence
                (d_ok / "hypotheses.json").write_text(json.dumps(hyps), encoding="utf-8")
                self.assertEqual(mm.run_verify(d_ok)["verdict"], "PASS")


class MemoryTests(_HermeticTestCase):
    def test_add_and_query_asserts_stdout_json_and_unicode_escapes(self) -> None:
        d = self.make_tmp_dir()
        (d / "dossier.json").write_text(json.dumps({"name": "acme"}), encoding="utf-8")
        self.assertEqual(
            self.run_cli(["memory", str(d), "--add", "dead-end", "udp path uses a different parser"])[0],
            0,
        )
        self.assertEqual(self.run_cli(["memory", str(d), "--add", "lesson", "tcp path validated"])[0], 0)
        # Write a raw line with JSON unicode escape \u0075dp ("udp") to verify escape-safe scan.
        with (d / "memory.jsonl").open("a", encoding="utf-8") as fh:
            fh.write('{"at":"2026-12-24T00:00:00Z","kind":"note","text":"\\u0075dp-escaped"}\n')

        rc, out, _ = self.run_cli(["memory", str(d), "--query", "udp"])
        self.assertEqual(rc, 0)
        self.assertIn("udp path uses a different parser", out)
        self.assertIn("udp-escaped", out)
        self.assertNotIn("tcp path validated", out)

        rc_j, out_j, _ = self.run_cli(["memory", str(d), "--kind", "dead-end", "--query", "udp", "--json"])
        self.assertEqual(rc_j, 0)
        rows = json.loads(out_j)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["kind"], "dead-end")

    def test_memory_limit_zero_and_errors(self) -> None:
        d = self.make_tmp_dir()
        (d / "dossier.json").write_text(json.dumps({"name": "acme"}), encoding="utf-8")
        self.run_cli(["memory", str(d), "--add", "note", "entry 1"])
        rc, out, _ = self.run_cli(["memory", str(d), "--limit", "0", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out), [])

        self.assertEqual(self.run_cli_exit(["memory", str(d), "--limit", "-1"])[0], 2)
        self.assertEqual(
            self.run_cli_exit(["memory", str(d / "missing-dir"), "--add", "note", "x"])[0], 1
        )


class NoveltyParseTests(_HermeticTestCase):
    def test_counts_rows_sources_skips_fences_and_handles_escaped_pipes(self) -> None:
        text = (
            "## Search log\n\n"
            "```markdown\n"
            "| # | Source | Query |\n|---|---|\n| 1 | FakeFenced | foo |\n"
            "```\n\n"
            "| # | Source | Query | Timestamp | Hits | Notes |\n"
            "|---|---|---|---|---|---|\n"
            "| 1 | NVD | `a\\|b` | 2026-01-01T00:00:00Z | 0 | ok |\n"
            "| 2 | OSV / GHSA | b | 2026-01-01T00:00:00Z | 1 | ok |\n"
            "| 3 | TBD | c | 2026-01-01T00:00:00Z | 0 | skip |\n"
            "| 4 | NVD | d | - | - | skip-no-ts-or-hits |\n\n"
            "## Next\n"
        )
        rows, sources = mm.parse_novelty_log(text)
        self.assertEqual(rows, 2)
        self.assertEqual(sources, {"nvd", "osv", "ghsa"})


class ExportTests(_HermeticTestCase):
    def test_export_all_three_targets_on_toylab_and_filled_dossier_roundtrip(self) -> None:
        tmp = self.make_tmp_dir()
        toy_dossier = REPO / "examples" / "toy-lab" / "dossier"

        # 1. ironforge-sarif on worked toy-lab dossier (multi-finding SARIF 2.1.0 + fingerprints + CVSS 4.0)
        sarif_out = tmp / "toy.sarif"
        rc_s, out_s, _ = self.run_cli(
            ["export", str(toy_dossier), "--target", "ironforge-sarif", "--out", str(sarif_out)]
        )
        self.assertEqual(rc_s, 0)
        self.assertIn("exported ironforge-sarif", out_s)
        sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        run0 = sarif["runs"][0]
        self.assertEqual(run0["tool"]["driver"]["name"], "METAMORPH")
        self.assertEqual(run0["tool"]["driver"]["version"], mm.VERSION)
        self.assertEqual(run0["tool"]["driver"]["semanticVersion"], mm.VERSION)
        self.assertTrue(run0["invocations"][0]["executionSuccessful"])
        res0 = run0["results"][0]
        self.assertEqual(res0["ruleId"], "CVE-2026-0001")
        self.assertEqual(res0["ruleIndex"], 0)
        self.assertEqual(res0["level"], "error")
        self.assertIn("metamorph/v1", res0["partialFingerprints"])
        self.assertIn("primaryLocationLineHash", res0["partialFingerprints"])
        loc0 = res0["locations"][0]["physicalLocation"]
        self.assertEqual(loc0["artifactLocation"]["uri"], "morphd.c")
        self.assertEqual(loc0["artifactLocation"]["uriBaseId"], "%SRCROOT%")
        self.assertEqual(loc0["region"]["startLine"], 40)
        self.assertIn("CWE-121", res0["properties"]["cweIds"])
        self.assertEqual(res0["properties"]["cvssV4_0"]["baseScore"], 8.6)
        self.assertEqual(res0["properties"]["cvssV4_0"]["macroVector"], "100200")
        # Multi-link chain on toy-lab emits > 1 result in SARIF 2.1.0!
        self.assertGreater(len(run0["results"]), 1)

        # 2. caisson-pov on worked toy-lab dossier (untrusted PoV seed respecting NO_AI_AUTHORED_SPECS)
        rc_c, out_c, _ = self.run_cli(
            ["export", str(toy_dossier), "--target", "caisson-pov", "--json"]
        )
        self.assertEqual(rc_c, 0)
        pov = json.loads(out_c)
        self.assertEqual(pov["schema"], "xonoxitron.caisson.pov-seed.v1")
        self.assertTrue(pov["untrusted_pov_input_only"])
        self.assertTrue(pov["no_ai_authored_specs"])
        self.assertEqual(pov["cve_id"], "CVE-2026-0001")
        self.assertEqual(pov["disclosure_date"], "2026-12-20")
        self.assertTrue(pov["target_purl"].startswith("pkg:"))
        self.assertIn("CWE-121", pov["cwe_ids"])
        self.assertIn("90-regression/run.sh", pov["regression_driver"])
        self.assertIn("mitigation-bypass:NX", pov["h1_bypass_mutations"])
        self.assertEqual(pov["suggested_max_input_bytes"], 65536)

        # 3. bounty-report-studio standalone companion export
        rc_brs, out_brs, _ = self.run_cli(
            ["export", str(toy_dossier), "--target", "bounty-report-studio", "--json"]
        )
        self.assertEqual(rc_brs, 0)
        brs = json.loads(out_brs)
        self.assertEqual(brs["cve"], "CVE-2026-0001")
        self.assertEqual(brs["programId"], "zdi_ghsa")
        self.assertIn("CWE-121", brs["cwe"])
        self.assertTrue(brs["cvss4"].startswith("CVSS:4.0/"))
        self.assertEqual(set(brs["cvss"]), {"AV", "AC", "PR", "UI", "S", "C", "I", "A"})
        self.assertGreaterEqual(len(brs["title"]), 10)
        self.assertTrue(brs["steps"])
        self.assertEqual(brs["sarifSource"]["toolName"], "METAMORPH")

        # 4. shearwall purple-team hardening export
        rc_sw, out_sw, _ = self.run_cli(
            ["export", str(toy_dossier), "--target", "shearwall", "--json"]
        )
        self.assertEqual(rc_sw, 0)
        sw = json.loads(out_sw)
        self.assertEqual(sw["schema"], "xonoxitron.shearwall.hardening-controls.v1")
        self.assertEqual(sw["finding"]["cve_id"], "CVE-2026-0001")
        self.assertEqual(sw["finding"]["cvss4_score"], 8.6)
        self.assertGreater(len(sw["mitigation_gaps"]), 0)
        self.assertGreater(len(sw["controls"]), 0)

        # 5. boresight export (deduplicated: primary CVE NOT duplicated in findings!) + round-trip
        d = fill_dossier(tmp / "src_dos")
        mm.append_memory(d, "prior-art", "H1#777 similar boundary overflow", source="test")
        mm.append_memory(d, "bypass", "bypassed header check", source="test")
        mm.append_memory(d, "note", "", source="test")
        (d / "variant-candidates.json").write_text(
            json.dumps(
                {
                    "schema": "metamorph/variant-candidates@1",
                    "matches": [
                        {"file": "src/other.c", "line": 77, "pattern": "frame_len", "text": "memcpy(buf, in, frame_len)"}
                    ],
                }
            ),
            encoding="utf-8",
        )
        bs_out = tmp / "mm-export.json"
        rc_b, out_b, _ = self.run_cli(
            ["export", str(d), "--target", "boresight", "--out", str(bs_out), "--json"]
        )
        self.assertEqual(rc_b, 0)
        bs_payload = json.loads(out_b)
        self.assertEqual(bs_payload["schema"], "xonoxitron.metamorph.prior-art.v1")
        self.assertEqual(bs_payload["source_engine"], f"metamorph/{mm.VERSION}")
        self.assertTrue(bs_payload["offline"])
        self.assertEqual(len(bs_payload["kev_and_cve_variants"]), 2)
        self.assertEqual(len(bs_payload["prior_art_reports"]), 1)
        self.assertEqual(len(bs_payload["defense_bypass_precedents"]), 1)
        # Primary CVE is NOT double-counted in findings; variant hit IS emitted as distinct finding.
        self.assertEqual(len(bs_payload["findings"]), 1)
        self.assertIsNone(bs_payload["findings"][0]["cve_id"])
        self.assertEqual(bs_payload["findings"][0]["target"], "src/other.c:77")
        self.assertEqual(len(bs_payload["often_chained_with"]), 2)

        # Multi-finding SARIF on `d` includes primary + 2 chain links + 1 variant + 1 correlated CVE!
        sarif_multi = mm.export_dossier(d, "ironforge-sarif")
        r_ids = [r["ruleId"] for r in sarif_multi["runs"][0]["results"]]
        self.assertIn("CVE-2026-99999", r_ids)
        self.assertIn("CVE-2026-99999::CHAIN-L1", r_ids)
        self.assertIn("CVE-2026-99999::VARIANT", r_ids)
        self.assertIn("CVE-2025-0001", r_ids)

        # Round-trip import into a freshly initialized dossier passes Stage E intel gate!
        d_dst = tmp / "dst_dos"
        self.assertEqual(self.run_cli(["init", str(d_dst), "--name", "roundtrip"])[0], 0)
        rc_rt, out_rt, _ = self.run_cli(
            ["import-intel", str(d_dst), "--from-boresight", str(bs_out), "--json"]
        )
        self.assertEqual(rc_rt, 0)
        self.assertEqual(json.loads(out_rt)["cve_matches_added"], 2)
        self.assertTrue({r["gate"]: r["ok"] for r in mm.check_dossier(d_dst, strict=False)}["intel"])

        # Also verify caisson-pov picks up bypass entries from memory.jsonl.
        pov_d = mm.export_dossier(d, "caisson-pov")
        self.assertIn("bypassed header check", pov_d["h1_bypass_mutations"])

    def test_export_fallbacks_severity_bands_and_errors(self) -> None:
        tmp = self.make_tmp_dir()
        d = tmp / "minimal"
        self.run_cli(["init", str(d), "--name", "min-case"])

        # Scaffolded dossier (no real CVE, no purl, no root-cause sink) falls back gracefully.
        pov_min = mm.export_dossier(d, "caisson-pov")
        self.assertTrue(pov_min["cve_id"].startswith("UNASSIGNED-"))
        self.assertTrue(pov_min["target_purl"].startswith("pkg:generic/"))
        self.assertEqual(pov_min["root_cause"], "min-case (min-case)")

        # Unassigned dossier emits primary finding in boresight `findings` (no double count).
        bs_min = mm.export_dossier(d, "boresight")
        self.assertEqual(len(bs_min["findings"]), 1)
        self.assertEqual(bs_min["findings"][0]["id"], "metamorph-min-case")

        # MEDIUM and LOW SARIF levels use exact computed CVSS 4.0 scores -> warning and note.
        for vec_str, sev, score, expected_level in (
            ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "MEDIUM", 5.1, "warning"),
            ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "LOW", 1.0, "note"),
        ):
            cve_obj = {
                "dataType": "CVE_RECORD",
                "dataVersion": "5.1",
                "cveMetadata": {"cveId": "CVE-2026-12345"},
                "containers": {
                    "cna": {
                        "title": "Sample bug",
                        "descriptions": [{"lang": "en", "value": "Detailed description"}],
                        "affected": [{"vendor": "V", "product": "P"}],
                        "metrics": [
                            {
                                "cvssV4_0": {
                                    "baseScore": score,
                                    "baseSeverity": sev,
                                    "vectorString": vec_str,
                                }
                            }
                        ],
                    }
                },
            }
            (d / "cve-request.json").write_text(json.dumps(cve_obj), encoding="utf-8")
            sarif = mm.export_dossier(d, "ironforge-sarif")
            self.assertEqual(sarif["runs"][0]["results"][0]["level"], expected_level)
            self.assertEqual(
                sarif["runs"][0]["results"][0]["properties"]["security-severity"],
                f"{score:.1f}",
            )

        # Error handling: non-dossier, invalid target, empty --out.
        self.assertEqual(
            self.run_cli_exit(["export", str(tmp / "no-dossier"), "--target", "boresight"])[0], 2
        )
        self.assertEqual(
            self.run_cli_exit(["export", str(d), "--target", "boresight", "--out", "   "])[0], 2
        )
        with self.assertRaises(ValueError):
            mm.export_dossier(d, "invalid-target")


if __name__ == "__main__":
    unittest.main()
