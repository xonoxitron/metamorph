"""Tests for FIRST.org CVSS v4.0 MacroVector calculator, CLI `cvss`, and strict dossier parity."""

from __future__ import annotations

import json
import unittest

from _helpers import _HermeticTestCase, fill_dossier, mm

# 45 official FIRST.org CVSS v4.0 reference vectors spanning Base (CVSS-B),
# Threat (CVSS-BT), Environmental (CVSS-BE / CVSS-BTE), Supplemental,
# Safety (MSI:S / MSA:S), AT:P, UI:P/A, and full 0.0..10.0 score spectrum.
REFERENCE_VECTORS: tuple[tuple[str, float, str, str, str], ...] = (
    # (vector, expected_score, expected_severity, expected_macro_vector, expected_nomenclature)
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0, "CRITICAL", "000100", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, "CRITICAL", "000200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.2, "CRITICAL", "010200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.2, "CRITICAL", "010200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.2, "CRITICAL", "010200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.7, "HIGH", "100200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.6, "HIGH", "100200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.7, "HIGH", "100200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.6, "HIGH", "100200", "CVSS-B"),
    ("CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.7, "HIGH", "100200", "CVSS-B"),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.6, "HIGH", "100200", "CVSS-B"),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5, "HIGH", "100200", "CVSS-B"),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.4, "HIGH", "100200", "CVSS-B"),
    ("CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.0, "HIGH", "200200", "CVSS-B"),
    ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0, "LOW", "212201", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0, "NONE", "002201", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 8.7, "HIGH", "001200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N", 8.7, "HIGH", "001200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 8.7, "HIGH", "001200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N", 6.9, "MEDIUM", "002201", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 6.9, "MEDIUM", "002201", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.3, "MEDIUM", "102201", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.1, "MEDIUM", "102201", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H", 7.9, "HIGH", "002101", "CVSS-B"),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 5.1, "MEDIUM", "102201", "CVSS-B"),
    ("CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 1.0, "LOW", "212201", "CVSS-B"),
    ("CVSS:4.0/AV:A/AC:H/AT:N/PR:H/UI:A/VC:H/VI:L/VA:L/SC:L/SI:N/SA:N", 4.4, "MEDIUM", "211200", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:P/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N", 8.7, "HIGH", "110100", "CVSS-B"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N", 9.9, "CRITICAL", "000100", "CVSS-B"),
    ("CVSS:4.0/AV:L/AC:L/AT:P/PR:H/UI:N/VC:N/VI:H/VA:L/SC:N/SI:N/SA:L", 5.7, "MEDIUM", "111200", "CVSS-B"),
    # Threat (CVSS-BT)
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A", 10.0, "CRITICAL", "000100", "CVSS-BT"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P", 9.3, "CRITICAL", "000110", "CVSS-BT"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U", 9.1, "CRITICAL", "000120", "CVSS-BT"),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 6.1, "MEDIUM", "100220", "CVSS-BT"),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", 7.3, "HIGH", "100210", "CVSS-BT"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:X", 10.0, "CRITICAL", "000100", "CVSS-B"),
    # Environmental (CVSS-BE) including Safety (MSI:S / MSA:S) and CR/IR/AR
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MSI:S/MSA:S", 10.0, "CRITICAL", "000000", "CVSS-BE"),
    ("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L/CR:L/IR:L/AR:L/MSI:S/MSA:S", 5.1, "MEDIUM", "212001", "CVSS-BE"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:L/IR:L/AR:L", 8.9, "HIGH", "000201", "CVSS-BE"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:M/IR:M/AR:M", 9.0, "CRITICAL", "000201", "CVSS-BE"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:L/VA:N/SC:H/SI:N/SA:L/CR:M/IR:L/AR:H/MAV:A/MAC:H/MAT:P", 4.1, "MEDIUM", "211101", "CVSS-BE"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MVC:N/MVI:N/MVA:N/MSC:N/MSI:N/MSA:N", 0.0, "NONE", "002201", "CVSS-BE"),
    # Full Threat + Environmental + Supplemental (CVSS-BTE)
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/CR:L/IR:L/AR:L/S:P/AU:Y/R:A/V:C/RE:H/U:Red", 6.5, "MEDIUM", "000221", "CVSS-BTE"),
    ("CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:P/MAV:N/MPR:N/U:Amber", 7.7, "HIGH", "001210", "CVSS-BTE"),
    ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:U/CR:L/IR:L/AR:L/U:Clear", 0.1, "LOW", "212221", "CVSS-BTE"),
)


class Cvss4Tests(_HermeticTestCase):
    def test_lookup_table_has_all_270_official_macrovectors(self) -> None:
        self.assertEqual(len(mm.CVSS4_LOOKUP), 270)
        self.assertEqual(mm.CVSS4_LOOKUP["000000"], 10.0)
        self.assertEqual(mm.CVSS4_LOOKUP["212221"], 0.1)

    def test_45_official_reference_vectors_exact_parity(self) -> None:
        self.assertGreaterEqual(len(REFERENCE_VECTORS), 45)
        for vec, exp_score, exp_sev, exp_mv, exp_nom in REFERENCE_VECTORS:
            with self.subTest(vector=vec):
                res = mm.calculate_cvss4(vec)
                self.assertEqual(res["score"], exp_score)
                self.assertEqual(res["severity"], exp_sev)
                self.assertEqual(res["macro_vector"], exp_mv)
                self.assertEqual(res["nomenclature"], exp_nom)
                self.assertEqual(res["vector"], vec)
                self.assertEqual(len(res["eq"]), 6)

    def test_invalid_vectors_rejected(self) -> None:
        bad_vectors = [
            "",
            "   ",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:4.0/AV:N/AC:L",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",  # missing SA
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/NO_COLON",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:",
            "CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # out-of-order base
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/E:U",  # duplicate
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/UNKNOWN:1",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N\x00",
        ]
        for bad in bad_vectors:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                mm.calculate_cvss4(bad)
        with self.assertRaises(ValueError):
            mm.parse_cvss4(123)

    def test_cvss4_to_cvss31_mapping_and_cli_command(self) -> None:
        m_high = mm.cvss4_to_cvss31_metrics(
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N"
        )
        self.assertEqual(m_high, {"AV": "N", "AC": "H", "PR": "N", "UI": "R", "S": "C", "C": "H", "I": "L", "A": "N"})

        m_none = mm.cvss4_to_cvss31_metrics(
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
        )
        self.assertEqual(m_none["S"], "U")
        self.assertEqual(m_none["C"], "N")

        # CLI `metamorph cvss` text + JSON + invalid exit 2.
        vec = "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        rc_j, out_j, _ = self.run_cli(["cvss", vec, "--json"])
        self.assertEqual(rc_j, 0)
        parsed = json.loads(out_j)
        self.assertEqual(parsed["score"], 8.6)
        self.assertEqual(parsed["severity"], "HIGH")

        rc_t, out_t, _ = self.run_cli(["cvss", vec])
        self.assertEqual(rc_t, 0)
        self.assertIn("8.6 (HIGH)", out_t)
        self.assertIn("100200", out_t)

        self.assertEqual(self.run_cli_exit(["cvss", "CVSS:4.0/BAD"])[0], 2)

    def test_strict_validate_and_verify_block_cvss4_score_inflation_bypass(self) -> None:
        d = fill_dossier(self.make_tmp_dir() / "cvss_bypass")
        cve_path = d / "cve-request.json"
        cve = json.loads(cve_path.read_text(encoding="utf-8"))
        # 1.0 LOW vector dishonestly claiming 9.8 CRITICAL MUST fail strict validate & verify!
        cve["containers"]["cna"]["metrics"] = [
            {
                "cvssV4_0": {
                    "version": "4.0",
                    "vectorString": "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
                    "baseScore": 9.8,
                    "baseSeverity": "CRITICAL",
                }
            }
        ]
        cve_path.write_text(json.dumps(cve), encoding="utf-8")

        rc_v, out_v, _ = self.run_cli(["validate", str(d), "--strict", "--json"])
        self.assertEqual(rc_v, 1)
        rep = json.loads(out_v)
        cvss_gate = next(g for g in rep["gates"] if g["gate"] == "cvss")
        self.assertFalse(cvss_gate["ok"])
        self.assertIn("1.0 (LOW)", cvss_gate["detail"])

        # Zero-impact 0.0 NONE vector claiming 0.1 LOW is also blocked.
        cve["containers"]["cna"]["metrics"][0]["cvssV4_0"] = {
            "version": "4.0",
            "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
            "baseScore": 0.1,
            "baseSeverity": "LOW",
        }
        cve_path.write_text(json.dumps(cve), encoding="utf-8")
        self.assertEqual(self.run_cli(["validate", str(d), "--strict"])[0], 1)


if __name__ == "__main__":
    unittest.main()
