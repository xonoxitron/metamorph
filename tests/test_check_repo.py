"""Unit tests for tests/check_repo.py. Stdlib only, hermetic temp workspaces."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from _helpers import _can_create_symlink

CHECK_REPO_PATH = Path(__file__).resolve().parent / "check_repo.py"


def _load_check_repo() -> Any:
    spec = importlib.util.spec_from_file_location("check_repo_mod", CHECK_REPO_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {CHECK_REPO_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["check_repo_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


cr: Any = _load_check_repo()


class CheckRepoTests(unittest.TestCase):
    def _tmp(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name)

    def test_tracked_files_skips_ignored_dirs_and_binary_files(self) -> None:
        root = self._tmp()
        (root / "ok.txt").write_text("clean\n", encoding="utf-8")
        (root / ".venv").mkdir()
        (root / ".venv" / "bad.json").write_text("{broken", encoding="utf-8")
        (root / "__pycache__").mkdir()
        (root / "__pycache__" / "x.pyc").write_bytes(b"\x00\x01\x02")
        (root / "dossiers").mkdir()
        (root / "dossiers" / "bad.json").write_text("{broken", encoding="utf-8")
        (root / "quarantine").mkdir()
        (root / "quarantine" / "bad.json").write_text("{broken", encoding="utf-8")
        (root / "elf.bin").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"AKIA" + b"1234567890ABCDEF")
        if _can_create_symlink():
            os.symlink(root / "ok.txt", root / "link.txt")

        found = [p.relative_to(root).as_posix() for p in cr.tracked_files(root)]
        self.assertEqual(found, ["elf.bin", "ok.txt"])
        self.assertEqual(cr.check_json(root), [])
        self.assertEqual(cr.check_secrets(root), [])

    def test_tracked_files_uses_git_ls_files_when_git_repo(self) -> None:
        root = self._tmp()
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        (root / "tracked.json").write_text('{"ok": true}\n', encoding="utf-8")
        (root / "untracked.json").write_text("{not valid json", encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "add", "tracked.json"], check=True)

        found = [p.relative_to(root).as_posix() for p in cr.tracked_files(root)]
        self.assertEqual(found, ["tracked.json"])
        self.assertEqual(cr.check_json(root), [])

    def test_real_repo_passes_all_checks_with_single_tracked_files_call(self) -> None:
        orig_tracked = cr.tracked_files
        call_count = 0

        def counting_tracked(root: Path = cr.ROOT) -> list[Path]:
            nonlocal call_count
            call_count += 1
            return orig_tracked(root)

        with mock.patch.object(cr, "tracked_files", side_effect=counting_tracked):
            errs = cr.run_all(cr.ROOT)
        self.assertEqual(errs, [])
        self.assertEqual(call_count, 1)

    def test_check_secrets_detects_all_secret_patterns_and_pii(self) -> None:
        samples: list[tuple[str, str]] = [
            ("aws_access_key", "AKIA" + "0123456789ABCDEF"),
            ("aws_temp_key", "ASIA" + "0123456789ABCDEF"),
            ("github_token", "ghp_" + "A" * 24),
            ("github_pat", "github_pat_" + "a1B2_" * 6),
            ("anthropic_api_key", "sk-ant-" + "api03_" + "X" * 20),
            ("openai_api_key", "sk-proj-" + "Y" * 24),
            ("slack_token", "xoxb-" + "12345-67890-abc"),
            ("private_key", "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----"),
            ("google_api_key", "AIza" + "B" * 35),
        ]
        for expected_name, token in samples:
            with self.subTest(pattern=expected_name):
                root = self._tmp()
                (root / "leak.txt").write_text(f"token = {token}\n", encoding="utf-8")
                errs = cr.check_secrets(root)
                self.assertTrue(
                    any(expected_name in e for e in errs),
                    f"expected {expected_name} in {errs}",
                )

        # PII home paths flagged for real developer usernames, allowed for safe doc examples.
        root_bad = self._tmp()
        (root_bad / "notes.txt").write_text(
            "built in /ho" + "me/jdeveloper/repo/src.c\n", encoding="utf-8"
        )
        errs_bad = cr.check_secrets(root_bad)
        self.assertTrue(any("PII" in e for e in errs_bad), f"expected PII error in {errs_bad}")

        root_ok = self._tmp()
        (root_ok / "docs.md").write_text(
            "Example path: /ho" + "me/user/project and /ho" + "me/operator/lab\n",
            encoding="utf-8",
        )
        self.assertEqual(cr.check_secrets(root_ok), [])

    def test_check_skill_bidirectional_references(self) -> None:
        root = self._tmp()
        refs = root / "skills" / "metamorph" / "references"
        refs.mkdir(parents=True)
        (refs / "alpha.md").write_text("# Alpha\n", encoding="utf-8")
        (refs / "orphan.md").write_text("# Orphan\n", encoding="utf-8")
        skill = root / "skills" / "metamorph" / "SKILL.md"
        skill.write_text(
            "---\nname: metamorph\ndescription: test skill\n---\n\n"
            "See references/alpha.md and references/missing.md\n",
            encoding="utf-8",
        )
        errs = cr.check_skill(root)
        self.assertTrue(any("missing file: references/missing.md" in e for e in errs))
        self.assertTrue(any("orphaned reference playbook" in e and "orphan.md" in e for e in errs))

        # Remove orphan and fix missing ref -> clean.
        (refs / "orphan.md").unlink()
        skill.write_text(
            "---\nname: metamorph\ndescription: test skill\n---\n\nSee references/alpha.md\n",
            encoding="utf-8",
        )
        self.assertEqual(cr.check_skill(root), [])

        # CRLF checkout normalization in _RepoCache.read_text() and _RepoCache.is_binary().
        skill.write_bytes(
            b"---\r\nname: metamorph\r\ndescription: test skill\r\n---\r\n\r\n"
            b"| A | B |\r\n|---|---|\r\n| 1 | See references/alpha.md |\r\n"
        )
        cache_read = cr._RepoCache(root)
        self.assertEqual(cr.check_skill(root, cache_read), [])
        self.assertEqual(cr.check_tables(root, cache_read), [])
        cache_bin = cr._RepoCache(root)
        self.assertFalse(cache_bin.is_binary(skill))
        self.assertEqual(cr.check_skill(root, cache_bin), [])

    def test_check_reference_index_parity_h1_titles_and_schema(self) -> None:
        # Real repo index passes cleanly.
        self.assertEqual(cr.check_reference_index(cr.ROOT), [])

        root = self._tmp()
        refs = root / "skills" / "metamorph" / "references"
        refs.mkdir(parents=True)
        # Missing index.json
        self.assertTrue(any("missing" in e for e in cr.check_reference_index(root)))

        # Create sample playbooks + mismatched index.json
        (refs / "alpha.md").write_text("# Alpha Guide\n\nBody.\n", encoding="utf-8")
        (refs / "beta.md").write_text("# Beta Guide\n\nBody.\n", encoding="utf-8")
        index_obj = {
            "schema": "wrong-schema",
            "count": 99,
            "references": [
                {
                    "file": "alpha.md",
                    "title": "Wrong Title",
                    "group": "core",
                    "stages": ["M"],
                    "domains": ["web"],
                    "words": 10,
                    "summary": "Alpha summary",
                    "load_when": "Stage M",
                    "cli_commands": ["init"],
                },
                {
                    "file": "ghost.md",
                    "title": "Ghost",
                    "group": "core",
                    "stages": ["M"],
                    "domains": ["web"],
                    "words": 10,
                    "summary": "Ghost",
                    "load_when": "never",
                    "cli_commands": [],
                },
            ],
        }
        (refs / "index.json").write_text(json.dumps(index_obj), encoding="utf-8")
        errs = cr.check_reference_index(root)
        self.assertTrue(any("schema" in e for e in errs))
        self.assertTrue(any("count" in e for e in errs))
        self.assertTrue(any("H1 mismatch" in e for e in errs))
        self.assertTrue(any("missing file: references/ghost.md" in e for e in errs))
        self.assertTrue(any("missing from index.json: references/beta.md" in e for e in errs))

        # Exact parity with MIN_REFERENCES patched to 2 passes cleanly.
        index_ok = {
            "schema": cr.REFERENCE_INDEX_SCHEMA,
            "count": 2,
            "references": [
                {
                    "file": "alpha.md",
                    "title": "Alpha Guide",
                    "group": "core",
                    "stages": ["M"],
                    "domains": ["web"],
                    "words": 10,
                    "summary": "Alpha summary",
                    "load_when": "Stage M",
                    "cli_commands": ["init"],
                },
                {
                    "file": "beta.md",
                    "title": "Beta Guide",
                    "group": "core",
                    "stages": ["E"],
                    "domains": ["intel"],
                    "words": 12,
                    "summary": "Beta summary",
                    "load_when": "Stage E",
                    "cli_commands": ["kev"],
                },
            ],
        }
        (refs / "index.json").write_text(json.dumps(index_ok), encoding="utf-8")
        with mock.patch.object(cr, "MIN_REFERENCES", 2):
            self.assertEqual(cr.check_reference_index(root), [])

    def test_check_templates_bidirectional_and_config_parity(self) -> None:
        root = self._tmp()
        scripts = root / "skills" / "metamorph" / "scripts"
        lib = scripts / "metamorph_lib"
        tmpls = root / "skills" / "metamorph" / "assets" / "templates"
        lib.mkdir(parents=True)
        tmpls.mkdir(parents=True)
        (scripts / "metamorph.py").write_text(
            'TEMPLATE_FILES = ["a.md", "missing.md"]\n', encoding="utf-8"
        )
        (lib / "config.py").write_text(
            'TEMPLATE_FILES: list[str] = ["a.md"]\n', encoding="utf-8"
        )
        (tmpls / "a.md").write_text("# A\n", encoding="utf-8")
        (tmpls / "orphan.md").write_text("# Orphan\n", encoding="utf-8")

        errs = cr.check_templates(root)
        self.assertTrue(any("mismatch" in e for e in errs))
        self.assertTrue(any("missing: missing.md" in e for e in errs))
        self.assertTrue(any("orphaned template" in e and "orphan.md" in e for e in errs))

    def test_check_links_skips_code_checks_anchors_and_html(self) -> None:
        root = self._tmp()
        (root / "target.md").write_text("# Target Page\n\n## Deep Section\n", encoding="utf-8")
        (root / "img.svg").write_text("<svg/>\n", encoding="utf-8")
        (root / "doc.md").write_text(
            "# Doc\n\n"
            'Valid: [ok](target.md#deep-section) and <img src="img.svg">\n\n'
            "Inline code ignored: `[nope](missing-inline.md)`\n\n"
            '```markdown\n[nope](missing-fenced.md)\n<img src="missing-fenced.png">\n```\n',
            encoding="utf-8",
        )
        self.assertEqual(cr.check_links(root), [])

        (root / "bad.md").write_text(
            "# Bad\n\n"
            "[broken-file](does-not-exist.md)\n"
            "[broken-anchor](target.md#nonexistent-anchor)\n"
            '<img src="missing.png">\n',
            encoding="utf-8",
        )
        errs = cr.check_links(root)
        self.assertTrue(any("does-not-exist.md" in e for e in errs))
        self.assertTrue(any("nonexistent-anchor" in e for e in errs))
        self.assertTrue(any("missing.png" in e for e in errs))

    def test_check_assets_shell_syntax_migration_doc_and_windows_sh_skip(self) -> None:
        root = self._tmp()
        (root / "bad.sh").write_text(
            "#!/bin/sh\nif [ 1 = 1 ]; then\n  echo oops\n", encoding="utf-8"
        )
        errs = cr.check_assets(root)
        if cr.shutil.which("sh") is not None or sys.platform != "win32":
            self.assertTrue(any("bad.sh fails shell syntax check" in e for e in errs))
        self.assertTrue(any(f"at least {cr.MIN_REFERENCES}" in e for e in errs))
        self.assertTrue(any("docs/migration-v3.md" in e for e in errs))

        # On Windows (`sys.platform == "win32"`) with no `sh` binary, shell syntax check skips cleanly.
        with mock.patch.object(cr.shutil, "which", return_value=None), mock.patch.object(
            cr.sys, "platform", "win32"
        ):
            win_errs = cr.check_assets(root)
        self.assertFalse(any("fails shell syntax check" in e for e in win_errs))

    def test_check_dossier_artifacts_verifies_sha256_and_boundaries(self) -> None:
        root = self._tmp()
        d = root / "examples" / "toy-lab" / "dossier"
        ev = d / "evidence"
        ev.mkdir(parents=True)
        data = b"asan evidence\n"
        (ev / "asan.txt").write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        (d / "dossier.json").write_text(
            json.dumps({"artifacts": [{"path": "evidence/asan.txt", "sha256": digest}]}),
            encoding="utf-8",
        )
        self.assertEqual(cr.check_dossier_artifacts(root), [])

        # Tamper with artifact bytes -> SHA-256 mismatch caught.
        (ev / "asan.txt").write_bytes(b"tampered\n")
        errs = cr.check_dossier_artifacts(root)
        self.assertTrue(any("SHA-256 mismatch" in e for e in errs))

        # Escape dossier directory -> rejected.
        (root / "outside.txt").write_bytes(data)
        (d / "dossier.json").write_text(
            json.dumps({"artifacts": [{"path": "../../../outside.txt", "sha256": digest}]}),
            encoding="utf-8",
        )
        errs_esc = cr.check_dossier_artifacts(root)
        self.assertTrue(any("escapes dossier dir" in e for e in errs_esc))

    def test_check_tables_catches_column_drift_and_unescaped_pipe(self) -> None:
        root = self._tmp()
        (root / "bad.md").write_text(
            "| A | B |\n|---|---|\n| 1 | `a|b` |\n| 1 | 2 | 3 |\n", encoding="utf-8"
        )
        errs = cr.check_tables(root)
        self.assertTrue(any("broken table" in e for e in errs))
        self.assertTrue(any("unescaped pipe" in e for e in errs))

    def test_check_versions_detects_mismatch(self) -> None:
        root = self._tmp()
        (root / "skills" / "metamorph" / "scripts").mkdir(parents=True)
        (root / "skills" / "metamorph" / "scripts" / "metamorph.py").write_text(
            'VERSION = "1.2.3"\n', encoding="utf-8"
        )
        (root / "skills" / "metamorph" / "SKILL.md").write_text(
            '  version: "1.2.2"\n', encoding="utf-8"
        )
        (root / "CHANGELOG.md").write_text("## [1.2.3]\n", encoding="utf-8")
        (root / "README.md").write_text("version-v1.2.3-black.svg\n", encoding="utf-8")
        errs = cr.check_versions(root)
        self.assertTrue(any("version mismatch" in e for e in errs))

        # Also catches pyproject.toml / metamorph_lib/config.py drift when present.
        (root / "skills" / "metamorph" / "SKILL.md").write_text(
            '  version: "1.2.3"\n', encoding="utf-8"
        )
        (root / "skills" / "metamorph" / "scripts" / "metamorph_lib").mkdir(parents=True)
        (root / "skills" / "metamorph" / "scripts" / "metamorph_lib" / "config.py").write_text(
            'VERSION = "1.2.3"\n', encoding="utf-8"
        )
        (root / "pyproject.toml").write_text('version = "1.2.1"\n', encoding="utf-8")
        errs_pyp = cr.check_versions(root)
        self.assertTrue(any("version mismatch" in e and "pyproject" in e for e in errs_pyp))

        # Also catches metamorph_lib/cli.py, llms.txt, toy-lab, and dossier-format.md drift.
        (root / "pyproject.toml").write_text('version = "1.2.3"\n', encoding="utf-8")
        lib_cli = root / "skills" / "metamorph" / "scripts" / "metamorph_lib" / "cli.py"
        lib_cli.write_text('VERSION = "1.2.0"\n', encoding="utf-8")
        errs_cli = cr.check_versions(root)
        self.assertTrue(any("version mismatch" in e and "lib_cli" in e for e in errs_cli))

        lib_cli.write_text('VERSION = "1.2.3"\n', encoding="utf-8")
        (root / "llms.txt").write_text("# METAMORPH\nVersion: 1.2.0\n", encoding="utf-8")
        self.assertTrue(any("llms" in e for e in cr.check_versions(root)))
        (root / "llms.txt").write_text("# METAMORPH\nVersion: 1.2.3\n", encoding="utf-8")

        toy = root / "examples" / "toy-lab" / "dossier"
        (toy / "disclosure").mkdir(parents=True)
        (toy / "dossier.json").write_text('{"tool_version": "1.2.3"}\n', encoding="utf-8")
        (toy / "disclosure" / "advisory.md").write_text("metamorph `1.2.3`\n", encoding="utf-8")
        (root / "docs").mkdir()
        (root / "docs" / "dossier-format.md").write_text('  "tool_version": "1.2.3"\n', encoding="utf-8")
        self.assertEqual(cr.check_versions(root), [])

    def test_check_no_dashes_and_workflow_sha_pins(self) -> None:
        root = self._tmp()
        (root / "clean.md").write_text("ASCII - hyphen only\n", encoding="utf-8")
        (root / "bin.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00" + "\u2014".encode("utf-8"))
        self.assertEqual(cr.check_no_dashes(root), [])

        (root / "bad.md").write_text("em " + "\u2014" + " and en " + "\u2013" + "\n", encoding="utf-8")
        dash_errs = cr.check_no_dashes(root)
        self.assertTrue(any("bad.md" in e and "em=1" in e and "en=1" in e for e in dash_errs))

        wf = root / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text(
            "jobs:\n  t:\n    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
            "      - uses: ./local-action\n"
            "      - uses: docker://alpine:3.20\n",
            encoding="utf-8",
        )
        self.assertEqual(cr.check_workflow_sha_pins(root), [])

        (wf / "bad.yml").write_text(
            "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n",
            encoding="utf-8",
        )
        pin_errs = cr.check_workflow_sha_pins(root)
        self.assertTrue(any("bad.yml" in e and "actions/checkout@v4" in e for e in pin_errs))


if __name__ == "__main__":
    unittest.main()
