"""Shared hermetic test fixtures, HTTP server helpers, and CLI loaders for METAMORPH tests."""

from __future__ import annotations

import contextlib
import http.server
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock

REPO: Path = Path(__file__).resolve().parent.parent
CLI: Path = REPO / "skills" / "metamorph" / "scripts" / "metamorph.py"
LIB_DIR: Path = REPO / "skills" / "metamorph" / "scripts" / "metamorph_lib"

_SCRUB_ENV_VARS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "METAMORPH_API_KEY",
    "OPENROUTER_API_KEY",
    "VENICE_API_KEY",
    "LMSTUDIO_API_KEY",
    "ASMIE_API_KEY",
    "BORESIGHT_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "METAMORPH_MODEL",
    "OPENAI_MODEL",
    "ANTHROPIC_MODEL",
    "ASMIE_MODEL",
    "BORESIGHT_MODEL",
    "METAMORPH_BASE_URL",
    "OPENAI_BASE_URL",
    "ANTHROPIC_BASE_URL",
    "ASMIE_BASE_URL",
    "BORESIGHT_BASE_URL",
    "METAMORPH_ALLOW_INSECURE_HTTP",
    "METAMORPH_INPUT_COST_PER_M",
    "METAMORPH_OUTPUT_COST_PER_M",
)

_SYMLINK_CAPABLE: bool | None = None
_CACHED_SSL_CTX: Any = None


def _get_cached_ssl_ctx() -> Any:
    """Build one real hardened TLS 1.2+ SSLContext once per test process (saves ~33ms/call)."""
    global _CACHED_SSL_CTX
    if _CACHED_SSL_CTX is None:
        from metamorph_lib import io_utils

        _CACHED_SSL_CTX = io_utils._make_ssl_context()
    return _CACHED_SSL_CTX


def load_metamorph() -> Any:
    """Load and cache the `metamorph.py` facade module once per process."""
    existing = sys.modules.get("metamorph_cli")
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location("metamorph_cli", CLI)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load CLI from {CLI}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["metamorph_cli"] = mod
    spec.loader.exec_module(mod)
    return mod


mm: Any = load_metamorph()


def _can_create_symlink() -> bool:
    """Probe real symlink creation capability (handles unprivileged Windows WinError 1314)."""
    global _SYMLINK_CAPABLE
    if _SYMLINK_CAPABLE is not None:
        return _SYMLINK_CAPABLE
    if not hasattr(os, "symlink"):
        _SYMLINK_CAPABLE = False
        return False
    try:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "target.txt"
            dst = Path(td) / "link.txt"
            src.write_text("ok", encoding="utf-8")
            os.symlink(src, dst)
            _SYMLINK_CAPABLE = dst.is_symlink()
    except (OSError, NotImplementedError):
        _SYMLINK_CAPABLE = False
    return _SYMLINK_CAPABLE


def _snapshot_and_scrub_env() -> dict[str, str | None]:
    saved: dict[str, str | None] = {}
    for key in _SCRUB_ENV_VARS:
        saved[key] = os.environ.pop(key, None)
    return saved


def _restore_env(saved: dict[str, str | None]) -> None:
    for key, value in saved.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


class FastHTTPRequestHandler(http.server.BaseHTTPRequestHandler):
    """Quiet loopback HTTP test handler with TCP_NODELAY enabled to prevent 40ms Nagle stalls."""

    disable_nagle_algorithm = True

    def log_message(self, fmt: str, *args: Any) -> None:
        pass


def _start_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
) -> tuple[http.server.ThreadingHTTPServer, threading.Thread]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.002}, daemon=True
    )
    thread.start()
    return server, thread


def fill_dossier(d: Path, *, with_manifest: bool = True, rung: int = 3) -> Path:
    """Write a complete, minimal, passing dossier (CVE 5.1 + CVSS 4.0 compliant)."""
    (d / "detection").mkdir(parents=True, exist_ok=True)
    (d / "90-regression").mkdir(parents=True, exist_ok=True)
    if with_manifest:
        (d / "dossier.json").write_text(
            json.dumps(
                {
                    "schema": "metamorph/dossier@1",
                    "name": "acme",
                    "target": {"name": "Acme Gateway", "build": "4.2.1"},
                    "exploit": {"rung": rung},
                }
            ),
            encoding="utf-8",
        )
    (d / "00-scope.md").write_text(
        "# Scope\n\n- Client / program: Acme (authorized)\n"
        "- Authorization reference (contract, SOW, bounty scope URL, email): SOW-2026-042\n",
        encoding="utf-8",
    )
    (d / "target-map.json").write_text(
        json.dumps(
            {
                "components": [
                    {"name": "acme-gw", "version": "4.2.1", "purl": "pkg:generic/acme-gw@4.2.1"}
                ]
            }
        ),
        encoding="utf-8",
    )
    (d / "cve-map.json").write_text(
        json.dumps(
            {
                "matches": [{"id": "CVE-2025-0001", "component": "acme-gw", "in_range": True}],
                "kev_sweep": {
                    "checked": True,
                    "source": "CISA KEV",
                    "timestamp": mm.now_iso(),
                },
            }
        ),
        encoding="utf-8",
    )
    (d / "poc-provenance.json").write_text(json.dumps({"artifacts": []}), encoding="utf-8")
    (d / "poc-digest.md").write_text(
        "# PoC digest\n\nNo public PoC exists for this build; searches logged below.\n",
        encoding="utf-8",
    )
    (d / "root-cause.md").write_text(
        "# Root cause\n\n## Statement\n\nacme-gw 4.2.1 trusts `frame_len` without a bounds check.\n",
        encoding="utf-8",
    )
    (d / "hypotheses.json").write_text(
        json.dumps(
            {
                "hypotheses": [
                    {
                        "id": "H-001",
                        "statement": "oversized frame overflows the destination",
                        "primitive": "oob_write",
                        "probability": 0.9,
                        "impact": 4,
                        "reliability": 1.0,
                        "cost_hours": 1,
                        "status": "confirmed",
                        "evidence": ["evidence/asan.txt"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (d / "chain.json").write_text(
        json.dumps(
            {
                "schema": "metamorph/chain@1",
                "links": [
                    {
                        "id": "L1",
                        "layer": "L5",
                        "boundary": "parser",
                        "primitive": "oob_write",
                        "consumer": "return address",
                        "mitigations": [{"name": "canary", "status": "not-present-in-build"}],
                        "detection": "crash",
                        "reliability": 1.0,
                    },
                    {
                        "id": "L2",
                        "layer": "L5",
                        "boundary": "return",
                        "primitive": "control_flow",
                        "consumer": "win()",
                        "mitigations": [{"name": "ASLR", "status": "bypassed"}],
                        "detection": "banner",
                        "reliability": 1.0,
                    },
                ],
                "edges": [["L1", "L2"]],
            }
        ),
        encoding="utf-8",
    )
    (d / "lab-validation.md").write_text(
        "# Lab validation\n\n## Environment\n\nDebian 12, ASan build.\n\n"
        "## Reproducer\n\n`./morphd < trigger.bin`\n\n"
        "## Reliability\n\nSuccess rate: 20/20\n",
        encoding="utf-8",
    )
    rows = "\n".join(
        f"| {i} | {src} | query-{i} | {mm.now_iso()} | 0 | none |"
        for i, src in enumerate(
            ["CVE.org", "NVD", "OSV", "GHSA", "Vendor PSIRT", "Exploit-DB"], 1
        )
    )
    (d / "novelty-dossier.md").write_text(
        "# Novelty\n\n- Result: novel candidate\n- Confidence: medium\n\n"
        "## Search log\n\n| # | Source | Query | Timestamp (UTC) | Hits | Notes |\n"
        "|---|---|---|---|---|---|\n" + rows + "\n\n## Nearest prior art\n\nnone\n",
        encoding="utf-8",
    )
    (d / "cve-request.json").write_text(
        json.dumps(
            {
                "dataType": "CVE_RECORD",
                "dataVersion": "5.1",
                "cveMetadata": {"cveId": "CVE-2026-99999", "state": "PUBLISHED"},
                "containers": {
                    "cna": {
                        "affected": [{"vendor": "Acme", "product": "Gateway"}],
                        "metrics": [
                            {
                                "cvssV4_0": {
                                    "baseScore": 8.6,
                                    "baseSeverity": "HIGH",
                                    "vectorString": (
                                        "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/"
                                        "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
                                    ),
                                }
                            }
                        ],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    (d / "weaponization.md").write_text(
        "# Weaponization\n\n## ATT&CK map\n\n| Tactic | Technique |\n|---|---|\n"
        "| Execution | T1059 |\n\n"
        "## Burn list\n\n| Artifact | Removed by |\n|---|---|\n| frame | process exit |\n",
        encoding="utf-8",
    )
    (d / "detection" / "sigma.yml").write_text("title: test\n", encoding="utf-8")
    (d / "90-regression" / "test.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    return d


class _HermeticTestCase(unittest.TestCase):
    """Base test case providing env scrubbing, cleanup-safe temp dirs, and quiet CLI capture."""

    _disable_fsync: bool = True

    def setUp(self) -> None:
        super().setUp()
        saved = _snapshot_and_scrub_env()
        self.addCleanup(_restore_env, saved)
        ctx = _get_cached_ssl_ctx()
        ssl_patch = mock.patch("metamorph_lib.io_utils._make_ssl_context", return_value=ctx)
        ssl_patch.start()
        self.addCleanup(ssl_patch.stop)
        if self._disable_fsync:
            fs_patch = mock.patch("os.fsync", lambda _fd: None)
            fs_patch.start()
            self.addCleanup(fs_patch.stop)

    def make_tmp_dir(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name)

    def require_symlinks(self) -> None:
        if not _can_create_symlink():
            self.skipTest("symlinks unavailable on this platform")

    def run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = mm.main(argv)
        self.assertIsInstance(rc, int)
        return int(rc), out.getvalue(), err.getvalue()

    def run_cli_exit(self, argv: list[str]) -> tuple[Any, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
            self.assertRaises(SystemExit) as caught,
        ):
            mm.main(argv)
        return caught.exception.code, out.getvalue(), err.getvalue()
