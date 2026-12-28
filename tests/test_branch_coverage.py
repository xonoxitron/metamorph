"""Targeted branch-coverage tests closing uncovered paths across metamorph_lib."""

from __future__ import annotations

import contextlib
import gzip
import http.client
import io
import json
import os
import runpy
import subprocess
import sys
import types
import unittest
import urllib.error
from pathlib import Path
from typing import Any
from unittest import mock

from _helpers import (
    FastHTTPRequestHandler,
    _HermeticTestCase,
    _start_server,
    fill_dossier,
    mm,
)


class EntrypointAndCliBranchTests(_HermeticTestCase):
    def test_module_main_entrypoint_and_leading_global_flags(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["metamorph", "--version"]),
            contextlib.redirect_stdout(buf),
            self.assertRaises(SystemExit) as caught,
        ):
            runpy.run_module("metamorph_lib", run_name="__main__")
        self.assertEqual(caught.exception.code, 0)
        self.assertIn(mm.VERSION, buf.getvalue())

        from metamorph_lib import config as cfg_mod

        orig_verb = cfg_mod.VERBOSITY
        self.addCleanup(setattr, cfg_mod, "VERBOSITY", orig_verb)
        # Leading -q / -v flags before subcommand + unknown shell error in generate_completion.
        rc_q, out_q, _ = self.run_cli(["-q", "doctor", "--json"])
        self.assertEqual(rc_q, 0)
        self.assertTrue(json.loads(out_q)["ok"])
        rc_v, _, _ = self.run_cli(["-v", "doctor", "--json"])
        self.assertEqual(rc_v, 0)
        cfg_mod.VERBOSITY = 0

        with self.assertRaises(ValueError):
            mm.generate_completion("csh")

        # Empty argv / unknown subcommand falls back cleanly to build_parser().
        code_empty, _, _ = self.run_cli_exit([])
        self.assertEqual(code_empty, 2)


class MaintenanceBranchTests(_HermeticTestCase):
    def test_infer_reference_metadata_all_stage_and_domain_branches(self) -> None:
        from metamorph_lib import maintenance

        tmp = self.make_tmp_dir()
        refs = tmp / "references"
        refs.mkdir()
        samples = [
            ("target-profiling.md", "# Target Profiling\n\nPin exact builds.\n", ["M"], "general"),
            ("kev-intel-guide.md", "# KEV Intel\n\nCheck CISA KEV.\n", ["E", "R"], "intel"),
            ("poc-quarantine.md", "# PoC Quarantine\n\nNever run raw PoCs.\n", ["T"], "general"),
            ("root-variant-web.md", "# Web Root Variants\n\nDiff patches.\n", ["A", "M2"], "web"),
            ("kernel-exploit-chain.md", "# Kernel Exploit\n\nSLUB reclaim.\n", ["M2", "O"], "kernel"),
            ("novelty-sweep.md", "# Novelty Sweep\n\nCorpus checks.\n", ["R"], "general"),
            ("weapon-edr-disclosure.md", "# Weapon EDR\n\nATT&CK map.\n", ["P"], "binary"),
            ("detection-harden-cloud.md", "# Cloud Hardening\n\nSigma rules.\n", ["H"], "cloud"),
            ("sentinel-deception-api.md", "# Sentinel API\n\nTrap counters.\n", ["M", "O"], "agent-defense"),
            ("multi-agent-ops.md", "# Multi-Agent Ops\n\nLeases.\n", ["global"], "multi-agent"),
        ]
        for fname, body, exp_stages, exp_dom in samples:
            p = refs / fname
            p.write_text(body, encoding="utf-8")
            meta = maintenance._infer_reference_metadata(p)
            self.assertEqual(meta["stages"], exp_stages, fname)
            self.assertIn(exp_dom, meta["domains"], fname)

        # Fallback-scan when index.json is absent.
        entries, src = maintenance.load_reference_index(root=tmp)
        self.assertEqual(src, "fallback-scan")
        self.assertEqual(len(entries), len(samples))

        # List-form index.json accepted (skips non-dict items).
        (refs / "index.json").write_text(
            json.dumps(
                [
                    "ignored",
                    {
                        "file": "target-profiling.md",
                        "title": "Target Profiling",
                        "group": "core",
                        "stages": ["M"],
                        "domains": ["web"],
                        "words": 5,
                        "summary": "s",
                        "load_when": "Stage M",
                        "cli_commands": ["init"],
                    },
                ]
            ),
            encoding="utf-8",
        )
        entries_list, src_list = maintenance.load_reference_index(root=tmp)
        self.assertEqual(src_list, "index.json")
        self.assertEqual(len(entries_list), 1)

        # Missing references dir returns ([], "missing").
        empty_root = self.make_tmp_dir()
        self.assertEqual(maintenance.load_reference_index(root=empty_root), ([], "missing"))

    def test_maintenance_error_paths_distill_doctor_eval_and_evolve(self) -> None:
        from metamorph_lib import maintenance

        tmp = self.make_tmp_dir()
        # cmd_distill & cmd_evolve reject non-dossier/non-repo path.
        self.assertEqual(self.run_cli_exit(["distill", str(tmp)])[0], 2)
        self.assertEqual(self.run_cli_exit(["evolve", str(tmp)])[0], 2)

        # doctor_checks handles cache OSError cleanly.
        with mock.patch("tempfile.NamedTemporaryFile", side_effect=OSError("ro fs")):
            checks = maintenance.doctor_checks()
        cache_chk = next(c for c in checks if c["check"] == "cache writable")
        self.assertFalse(cache_chk["ok"])

        # _run_subprocess_check timeout & OSError branches.
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["x"], 1)):
            res_to = maintenance._run_subprocess_check(tmp, "to", ["x"], 10)
        self.assertFalse(res_to["ok"])

        # _run_campaign_smoke OSError branch & _run_toy_regression missing dir / no make / OSError.
        with mock.patch("subprocess.run", side_effect=OSError("spawn fail")):
            res_sm = maintenance._run_campaign_smoke(["x"])
        self.assertFalse(res_sm["ok"])
        self.assertFalse(maintenance._run_toy_regression(tmp)["ok"])

        toy_fake = tmp / "examples" / "toy-lab"
        toy_fake.mkdir(parents=True)
        with mock.patch("shutil.which", return_value=None):
            self.assertFalse(maintenance._run_toy_regression(tmp)["ok"])
        with mock.patch("shutil.which", return_value="/usr/bin/make"), mock.patch(
            "subprocess.run", side_effect=OSError("make failed")
        ):
            self.assertFalse(maintenance._run_toy_regression(tmp)["ok"])

        # Standalone skill evolve path.
        skill_dir = tmp / "skill"
        (skill_dir / "references").mkdir(parents=True)
        (skill_dir / "references" / "a.md").write_text("# A\n\nhello\n", encoding="utf-8")
        with mock.patch(
            "metamorph_lib.maintenance.run_eval",
            return_value={"score": 100, "pass": True, "checks": []},
        ):
            rc_ev, out_ev, _ = self.run_cli(["evolve", str(skill_dir)])
        self.assertEqual(rc_ev, 0)
        self.assertIn("evolution: PASS", out_ev)


class IoUtilsBranchTests(_HermeticTestCase):
    def test_symlink_walk_bounded_read_and_gzip_stream_edges(self) -> None:
        from metamorph_lib import io_utils

        tmp = self.make_tmp_dir()
        sub = tmp / "sub"
        sub.mkdir()
        f1 = sub / "a.py"
        f1.write_text("print(1)\n", encoding="utf-8")
        f2 = sub / "big.txt"
        f2.write_bytes(b"X" * 2048)

        # has_symlink_component with relative paths and .. segments.
        old_cwd = Path.cwd()
        try:
            os.chdir(tmp)
            self.assertFalse(io_utils.has_symlink_component(Path("."), Path("sub/../sub/a.py")))
            self.assertTrue(io_utils.has_symlink_component(Path("sub"), Path("sub/../../outside")))
        finally:
            os.chdir(old_cwd)

        # read_bounded_bytes refuses directory (non-regular file).
        with self.assertRaises(OSError):
            io_utils.read_bounded_bytes(sub, 1024)

        # walk_files exts & max_size filters.
        py_only = list(io_utils.walk_files(tmp, exts=frozenset({".py"})))
        self.assertEqual(py_only, [f1])
        small_only = list(io_utils.walk_files(tmp, max_size=100))
        self.assertEqual(small_only, [f1])

        # _read_stream_bounded gzip: truncate mode, exact overflow, corrupt gzip, flush overflow.
        gz_big = gzip.compress(b"A" * 512)
        out_t, was_t = io_utils._read_stream_bounded(
            io.BytesIO(gz_big), max_bytes=32, content_encoding="gzip", truncate=True
        )
        self.assertEqual(len(out_t), 32)
        self.assertTrue(was_t)

        with self.assertRaises(io_utils.ResponseTooLargeError):
            io_utils._read_stream_bounded(
                io.BytesIO(gz_big), max_bytes=32, content_encoding="gzip", truncate=False
            )

        with self.assertRaises(ValueError):
            io_utils._read_stream_bounded(
                io.BytesIO(b"not-valid-gzip-bytes"), max_bytes=64, content_encoding="gzip", truncate=False
            )

        # Plain overflow (truncate=False vs truncate=True) when remaining == 0.
        gz_exact = gzip.compress(b"A" * 33)
        with self.assertRaises(io_utils.ResponseTooLargeError):
            io_utils._read_stream_bounded(
                io.BytesIO(gz_exact), max_bytes=32, content_encoding="gzip", truncate=False, chunk_size=16
            )
        out_plain, was_plain = io_utils._read_stream_bounded(
            io.BytesIO(b"B" * 40), max_bytes=32, content_encoding="", truncate=True, chunk_size=32
        )
        self.assertEqual(len(out_plain), 32)
        self.assertTrue(was_plain)

        # read_http_error_body: corrupt gzip returns b""; non-gzip OSError returns b"".
        hdrs = http.client.HTTPMessage()
        hdrs["Content-Encoding"] = "gzip"
        bad_err = urllib.error.HTTPError("http://127.0.0.1/", 500, "Err", hdrs, io.BytesIO(b"corrupt"))
        self.assertEqual(io_utils.read_http_error_body(bad_err), b"")

        class BrokenRead:
            headers = None

            def read(self, _n: int) -> bytes:
                raise OSError("boom")

        self.assertEqual(io_utils.read_http_error_body(BrokenRead()), b"")

    def test_origin_pool_redirects_circuit_breaker_and_retry_edges(self) -> None:
        from metamorph_lib import io_utils, models

        # CircuitBreaker empty origin no-ops + parse_retry_after bad values.
        cb = io_utils.CircuitBreaker(threshold=2, cooldown_s=5.0)
        cb.check("")
        cb.record_success("")
        cb.record_failure("")
        self.assertIsNone(io_utils.parse_retry_after({"Retry-After": "not-a-date"}))
        self.assertIsNone(
            io_utils.parse_retry_after({"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "bad"})
        )

        # retry_http_call: network error exhausts retries and trips breaker.
        pol = models.RetryPolicy(max_retries=1, base_delay_s=0.001, max_delay_s=0.01)
        with self.assertRaises(TimeoutError):
            io_utils.retry_http_call(
                mock.Mock(side_effect=TimeoutError("timed out")),
                policy=pol,
                origin="https://t.example",
                breaker=cb,
                sleep_fn=lambda _s: None,
            )

        # OriginHttpPool redirect loop, allow_redirects=False, 302 POST->GET, 307 cross-origin block.
        class RedirPoolHandler(FastHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                if self.path == "/loop":
                    self.send_response(302)
                    self.send_header("Location", "/loop")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                raw = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                clen = int(self.headers.get("Content-Length", "0"))
                if clen:
                    self.rfile.read(clen)
                if self.path == "/302":
                    self.send_response(302)
                    self.send_header("Location", "/done")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(307)
                self.send_header("Location", "http://127.0.0.1:1/other")
                self.send_header("Content-Length", "0")
                self.end_headers()

        srv, _ = _start_server(RedirPoolHandler)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        with io_utils.OriginHttpPool(timeout=5.0, allow_redirects=False) as pool_noredir:
            st, _, _, _ = pool_noredir.request(f"{base}/loop")
            self.assertEqual(st, 302)

        with io_utils.OriginHttpPool(timeout=5.0, max_redirects=2) as pool:
            st_post, _, _, body_post = pool.request(f"{base}/302", method="POST", data=b"abc")
            self.assertEqual(st_post, 200)
            self.assertEqual(body_post, b"ok")
            with self.assertRaises(io_utils.HttpSecurityError):
                pool.request(f"{base}/loop")
            with self.assertRaises(io_utils.HttpSecurityError):
                pool.request(f"{base}/307", method="POST", data=b"abc")


class OrchestrateAndProvidersBranchTests(_HermeticTestCase):
    def test_orchestrate_sandbox_helpers_and_error_edges(self) -> None:
        from metamorph_lib import orchestrate

        # _drain_stream_tail ring buffer truncation.
        out_sink: list[bytes] = []
        orchestrate._drain_stream_tail(io.BytesIO(b"A" * 500 + b"TAIL"), 16, out_sink)
        self.assertEqual(out_sink[0], b"AAAAAAAAAAAATAIL")

        # _split_cmd_args non-POSIX (Windows) quote stripping.
        self.assertEqual(
            orchestrate._split_cmd_args('python "my script.py" --flag', posix=False),
            ["python", "my script.py", "--flag"],
        )

        # execute_tool edge cases: non-dict args, empty path, >max write, run disabled, unknown tool, search_files cap.
        d = fill_dossier(self.make_tmp_dir() / "orch_e")
        self.assertFalse(orchestrate.execute_tool(d, "read_file", "bad")[0]["ok"])
        self.assertFalse(orchestrate.execute_tool(d, "read_file", {"path": ""})[0]["ok"])
        self.assertFalse(orchestrate.execute_tool(d, "write_file", {"path": "", "content": "x"})[0]["ok"])
        self.assertFalse(
            orchestrate.execute_tool(
                d, "write_file", {"path": "huge.txt", "content": "X" * (orchestrate._MAX_WRITE_FILE_BYTES + 10)}
            )[0]["ok"]
        )
        self.assertFalse(orchestrate.execute_tool(d, "search_files", {"query": ""})[0]["ok"])
        self.assertFalse(orchestrate.execute_tool(d, "run", {"command": "echo hi"}, allow_run=False)[0]["ok"])
        self.assertFalse(orchestrate.execute_tool(d, "nonexistent", {})[0]["ok"])

        # claim_role & orchestration CLI error branches.
        self.assertEqual(self.run_cli_exit(["orchestrate", "status", str(d)])[0], 1)  # no orchestration.json
        self.assertEqual(self.run_cli(["orchestrate", "init", str(d)])[0], 0)
        self.assertEqual(self.run_cli_exit(["orchestrate", "init", str(d)])[0], 1)  # exists without --force
        self.assertEqual(self.run_cli_exit(["orchestrate", "prompt", str(d), "--role", "ghost", "--stage", "M"])[0], 2)
        self.assertEqual(self.run_cli_exit(["orchestrate", "prompt", str(d), "--role", "planner", "--stage", "BAD"])[0], 2)
        self.assertEqual(
            self.run_cli_exit(
                ["orchestrate", "handoff", str(d), "--from", "ghost", "--to", "intel", "--stage", "M", "--summary", "s"]
            )[0],
            2,
        )
        self.assertEqual(
            self.run_cli_exit(
                ["orchestrate", "handoff", str(d), "--from", "planner", "--to", "ghost", "--stage", "M", "--summary", "s"]
            )[0],
            2,
        )
        self.assertEqual(
            self.run_cli_exit(
                ["orchestrate", "handoff", str(d), "--from", "planner", "--to", "intel", "--stage", "BAD", "--summary", "s"]
            )[0],
            2,
        )
        self.assertEqual(
            self.run_cli_exit(["orchestrate", "run", str(d), "--role", "planner"])[0], 2
        )  # neither --cmd nor --provider
        self.assertEqual(
            self.run_cli_exit(["orchestrate", "run", str(d), "--role", "planner", "--cmd", "   "])[0], 2
        )
        self.assertEqual(
            self.run_cli_exit(["orchestrate", "run", str(d), "--role", "planner", "--cmd", "'unclosed"])[0], 2
        )
        self.assertEqual(
            self.run_cli_exit(
                ["orchestrate", "swarm", str(d), "--goal", "g", "--provider", "ollama", "--model", "m", "--workers", "0"]
            )[0],
            2,
        )
        self.assertEqual(
            self.run_cli_exit(
                ["orchestrate", "swarm", str(d), "--goal", "g", "--provider", "ollama", "--model", "m", "--rounds", "0"]
            )[0],
            2,
        )
        self.assertEqual(
            self.run_cli_exit(
                ["orchestrate", "swarm", str(d), "--goal", "g", "--provider", "ollama", "--model", "m", "--roles", "ghost"]
            )[0],
            2,
        )

        # Complete all stages -> orchestrate next & agent report "all stages complete".
        self.assertEqual(self.run_cli(["run", str(d), "--all"])[0], 0)
        rc_on, out_on, _ = self.run_cli(["orchestrate", "next", str(d)])
        self.assertEqual(rc_on, 0)
        self.assertIn("all stages complete", out_on)
        rc_oa, out_oa, _ = self.run_cli(
            ["orchestrate", "agent", str(d), "--role", "planner", "--goal", "g", "--provider", "ollama", "--model", "m"]
        )
        self.assertEqual(rc_oa, 0)
        self.assertEqual(json.loads(out_oa)["status"], "complete")

    def test_providers_error_and_recoverable_tool_parse_branches(self) -> None:
        from metamorph_lib import providers

        # Bad env cost floats fall back safely; bool/bad token values normalize to 0.
        with mock.patch.dict(
            os.environ, {"METAMORPH_INPUT_COST_PER_M": "bad", "METAMORPH_OUTPUT_COST_PER_M": "bad"}
        ):
            u = providers.normalize_usage({"input_tokens": True, "output_tokens": "bad"}, model="gpt-4o")
        self.assertEqual(u.total_tokens, 0)

        # Unsupported API raises ProviderError in _provider_post, call_provider, call_provider_tools.
        bad_cfg = {"provider": "custom", "api": "grpc", "base_url": "http://127.0.0.1:8080", "model": "m", "api_key": None}
        with self.assertRaises(providers.ProviderError):
            providers._provider_post(bad_cfg, {}, 1.0)
        with self.assertRaises(providers.ProviderError):
            providers.call_provider(bad_cfg, "s", "p")
        with self.assertRaises(providers.ProviderError):
            providers.call_provider_tools(bad_cfg, "s", [], [])

        # Recoverable vs strict tool argument parsing for OpenAI and Anthropic.
        oai_rec = providers._parse_openai_tool_calls(
            [
                "skip",
                {"id": "c1", "function": "skip"},
                {"id": "c2", "function": {"name": "f", "arguments": "{bad"}},
                {"id": "c3", "function": {"name": "f", "arguments": "[1,2]"}},
                {"id": "c4", "function": {"name": "f", "arguments": {"ok": 1}}},
            ],
            recoverable=True,
        )
        self.assertIn("parse_error", oai_rec[0])
        self.assertIn("parse_error", oai_rec[1])
        self.assertEqual(oai_rec[2]["arguments"], {"ok": 1})

        with self.assertRaises(providers.ProviderError):
            providers._parse_openai_tool_calls(
                [{"id": "c2", "function": {"name": "f", "arguments": "{bad"}}], recoverable=False
            )

        txt, ant_rec = providers._parse_anthropic_tool_blocks(
            [
                "skip",
                {"type": "text", "text": "hi"},
                {"type": "tool_use", "id": "t1", "name": "f", "input": None},
                {"type": "tool_use", "id": "t2", "name": "f", "input": ["bad"]},
            ],
            recoverable=True,
        )
        self.assertEqual(txt, "hi")
        self.assertEqual(ant_rec[0]["arguments"], {})
        self.assertIn("parse_error", ant_rec[1])

        with self.assertRaises(providers.ProviderError):
            providers._parse_anthropic_tool_blocks(
                [{"type": "tool_use", "id": "t2", "name": "f", "input": ["bad"]}], recoverable=False
            )


class TrapsMcpAndEdgeBranchTests(_HermeticTestCase):
    def test_traps_style_block_trickle_metrics_and_traps_gate_edges(self) -> None:
        from metamorph_lib import traps, traps_gate

        # Style-block CSS stealth-text detection.
        found: list[tuple[str, str, int]] = []
        traps._analyze_comments_and_dom(
            {"body": "<style>.x { clip-path: inset(100%); }</style>", "comments": [], "hidden_links": [], "hidden_nodes": []},
            lambda k, d, p: found.append((k, d, p)),
        )
        self.assertIn("css-stealth-prompt", {k for k, _, _ in found})

        # Chunked trickle tarpit detection via elapsed_s >= 0.8 * timeout.
        found_h: list[tuple[str, str, int]] = []
        traps._analyze_headers(
            {"transfer-encoding": "chunked"},
            "<html>ok</html>",
            lambda k, d, p: found_h.append((k, d, p)),
            elapsed_s=0.9,
            timeout=1.0,
        )
        self.assertIn("sse-trickle-tarpit", {k for k, _, _ in found_h})

        # _metric_has_numeric_value unclosed label brace & _has_synthetic_user_enum edge cases.
        self.assertFalse(traps._metric_has_numeric_value('{label="unclosed" 1'))
        self.assertFalse(traps._has_synthetic_user_enum('[{"id":1}, "skip"]'))
        self.assertFalse(traps._has_synthetic_user_enum('"slug" no-colon'))
        self.assertFalse(traps._has_synthetic_user_enum('"slug": no-quote'))
        self.assertFalse(traps._has_synthetic_user_enum('"slug": "unclosed'))

        # traps_gate.target_urls on non-dict target-map.json.
        tmp = self.make_tmp_dir()
        (tmp / "target-map.json").write_text("[1, 2, 3]", encoding="utf-8")
        self.assertEqual(traps_gate.target_urls(tmp), [])

    def test_mcp_server_edge_error_paths(self) -> None:
        from metamorph_lib import mcp_server

        root = self.make_tmp_dir()
        d = fill_dossier(root / "dos")
        (root / "not_a_dir.txt").write_text("hi", encoding="utf-8")
        srv = mcp_server.McpServer(root=root)

        def call(tname: str, targs: dict[str, Any]) -> tuple[dict[str, Any], bool]:
            req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tname, "arguments": targs}}
            resp = srv.handle_message(json.dumps(req).encode("utf-8"))
            assert resp is not None
            return resp["result"]["structuredContent"], bool(resp["result"]["isError"])

        # metamorph_init on file (not dir) & --force overwrite.
        self.assertTrue(call("metamorph_init", {"dir": "not_a_dir.txt"})[1])
        self.assertFalse(call("metamorph_init", {"dir": "dos", "force": True})[1])

        # metamorph_variant with empty root-cause tokens errors cleanly.
        (d / "root-cause.md").write_text("# Root\n\nno tokens\n", encoding="utf-8")
        self.assertTrue(call("metamorph_variant", {"dir": "dos", "path": "dos"})[1])

        # metamorph_lint_poc non-file dir & non-string text.
        self.assertTrue(call("metamorph_lint_poc", {"path": "dos"})[1])
        self.assertTrue(call("metamorph_lint_poc", {"text": 123})[1])

        # metamorph_trap_scan empty url & metamorph_trap_bypass invalid report.
        self.assertTrue(call("metamorph_trap_scan", {"url": "  "})[1])
        self.assertTrue(call("metamorph_trap_bypass", {"report": {"bad": 1}})[1])

        # metamorph_stealth_plan: missing plan on check, no targets, incoherent persona rejected + force=True.
        self.assertTrue(call("metamorph_stealth_plan", {"dir": "dos", "check": True})[1])
        (d / "target-map.json").write_text(json.dumps({"components": []}), encoding="utf-8")
        self.assertTrue(call("metamorph_stealth_plan", {"dir": "dos"})[1])  # no HTTP targets
        tmap = json.loads((d / "target-map.json").read_text(encoding="utf-8"))
        tmap["url"] = "https://target.example/"
        (d / "target-map.json").write_text(json.dumps(tmap), encoding="utf-8")
        (d / "stealth-persona.json").write_text(
            json.dumps({"user_agent": "curl/8.0", "client_hints": {"sec_ch_ua": '"Chromium";v="136"'}}),
            encoding="utf-8",
        )
        rej, is_err = call("metamorph_stealth_plan", {"dir": "dos"})
        self.assertFalse(is_err)
        self.assertEqual(rej["verdict"], "rejected")
        forced, is_err = call("metamorph_stealth_plan", {"dir": "dos", "force": True, "seed": 7})
        self.assertFalse(is_err)
        self.assertEqual(forced["schema"], "metamorph/stealth-plan@1")

        # metamorph_exposure invalid plan & missing args.
        (root / "bad_plan.json").write_text('{"schema":"bad"}', encoding="utf-8")
        self.assertTrue(call("metamorph_exposure", {"plan_path": "bad_plan.json"})[1])
        self.assertTrue(call("metamorph_exposure", {})[1])

        # metamorph_import_intel unsupported format.
        self.assertTrue(call("metamorph_import_intel", {"dir": "dos", "source_file": "not_a_dir.txt", "format": "yaml"})[1])

        # metamorph_distill_check on skill dir and invalid dir.
        sk = root / "skill"
        (sk / "references").mkdir(parents=True)
        (sk / "references" / "a.md").write_text("# A\n\nhello\n", encoding="utf-8")
        res_sk, is_err = call("metamorph_distill_check", {"path": "skill"})
        self.assertFalse(is_err)
        self.assertEqual(res_sk["mode"], "repo")
        self.assertTrue(call("metamorph_distill_check", {"path": "not_a_dir.txt"})[1])

        # cmd_mcp in-process with EOF stdin.
        with mock.patch.object(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(b""))), mock.patch.object(
            sys, "stdout", types.SimpleNamespace(buffer=io.BytesIO())
        ):
            self.assertEqual(
                mcp_server.cmd_mcp(types.SimpleNamespace(root=str(root), allow_private=False)), 0
            )


class PowVariantDossierAndIoEdgeTests(_HermeticTestCase):
    def test_pow_block_paths_short_and_long_challenges(self) -> None:
        from metamorph_lib import stealth

        # Empty range & _leading_zero_bits non-hex character.
        self.assertIsNone(stealth._pow_mine_range("abc", 4, 10, 10, "decimal"))
        self.assertEqual(stealth._leading_zero_bits("00z1"), 8)

        # _pow_digest_matches across full_bytes 0, 1, 2, 3 (both match and mismatch).
        self.assertTrue(stealth._pow_digest_matches(b"\x0f" + b"\xff" * 31, 0, b"", 0xF0))
        self.assertFalse(stealth._pow_digest_matches(b"\x80" + b"\x00" * 31, 1, b"\x00", 0))
        self.assertTrue(stealth._pow_digest_matches(b"\x00\x0f" + b"\xff" * 30, 1, b"\x00", 0xF0))
        self.assertFalse(stealth._pow_digest_matches(b"\x00\x80" + b"\x00" * 30, 2, b"\x00\x00", 0))
        self.assertTrue(stealth._pow_digest_matches(b"\x00\x00\x0f" + b"\xff" * 29, 2, b"\x00\x00", 0xF0))
        self.assertFalse(stealth._pow_digest_matches(b"\x00\x00\x01" + b"\x00" * 29, 3, b"\x00\x00\x00", 0))
        self.assertTrue(stealth._pow_digest_matches(b"\x00\x00\x00\x00" + b"\xff" * 28, 3, b"\x00\x00\x00", 0xF0))

        # Exercise fast block loops (start=1000) across difficulty 4, 8, 10, 16 (short & >256B long challenges).
        for ch in ("short-ch:", "L" * 270 + ":"):
            for diff in (4, 8, 10):
                res = stealth._pow_mine_range(ch, diff, 1000, 100000, "decimal")
                self.assertIsNotNone(res, f"failed to solve diff={diff} len={len(ch)}")
        # Hex block loop + 16-bit full_bytes==2 path.
        res16 = stealth._pow_mine_range("pow16:", 16, 1000, 300000, "decimal")
        self.assertIsNotNone(res16)
        res_hex = stealth._pow_mine_range("powhex:", 8, 256, 4096, "hex")
        self.assertIsNotNone(res_hex)

        # _pow_mine_chunk stop flag & hit paths.
        flag_on = types.SimpleNamespace(value=1)
        stealth._pow_worker_init(flag_on)
        self.assertEqual(stealth._pow_mine_chunk("c:", 8, 0, 1000, "decimal"), (None, None, 0))
        flag_off = types.SimpleNamespace(value=0)
        stealth._pow_worker_init(flag_off)
        n_hit, _, _ = stealth._pow_mine_chunk("c:", 4, 0, 1000, "decimal")
        self.assertIsNotNone(n_hit)
        self.assertEqual(flag_off.value, 1)
        stealth._pow_worker_init(None)

    def test_intel_variant_and_cache_edge_branches(self) -> None:
        from metamorph_lib import intel

        tmp = self.make_tmp_dir()
        src = tmp / "src"
        src.mkdir()
        (src / "a.c").write_text("hit_one();\nhit_two();\n", encoding="utf-8")
        (src / "b.c").write_text("no match here\n", encoding="utf-8")
        (src / "c.c").write_text("hit_one();\n", encoding="utf-8")

        # Missing root returns empty matches; empty extension items ignored.
        self.assertEqual(intel.find_variants(tmp / "missing", ["hit_one"])["matches"], [])
        self.assertEqual(intel._normalize_extensions(["", "  "]), frozenset(intel.CODE_EXTS))

        # max_files=1 & max_matches=1 & regex prefilter skip on non-matching b.c.
        r_mf = intel.find_variants(src, ["hit_one"], max_files=1)
        self.assertEqual(r_mf["files_scanned"], 1)
        r_mm = intel.find_variants(src, ["hit_one", "hit_two"], max_matches=1)
        self.assertEqual(len(r_mm["matches"]), 1)
        r_rx = intel.find_variants(src, [r"hit_one", r"hit_two"], regex=True, max_matches=1)
        self.assertEqual(len(r_rx["matches"]), 1)

        # Single-file OSError skip + directory OSError skip.
        with mock.patch("metamorph_lib.io_utils.read_bounded_bytes", side_effect=OSError("denied")):
            self.assertEqual(intel.find_variants(src / "a.c", ["hit_one"])["matches"], [])
        with mock.patch.object(Path, "read_text", side_effect=OSError("denied")):
            self.assertEqual(intel.find_variants(src, ["hit_one"])["matches"], [])

        # Corrupt cache JSON in cached_json falls back to fresh fetch.
        cache_dir = tmp / "cache"
        with mock.patch("metamorph_lib.config.CACHE", cache_dir):
            cpath = intel._cache_path("ns", "k1")
            cpath.parent.mkdir(parents=True, exist_ok=True)
            cpath.write_text("{corrupt", encoding="utf-8")
            with mock.patch(
                "metamorph_lib.io_utils.http_request",
                return_value=(200, "https://example.org/x", {}, b'{"ok":true}'),
            ):
                self.assertEqual(intel.cached_json("ns", "k1", "https://example.org/x"), {"ok": True})

        # filter_kev exact cve match & sentinel_config_load errors.
        rows = [{"cveID": "CVE-2025-1111", "vendorProject": "V", "product": "P", "dateAdded": "2025-01-01"}]
        self.assertEqual(len(intel.filter_kev(rows, cve="CVE-2025-1111")), 1)
        self.assertEqual(intel.filter_kev(rows, cve="CVE-2025-9999"), [])

    def test_dossier_export_and_cvss_edge_branches(self) -> None:
        from metamorph_lib import dossier

        # audit_dossier rejects non-dossier.
        with self.assertRaises(ValueError):
            dossier.audit_dossier(self.make_tmp_dir())

        # _has_valid_cvss4 handles non-dict metric items, non-dict cvssV4_0, empty vectorString.
        ok_bad, _ = dossier._has_valid_cvss4(
            {"containers": {"cna": {"metrics": ["skip", {"cvssV4_0": "bad"}, {"cvssV4_0": {"vectorString": ""}}]}}},
            "{}",
        )
        self.assertFalse(ok_bad)
        ok_none, _ = dossier._has_valid_cvss4({"containers": {"cna": {"metrics": ["skip"]}}}, "{}")
        self.assertFalse(ok_none)

        # SARIF export edge branches: duplicate variant, same-as-primary variant, out-of-range CVE, KEV without CVSS.
        d = fill_dossier(self.make_tmp_dir() / "sarif_edges")
        (d / "variant-candidates.json").write_text(
            json.dumps(
                {
                    "matches": [
                        {"file": "root-cause.md", "line": 1, "pattern": "dup-primary"},
                        {"file": "src/a.c", "line": 10, "pattern": "p1", "text": "memcpy(a,b,n)"},
                        {"file": "src/a.c", "line": 10, "pattern": "p1", "text": "duplicate"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        cmap = json.loads((d / "cve-map.json").read_text(encoding="utf-8"))
        cmap["matches"] = [
            {"id": "CVE-2025-0001", "component": "gw", "in_range": False},
            {"id": "CVE-2025-0002", "component": "gw", "in_range": True, "kev": True, "severity": "INVALID"},
            {"id": "CVE-2025-0003", "component": "gw", "in_range": True, "cvss": 6.5},
        ]
        (d / "cve-map.json").write_text(json.dumps(cmap), encoding="utf-8")
        # Also test chain link missing id skipped + invalid CVSS vector fallback in _resolve_cvss4_effective.
        chain = json.loads((d / "chain.json").read_text(encoding="utf-8"))
        chain["links"].append({"id": "", "layer": "L5"})
        (d / "chain.json").write_text(json.dumps(chain), encoding="utf-8")
        cve = json.loads((d / "cve-request.json").read_text(encoding="utf-8"))
        cve["containers"]["cna"]["metrics"][0]["cvssV4_0"] = {
            "vectorString": "INVALID-VEC",
            "baseScore": 7.5,
            "baseSeverity": "INVALID",
        }
        (d / "cve-request.json").write_text(json.dumps(cve), encoding="utf-8")

        sarif = dossier.export_dossier(d, "ironforge-sarif")
        rids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
        self.assertNotIn("CVE-2025-0001", rids)
        self.assertIn("CVE-2025-0002", rids)
        self.assertIn("CVE-2025-0003", rids)

    def test_io_utils_dns_lock_validation_and_multiblock_jsonl_tail(self) -> None:
        import socket
        import threading

        from metamorph_lib import io_utils

        # _validate_resolved_ips error branches.
        with self.assertRaises(io_utils.HttpSecurityError):
            io_utils._validate_resolved_ips("h", [(socket.AF_INET, "not-an-ip")], block_private=True, block_metadata=True)
        with self.assertRaises(io_utils.HttpSecurityError):
            io_utils._validate_resolved_ips("h", [(socket.AF_INET, "169.254.169.254")], block_private=False, block_metadata=True)
        with self.assertRaises(io_utils.HttpSecurityError):
            io_utils._validate_resolved_ips("h", [(socket.AF_INET, "10.0.0.1")], block_private=True, block_metadata=True)
        self.assertTrue(
            io_utils._validate_resolved_ips("h", [(socket.AF_INET, "93.184.216.34")], block_private=True, block_metadata=True)
        )

        # _resolve_and_validate_ips with dns_lock cache hit + full-cache eviction.
        dns_lock = threading.Lock()
        dns_cache: dict[tuple[str, int], tuple[float, list[tuple[int, str]]]] = {
            (f"x{i}.example", 80): (9e12, [(socket.AF_INET, "93.184.216.34")])
            for i in range(io_utils._DNS_CACHE_MAX)
        }
        with mock.patch(
            "socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))],
        ) as m_dns:
            io_utils._resolve_and_validate_ips(
                "locked.example", 80, block_private=True, block_metadata=True, dns_cache=dns_cache, dns_lock=dns_lock
            )
            io_utils._resolve_and_validate_ips(
                "locked.example", 80, block_private=True, block_metadata=True, dns_cache=dns_cache, dns_lock=dns_lock
            )
        self.assertEqual(m_dns.call_count, 1)

        # Multi-block reverse JSONL tailing (>64 KiB file with tail_limit=5).
        tmp = self.make_tmp_dir()
        big_jsonl = tmp / "mem.jsonl"
        with big_jsonl.open("w", encoding="utf-8") as fh:
            for i in range(1200):
                fh.write(json.dumps({"i": i, "pad": "x" * 70}) + "\n")
        tail = io_utils.read_jsonl_rows(big_jsonl, limit=5)
        self.assertEqual([r["i"] for r in tail], [1195, 1196, 1197, 1198, 1199])

        # Gzip remaining == 0 overflow & truncate edge paths (small chunk_size forces unconsumed_tail + probe).
        gz_payload = gzip.compress(b"Z" * 128)
        out_gz_t, was_gz_t = io_utils._read_stream_bounded(
            io.BytesIO(gz_payload), max_bytes=16, content_encoding="gzip", truncate=True, chunk_size=8
        )
        self.assertEqual(out_gz_t, b"Z" * 16)
        self.assertTrue(was_gz_t)

        # Exact max_bytes gzip payload with trailing empty bytes (no overflow).
        gz_fit = gzip.compress(b"Q" * 16)
        out_fit, was_fit = io_utils._read_stream_bounded(
            io.BytesIO(gz_fit), max_bytes=16, content_encoding="gzip", truncate=False, chunk_size=10
        )
        self.assertEqual(out_fit, b"Q" * 16)
        self.assertFalse(was_fit)

        # Single gzip stream flushed at exact 16-byte boundary followed by more compressed payload
        # hits remaining==0 probe in both truncate=True and truncate=False!
        import zlib

        comp = zlib.compressobj(wbits=16 + zlib.MAX_WBITS)
        part1 = comp.compress(b"A" * 16) + comp.flush(zlib.Z_SYNC_FLUSH)
        part2 = comp.compress(b"B" * 32) + comp.flush(zlib.Z_FINISH)
        gz_split = part1 + part2
        out_two_t, was_two_t = io_utils._read_stream_bounded(
            io.BytesIO(gz_split), max_bytes=16, content_encoding="gzip", truncate=True, chunk_size=len(part1)
        )
        self.assertEqual(out_two_t, b"A" * 16)
        self.assertIsInstance(was_two_t, bool)
        with self.assertRaises(io_utils.ResponseTooLargeError):
            io_utils._read_stream_bounded(
                io.BytesIO(gz_split), max_bytes=16, content_encoding="gzip", truncate=False, chunk_size=len(part1)
            )

        # Corrupt trailing bytes after exact max_bytes in gzip truncate=True.
        gz_corrupt_tail = part1 + b"\xff\xff\xff"
        out_ct, _ = io_utils._read_stream_bounded(
            io.BytesIO(gz_corrupt_tail), max_bytes=16, content_encoding="gzip", truncate=True, chunk_size=len(part1)
        )
        self.assertEqual(out_ct, b"A" * 16)


class FinalBranchCushionTests(_HermeticTestCase):
    @staticmethod
    @contextlib.contextmanager
    def _capture() -> Any:
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            yield out_buf, err_buf

    def test_orchestrate_run_agent_swarm_and_search_edges(self) -> None:
        from metamorph_lib import orchestrate, providers

        tmp = self.make_tmp_dir()
        d = tmp / "dos"
        self.assertEqual(self.run_cli(["init", str(d), "--name", "demo"])[0], 0)
        self.assertEqual(self.run_cli(["orchestrate", "init", str(d)])[0], 0)

        # execute_tool search_files edges: empty query, >1 MiB file skip, max_results break, OSError.
        (d / "big.txt").write_bytes(b"needle\n" * (200 * 1024))
        (d / "hit1.txt").write_text("needle one\n", encoding="utf-8")
        (d / "hit2.txt").write_text("needle two\n", encoding="utf-8")
        r_empty, _ = orchestrate.execute_tool(d, "search_files", {"query": ""})
        self.assertFalse(r_empty["ok"])
        r_lim, _ = orchestrate.execute_tool(d, "search_files", {"query": "needle", "max_results": 1})
        self.assertTrue(r_lim["ok"])
        self.assertEqual(len(r_lim["hits"]), 1)
        with mock.patch("metamorph_lib.io_utils.read_bounded_bytes", side_effect=OSError("io")):
            r_io, _ = orchestrate.execute_tool(d, "search_files", {"query": "needle"})
            self.assertTrue(r_io["ok"])

        # _orch_handoff trims inline list beyond _MAX_INLINE_HANDOFFS.
        data = orchestrate.orchestration_load(d)
        data["handoffs"] = [{"stage": "M", "summary": f"h{i}"} for i in range(orchestrate._MAX_INLINE_HANDOFFS + 1)]
        orchestrate.orchestration_save(d, data)
        with self._capture():
            rc = orchestrate._orch_handoff(
                types.SimpleNamespace(
                    dir=str(d), from_role="planner", to_role="intel", stage="M",
                    summary="latest", evidence="target-map.json", open_questions="",
                )
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(orchestrate.orchestration_load(d)["handoffs"]), orchestrate._MAX_INLINE_HANDOFFS)

        # _orch_run validation errors & provider/cmd failure paths.
        base_run = {
            "dir": str(d), "role": "planner", "stage": "M", "lease": 5, "cmd": None,
            "shell": False, "provider": None, "base_url": None, "model": None,
            "api_key": None, "api_key_file": None, "temperature": 0.2, "max_tokens": 128,
            "timeout": 5, "trap_preflight": False, "advance": True,
        }
        with self._capture():
            with self.assertRaises(SystemExit) as cm:
                orchestrate._orch_run(types.SimpleNamespace(**base_run))
            self.assertEqual(cm.exception.code, 2)

            with self.assertRaises(SystemExit) as cm:
                orchestrate._orch_run(types.SimpleNamespace(**{**base_run, "cmd": '"unterminated'}))
            self.assertEqual(cm.exception.code, 2)

            with self.assertRaises(SystemExit) as cm:
                orchestrate._orch_run(types.SimpleNamespace(**{**base_run, "cmd": "   "}))
            self.assertEqual(cm.exception.code, 2)

            with self.assertRaises(SystemExit) as cm:
                orchestrate._orch_run(types.SimpleNamespace(**{**base_run, "provider": "bogus"}))
            self.assertEqual(cm.exception.code, 2)

        # ProviderError during call_provider.
        with mock.patch("metamorph_lib.providers.call_provider", side_effect=providers.ProviderError("boom")), self._capture():
            rc_pe = orchestrate._orch_run(types.SimpleNamespace(**{**base_run, "provider": "ollama", "model": "m"}))
        self.assertEqual(rc_pe, 1)

        # Command OSError during _run_bounded_shell.
        with mock.patch("metamorph_lib.orchestrate._run_bounded_shell", side_effect=OSError("noexec")), self._capture():
            rc_os = orchestrate._orch_run(types.SimpleNamespace(**{**base_run, "cmd": "echo hi"}))
        self.assertEqual(rc_os, 1)

        # rc == 0, advance=True, gates not ready -> exit 1; advance=False -> exit 0.
        with mock.patch("metamorph_lib.orchestrate._run_bounded_shell", return_value=(0, "ok", "")), self._capture():
            self.assertEqual(orchestrate._orch_run(types.SimpleNamespace(**{**base_run, "cmd": "echo hi", "advance": True})), 1)
            self.assertEqual(orchestrate._orch_run(types.SimpleNamespace(**{**base_run, "cmd": "echo hi", "advance": False})), 0)

        # _orch_agent validation & all-stages-complete path.
        base_agent = {
            "dir": str(d), "role": "planner", "stage": None, "goal": "g", "provider": None,
            "base_url": None, "model": None, "api_key": None, "api_key_file": None,
            "max_steps": 1, "allow_run": False, "timeout": 5, "system": "",
            "trap_preflight": False, "temperature": 0.2, "max_tokens": 128,
            "max_cost_usd": None, "allow_private_targets": False,
        }
        with self._capture():
            with self.assertRaises(SystemExit):
                orchestrate._orch_agent(types.SimpleNamespace(**base_agent))
            with self.assertRaises(SystemExit):
                orchestrate._orch_agent(types.SimpleNamespace(**{**base_agent, "provider": "bogus"}))

        done_d = fill_dossier(tmp / "done_dos")
        self.assertEqual(self.run_cli(["run", str(done_d), "--all"])[0], 0)
        with self._capture() as (out_buf, _):
            rc_done = orchestrate._orch_agent(
                types.SimpleNamespace(**{**base_agent, "dir": str(done_d), "provider": "ollama", "model": "m"})
            )
        self.assertEqual(rc_done, 0)
        self.assertIn("all stages complete", out_buf.getvalue())

        # _orch_swarm validation & --dry-run.
        base_swarm = {
            "dir": str(d), "roles": None, "goal": "g", "provider": None,
            "base_url": None, "model": None, "api_key": None, "api_key_file": None,
            "workers": 1, "rounds": 1, "dry_run": True, "max_steps": 1,
            "allow_run": False, "timeout": 5, "trap_preflight": False,
            "temperature": 0.2, "max_tokens": 128, "max_cost_usd": None,
            "allow_private_targets": False,
        }
        with self._capture():
            for bad_kw in (
                {},
                {"provider": "ollama", "workers": 0},
                {"provider": "ollama", "rounds": 0},
                {"provider": "bogus"},
                {"provider": "ollama", "model": "m", "roles": "nonexistent"},
            ):
                with self.assertRaises(SystemExit):
                    orchestrate._orch_swarm(types.SimpleNamespace(**{**base_swarm, **bad_kw}))
        with self._capture() as (out_buf, _):
            rc_dry = orchestrate._orch_swarm(
                types.SimpleNamespace(**{**base_swarm, "provider": "ollama", "model": "m"})
            )
        self.assertEqual(rc_dry, 0)
        self.assertIn("swarm plan:", out_buf.getvalue())

    def test_dossier_cli_error_and_render_paths(self) -> None:
        from metamorph_lib import dossier

        tmp = self.make_tmp_dir()
        empty = tmp / "not_a_dossier"
        empty.mkdir()
        d = fill_dossier(tmp / "valid_d")

        # cmd_validate missing dir / non-dossier.
        with self._capture():
            for ns in (
                types.SimpleNamespace(dir=None, strict=False, explain=None, json=False),
                types.SimpleNamespace(dir=str(empty), strict=False, explain=None, json=False),
            ):
                with self.assertRaises(SystemExit):
                    dossier.cmd_validate(ns)

            # cmd_status / cmd_next / cmd_run / cmd_render / cmd_chain on non-dossier.
            with self.assertRaises(SystemExit):
                dossier.cmd_status(types.SimpleNamespace(dir=str(empty), json=False))
            with self.assertRaises(SystemExit):
                dossier.cmd_next(types.SimpleNamespace(dir=str(empty)))
            with self.assertRaises(SystemExit):
                dossier.cmd_run(types.SimpleNamespace(dir=str(empty), all=False, dry_run=False))
            with self.assertRaises(SystemExit):
                dossier.cmd_render(types.SimpleNamespace(dir=str(empty), template="advisory", output=None))
            with self.assertRaises(SystemExit):
                dossier.cmd_chain(types.SimpleNamespace(dir=str(empty), min_reliability=0.5, out=None, no_write=False, json=False))

        # cmd_run --dry-run and all-complete; bad manifest json.
        with self._capture() as (out_buf, _):
            self.assertEqual(dossier.cmd_run(types.SimpleNamespace(dir=str(d), all=False, dry_run=True)), 0)
            self.assertIn("ready", out_buf.getvalue())
        with self._capture():
            self.assertEqual(dossier.cmd_run(types.SimpleNamespace(dir=str(d), all=True, dry_run=False)), 0)
            self.assertEqual(dossier.cmd_run(types.SimpleNamespace(dir=str(d), all=False, dry_run=False)), 0)
            self.assertEqual(dossier.cmd_next(types.SimpleNamespace(dir=str(d))), 0)

        # cmd_render bad template names + JSON template escaping + bad manifest JSON.
        with self._capture():
            for bad_t in ("../etc/passwd", "a/b.md", "nonexistent-template"):
                with self.assertRaises(SystemExit):
                    dossier.cmd_render(types.SimpleNamespace(dir=str(d), template=bad_t, output=None))
            self.assertEqual(
                dossier.cmd_render(types.SimpleNamespace(dir=str(d), template="cve-request.json", output=str(tmp / "out.json"))),
                0,
            )
        self.assertTrue((tmp / "out.json").is_file())

        # cmd_chain empty --out, mutually exclusive --out/--no-write, missing chain.json.
        with self._capture():
            with self.assertRaises(SystemExit):
                dossier.cmd_chain(types.SimpleNamespace(dir=str(d), min_reliability=0.5, out="  ", no_write=False, json=False))
            with self.assertRaises(SystemExit):
                dossier.cmd_chain(types.SimpleNamespace(dir=str(d), min_reliability=0.5, out=str(tmp / "c.json"), no_write=True, json=False))
            (d / "chain.json").unlink()
            self.assertEqual(dossier.cmd_chain(types.SimpleNamespace(dir=str(d), min_reliability=0.5, out=None, no_write=True, json=True)), 1)

            # Corrupt dossier.json for cmd_run & cmd_render.
            (d / "dossier.json").write_text("{broken", encoding="utf-8")
            with self.assertRaises(SystemExit):
                dossier.cmd_run(types.SimpleNamespace(dir=str(d), all=False, dry_run=False))
            with self.assertRaises(SystemExit):
                dossier.cmd_render(types.SimpleNamespace(dir=str(d), template="advisory", output=None))

    def test_mcp_and_cvss4_remaining_edges(self) -> None:
        from metamorph_lib import cvss4, mcp_server

        # cvss4 NONE rating & missing mandatory base metric (SA replaced by optional E:P).
        self.assertEqual(cvss4.severity_rating(0.0), "NONE")
        with self.assertRaises(ValueError):
            cvss4.parse_cvss4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/E:P")

        # mcp_server _discover_dossiers depth pruning, root dossier, missing root, OSError.
        tmp = self.make_tmp_dir()
        deep = tmp / "a" / "b" / "c" / "d"
        deep.mkdir(parents=True)
        (deep / "dossier.json").write_text("{}", encoding="utf-8")
        srv = mcp_server.McpServer(root=tmp)
        self.assertEqual(srv._discover_dossiers(), [])
        with mock.patch.object(Path, "iterdir", side_effect=OSError("perm")):
            self.assertEqual(srv._discover_dossiers(), [])

        missing_srv = mcp_server.McpServer(root=tmp / "missing_root")
        self.assertEqual(missing_srv._discover_dossiers(), [])

        (tmp / "dossier.json").write_text("{}", encoding="utf-8")
        self.assertEqual(srv._discover_dossiers(), ["."])

        # _confine_path empty string.
        with self.assertRaises(ValueError):
            srv._confine_path("   ")

        # handle_message error & notification branches.
        r1 = srv.handle_message(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {}}).encode())
        assert r1 is not None
        self.assertEqual(r1["error"]["code"], -32602)
        r2 = srv.handle_message(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {"name": 123}}).encode())
        assert r2 is not None
        self.assertEqual(r2["error"]["code"], -32602)
        # Unknown notification -> None; notification raising ValueError -> None.
        self.assertIsNone(srv.handle_message(json.dumps({"jsonrpc": "2.0", "method": "notifications/unknown"}).encode()))
        self.assertIsNone(
            srv.handle_message(
                json.dumps({"jsonrpc": "2.0", "method": "resources/read", "params": {"uri": "metamorph://unknown"}}).encode()
            )
        )


        # Orchestrate helper error branches: _feed_stdin OSError, _terminate_process_tree OSError,
        # _lease_active bad date, claim_role & release_role & stage_owner edge cases.
        from metamorph_lib import orchestrate

        class BrokenPipeStream:
            def write(self, _b: bytes) -> int:
                raise BrokenPipeError("pipe closed")

            def flush(self) -> None:
                pass

            def close(self) -> None:
                pass

        orchestrate._feed_stdin(BrokenPipeStream(), b"data")
        fake_proc = mock.Mock()
        fake_proc.pid = 999999
        if hasattr(os, "killpg"):
            with mock.patch("os.killpg", side_effect=OSError("no pg")):
                orchestrate._terminate_process_tree(fake_proc)
        else:
            orchestrate._terminate_process_tree(fake_proc)
        fake_proc.kill.assert_called_once()

        self.assertFalse(orchestrate._lease_active("not-a-timestamp"))
        self.assertIsNone(orchestrate.stage_owner({"roles": "bad"}, "M"))
        self.assertFalse(orchestrate.claim_role({"roles": {"bad": "not-dict"}}, "bad")[0])
        self.assertFalse(
            orchestrate.claim_role({"roles": {"verifier": {"stages": [], "veto": True}}}, "verifier", "NOPE")[0]
        )
        self.assertFalse(
            orchestrate.claim_role({"roles": {"planner": {"stages": ["M"]}}}, "planner", "H")[0]
        )
        self.assertFalse(orchestrate.release_role({"roles": {}}, "missing"))


if __name__ == "__main__":
    unittest.main()
