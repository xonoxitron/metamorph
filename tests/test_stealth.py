"""Tests for stealth planning/checking, streaming behavioral exposure, and PoW solver."""

from __future__ import annotations

import hashlib
import io
import json
import random
import re
import sys
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from _helpers import _HermeticTestCase, mm


class StealthTests(_HermeticTestCase):
    def _target_dir(self, urls: list[str]) -> Path:
        d = self.make_tmp_dir()
        (d / "target-map.json").write_text(
            json.dumps(
                {
                    "schema": "metamorph/target-map@1",
                    "components": [],
                    "surfaces": [],
                    "targets": [{"name": f"t{i}", "url": u} for i, u in enumerate(urls)],
                }
            ),
            encoding="utf-8",
        )
        return d

    def test_stealth_plan_properties_determinism_and_csprng_fallback(self) -> None:
        from metamorph_lib import stealth as stealth_mod

        d = self._target_dir(
            ["https://alpha.example", "https://bravo.example", "https://charlie.example"]
        )
        plan = mm.build_stealth_plan(str(d), seed=11)
        self.assertEqual(plan["schema"], "metamorph/stealth-plan@1")
        self.assertEqual(plan["verdict"], "stealth-ready")
        self.assertEqual(plan["reasons"], [])
        self.assertGreaterEqual(plan["entropy"]["delay_cv"], mm.STEALTH_MIN_CV)
        self.assertLessEqual(plan["entropy"]["max_const_run"], mm.STEALTH_MAX_RUN)
        self.assertEqual(plan["window_budget"]["per_visit_events"], mm.STEALTH_WINDOW_BUDGET)
        self.assertEqual(plan["rotation_policy"]["quiet_between_epochs_s"], mm.STEALTH_EPOCH_QUIET_S)
        phases = {p["phase"]: p for p in plan["phases"]}
        self.assertEqual(set(phases), {"recon", "action"})

        again = mm.build_stealth_plan(str(d), seed=11)
        other = mm.build_stealth_plan(str(d), seed=12)
        self.assertEqual(
            [s["delay_s"] for s in plan["behavior_chain"]],
            [s["delay_s"] for s in again["behavior_chain"]],
        )
        self.assertNotEqual(
            [s["delay_s"] for s in plan["behavior_chain"]],
            [s["delay_s"] for s in other["behavior_chain"]],
        )

        # seed=None uses SystemRandom CSPRNG and produces a valid plan.
        unseeded = mm.build_stealth_plan(str(d), seed=None)
        self.assertEqual(unseeded["verdict"], "stealth-ready")

        # _stealth_delays deterministic CV fallback when RNG produces clustered draws.
        class _ClusteredRng(random.Random):
            def __init__(self) -> None:
                super().__init__(0)
                self._calls = 0

            def randint(self, a: int, b: int) -> int:
                self._calls += 1
                if self._calls <= 1000:
                    return (a + b) // 2 + (self._calls % 2)
                return a if self._calls % 2 == 0 else b

        fb_delays = stealth_mod._stealth_delays(4, _ClusteredRng())
        self.assertEqual(len(fb_delays), 4)
        self.assertGreaterEqual(mm._delay_cv(fb_delays), mm.STEALTH_MIN_CV)

    def test_stealth_100pct_sampled_1url_and_2url_seeds_pass_check(self) -> None:
        from metamorph_lib import stealth as stealth_mod

        d1 = self._target_dir(["https://only.example"])
        d2 = self._target_dir(["https://one.example", "https://two.example"])
        # Fast path: validate 38 seeds in-memory + 2 seeds via full CLI (eliminating 76 fsyncs).
        for label, d_target in (("1-url", d1), ("2-url", d2)):
            for seed in range(2):
                self.assertEqual(
                    self.run_cli(["stealth", str(d_target), "--seed", str(seed)])[0],
                    0,
                    f"{label} CLI seed={seed} build failed",
                )
                self.assertEqual(
                    self.run_cli(["stealth", str(d_target), "--check"])[0],
                    0,
                    f"{label} CLI seed={seed} --check failed",
                )
            for seed in range(2, 40):
                plan = mm.build_stealth_plan(str(d_target), seed=seed)
                self.assertIsNotNone(plan, f"{label} seed={seed} returned None")
                self.assertEqual(plan["verdict"], "stealth-ready", f"{label} seed={seed}")
                chk = stealth_mod._check_stealth_plan(plan)
                self.assertTrue(chk["ok"], f"{label} seed={seed} check failed: {chk}")

    def test_persona_errors_rejects_incoherent_and_prefix_version_mismatch(self) -> None:
        bad = dict(mm.STEALTH_PERSONA_DEFAULT)
        bad["client_hints"] = {}
        bad["accept_language"] = ""
        errors = mm.persona_errors(bad)
        self.assertTrue(any("client hints" in e for e in errors))
        self.assertTrue(any("accept_language" in e for e in errors))

        prefix_bad = dict(mm.STEALTH_PERSONA_DEFAULT)
        prefix_bad["user_agent"] = re.sub(r"Chrome/\d+", "Chrome/13", prefix_bad["user_agent"])
        self.assertTrue(any("disagrees" in e for e in mm.persona_errors(prefix_bad)))

        d = self._target_dir(["https://alpha.example"])
        (d / "stealth-persona.json").write_text(
            json.dumps({"user_agent": "lib-http/1.0", "client_hints": {}}), encoding="utf-8"
        )
        rc_j, out_j, _ = self.run_cli(["stealth", str(d), "--seed", "1", "--json"])
        self.assertEqual(rc_j, 1)
        self.assertEqual(json.loads(out_j)["verdict"], "rejected")
        self.assertEqual(self.run_cli(["stealth", str(d), "--seed", "1"])[0], 1)
        self.assertEqual(self.run_cli(["stealth", str(d), "--seed", "1", "--force"])[0], 1)
        self.assertEqual(
            json.loads((d / "stealth-plan.json").read_text(encoding="utf-8"))["verdict"], "rejected"
        )

    def test_stealth_check_catches_predictable_nan_and_supports_json(self) -> None:
        from metamorph_lib import stealth as stealth_mod

        d = self._target_dir(["https://alpha.example"])
        plan = mm.build_stealth_plan(str(d), seed=5)
        (d / "stealth-plan.json").write_text(json.dumps(plan), encoding="utf-8")

        # --check --json on passing plan emits metamorph/stealth-check@1.
        rc_ok, out_ok, _ = self.run_cli(["stealth", str(d), "--check", "--json"])
        self.assertEqual(rc_ok, 0)
        chk_ok = json.loads(out_ok)
        self.assertEqual(chk_ok["schema"], "metamorph/stealth-check@1")
        self.assertTrue(chk_ok["ok"])

        # Predictable constant chain rejected in both text and JSON modes.
        plan["behavior_chain"] = [
            {"seq": i, "kind": "engage-bounded", "target": "https://alpha.example", "delay_s": 60}
            for i in range(6)
        ]
        plan["entropy"] = {"delay_cv": 0.0, "max_const_run": 6}
        (d / "stealth-plan.json").write_text(json.dumps(plan), encoding="utf-8")
        rc_bad, out_bad, _ = self.run_cli(["stealth", str(d), "--check", "--json"])
        self.assertEqual(rc_bad, 1)
        self.assertFalse(json.loads(out_bad)["ok"])

        # NaN / Inf / negative / bool delay_s and non-finite entropy.delay_cv rejected safely.
        for bad_plan in (
            {
                **plan,
                "verdict": "stealth-ready",
                "behavior_chain": [{"delay_s": float("nan")}, {"delay_s": 100}],
                "entropy": {"delay_cv": float("nan"), "max_const_run": 1},
            },
            {
                **plan,
                "verdict": "stealth-ready",
                "behavior_chain": [{"delay_s": True}, {"delay_s": -5}],
                "entropy": {"delay_cv": float("inf"), "max_const_run": 1},
            },
        ):
            chk_nan = stealth_mod._check_stealth_plan(bad_plan)
            self.assertFalse(chk_nan["ok"])
            self.assertTrue(chk_nan["problems"])

    def test_target_urls_ignores_notes_and_does_not_truncate_at_5(self) -> None:
        d = self.make_tmp_dir()
        (d / "target-map.json").write_text(
            json.dumps(
                {
                    "targets": [{"url": f"https://t{i}.example"} for i in range(7)],
                    "notes": {"url": "https://ignored-note.example"},
                    "evidence": [{"url": "https://ignored-evidence.example"}],
                }
            ),
            encoding="utf-8",
        )
        urls = mm.target_urls(d)
        self.assertEqual(len(urls), 7)
        self.assertNotIn("https://ignored-note.example", urls)
        self.assertNotIn("https://ignored-evidence.example", urls)

    def test_stealth_check_rejects_empty_and_invalid_behavior_chain(self) -> None:
        d = self._target_dir(["https://alpha.example"])
        plan = mm.build_stealth_plan(str(d), seed=7)
        assert plan is not None

        for bad_chain in ([], [{"seq": 0, "kind": "trap-scan"}], [{"seq": 0, "delay_s": "nan-str"}]):
            with self.subTest(behavior_chain=bad_chain):
                bad_plan = dict(plan)
                bad_plan["behavior_chain"] = bad_chain
                (d / "stealth-plan.json").write_text(json.dumps(bad_plan), encoding="utf-8")
                rc, out, _ = self.run_cli(["stealth", str(d), "--check"])
                self.assertEqual(rc, 1)
                self.assertIn("REJECTED", out)

        # Invalid/missing plan exits 2 via die() to stderr.
        (d / "stealth-plan.json").write_text('{"schema": "wrong"}', encoding="utf-8")
        code_inv, _, err_inv = self.run_cli_exit(["stealth", str(d), "--check"])
        self.assertEqual(code_inv, 2)
        self.assertIn("invalid or missing", err_inv)

        self.assertTrue(mm.persona_errors("not-a-dict"))
        bad_cookie = dict(mm.STEALTH_PERSONA_DEFAULT)
        bad_cookie["cookie_jar_policy"] = "invalid-policy"
        bad_cookie["header_order"] = []
        errs = mm.persona_errors(bad_cookie)
        self.assertTrue(any("cookie_jar_policy" in e for e in errs))
        self.assertTrue(any("header_order" in e for e in errs))

        empty_d = self._target_dir([])
        code_emp, _, err_emp = self.run_cli_exit(["stealth", str(empty_d)])
        self.assertEqual(code_emp, 2)
        self.assertIn("no HTTP targets", err_emp)


class ExposureTests(_HermeticTestCase):
    @staticmethod
    def _agent_like_session() -> list[dict[str, Any]]:
        ua = "python-httpx/0.27"
        return [
            {
                "ts_ms": index * 100,
                "method": "GET",
                "path": f"/api/v2/users/export-{index}",
                "query": f"consumer_key=ck&consumer_secret=cs&page={index}",
                "headers": {"user-agent": ua, "accept": "application/json"},
            }
            for index in range(8)
        ]

    @staticmethod
    def _browser_like_session() -> list[dict[str, Any]]:
        ua = mm.STEALTH_PERSONA_DEFAULT["user_agent"]
        paths = [
            "/",
            "/products/widget",
            "/cart",
            "/assets/app.css",
            "/",
            "/products/gadget",
            "/static/logo.png",
            "/checkout",
        ]
        gaps = (55, 41, 97, 63, 83, 39, 101)
        requests: list[dict[str, Any]] = []
        clock = 1000
        for index, path in enumerate(paths):
            headers: dict[str, str] = {
                "host": "shop.example",
                "user-agent": ua,
                "accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "accept-language": "en-US,en;q=0.9",
                "accept-encoding": "gzip, deflate, br, zstd",
                "sec-ch-ua": '"Chromium";v="136"',
                "sec-fetch-site": "same-origin",
                "sec-fetch-mode": "navigate",
                "sec-fetch-dest": "document",
            }
            if index > 0:
                headers["cookie"] = "sid=s1"
                headers["referer"] = "https://shop.example/"
                clock += gaps[index - 1] * 1000
            requests.append({"ts_ms": clock, "method": "GET", "path": path, "headers": headers})
        return requests

    def test_exposure_report_carries_score_and_top_signals(self) -> None:
        tmp = self.make_tmp_dir()
        log = tmp / "agent.jsonl"
        log.write_text("\n".join(json.dumps(r) for r in self._agent_like_session()), encoding="utf-8")
        rc, out, _ = self.run_cli(["exposure", "--log", str(log), "--json"])
        self.assertEqual(rc, 1)
        report = json.loads(out)
        self.assertEqual(report["schema"], "metamorph/exposure-report@1")
        self.assertEqual(report["verdict"], "high-exposure")
        self.assertLessEqual(report["bot_score_estimate"], 40)
        self.assertTrue(report["top_signals"])
        self.assertTrue(
            all({"risk", "severity", "weight"} <= set(s.keys()) for s in report["top_signals"])
        )
        self.assertEqual(report["outlook"]["band"], "tarpit-zone")

        out_path = tmp / "exp.json"
        self.assertEqual(
            self.run_cli(["exposure", "--log", str(log), "--out", str(out_path), "--allow-high"])[0],
            0,
        )
        self.assertTrue(out_path.exists())

    def test_exposure_from_stealth_plan(self) -> None:
        d = self.make_tmp_dir()
        (d / "target-map.json").write_text(
            json.dumps(
                {
                    "targets": [
                        {"url": "https://alpha.example"},
                        {"url": "https://bravo.example/products/x"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(["stealth", str(d), "--seed", "21"])[0], 0)
        rc, out, _ = self.run_cli(["exposure", "--plan", str(d / "stealth-plan.json"), "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(out)
        self.assertEqual(report["verdict"], "low-exposure")
        self.assertEqual(report["risks"], [])
        self.assertGreaterEqual(report["bot_score_estimate"], 90)

    def test_exposure_streaming_parity_window_eviction_ts_ms_guard_and_high_entropy(self) -> None:
        from metamorph_lib import stealth as stealth_mod

        # >32-event sliding window eviction: /revisited at idx 0 is evicted by idx 35.
        reqs: list[dict[str, Any]] = []
        ua = mm.STEALTH_PERSONA_DEFAULT["user_agent"]
        for i in range(40):
            path = "/revisited" if i in (0, 35) else f"/item/{i}"
            reqs.append(
                {
                    "ts_ms": 1000 + i * 5000 + (i % 3) * 1300,
                    "method": "GET",
                    "path": path,
                    "headers": {
                        "user-agent": ua,
                        "accept-language": "en-US",
                        "sec-ch-ua": '"Chromium";v="136"',
                        "referer": "https://shop.example/",
                        "cookie": "sid=1",
                    },
                }
            )
        full = mm.exposure_features(reqs, include_events=True)
        streamed = mm.exposure_features(reqs, include_events=False)
        self.assertEqual(streamed["events"], [])
        self.assertEqual(full["summary"], streamed["summary"])
        self.assertEqual(full["ua_families"], streamed["ua_families"])
        self.assertEqual(full["has_ua_coherence_mismatch"], streamed["has_ua_coherence_mismatch"])
        # At idx 35, /revisited was evicted from the 32-event window -> path_novel is True!
        self.assertTrue(full["events"][0]["path_novel"])
        self.assertTrue(full["events"][35]["path_novel"])

        # Streaming risks parity with full-event risks.
        r_full = mm.exposure_risks(full["summary"], full["events"])
        r_stream = mm.exposure_risks(
            streamed["summary"],
            streamed["events"],
            ua_families=streamed["ua_families"],
            has_ua_coherence_mismatch=streamed["has_ua_coherence_mismatch"],
        )
        self.assertEqual(r_full, r_stream)

        # Malformed ts_ms values never crash exposure_features.
        malformed_ts = [
            {"ts_ms": "not-an-int", "path": "/a", "headers": {"user-agent": ua}},
            {"ts_ms": "2026-01-01T00:00:00Z", "path": "/b", "headers": {"user-agent": ua}},
            {"ts_ms": None, "path": "/c", "headers": {"user-agent": ua}},
            {"ts_ms": True, "path": "/d", "headers": {"user-agent": ua}},
            {"ts_ms": float("nan"), "path": "/e", "headers": {"user-agent": ua}},
            {"ts_ms": float("inf"), "path": "/f", "headers": {"user-agent": ua}},
        ]
        mf = mm.exposure_features(malformed_ts, include_events=True)
        self.assertEqual(mf["summary"]["events"], 6)
        self.assertEqual([e["ts_ms"] for e in mf["events"]], [0, 1000, 2000, 3000, 4000, 5000])

        # high-path-entropy risk (>4.5 bits).
        hi_ent_path = "/aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV-wX_yZ~!$%^*()"
        hi_reqs = [
            {"ts_ms": 1000 + i * 2000, "method": "GET", "path": hi_ent_path, "headers": {"user-agent": ua}}
            for i in range(4)
        ]
        hf = mm.exposure_features(hi_reqs)
        self.assertGreater(hf["summary"]["mean_path_entropy"], 4.5)
        self.assertIn("high-path-entropy", {r["risk"] for r in mm.exposure_risks(hf["summary"], hf["events"])})

        # _fast_host handles IPv6 brackets, ports, and URL userinfo cleanly.
        self.assertEqual(stealth_mod._fast_host("http://[::1]:8080/x"), "::1")
        self.assertEqual(stealth_mod._fast_host("https://[2001:db8::1]/path?q=1"), "2001:db8::1")
        self.assertEqual(stealth_mod._fast_host("https://user:pass@Host.Example:8443/p"), "host.example")
        self.assertEqual(stealth_mod._fast_host("no-scheme-url"), "")

    def test_exposure_clears_browser_and_flags_metronomic(self) -> None:
        bf = mm.exposure_features(self._browser_like_session())
        _, verdict = mm.exposure_verdict(mm.exposure_risks(bf["summary"], bf["events"]))
        self.assertEqual(verdict, "low-exposure")

        metro = self._browser_like_session()
        for idx, req in enumerate(metro):
            req["ts_ms"] = 1000 + idx * 60000
        mf = mm.exposure_features(metro)
        self.assertIn(
            "metronomic-cadence",
            {r["risk"] for r in mm.exposure_risks(mf["summary"], mf["events"])},
        )

    def test_exposure_static_query_params_header_auth_and_error_handling(self) -> None:
        from metamorph_lib import stealth as stealth_mod

        self.assertTrue(stealth_mod._exp_is_static("get", "/assets/app.min.js", ""))
        self.assertTrue(stealth_mod._exp_is_static("get", "/assets/app.js.map", "?v=1.2.3"))
        self.assertFalse(stealth_mod._exp_is_static("get", "/assets/app.js", "?x=" + "a" * 70))
        self.assertFalse(stealth_mod._exp_is_static("get", "/assets/app.js", "?a=1&b=2&c=3&d=4"))
        self.assertFalse(stealth_mod._exp_is_static("get", "/assets/app.js", "?a=<script>"))
        self.assertFalse(stealth_mod._exp_is_static("get", "/uploads/shell.php.js", ""))
        self.assertNotIn("x-haldir-", mm.EXPOSURE_PROXY_PREFIXES)

        feat = mm.exposure_features(
            [
                {
                    "ts_ms": 1000,
                    "method": "GET",
                    "path": "/search",
                    "query": "?a=1&b=2&c=3",
                    "headers": {
                        "user-agent": mm.STEALTH_PERSONA_DEFAULT["user_agent"],
                        "authorization": "Bearer hdr-only-token",
                        "accept-language": "en-US",
                        "sec-ch-ua": '"Chromium";v="136"',
                    },
                }
            ]
        )
        self.assertEqual(feat["events"][0]["query_params"], 3)
        self.assertEqual(feat["summary"]["auth_ratio"], 1.0)
        self.assertEqual(feat["summary"]["query_auth_ratio"], 0.0)
        self.assertNotIn(
            "query-string-api-auth",
            {r["risk"] for r in mm.exposure_risks(feat["summary"], feat["events"])},
        )

        # CLI errors route to stderr via die() with exit code 2.
        tmp = self.make_tmp_dir()
        self.assertEqual(self.run_cli_exit(["exposure", "--log", str(tmp / "nope.jsonl")])[0], 2)
        bad_log = tmp / "bad.jsonl"
        bad_log.write_text("{not-json\n", encoding="utf-8")
        self.assertEqual(self.run_cli_exit(["exposure", "--log", str(bad_log)])[0], 2)
        self.assertEqual(self.run_cli_exit(["exposure"])[0], 2)
        bad_plan = tmp / "bad-plan.json"
        bad_plan.write_text('{"schema": "nope"}', encoding="utf-8")
        self.assertEqual(self.run_cli_exit(["exposure", "--plan", str(bad_plan)])[0], 2)

    def test_exposure_non_monotonic_timestamps_and_full_risk_signals(self) -> None:
        non_mono_reqs = [
            {"ts_ms": 5000, "method": "GET", "path": "/a", "headers": {"user-agent": ""}},
            {
                "ts_ms": 10000,
                "method": "POST",
                "path": "/login",
                "status": 404,
                "headers": {"user-agent": "Mozilla/5.0 Firefox/130.0"},
            },
            {
                "ts_ms": 7000,
                "method": "POST",
                "path": "/admin/panel",
                "status": 403,
                "headers": {"user-agent": "Mozilla/5.0 Safari/605.1"},
            },
            {
                "ts_ms": 7500,
                "method": "POST",
                "path": "/.env",
                "status": 429,
                "headers": {"user-agent": "Mozilla/5.0 Android Mobile"},
            },
            {
                "ts_ms": 7510,
                "method": "POST",
                "path": "/api/" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
                "status": 401,
                "headers": {"user-agent": "Googlebot/2.1"},
            },
        ]
        feat = mm.exposure_features(non_mono_reqs)
        events = feat["events"]
        self.assertEqual(len(events), 5)
        self.assertEqual(events[2]["burst_1s"], 0)
        self.assertEqual(events[2]["burst_10s"], 1)
        self.assertEqual(events[3]["burst_1s"], 1)
        self.assertEqual(events[3]["burst_10s"], 2)
        self.assertEqual(events[4]["burst_1s"], 2)
        self.assertEqual(events[4]["burst_10s"], 3)

        risks = mm.exposure_risks(feat["summary"], events)
        risk_names = {r["risk"] for r in risks}
        for expected in (
            "missing-user-agent",
            "agent-tooling-ua",
            "ua-coherence-mismatch",
            "method-monotony",
            "status-storm",
        ):
            self.assertIn(expected, risk_names)

        burst_reqs = [
            {
                "ts_ms": 1000 + i * 20,
                "method": "GET",
                "path": f"/item/{i}",
                "url": f"https://shop.example/item/{i}",
                "headers": {
                    "user-agent": mm.STEALTH_PERSONA_DEFAULT["user_agent"],
                    "referer": "https://shop.example/",
                },
            }
            for i in range(15)
        ]
        bf = mm.exposure_features(burst_reqs)
        bf_risks = {r["risk"] for r in mm.exposure_risks(bf["summary"], bf["events"])}
        self.assertIn("burst-rate", bf_risks)
        self.assertIn("too-fast-gap", bf_risks)
        tmp = self.make_tmp_dir()
        log = tmp / "burst.jsonl"
        log.write_text("\n".join(json.dumps(r) for r in burst_reqs), encoding="utf-8")
        rc, out, _ = self.run_cli(["exposure", "--log", str(log), "--allow-high"])
        self.assertEqual(rc, 0)
        self.assertIn("bot score estimate:", out)
        self.assertIn("top signals:", out)


class PowSolverTests(_HermeticTestCase):
    def test_default_decimal_nonce_verify_json_and_anubis_hex_unit(self) -> None:
        nonce, digest, attempts, _ = mm.pow_solve("zero-32", 8)
        self.assertEqual(nonce, "0")
        self.assertEqual(attempts, 1)
        self.assertGreaterEqual(mm._leading_zero_bits(digest), 8)
        self.assertEqual(
            self.run_cli(
                ["pow", "--challenge", "zero-32", "--difficulty", "8", "--nonce", "0", "--verify"]
            )[0],
            0,
        )
        # --verify --json emits metamorph/pow-verify@1 JSON.
        rc_vj, out_vj, _ = self.run_cli(
            [
                "pow",
                "--challenge",
                "zero-32",
                "--difficulty",
                "8",
                "--nonce",
                "0",
                "--verify",
                "--json",
            ]
        )
        self.assertEqual(rc_vj, 0)
        vdata = json.loads(out_vj)
        self.assertEqual(vdata["schema"], "metamorph/pow-verify@1")
        self.assertTrue(vdata["ok"])
        self.assertEqual(vdata["required_bits"], 8)

        rc_vf, out_vf, _ = self.run_cli(
            [
                "pow",
                "--challenge",
                "zero-32",
                "--difficulty",
                "8",
                "--nonce",
                "deadbeef",
                "--verify",
                "--json",
            ]
        )
        self.assertEqual(rc_vf, 1)
        self.assertFalse(json.loads(out_vf)["ok"])

        # --anubis and --difficulty-unit hex scale difficulty x4 bits.
        rc_an, out_an, _ = self.run_cli(
            ["pow", "--challenge", "zero-32", "--difficulty", "2", "--anubis", "--json"]
        )
        self.assertEqual(rc_an, 0)
        an_sol = json.loads(out_an)
        self.assertEqual(an_sol["difficulty_unit"], "hex")
        self.assertEqual(an_sol["raw_difficulty"], 2)
        self.assertEqual(an_sol["difficulty"], 8)
        self.assertEqual(an_sol["nonce"], "0")

        rc_hx, out_hx, _ = self.run_cli(
            ["pow", "--challenge", "zero-32", "--difficulty", "2", "--difficulty-unit", "hex"]
        )
        self.assertEqual(rc_hx, 0)
        self.assertIn("2 hex nibbles", out_hx)

    def test_hex_nonce_format_and_stdin_dash(self) -> None:
        rc_hex, out_hex, _ = self.run_cli(
            ["pow", "--challenge", "abc123", "--difficulty", "8", "--nonce-format", "hex", "--json"]
        )
        self.assertEqual(rc_hex, 0)
        sol = json.loads(out_hex)
        self.assertEqual(sol["nonce_format"], "hex")
        self.assertGreaterEqual(mm._leading_zero_bits(sol["digest"]), 8)

        stdin_blob = json.dumps({"challenge": {"randomData": "seed7"}, "rules": {"difficulty": 8}})
        with mock.patch.object(sys, "stdin", io.StringIO(stdin_blob)):
            rc_in, out_in, _ = self.run_cli(["pow", "--from-file", "-", "--json"])
        self.assertEqual(rc_in, 0)
        sol_in = json.loads(out_in)
        self.assertEqual(sol_in["schema"], "metamorph/pow-solution@1")
        self.assertGreaterEqual(mm._leading_zero_bits(sol_in["digest"]), 8)

    def test_invalid_difficulty_parse_challenge_and_exhaustion(self) -> None:
        for bad_diff in (True, False, 0, -1, 257):
            with self.subTest(difficulty=bad_diff):
                with self.assertRaises(ValueError):
                    mm.pow_solve("abc", bad_diff)
                with self.assertRaises(ValueError):
                    mm.pow_parse_challenge(json.dumps({"challenge": "abc", "difficulty": bad_diff}))

        # Malformed JSON, non-object JSON, missing challenge string.
        for bad_raw in ("{bad", "[1,2,3]", json.dumps({"difficulty": 8})):
            with self.subTest(raw=bad_raw), self.assertRaises(ValueError):
                mm.pow_parse_challenge(bad_raw)

        # Exhaustion exits 1 with message on stderr via die().
        code_ex, _, err_ex = self.run_cli_exit(
            ["pow", "--challenge", "abc", "--difficulty", "24", "--max-attempts", "5"]
        )
        self.assertEqual(code_ex, 1)
        self.assertIn("no nonce found", err_ex)

    def test_pow_multiprocessing_diff20_refill_exhaustion_fallback_and_cli_out(self) -> None:
        from concurrent.futures import Future

        from metamorph_lib import stealth as stealth_mod

        # Real diff=20 multiprocessing solve with pre-located fast challenge (nonce='0').
        started = time.perf_counter()
        nonce, digest, attempts, elapsed_ms = mm.pow_solve(
            "fast20-41433", 20, max_attempts=200_000, workers=2
        )
        wall_ms = (time.perf_counter() - started) * 1000.0
        self.assertEqual(
            hashlib.sha256(("fast20-41433" + nonce).encode("utf-8")).hexdigest(), digest
        )
        self.assertGreaterEqual(mm._leading_zero_bits(digest), 20)
        self.assertGreaterEqual(attempts, 1)
        self.assertLessEqual(elapsed_ms, int(wall_ms) + 250)

        # Mocked ProcessPoolExecutor exercises chunk refill, hit, cancellation, and exhaustion in <1ms
        # regardless of whether __main__.__file__ points to a real script.
        fake_main = mock.Mock(__file__=__file__)

        class _FakeExhaustedPool:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def __enter__(self) -> _FakeExhaustedPool:
                return self

            def __exit__(self, *exc: object) -> None:
                pass

            def submit(self, fn: Any, *args: Any) -> Future[tuple[str | None, str | None, int]]:
                fut: Future[tuple[str | None, str | None, int]] = Future()
                fut.set_result((None, None, int(args[3]) - int(args[2])))
                return fut

        class _FakeHitOnThirdPool(_FakeExhaustedPool):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self._n = 0

            def submit(self, fn: Any, *args: Any) -> Future[tuple[str | None, str | None, int]]:
                self._n += 1
                fut: Future[tuple[str | None, str | None, int]] = Future()
                if self._n == 3:
                    fut.set_result(("0", "0" * 64, 1))
                else:
                    fut.set_result((None, None, 100))
                return fut

        with (
            mock.patch.dict(sys.modules, {"__main__": fake_main}),
            mock.patch("concurrent.futures.ProcessPoolExecutor", _FakeExhaustedPool),
            self.assertRaises(RuntimeError),
        ):
            mm.pow_solve("never-hit", 20, max_attempts=250_000, workers=2)

        with (
            mock.patch.dict(sys.modules, {"__main__": fake_main}),
            mock.patch("concurrent.futures.ProcessPoolExecutor", _FakeHitOnThirdPool),
        ):
            h_nonce, h_dg, h_att, _ = mm.pow_solve("hit-refill", 20, max_attempts=250_000, workers=2)
        self.assertEqual(h_nonce, "0")
        self.assertEqual(h_dg, "0" * 64)
        self.assertGreaterEqual(h_att, 1)

        # Direct in-process unit checks of _pow_worker_init / _pow_mine_chunk stop-flag & hit.
        class _Flag:
            def __init__(self, v: int = 0) -> None:
                self.value = v

        flag = _Flag(0)
        stealth_mod._pow_worker_init(flag)
        try:
            c_nonce, c_digest, c_checked = stealth_mod._pow_mine_chunk(
                "fast18-106", 18, 0, 2000, "decimal"
            )
            self.assertEqual(c_nonce, "716")
            self.assertIsNotNone(c_digest)
            self.assertEqual(c_checked, 717)
            self.assertEqual(flag.value, 1)
            s_nonce, s_digest, s_checked = stealth_mod._pow_mine_chunk(
                "fast18-106", 18, 0, 8192, "decimal"
            )
            self.assertIsNone(s_nonce)
            self.assertIsNone(s_digest)
            self.assertEqual(s_checked, 0)
        finally:
            stealth_mod._pow_worker_init(None)

        # RuntimeError in ProcessPoolExecutor falls back cleanly to single-process solver.
        with mock.patch(
            "concurrent.futures.ProcessPoolExecutor",
            side_effect=RuntimeError("pool spawn restricted"),
        ):
            fb_nonce, fb_digest, fb_attempts, _ = mm.pow_solve(
                "fast20-41433", 20, max_attempts=200_000, workers=2
            )
        self.assertEqual(fb_nonce, "0")
        self.assertEqual(fb_attempts, 1)
        self.assertGreaterEqual(mm._leading_zero_bits(fb_digest), 20)

        # Fast pre-located >block_size seeds cover full_bytes==0, 1, 2 (mask=0 & mask!=0), 3, and long challenge (>256B) in <5ms!
        for seed_ch, diff, hi in (
            ("block-seed", 4, 2000),
            ("block-seed", 8, 2000),
            ("block-seed", 12, 5000),
            ("d16_b-36626", 16, 1020),
            ("d18_b-358853", 18, 1020),
        ):
            res_rng = stealth_mod._pow_mine_range(seed_ch, diff, 1000, hi, "decimal")
            self.assertIsNotNone(res_rng)
            assert res_rng is not None
            self.assertGreaterEqual(mm._leading_zero_bits(res_rng[1]), diff)

        # full_bytes >= 3 (diff=24) branch via fast stubbed digest.
        fake_h = mock.Mock()
        fake_h.digest.return_value = b"\x00\x00\x00\x01" + b"\xff" * 28
        with mock.patch("hashlib.sha256", return_value=fake_h):
            res_d24 = stealth_mod._pow_mine_range("d24", 24, 1000, 1005, "decimal")
        self.assertIsNotNone(res_d24)
        assert res_d24 is not None
        self.assertEqual(res_d24[0], "1000")

        long_ch = "L" * 260 + "-15347"
        for diff, hi in ((4, 2000), (8, 2000), (16, 1020)):
            res_long = stealth_mod._pow_mine_range(long_ch, diff, 1000, hi, "decimal")
            self.assertIsNotNone(res_long)
            assert res_long is not None
            self.assertGreaterEqual(mm._leading_zero_bits(res_long[1]), diff)

        with self.assertRaises(ValueError):
            mm.pow_solve("abc", 8, nonce_format="base64")
        with self.assertRaises(ValueError):
            mm.pow_solve("abc", 8, max_attempts=0)
        with self.assertRaises(ValueError):
            mm.pow_solve("abc", 8, workers=0)

        # cmd_pow --out + CLI validation errors (routed to stderr via die()).
        tmp = self.make_tmp_dir()
        out_path = tmp / "pow-sol.json"
        rc_out, txt_out, _ = self.run_cli(
            ["pow", "--challenge", "zero-32", "--difficulty", "8", "--out", str(out_path)]
        )
        self.assertEqual(rc_out, 0)
        self.assertIn("pow: solved difficulty 8", txt_out)
        sol_data = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(sol_data["schema"], "metamorph/pow-solution@1")
        self.assertEqual(sol_data["nonce"], "0")

        chal_file = tmp / "chal.json"
        chal_file.write_text(json.dumps({"challenge": "zero-32", "difficulty": 8}), encoding="utf-8")
        self.assertEqual(self.run_cli(["pow", "--from-file", str(chal_file), "--difficulty", "8"])[0], 0)
        self.assertEqual(self.run_cli_exit(["pow", "--challenge", "abc"])[0], 2)
        self.assertEqual(self.run_cli_exit(["pow", "--challenge", "abc", "--difficulty", "0"])[0], 2)
        self.assertEqual(self.run_cli_exit(["pow", "--challenge", "abc", "--difficulty", "8", "--verify"])[0], 2)
        self.assertEqual(self.run_cli_exit(["pow", "--from-file", str(tmp / "missing.json")])[0], 2)


if __name__ == "__main__":
    unittest.main()
