"""Stealth operating mode, behavioral exposure simulator, and PoW solver."""

from __future__ import annotations

import collections
import hashlib
import json
import math
import os
import random
import re
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from . import config, io_utils, traps

# --- stealth operating mode -------------------------------------------------

STEALTH_PERSONA_DEFAULT: dict[str, Any] = {
    "user_agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "header_order": [
        "host",
        "connection",
        "cache-control",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "upgrade-insecure-requests",
        "user-agent",
        "accept",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-user",
        "sec-fetch-dest",
        "accept-encoding",
        "accept-language",
        "cookie",
    ],
    "accept_language": "en-US,en;q=0.9",
    "client_hints": {
        "sec_ch_ua": '"Chromium";v="131", "Not_A?Brand";v="24"',
        "sec_ch_ua_mobile": "?0",
        "sec_ch_ua_platform": '"Linux"',
    },
    "cookie_jar_policy": "single-per-session",
    "tls_stack_class": "browser-equivalent",
    "ja4_selfcheck_url": "https://tls.peet.ws/api/all",
}

STEALTH_DELAY_RANGE: tuple[int, int] = (45, 240)
STEALTH_MIN_CV: float = 0.25
STEALTH_MAX_RUN: int = 2

STEALTH_INVARIANTS: tuple[str, ...] = (
    "one persona and one cookie jar for the whole session",
    "at most max_requests_per_host requests per host per window_seconds window",
    "no more than two 4xx responses per host before bailing",
    "hidden comments, hidden links, and discovery bait are never followed",
    "canary register updated after every trap finding",
    "chain order shuffles only independent steps; dependent steps keep causal order",
    "challenge sinks, puzzle tarpits, and cursor chains get one bounded sample",
    (
        "each visit stays under the classifier's minimum scored window; short spaced "
        "visits beat one long session"
    ),
    (
        "a new identity epoch means a new hypothesis, a re-sampled chain, and a quiet "
        "gap; never rotate mid-verdict"
    ),
    (
        "phases run recon-then-action with separate exposure ceilings; a phase pauses "
        "when its ceiling is crossed"
    ),
)

STEALTH_WINDOW_BUDGET: int = 5
STEALTH_EPOCH_QUIET_S: int = 300

_CHROME_VERSION_RE = re.compile(r"Chrome/(\d+)")


def persona_errors(persona: Any) -> list[str]:
    """Coherence check: the persona must not contradict itself on the wire."""
    if not isinstance(persona, dict):
        return ["persona must be an object"]
    errors: list[str] = []
    raw_ua = persona.get("user_agent")
    ua = raw_ua if isinstance(raw_ua, str) else ""
    if not ua or "Mozilla" not in ua:
        errors.append("user_agent missing or not browser-like")
    hints = persona.get("client_hints")
    hints_dict = hints if isinstance(hints, dict) else {}
    version = _CHROME_VERSION_RE.search(ua)
    if "Chrome" in ua:
        if not all(
            hints_dict.get(key)
            for key in ("sec_ch_ua", "sec_ch_ua_mobile", "sec_ch_ua_platform")
        ):
            errors.append("Chrome user-agent without complete client hints")
        if version:
            major = version.group(1)
            sec_ch_ua = str(hints_dict.get("sec_ch_ua", ""))
            if re.search(rf'\bv="{re.escape(major)}"', sec_ch_ua) is None:
                errors.append("client-hint version disagrees with user-agent version")
    if not persona.get("accept_language"):
        errors.append("accept_language missing (desktop-UA coherence tell)")
    order = persona.get("header_order")
    order_set = set(order) if isinstance(order, list) else set()
    for required in ("user-agent", "accept", "accept-language"):
        if required not in order_set:
            errors.append(f"header_order missing {required}")
    if persona.get("cookie_jar_policy") not in ("single-per-session", "host-scoped"):
        errors.append("cookie_jar_policy must be single-per-session or host-scoped")
    return errors


def _delay_cv(values: list[int] | list[float]) -> float:
    if not values:
        return 0.0
    mean = sum(values) / len(values)
    if mean <= 0:
        return 0.0
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    return float((variance ** 0.5) / mean)


def _max_const_run(values: list[int] | list[float]) -> int:
    if not values:
        return 0
    best = run = 1
    for idx in range(1, len(values)):
        run = run + 1 if values[idx - 1] == values[idx] else 1
        best = max(best, run)
    return best


def _stealth_delays(count: int, rng: random.Random) -> list[int]:
    """Generate `count` jittered delays guaranteed to clear CV and constant-run floors."""
    lo, hi = STEALTH_DELAY_RANGE
    if count <= 0:
        return []
    delays: list[int] = []
    for _ in range(40):
        delays = []
        while len(delays) < count:
            value = rng.randint(lo, hi)
            if len(delays) >= STEALTH_MAX_RUN and all(
                d == value for d in delays[-STEALTH_MAX_RUN:]
            ):
                continue
            delays.append(value)
        if count < 2 or (
            _delay_cv(delays) >= STEALTH_MIN_CV
            and _max_const_run(delays) <= STEALTH_MAX_RUN
        ):
            return delays
    # Deterministic fallback guaranteeing spread when random draws stay clustered.
    if count >= 2:
        low_span = max(lo, lo + (hi - lo) // 6)
        high_span = min(hi, hi - (hi - lo) // 6)
        delays = [
            rng.randint(lo, low_span) if i % 2 == 0 else rng.randint(high_span, hi)
            for i in range(count)
        ]
    return delays


def build_stealth_plan(
    d: Path | str,
    seed: int | None = None,
    persona: dict[str, Any] | None = None,
    *,
    persona_problems: list[str] | None = None,
) -> dict[str, Any] | None:
    """Plan a stealth session over the dossier targets with verified step entropy."""
    urls = traps.target_urls(d)
    if not urls:
        return None
    if persona is None:
        stored = io_utils.load_json(Path(d) / "stealth-persona.json")
        persona = dict(STEALTH_PERSONA_DEFAULT)
        if isinstance(stored, dict):
            persona.update(stored)
    rng = random.Random(seed)
    order = list(urls)
    rng.shuffle(order)
    # Generate one delay per actual step so step delays match entropy checks 100%.
    step_delays = _stealth_delays(len(order) * 2, rng)
    steps: list[dict[str, Any]] = []
    for index, url in enumerate(order):
        steps.append(
            {
                "seq": index * 2,
                "kind": "trap-scan",
                "target": url,
                "delay_s": step_delays[index * 2],
            }
        )
        steps.append(
            {
                "seq": index * 2 + 1,
                "kind": "engage-bounded",
                "target": url,
                "window_offset_s": rng.randint(0, 30),
                "delay_s": step_delays[index * 2 + 1],
            }
        )
    actual_delays = [int(step["delay_s"]) for step in steps]
    cv = _delay_cv(actual_delays)
    max_run = _max_const_run(actual_delays)
    p_errors = persona_errors(persona) if persona_problems is None else list(persona_problems)
    ready = not p_errors and cv >= STEALTH_MIN_CV and max_run <= STEALTH_MAX_RUN
    reasons = list(p_errors)
    if cv < STEALTH_MIN_CV:
        reasons.append(f"delay CV {cv:.2f} below {STEALTH_MIN_CV:.2f}")
    if max_run > STEALTH_MAX_RUN:
        reasons.append(f"constant-delay run of {max_run} exceeds {STEALTH_MAX_RUN}")
    return {
        "schema": "metamorph/stealth-plan@1",
        "generated_at": config.now_iso(),
        "seed": seed,
        "persona": persona,
        "limits": {
            "delay_range_s": list(STEALTH_DELAY_RANGE),
            "min_cv": STEALTH_MIN_CV,
            "max_const_run": STEALTH_MAX_RUN,
        },
        "entropy": {"delay_cv": round(cv, 3), "max_const_run": max_run},
        "window_budget": {
            "per_visit_events": STEALTH_WINDOW_BUDGET,
            "rationale": (
                "classifiers score windows of events per actor; keep "
                "each visit under the minimum scored window so no "
                "verdict fires on a single stealth pass"
            ),
        },
        "rotation_policy": {
            "identity_epochs": "one persona per hypothesis",
            "quiet_between_epochs_s": STEALTH_EPOCH_QUIET_S,
            "re_sample_chain": True,
            "rationale": (
                "a new session identity mints a fresh window; escalation "
                "counts distinct tripped sessions from one address, so "
                "space epochs and never rotate mid-verdict"
            ),
        },
        "behavior_chain": steps,
        "phases": [
            {
                "phase": "recon",
                "kinds": ["trap-scan"],
                "exposure_ceiling": "below-shadow",
                "rule": "one scan sample per target; no engagement, no risk fires",
            },
            {
                "phase": "action",
                "kinds": ["engage-bounded"],
                "exposure_ceiling": "shadow-zone",
                "rule": (
                    "bounded engagement inside the window budget; any "
                    "high-severity exposure risk pauses the phase"
                ),
            },
        ],
        "invariants": list(STEALTH_INVARIANTS),
        "verdict": "stealth-ready" if ready else "rejected",
        "reasons": reasons,
    }


def cmd_stealth(args: Any) -> int:
    if args.check:
        plan_path = Path(args.out) if args.out else Path(args.dir) / "stealth-plan.json"
        plan = io_utils.load_json(plan_path)
        if not isinstance(plan, dict) or plan.get("schema") != "metamorph/stealth-plan@1":
            print("stealth check: invalid or missing stealth-plan.json")
            return 2
        p_errors = persona_errors(plan.get("persona") or {})
        problems = list(p_errors)
        raw_chain = plan.get("behavior_chain")
        if not isinstance(raw_chain, list) or not raw_chain:
            problems.append("behavior_chain is empty or missing")
            chain: list[Any] = []
        else:
            chain = raw_chain
        delays: list[float] = []
        for step in chain:
            if isinstance(step, dict) and step.get("delay_s") is not None:
                try:
                    delays.append(float(step["delay_s"]))
                except (TypeError, ValueError):
                    problems.append("non-numeric delay_s in behavior_chain")
        if chain and not delays:
            problems.append("behavior_chain has no valid delay_s values")
        computed_cv = _delay_cv(delays) if delays else None
        computed_run = _max_const_run(delays) if delays else None
        raw_entropy = plan.get("entropy")
        entropy: dict[str, Any] = raw_entropy if isinstance(raw_entropy, dict) else {}
        if computed_cv is not None and computed_cv < STEALTH_MIN_CV:
            problems.append(f"delay CV {computed_cv:.2f} below {STEALTH_MIN_CV:.2f}")
        if computed_run is not None and computed_run > STEALTH_MAX_RUN:
            problems.append(f"constant-delay run {computed_run} exceeds {STEALTH_MAX_RUN}")
        if entropy:
            rec_cv = entropy.get("delay_cv", 1.0)
            if not isinstance(rec_cv, (int, float)) or isinstance(rec_cv, bool) or rec_cv < STEALTH_MIN_CV:
                problems.append("recorded entropy below floor")
        ok = not problems and plan.get("verdict") == "stealth-ready"
        cv_disp = entropy.get("delay_cv", round(computed_cv, 3) if computed_cv is not None else "n/a")
        run_disp = entropy.get("max_const_run", computed_run if computed_run is not None else "n/a")
        print(
            f"stealth check: {'OK' if ok else 'REJECTED'} "
            f"(persona {'coherent' if not p_errors else 'incoherent'}, "
            f"delay CV {cv_disp}, max run {run_disp})"
        )
        for problem in problems:
            print(f"  {problem}")
        return 0 if ok else 1

    persona_override: dict[str, Any] | None = None
    persona_problems: list[str] | None = None
    stored = io_utils.load_json(Path(args.dir) / "stealth-persona.json")
    if isinstance(stored, dict):
        persona_override = dict(STEALTH_PERSONA_DEFAULT)
        persona_override.update(stored)
        persona_problems = persona_errors(persona_override)
        if persona_problems and not args.force:
            print("stealth: persona incoherent, refusing to plan:")
            for problem in persona_problems:
                print(f"  {problem}")
            return 1
    plan = build_stealth_plan(
        args.dir,
        seed=args.seed,
        persona=persona_override,
        persona_problems=persona_problems,
    )
    if plan is None:
        print("stealth: no HTTP targets in target-map.json")
        return 2
    out_path = Path(args.out) if args.out else Path(args.dir) / "stealth-plan.json"
    io_utils.atomic_write_json(out_path, plan)
    if args.json:
        print(json.dumps(plan, indent=2))
    else:
        print(f"stealth plan: {args.dir} ({plan['verdict']})")
        print(
            f"seed: {plan['seed']}  delay CV: {plan['entropy']['delay_cv']:.2f}  "
            f"max const run: {plan['entropy']['max_const_run']}  "
            f"steps: {len(plan['behavior_chain'])}"
        )
        for step in plan["behavior_chain"]:
            print(f"  t+{step['delay_s']:4d}s  {step['kind']:<14} {step['target']}")
        for invariant in plan["invariants"]:
            print(f"  invariant: {invariant}")
        for reason in plan["reasons"]:
            print(f"  reason: {reason}")
    return 0 if plan["verdict"] == "stealth-ready" else 1


# --- exposure simulator ------------------------------------------------------

EXPOSURE_PROXY_HEADERS: frozenset[str] = frozenset({
    "x-real-ip",
    "cdn-loop",
    "via",
    "connection",
    "host",
    "x-request-id",
    "link",
})
EXPOSURE_PROXY_PREFIXES: tuple[str, ...] = ("x-forwarded-", "x-original-", "cf-")
EXPOSURE_STATIC_EXTS: frozenset[str] = frozenset({
    "css",
    "js",
    "mjs",
    "png",
    "jpg",
    "jpeg",
    "webp",
    "gif",
    "ico",
    "avif",
    "woff",
    "woff2",
    "ttf",
    "eot",
    "otf",
    "mp4",
    "webm",
    "ogg",
    "mp3",
    "svg",
    "map",
})
EXPOSURE_SCRIPT_EXTS: tuple[str, ...] = (
    ".php",
    ".phtml",
    ".phar",
    ".asp",
    ".aspx",
    ".jsp",
    ".cgi",
    ".pl",
    ".py",
)
EXPOSURE_UA_CLI: tuple[str, ...] = (
    "curl/",
    "wget/",
    "python-",
    "aiohttp",
    "httpx",
    "go-http-client",
    "java/",
    "okhttp",
    "axios",
    "node-fetch",
    "undici",
    "scrapy",
    "libwww",
    "playwright",
    "puppeteer",
    "headlesschrome",
    "selenium",
)
EXPOSURE_UA_BOT: tuple[str, ...] = (
    "googlebot",
    "bingbot",
    "duckduckbot",
    "yandexbot",
    "baiduspider",
    "applebot",
    "slurp",
    "crawler",
    "spider",
    "bot/",
    "facebookexternalhit",
    "uptimerobot",
    "twitterbot",
    "linkedinbot",
    "whatsapp",
)
EXPOSURE_UA_MOBILE: tuple[str, ...] = ("android", "iphone", "ipad", "mobile")
EXPOSURE_RISK_WEIGHTS: dict[str, int] = {"high": 3, "medium": 1}

_METHOD_BUCKETS: dict[str, int] = {
    "get": 0,
    "head": 1,
    "post": 2,
    "put": 3,
    "patch": 3,
    "delete": 4,
    "options": 5,
}
_PROBE_PATHS: tuple[str, ...] = (
    "/.env",
    "/.git",
    "/wp-config",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/.aws",
    "/etc/passwd",
    "..",
)
_ADMIN_PREFIXES: tuple[str, ...] = ("/admin", "/wp-admin", "/internal")
_AUTH_PATHS: tuple[str, ...] = (
    "/login",
    "/signin",
    "/auth",
    "/wp-login",
    "/my-account",
    "/oauth",
    "/token",
)
_API_PREFIXES: tuple[str, ...] = ("/api", "/wp-json", "/wc-api", "/graphql", "/v1/", "/v2/")
_CART_PATHS: tuple[str, ...] = ("/cart", "/checkout", "/basket", "/order", "/wc-ajax")
_CATALOG_PREFIXES: tuple[str, ...] = (
    "/product",
    "/shop",
    "/category",
    "/blog",
    "/post",
    "/article",
    "/item",
    "/p/",
)
_STATIC_BAD_ENC: tuple[str, ...] = ("%2e", "%2f", "%5c", "%00")
_STATIC_QUERY_SAFE = frozenset("._-= &")


def _exp_entropy(text: str) -> float:
    n = len(text)
    if n == 0:
        return 0.0
    counts = collections.Counter(text)
    inv_n = 1.0 / n
    return -sum((c * inv_n) * math.log2(c * inv_n) for c in counts.values())


def _exp_method_bucket(method_lo: str) -> int:
    return _METHOD_BUCKETS.get(method_lo, 6)


def _exp_ua_family(ua_lo: str) -> int:
    ua_s = ua_lo.strip()
    if not ua_s:
        return 0
    if any(t in ua_s for t in EXPOSURE_UA_BOT):
        return 6
    if any(t in ua_s for t in EXPOSURE_UA_CLI):
        return 5
    if any(t in ua_s for t in EXPOSURE_UA_MOBILE):
        return 4
    if "firefox/" in ua_s:
        return 3
    if "chrome/" in ua_s or "chromium/" in ua_s or "edg/" in ua_s:
        return 1
    if "safari/" in ua_s:
        return 2
    return 7


def _exp_path_class(path_lo: str, query_lo: str, is_static: bool) -> int:
    if is_static:
        return 5
    if path_lo == "/":
        return 2 if query_lo and "wc-ajax=" in query_lo else 0
    if any(p in path_lo for p in _PROBE_PATHS):
        return 7
    if path_lo.startswith(_ADMIN_PREFIXES):
        return 6
    if any(p in path_lo for p in _AUTH_PATHS):
        return 3
    if path_lo.startswith(_API_PREFIXES) or "/webhook" in path_lo or path_lo.endswith(".json"):
        return 4
    if any(p in path_lo for p in _CART_PATHS):
        return 2
    if path_lo.startswith(_CATALOG_PREFIXES):
        return 1
    return 8


def _exp_is_static(method_lo: str, path_lo: str, query: str) -> bool:
    if method_lo not in ("get", "head"):
        return False
    if (
        not path_lo
        or ".." in path_lo
        or "\\" in path_lo
        or "\0" in path_lo
        or "?" in path_lo
        or "#" in path_lo
        or any(t in path_lo for t in _STATIC_BAD_ENC)
    ):
        return False
    last_slash = path_lo.rfind("/")
    if last_slash < 0:
        return False
    dir_part, tail = path_lo[:last_slash], path_lo[last_slash:]
    if dir_part and any(e in dir_part for e in EXPOSURE_SCRIPT_EXTS):
        return False
    filename = tail.lstrip("/")
    stem, sep, ext = filename.rpartition(".")
    if not sep or not stem or ext not in EXPOSURE_STATIC_EXTS:
        return False
    if any(e in stem for e in EXPOSURE_SCRIPT_EXTS):
        return False
    if query:
        q = query.lstrip("?")
        if (
            len(q) > 64
            or not all(c.isalnum() or c in _STATIC_QUERY_SAFE for c in q)
            or sum(1 for s in q.split("&") if s) > 3
        ):
            return False
    return True


def _exp_path_invalid(path: str, path_lo: str) -> bool:
    return (
        not path
        or not path.startswith("/")
        or ".." in path
        or "\\" in path
        or "\0" in path
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path)
        or "%00" in path_lo
        or "%2e%2e" in path_lo
        or "%5c" in path_lo
    )


def _fast_host(url_str: str) -> str:
    """Fast hostname extractor avoiding full urllib.parse overhead in hot loops."""
    idx = url_str.find("://")
    if idx != -1:
        rest = url_str[idx + 3 :]
        slash = rest.find("/")
        netloc = rest if slash == -1 else rest[:slash]
        return netloc.split(":", 1)[0].lower()
    return ""


def exposure_features(requests: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Compute classifier-style features and summary statistics in O(N) time."""
    events: list[dict[str, Any]] = []
    window = 32
    path_window: collections.deque[str] = collections.deque()
    path_counts: collections.Counter[str] = collections.Counter()
    ts_list: list[int] = []
    left_1s = 0
    left_10s = 0
    monotonic_ts = True

    # Per-session caches eliminate redundant hashing/entropy/parsing for repeated paths & UAs.
    path_cache: dict[str, tuple[str, int, float, float, int, bool, str]] = {}
    seg_cache: dict[str, int] = {}
    ua_cache: dict[str, tuple[float, int, str]] = {}
    query_cache: dict[str, tuple[str, float, int, float, bool]] = {}
    host_cache: dict[str, str] = {}

    novel = 0
    ua_switches = 0
    static_cnt = 0
    referer_cnt = 0
    cookie_cnt = 0
    post_cnt = 0
    api_cnt = 0
    auth_cnt = 0
    query_auth_cnt = 0
    sec_fetch_sum = 0
    path_ent_sum = 0.0
    status_4xx_cnt = 0
    max_b10 = 0
    dts_sec: list[float] = []

    prev_ts = 0
    prev_ua_hash = ""
    prev_path_hash = ""
    prev_prefix_bucket = 0

    for index, req in enumerate(requests):
        if not isinstance(req, dict):
            continue
        method_raw = req.get("method", "GET")
        method = method_raw if isinstance(method_raw, str) else str(method_raw)
        method_lo = method.lower()
        path_raw = req.get("path", "/")
        path = path_raw if isinstance(path_raw, str) else str(path_raw)
        query_raw = req.get("query") or ""
        query = query_raw if isinstance(query_raw, str) else str(query_raw)
        raw_headers = req.get("headers")
        headers = (
            {
                (k.lower() if isinstance(k, str) else str(k).lower()): (
                    v if isinstance(v, str) else str(v)
                )
                for k, v in raw_headers.items()
            }
            if isinstance(raw_headers, dict)
            else {}
        )
        status = req.get("status")
        ua = headers.get("user-agent", "")
        referer = headers.get("referer", "")

        p_info = path_cache.get(path)
        if p_info is None:
            path_lo = path.lower()
            segs = [s for s in path.split("/") if s]
            first_seg = segs[0] if segs else ""
            if first_seg:
                prefix_bucket = seg_cache.get(first_seg, -1)
                if prefix_bucket == -1:
                    prefix_bucket = (
                        int(hashlib.blake2s(first_seg.encode(), digest_size=4).hexdigest(), 16) % 16
                    )
                    seg_cache[first_seg] = prefix_bucket
            else:
                prefix_bucket = 0
            p_info = (
                path_lo,
                min(16, len(segs)),
                math.log2(len(path) + 1) if path else 0.0,
                _exp_entropy(path),
                prefix_bucket,
                _exp_path_invalid(path, path_lo),
                hashlib.blake2s(path.encode(), digest_size=4).hexdigest(),
            )
            path_cache[path] = p_info
        path_lo, path_depth, path_len_log2, path_entropy, prefix_bucket, path_inv, path_hash = p_info

        u_info = ua_cache.get(ua)
        if u_info is None:
            u_info = (
                math.log2(len(ua) + 1) if ua else 0.0,
                _exp_ua_family(ua.lower()),
                hashlib.blake2s(ua.encode(), digest_size=4).hexdigest(),
            )
            ua_cache[ua] = u_info
        ua_len_log2, fam, ua_hash = u_info

        if query:
            q_info = query_cache.get(query)
            if q_info is None:
                q_lo = query.lower()
                q_clean = query.lstrip("?")
                q_info = (
                    q_lo,
                    math.log2(len(query) + 1),
                    min(32, sum(1 for s in q_clean.split("&") if s)) if q_clean else 0,
                    _exp_entropy(query),
                    ("consumer_key=" in q_lo and "consumer_secret=" in q_lo)
                    or "oauth_signature=" in q_lo,
                )
                query_cache[query] = q_info
            query_lo, query_len_log2, query_params, query_entropy, has_query_auth = q_info
        else:
            query_lo = ""
            query_len_log2 = 0.0
            query_params = 0
            query_entropy = 0.0
            has_query_auth = False

        client_headers = sum(
            1
            for name in headers
            if name not in EXPOSURE_PROXY_HEADERS
            and not name.startswith(EXPOSURE_PROXY_PREFIXES)
        )
        sec_fetch_coherence = (
            bool(headers.get("sec-fetch-site"))
            + bool(headers.get("sec-fetch-mode"))
            + bool(headers.get("sec-fetch-dest"))
            + bool(headers.get("accept-language"))
        )
        has_auth = bool(headers.get("authorization")) or has_query_auth
        is_static = _exp_is_static(method_lo, path_lo, query)

        referer_same = False
        if referer:
            ref_host = host_cache.get(referer)
            if ref_host is None:
                ref_host = _fast_host(referer)
                host_cache[referer] = ref_host
            host_hdr = headers.get("host", "")
            if host_hdr:
                req_host = host_hdr.split(":", 1)[0].lower()
            elif req.get("url"):
                u_str = str(req["url"])
                req_host = host_cache.get(u_str) or _fast_host(u_str)
                host_cache[u_str] = req_host
            else:
                req_host = ""
            referer_same = bool(ref_host and ref_host == req_host)

        flags = 0
        if path_inv:
            flags |= 1 << 0
        if query:
            flags |= 1 << 1
        if method_lo != "get":
            flags |= 1 << 2
        if not ua:
            flags |= 1 << 3
        if 1 <= fam <= 3 and sec_fetch_coherence == 0 and not headers.get("sec-ch-ua"):
            flags |= 1 << 4
        if status is not None:
            try:
                code = int(status)
            except (TypeError, ValueError):
                code = 0
            if code == 404:
                flags |= (1 << 5) | (1 << 6)
            elif 400 <= code <= 499:
                flags |= 1 << 5
                if code in (401, 403, 429):
                    flags |= 1 << 7

        method_bucket = _exp_method_bucket(method_lo)
        path_class = _exp_path_class(path_lo, query_lo, is_static)
        accept_lo = headers.get("accept", "").lower()
        accept_enc_lo = headers.get("accept-encoding", "").lower()
        has_cookie = bool(headers.get("cookie"))
        auth_or_origin = (1 if headers.get("origin") else 0) + (2 if has_auth else 0)
        ts_ms = int(req.get("ts_ms", index * 1000))

        ev_idx = len(events)
        path_novel = path_counts[path_hash] == 0

        if ev_idx > 0:
            if ts_ms < prev_ts:
                monotonic_ts = False
            dt = max(0, ts_ms - prev_ts)
            dt_s = dt / 1000.0
            dts_sec.append(dt_s)
            ua_changed = ua_hash != prev_ua_hash
            same_path = path_hash == prev_path_hash
            same_prefix = prefix_bucket == prev_prefix_bucket
            if ua_changed:
                ua_switches += 1
        else:
            dt_s = None
            ua_changed = None
            same_path = None
            same_prefix = None

        win_start = max(0, ev_idx - window)
        if monotonic_ts:
            left_1s = max(left_1s, win_start)
            while left_1s < ev_idx and ts_ms - ts_list[left_1s] > 1000:
                left_1s += 1
            b1 = ev_idx - left_1s

            left_10s = max(left_10s, win_start)
            while left_10s < ev_idx and ts_ms - ts_list[left_10s] > 10000:
                left_10s += 1
            b10 = ev_idx - left_10s
        else:
            b1 = 0
            b10 = 0
            for j in range(win_start, ev_idx):
                delta = ts_ms - ts_list[j]
                if 0 <= delta <= 10000:
                    b10 += 1
                    if delta <= 1000:
                        b1 += 1

        event: dict[str, Any] = {
            "ts_ms": ts_ms,
            "method_bucket": method_bucket,
            "path_depth": path_depth,
            "path_len_log2": path_len_log2,
            "query_len_log2": query_len_log2,
            "query_params": query_params,
            "path_entropy": path_entropy,
            "query_entropy": query_entropy,
            "path_class": path_class,
            "prefix_bucket": prefix_bucket,
            "is_static": is_static,
            "has_referer": bool(referer),
            "referer_same": referer_same,
            "has_cookie": has_cookie,
            "client_header_count": client_headers,
            "ua_len_log2": ua_len_log2,
            "ua_family": fam,
            "sec_fetch_coherence": sec_fetch_coherence,
            "accept_html": "text/html" in accept_lo,
            "accept_json": "application/json" in accept_lo,
            "accept_enc_modern": ("br" in accept_enc_lo or "zstd" in accept_enc_lo),
            "has_sec_ch_ua": bool(headers.get("sec-ch-ua")),
            "has_accept_language": bool(headers.get("accept-language")),
            "auth_or_origin": auth_or_origin,
            "has_query_auth": has_query_auth,
            "flags": flags,
            "path_hash": path_hash,
            "ua_hash": ua_hash,
            "path_novel": path_novel,
            "burst_1s": b1,
            "burst_10s": b10,
        }
        if dt_s is not None:
            event["dt_s"] = dt_s
            event["ua_changed"] = ua_changed
            event["same_path"] = same_path
            event["same_prefix"] = same_prefix

        events.append(event)
        ts_list.append(ts_ms)
        path_window.append(path_hash)
        path_counts[path_hash] += 1
        if len(path_window) > window:
            evicted = path_window.popleft()
            path_counts[evicted] -= 1
            if path_counts[evicted] <= 0:
                del path_counts[evicted]

        if path_novel:
            novel += 1
        if is_static:
            static_cnt += 1
        if referer:
            referer_cnt += 1
        if has_cookie:
            cookie_cnt += 1
        if method_bucket == 2:
            post_cnt += 1
        if path_class == 4:
            api_cnt += 1
        if auth_or_origin >= 2:
            auth_cnt += 1
        if has_query_auth:
            query_auth_cnt += 1
        sec_fetch_sum += sec_fetch_coherence
        path_ent_sum += path_entropy
        max_b10 = max(max_b10, b10)
        if flags & (1 << 5):
            status_4xx_cnt += 1

        prev_ts = ts_ms
        prev_ua_hash = ua_hash
        prev_path_hash = path_hash
        prev_prefix_bucket = prefix_bucket

    n = len(events)
    if dts_sec:
        mean_dt = sum(dts_sec) / len(dts_sec)
        std_dt = math.sqrt(sum((d - mean_dt) ** 2 for d in dts_sec) / len(dts_sec))
        min_dt = min(dts_sec)
        max_dt = max(dts_sec)
    else:
        mean_dt = std_dt = min_dt = max_dt = 0.0

    summary: dict[str, Any] = {
        "events": n,
        "window_fill": n / window if n else 0.0,
        "mean_dt_s": mean_dt,
        "std_dt_s": std_dt,
        "cv_dt": (std_dt / mean_dt) if mean_dt > 1e-6 else 0.0,
        "min_dt_s": min_dt,
        "max_dt_s": max_dt,
        "novel_path_ratio": novel / n if n else 0.0,
        "static_ratio": static_cnt / n if n else 0.0,
        "referer_ratio": referer_cnt / n if n else 0.0,
        "cookie_ratio": cookie_cnt / n if n else 0.0,
        "post_ratio": post_cnt / n if n else 0.0,
        "api_ratio": api_cnt / n if n else 0.0,
        "auth_ratio": auth_cnt / n if n else 0.0,
        "query_auth_ratio": query_auth_cnt / n if n else 0.0,
        "ua_switch_ratio": (ua_switches / (n - 1)) if n > 1 else 0.0,
        "mean_sec_fetch_coherence": sec_fetch_sum / n if n else 0.0,
        "mean_path_entropy": path_ent_sum / n if n else 0.0,
        "max_burst_10s": max_b10,
        "status_4xx_ratio": status_4xx_cnt / n if n else 0.0,
    }
    return {"events": events, "summary": summary}


def exposure_risks(
    summary: dict[str, Any], events: list[dict[str, Any]]
) -> list[dict[str, str]]:
    """Transparent, doctrine-backed risk rules over the extracted features."""
    risks: list[dict[str, str]] = []

    def add(severity: str, name: str, detail: str, fix: str) -> None:
        risks.append({"severity": severity, "risk": name, "detail": detail, "fix": fix})

    n = int(summary.get("events", 0))
    if n == 0:
        return risks
    families = {e["ua_family"] for e in events}
    if 0 in families:
        add(
            "high",
            "missing-user-agent",
            "empty user agent present in the session",
            "never send an empty UA, least of all to login or POST endpoints",
        )
    if families & {5, 6}:
        add(
            "high",
            "agent-tooling-ua",
            "session exposes CLI or bot UA families the classifier buckets separately",
            "use a browser-equivalent client stack, or declare and sign the agent",
        )
    if any(e["flags"] & (1 << 4) for e in events):
        add(
            "high",
            "ua-coherence-mismatch",
            "desktop-browser UA without client hints or sec-fetch/accept-language set",
            "complete the browser header set: sec-ch-ua, sec-fetch-*, accept-language",
        )
    if n >= 4 and summary["referer_ratio"] < 0.3:
        add(
            "medium",
            "low-referer-ratio",
            f"referer present on {summary['referer_ratio'] * 100:.0f}% of navigation requests",
            "carry a same-origin referer on navigation like a real browser session",
        )
    if n >= 4 and summary["cookie_ratio"] < 0.2:
        add(
            "medium",
            "low-cookie-ratio",
            f"cookies present on {summary['cookie_ratio'] * 100:.0f}% of requests",
            "one cookie jar per session; cookies persist after the first response",
        )
    if summary["post_ratio"] > 0.5:
        add(
            "medium",
            "method-monotony",
            f"{summary['post_ratio'] * 100:.0f}% POST traffic",
            "mix methods naturally; auth POSTs need the full browser header set",
        )
    if summary["api_ratio"] > 0.6:
        add(
            "medium",
            "path-class-monotony",
            f"{summary['api_ratio'] * 100:.0f}% of paths are API-class",
            "diversify path classes; an all-API session scores as scraping",
        )
    q_auth_ratio = summary.get("query_auth_ratio", summary["auth_ratio"])
    if q_auth_ratio > 0.5:
        add(
            "medium",
            "query-string-api-auth",
            "API credentials carried in query strings on most requests",
            "move credentials to headers; consumer_key/secret and oauth_signature "
            "in query strings are classifier features",
        )
    if summary["mean_path_entropy"] > 4.5:
        add(
            "medium",
            "high-path-entropy",
            f"mean path entropy {summary['mean_path_entropy']:.2f} bits",
            "avoid high-entropy generated paths where a human URL exists",
        )
    if summary["cv_dt"] < STEALTH_MIN_CV and n >= 4:
        add(
            "high",
            "metronomic-cadence",
            f"inter-request delay CV {summary['cv_dt']:.2f} below the {STEALTH_MIN_CV:.2f} floor",
            "run the stealth behavior chain: shuffled order, jittered cadence",
        )
    if summary["max_burst_10s"] > 12:
        add(
            "medium",
            "burst-rate",
            f"{summary['max_burst_10s']} requests inside a 10 s window",
            "bound the burst rate; slow down after each verdict-eligible window",
        )
    if n >= 4 and summary["novel_path_ratio"] > 0.9 and summary["static_ratio"] < 0.1:
        add(
            "medium",
            "crawl-monotony",
            "every path novel, no static-asset fetches",
            "real sessions refetch assets; fetch rendered assets alongside pages",
        )
    if summary["status_4xx_ratio"] > 0.3:
        add(
            "high",
            "status-storm",
            f"{summary['status_4xx_ratio'] * 100:.0f}% 4xx responses",
            "two 4xx per host then bail; post-response status feeds the classifier",
        )
    if 0 < summary["min_dt_s"] < 0.05:
        add(
            "medium",
            "too-fast-gap",
            f"minimum inter-request gap {summary['min_dt_s'] * 1000:.0f} ms",
            "keep human-scale gaps between requests",
        )
    return risks


def exposure_verdict(risks: list[dict[str, str]]) -> tuple[int, str]:
    score = sum(EXPOSURE_RISK_WEIGHTS[r["severity"]] for r in risks)
    verdict = (
        "high-exposure" if score >= 5 else "notable" if score >= 2 else "low-exposure"
    )
    return score, verdict


EXPOSURE_OUTLOOK: dict[str, tuple[str, str]] = {
    "low-exposure": (
        "below-shadow",
        "expected to sit under the shadow gate: no audit trail, no verdict",
    ),
    "notable": (
        "shadow-zone",
        (
            "likely scored and logged (audit-only band); a confident class call here "
            "is feedback, not enforcement"
        ),
    ),
    "high-exposure": (
        "tarpit-zone",
        (
            "enforcement plausible if the gate runs tarpit mode: divert to the maze "
            "or prefix-level pacing; fix the risks before engaging"
        ),
    ),
}


def exposure_outlook(verdict: str) -> tuple[str, str]:
    return EXPOSURE_OUTLOOK.get(verdict, ("unknown", ""))


def plan_requests_from_stealth(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """Synthesize the planned request sequence from a stealth plan."""
    import urllib.parse

    raw_persona = plan.get("persona")
    persona: dict[str, Any] = raw_persona if isinstance(raw_persona, dict) else {}
    ua = str(persona.get("user_agent", ""))
    raw_hints = persona.get("client_hints")
    hints: dict[str, Any] = raw_hints if isinstance(raw_hints, dict) else {}
    base_headers: dict[str, str] = {
        "user-agent": ua,
        "accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        "accept-language": str(persona.get("accept_language", "")),
        "accept-encoding": "gzip, deflate, br, zstd",
    }
    if hints.get("sec_ch_ua"):
        base_headers["sec-ch-ua"] = str(hints["sec_ch_ua"])
        base_headers["sec-ch-ua-mobile"] = str(hints.get("sec_ch_ua_mobile", ""))
        base_headers["sec-ch-ua-platform"] = str(hints.get("sec_ch_ua_platform", ""))
    base_headers["sec-fetch-site"] = "same-origin"
    base_headers["sec-fetch-mode"] = "navigate"
    base_headers["sec-fetch-dest"] = "document"
    requests: list[dict[str, Any]] = []
    clock = 0
    seen_hosts: set[str] = set()
    raw_chain = plan.get("behavior_chain")
    chain: list[Any] = raw_chain if isinstance(raw_chain, list) else []
    for step in chain:
        if not isinstance(step, dict):
            continue
        clock += int(step.get("delay_s", 60)) * 1000 + int(step.get("window_offset_s", 0)) * 1000
        target = str(step.get("target", ""))
        parsed = urllib.parse.urlparse(target)
        host = parsed.netloc
        headers = dict(base_headers)
        headers["host"] = host
        if host in seen_hosts:
            headers["cookie"] = "sid=stealth-session-marker"
            headers["referer"] = f"{parsed.scheme or 'https'}://{host}/"
        if host:
            seen_hosts.add(host)
        requests.append(
            {
                "ts_ms": clock,
                "method": "GET",
                "path": parsed.path or "/",
                "query": parsed.query,
                "url": target,
                "headers": headers,
            }
        )
    return requests


def _stream_exposure_log(log_path: Path) -> list[dict[str, Any]]:
    requests: list[dict[str, Any]] = []
    with log_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_no, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except ValueError as exc:
                raise ValueError(f"invalid JSON at {log_path}:{line_no}: {exc}") from exc
            if isinstance(item, dict):
                requests.append(item)
    return requests


def cmd_exposure(args: Any) -> int:
    if args.plan:
        plan = io_utils.load_json(Path(args.plan))
        if not isinstance(plan, dict) or plan.get("schema") != "metamorph/stealth-plan@1":
            print(f"exposure: invalid stealth plan {args.plan}")
            return 2
        requests = plan_requests_from_stealth(plan)
        source = f"stealth-plan:{args.plan}"
    elif args.log:
        log_path = Path(args.log)
        if not log_path.is_file():
            print(f"exposure: log file not found: {log_path}")
            return 2
        try:
            requests = _stream_exposure_log(log_path)
        except (OSError, ValueError) as exc:
            print(f"exposure: {exc}")
            return 2
        source = f"session-log:{args.log}"
    else:
        print("exposure: provide --log <session.jsonl> or --plan <stealth-plan.json>")
        return 2

    features = exposure_features(requests)
    risks = exposure_risks(features["summary"], features["events"])
    score, verdict = exposure_verdict(risks)
    band, outlook = exposure_outlook(verdict)
    bot_score_estimate = max(1, 99 - min(98, score * 12))
    top_signals = [
        {
            "risk": r["risk"],
            "severity": r["severity"],
            "weight": EXPOSURE_RISK_WEIGHTS[r["severity"]],
        }
        for r in sorted(risks, key=lambda r: -EXPOSURE_RISK_WEIGHTS[r["severity"]])[:3]
    ]
    report = {
        "schema": "metamorph/exposure-report@1",
        "generated_at": config.now_iso(),
        "source": source,
        "requests": features["summary"]["events"],
        "summary": features["summary"],
        "score": score,
        "verdict": verdict,
        "bot_score_estimate": bot_score_estimate,
        "top_signals": top_signals,
        "outlook": {"band": band, "detail": outlook},
        "risks": risks,
        "note": (
            "transparent re-implementation of classifier-style session "
            "features; run stealth --check to enforce the cadence floor"
        ),
    }
    if args.out:
        io_utils.atomic_write_json(args.out, report)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"exposure: {verdict} ({features['summary']['events']} requests, score {score})")
        print(f"outlook: {band} - {outlook}")
        print(f"bot score estimate: {bot_score_estimate}/99 (higher = more human-shaped)")
        if top_signals:
            sig_str = ", ".join(
                f"{s['risk']} ({s['severity']}, +{s['weight']})" for s in top_signals
            )
            print(f"top signals: {sig_str}")
        for risk in risks:
            print(f"  [{risk['severity']}] {risk['risk']}: {risk['detail']}")
            print(f"      fix: {risk['fix']}")
        if not risks:
            print("  no classifier-facing exposure detected")
    return 0 if verdict != "high-exposure" or args.allow_high else 1


# --- PoW challenge solver ----------------------------------------------------

_HEX_ZERO_BITS: dict[str, int] = {
    "0": 4,
    "1": 3,
    "2": 2,
    "3": 2,
    "4": 1,
    "5": 1,
    "6": 1,
    "7": 1,
    "8": 0,
    "9": 0,
    "a": 0,
    "b": 0,
    "c": 0,
    "d": 0,
    "e": 0,
    "f": 0,
}


def _leading_zero_bits(hex_digest: str) -> int:
    bits = 0
    for ch in hex_digest.lower():
        z = _HEX_ZERO_BITS.get(ch)
        if z is None:
            break
        bits += z
        if ch != "0":
            break
    return bits


def _validate_difficulty(difficulty: Any) -> int:
    if type(difficulty) is not int:
        raise ValueError("difficulty must be an integer between 1 and 256")
    if difficulty < 1 or difficulty > 256:
        raise ValueError(f"difficulty must be between 1 and 256 (got {difficulty})")
    return difficulty


def _pow_mine_range(
    challenge: str,
    difficulty: int,
    start: int,
    stop: int,
    nonce_format: str,
) -> tuple[str, str, int] | None:
    """Mine a [start, stop) nonce range with pre-hashed base state and zero-slice digest checks."""
    base = hashlib.sha256(challenge.encode("utf-8"))
    full_bytes, rem_bits = divmod(difficulty, 8)
    zero_prefix = b"\x00" * full_bytes
    mask = (0xFF << (8 - rem_bits)) & 0xFF
    fmt = b"%x" if nonce_format == "hex" else b"%d"
    copy = base.copy
    if rem_bits == 0:
        if full_bytes == 2:
            for attempt in range(start, stop):
                nonce_b = fmt % attempt
                h = copy()
                h.update(nonce_b)
                dg = h.digest()
                if dg[0] == 0 and dg[1] == 0:
                    return nonce_b.decode("ascii"), dg.hex(), attempt - start + 1
        elif full_bytes == 1:
            for attempt in range(start, stop):
                nonce_b = fmt % attempt
                h = copy()
                h.update(nonce_b)
                dg = h.digest()
                if dg[0] == 0:
                    return nonce_b.decode("ascii"), dg.hex(), attempt - start + 1
        else:
            for attempt in range(start, stop):
                nonce_b = fmt % attempt
                h = copy()
                h.update(nonce_b)
                dg = h.digest()
                if dg.startswith(zero_prefix):
                    return nonce_b.decode("ascii"), dg.hex(), attempt - start + 1
    else:
        for attempt in range(start, stop):
            nonce_b = fmt % attempt
            h = copy()
            h.update(nonce_b)
            dg = h.digest()
            if dg.startswith(zero_prefix) and (dg[full_bytes] & mask) == 0:
                return nonce_b.decode("ascii"), dg.hex(), attempt - start + 1
    return None


_POW_STOP: Any = None


def _pow_worker_init(stop_flag: Any) -> None:
    global _POW_STOP
    _POW_STOP = stop_flag


def _pow_mine_chunk(
    challenge: str,
    difficulty: int,
    start: int,
    stop: int,
    nonce_format: str,
) -> tuple[str | None, str | None, int]:
    """Mine [start, stop) in 4096-nonce slices, honoring the shared stop flag."""
    checked = 0
    step = 4096
    for sub_start in range(start, stop, step):
        if _POW_STOP is not None and _POW_STOP.value:
            return None, None, checked
        sub_stop = min(sub_start + step, stop)
        res = _pow_mine_range(challenge, difficulty, sub_start, sub_stop, nonce_format)
        if res is not None:
            nonce, digest, sub_checked = res
            if _POW_STOP is not None:
                _POW_STOP.value = 1
            return nonce, digest, checked + sub_checked
        checked += sub_stop - sub_start
    return None, None, checked


def pow_solve(
    challenge: str,
    difficulty: int,
    max_attempts: int = 1 << 24,
    nonce_format: str = "decimal",
) -> tuple[str, str, int, int]:
    """Mine a nonce so sha256(challenge + nonce) has `difficulty` leading zero bits.

    Defaults to Anubis-compatible decimal nonces starting at 0.
    Returns (nonce_str, digest_hex, attempts, elapsed_ms).
    """
    diff = _validate_difficulty(difficulty)
    if nonce_format not in ("decimal", "hex"):
        raise ValueError(f"unsupported nonce_format: {nonce_format} (choose decimal or hex)")
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
        raise ValueError("max_attempts must be a positive integer")

    started = time.perf_counter()
    workers = min(4, os.cpu_count() or 1)
    if diff >= 18 and max_attempts >= 200_000 and workers > 1:
        import multiprocessing as mp
        from concurrent.futures import FIRST_COMPLETED, Future, ProcessPoolExecutor, wait

        chunk_size = max(16_384, min(50_000, max_attempts // (workers * 2)))
        pool_exhausted = False
        hit: tuple[str, str] | None = None
        total_checked = 0
        try:
            mp_ctx = mp.get_context()
            stop_flag: Any = mp_ctx.RawValue("b", 0)
            with ProcessPoolExecutor(
                max_workers=workers,
                mp_context=mp_ctx,
                initializer=_pow_worker_init,
                initargs=(stop_flag,),
            ) as pool:
                next_start = 0
                in_flight: set[Future[tuple[str | None, str | None, int]]] = set()
                while len(in_flight) < workers and next_start < max_attempts:
                    stop = min(next_start + chunk_size, max_attempts)
                    in_flight.add(
                        pool.submit(
                            _pow_mine_chunk, challenge, diff, next_start, stop, nonce_format
                        )
                    )
                    next_start = stop

                while in_flight:
                    done, in_flight = wait(in_flight, return_when=FIRST_COMPLETED)
                    for fut in done:
                        if fut.cancelled():
                            continue
                        nonce, digest, checked = fut.result()
                        total_checked += checked
                        if nonce is not None and digest is not None and hit is None:
                            hit = (nonce, digest)
                            stop_flag.value = 1
                            for pending in in_flight:
                                pending.cancel()
                    if hit is None:
                        while len(in_flight) < workers and next_start < max_attempts:
                            stop = min(next_start + chunk_size, max_attempts)
                            in_flight.add(
                                pool.submit(
                                    _pow_mine_chunk,
                                    challenge,
                                    diff,
                                    next_start,
                                    stop,
                                    nonce_format,
                                )
                            )
                            next_start = stop
                if hit is None:
                    pool_exhausted = True
        except (OSError, PermissionError, RuntimeError):
            # Fallback to single-process if spawning workers is restricted.
            hit = None
            pool_exhausted = False

        if hit is not None:
            elapsed = int((time.perf_counter() - started) * 1000)
            return hit[0], hit[1], total_checked, elapsed
        if pool_exhausted:
            raise RuntimeError(f"no nonce found within {max_attempts} attempts")

    found = _pow_mine_range(challenge, diff, 0, max_attempts, nonce_format)
    if found is not None:
        nonce, digest, attempts = found
        return nonce, digest, attempts, int((time.perf_counter() - started) * 1000)
    raise RuntimeError(f"no nonce found within {max_attempts} attempts")


def pow_parse_challenge(raw: str) -> tuple[str, int]:
    """Parse a challenge JSON blob into (challenge_string, difficulty)."""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ValueError("challenge is not JSON") from exc
    if type(data) is not dict:
        raise ValueError("challenge JSON must be an object")
    block = data.get("challenge", data)
    if isinstance(block, dict):
        challenge = block.get("randomData") or block.get("data") or block.get("id")
    else:
        challenge = block
    rules = data.get("rules") if isinstance(data.get("rules"), dict) else data
    difficulty = rules.get("difficulty") if isinstance(rules, dict) else None
    if not challenge or not isinstance(challenge, str):
        raise ValueError("challenge JSON missing challenge string")
    diff = _validate_difficulty(difficulty)
    return challenge, diff


def cmd_pow(args: Any) -> int:
    if args.challenge:
        challenge = args.challenge
        if args.difficulty is None:
            print("pow: --difficulty is required when using --challenge")
            return 2
        try:
            difficulty = _validate_difficulty(args.difficulty)
        except ValueError as exc:
            print(f"pow: {exc}")
            return 2
    else:
        try:
            if args.from_file and args.from_file != "-":
                raw = Path(args.from_file).read_text(encoding="utf-8")
            else:
                raw = sys.stdin.read()
        except OSError as exc:
            print(f"pow: cannot read challenge: {exc}")
            return 2
        try:
            challenge, difficulty = pow_parse_challenge(raw)
        except ValueError as exc:
            print(f"pow: {exc}")
            return 2
        if args.difficulty is not None:
            try:
                difficulty = _validate_difficulty(args.difficulty)
            except ValueError as exc:
                print(f"pow: {exc}")
                return 2

    if args.verify:
        if args.nonce is None or args.nonce == "":
            print("pow: --verify requires --nonce")
            return 2
        digest = hashlib.sha256((challenge + args.nonce).encode("utf-8")).hexdigest()
        bits = _leading_zero_bits(digest)
        ok = bits >= difficulty
        print(
            f"pow verify: {'OK' if ok else 'FAIL'} "
            f"(challenge {challenge[:16]}... nonce {args.nonce} -> {bits}/{difficulty} zero bits)"
        )
        return 0 if ok else 1

    nonce_format = getattr(args, "nonce_format", "decimal") or "decimal"
    try:
        nonce, digest, attempts, elapsed = pow_solve(
            challenge,
            difficulty,
            max_attempts=args.max_attempts,
            nonce_format=nonce_format,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"pow: {exc}")
        return 1

    result = {
        "schema": "metamorph/pow-solution@1",
        "challenge": challenge,
        "difficulty": difficulty,
        "nonce_format": nonce_format,
        "nonce": nonce,
        "digest": digest,
        "attempts": attempts,
        "elapsed_ms": elapsed,
    }
    if args.out:
        io_utils.atomic_write_json(args.out, result)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"pow: solved difficulty {difficulty} in {elapsed} ms ({attempts} attempts)")
        print(f"  nonce:  {nonce}")
        print(f"  digest: {digest}")
    return 0
