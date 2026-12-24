"""Stealth operating mode, behavioral exposure simulator, and PoW solver."""

from __future__ import annotations

import collections
import hashlib
import json
import math
import os
import re
import sys
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import config

if TYPE_CHECKING:
    import random

    from . import models

# --- stealth operating mode -------------------------------------------------

STEALTH_PERSONA_DEFAULT: dict[str, Any] = {
    "user_agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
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
        "sec_ch_ua": '"Chromium";v="136", "Not_A?Brand";v="24"',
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
    errors.extend(
        f"header_order missing {required}"
        for required in ("user-agent", "accept", "accept-language")
        if required not in order_set
    )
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
    import random
    import secrets

    from . import io_utils, traps_gate

    urls = traps_gate.target_urls(d)
    if not urls:
        return None
    if persona is None:
        stored = io_utils.load_json(Path(d) / "stealth-persona.json")
        persona = dict(STEALTH_PERSONA_DEFAULT)
        if isinstance(stored, dict):
            persona.update(stored)
    rng: random.Random = (
        secrets.SystemRandom() if seed is None else random.Random(seed)  # noqa: S311
    )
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


def _check_stealth_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """Validate an existing stealth-plan.json against persona and cadence invariants."""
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
            raw_delay = step["delay_s"]
            if isinstance(raw_delay, bool):
                problems.append("non-numeric delay_s in behavior_chain")
                continue
            try:
                val = float(raw_delay)
            except (TypeError, ValueError):
                problems.append("non-numeric delay_s in behavior_chain")
                continue
            if not math.isfinite(val) or val < 0:
                problems.append("non-finite or negative delay_s in behavior_chain")
            else:
                delays.append(val)
    if chain and not delays:
        problems.append("behavior_chain has no valid delay_s values")
    computed_cv = _delay_cv(delays) if delays else None
    computed_run = _max_const_run(delays) if delays else None
    raw_entropy = plan.get("entropy")
    entropy: dict[str, Any] = raw_entropy if isinstance(raw_entropy, dict) else {}
    if computed_cv is not None and (not math.isfinite(computed_cv) or computed_cv < STEALTH_MIN_CV):
        problems.append(f"delay CV {computed_cv:.2f} below {STEALTH_MIN_CV:.2f}")
    if computed_run is not None and computed_run > STEALTH_MAX_RUN:
        problems.append(f"constant-delay run {computed_run} exceeds {STEALTH_MAX_RUN}")
    if entropy:
        rec_cv = entropy.get("delay_cv", 1.0)
        if (
            not isinstance(rec_cv, (int, float))
            or isinstance(rec_cv, bool)
            or not math.isfinite(rec_cv)
            or rec_cv < STEALTH_MIN_CV
        ):
            problems.append("recorded entropy below floor or non-finite")
    ok = not problems and plan.get("verdict") == "stealth-ready"
    rec_cv_disp = entropy.get("delay_cv")
    if (
        isinstance(rec_cv_disp, (int, float))
        and not isinstance(rec_cv_disp, bool)
        and math.isfinite(rec_cv_disp)
    ):
        cv_disp: Any = rec_cv_disp
    elif computed_cv is not None and math.isfinite(computed_cv):
        cv_disp = round(computed_cv, 3)
    else:
        cv_disp = "n/a"
    run_disp = entropy.get("max_const_run", computed_run if computed_run is not None else "n/a")
    return {
        "schema": "metamorph/stealth-check@1",
        "ok": ok,
        "persona_coherent": not p_errors,
        "delay_cv": cv_disp,
        "max_const_run": run_disp,
        "problems": problems,
    }


def cmd_stealth(args: Any) -> int:
    from . import io_utils

    if args.check:
        plan_path = Path(args.out) if args.out else Path(args.dir) / "stealth-plan.json"
        plan = io_utils.load_json(plan_path)
        if not isinstance(plan, dict) or plan.get("schema") != "metamorph/stealth-plan@1":
            config.die("stealth check: invalid or missing stealth-plan.json", 2)
        check_res = _check_stealth_plan(plan)
        if args.json:
            print(json.dumps(check_res, indent=2))
        else:
            print(
                f"stealth check: {'OK' if check_res['ok'] else 'REJECTED'} "
                f"(persona {'coherent' if check_res['persona_coherent'] else 'incoherent'}, "
                f"delay CV {check_res['delay_cv']}, max run {check_res['max_const_run']})"
            )
            for problem in check_res["problems"]:
                print(f"  {problem}")
        return 0 if check_res["ok"] else 1

    persona_override: dict[str, Any] | None = None
    persona_problems: list[str] | None = None
    stored = io_utils.load_json(Path(args.dir) / "stealth-persona.json")
    if isinstance(stored, dict):
        persona_override = dict(STEALTH_PERSONA_DEFAULT)
        persona_override.update(stored)
        persona_problems = persona_errors(persona_override)
        if persona_problems and not args.force:
            if args.json:
                print(
                    json.dumps(
                        {
                            "schema": "metamorph/stealth-plan@1",
                            "verdict": "rejected",
                            "reasons": persona_problems,
                        },
                        indent=2,
                    )
                )
            else:
                print("stealth: persona incoherent, refusing to plan:", file=sys.stderr)
                for problem in persona_problems:
                    print(f"  {problem}", file=sys.stderr)
            return 1
    plan = build_stealth_plan(
        args.dir,
        seed=args.seed,
        persona=persona_override,
        persona_problems=persona_problems,
    )
    if plan is None:
        config.die("stealth: no HTTP targets in target-map.json", 2)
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
    """Fast RFC-3986 hostname extractor handling IPv6 brackets and URL userinfo."""
    idx = url_str.find("://")
    if idx == -1:
        return ""
    rest = url_str[idx + 3 :]
    end = len(rest)
    for sep in ("/", "?", "#"):
        pos = rest.find(sep)
        if pos != -1 and pos < end:
            end = pos
    netloc = rest[:end]
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    if netloc.startswith("["):
        close = netloc.find("]")
        if close != -1:
            return netloc[1:close].lower()
    return netloc.split(":", 1)[0].lower()


def _parse_ts_ms(raw_ts: Any, fallback_index: int) -> int:
    """Safely parse `ts_ms`, falling back to `fallback_index * 1000` on invalid/non-finite input."""
    if raw_ts is None or isinstance(raw_ts, bool):
        return fallback_index * 1000
    try:
        val = float(raw_ts)
    except (TypeError, ValueError):
        return fallback_index * 1000
    if not math.isfinite(val):
        return fallback_index * 1000
    return int(val)


def _normalize_exposure_request(
    req: dict[str, Any], index: int
) -> tuple[str, str, str, str, dict[str, str], Any, int]:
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
    return method_lo, path, query, str(req.get("url") or ""), headers, req.get("status"), _parse_ts_ms(req.get("ts_ms"), index)


class _ExposureCache:
    """Bounded per-session feature caches guaranteeing O(1) RAM at 100k+ unique URLs."""

    _MAX_ENTRIES = 4096

    def __init__(self, *, need_hashes: bool) -> None:
        self._need_hashes = need_hashes
        self._path: dict[str, tuple[str, int, float, float, int, bool, str]] = {}
        self._seg: dict[str, int] = {}
        self._ua: dict[str, tuple[float, int, str]] = {}
        self._query: dict[str, tuple[str, float, int, float, bool]] = {}
        self._host: dict[str, str] = {}

    def path_info(self, path: str) -> tuple[str, int, float, float, int, bool, str]:
        info = self._path.get(path)
        if info is not None:
            return info
        path_lo = path.lower()
        segs = [s for s in path.split("/") if s]
        first_seg = segs[0] if segs else ""
        if first_seg:
            prefix_bucket = self._seg.get(first_seg, -1)
            if prefix_bucket == -1:
                prefix_bucket = (
                    int(hashlib.blake2s(first_seg.encode(), digest_size=4).hexdigest(), 16) % 16
                    if self._need_hashes
                    else (hash(first_seg) & 0xF)
                )
                if len(self._seg) >= self._MAX_ENTRIES:
                    self._seg.clear()
                self._seg[first_seg] = prefix_bucket
        else:
            prefix_bucket = 0
        path_key = (
            hashlib.blake2s(path.encode(), digest_size=4).hexdigest()
            if self._need_hashes
            else path
        )
        info = (
            path_lo,
            min(16, len(segs)),
            math.log2(len(path) + 1) if path else 0.0,
            _exp_entropy(path),
            prefix_bucket,
            _exp_path_invalid(path, path_lo),
            path_key,
        )
        if len(self._path) >= self._MAX_ENTRIES:
            self._path.clear()
        self._path[path] = info
        return info

    def ua_info(self, ua: str) -> tuple[float, int, str]:
        info = self._ua.get(ua)
        if info is not None:
            return info
        ua_key = (
            hashlib.blake2s(ua.encode(), digest_size=4).hexdigest()
            if self._need_hashes
            else ua
        )
        info = (math.log2(len(ua) + 1) if ua else 0.0, _exp_ua_family(ua.lower()), ua_key)
        if len(self._ua) >= self._MAX_ENTRIES:
            self._ua.clear()
        self._ua[ua] = info
        return info

    def query_info(self, query: str) -> tuple[str, float, int, float, bool]:
        if not query:
            return "", 0.0, 0, 0.0, False
        info = self._query.get(query)
        if info is not None:
            return info
        q_lo = query.lower()
        q_clean = query.lstrip("?")
        info = (
            q_lo,
            math.log2(len(query) + 1),
            min(32, sum(1 for s in q_clean.split("&") if s)) if q_clean else 0,
            _exp_entropy(query),
            ("consumer_key=" in q_lo and "consumer_secret=" in q_lo)
            or "oauth_signature=" in q_lo,
        )
        if len(self._query) >= self._MAX_ENTRIES:
            self._query.clear()
        self._query[query] = info
        return info

    def host_of(self, url_str: str) -> str:
        host = self._host.get(url_str)
        if host is not None:
            return host
        host = _fast_host(url_str)
        if len(self._host) >= self._MAX_ENTRIES:
            self._host.clear()
        self._host[url_str] = host
        return host


class _WelfordStats:
    """Online Welford running mean, population standard deviation, min, and max in O(1) RAM."""

    __slots__ = ("count", "mean", "m2", "min_val", "max_val")

    def __init__(self) -> None:
        self.count = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min_val = 0.0
        self.max_val = 0.0

    def push(self, x: float) -> None:
        self.count += 1
        if self.count == 1:
            self.mean = x
            self.m2 = 0.0
            self.min_val = x
            self.max_val = x
            return
        if x < self.min_val:
            self.min_val = x
        if x > self.max_val:
            self.max_val = x
        delta = x - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (x - self.mean)

    def finalize(self) -> tuple[float, float, float, float]:
        if self.count == 0:
            return 0.0, 0.0, 0.0, 0.0
        return self.mean, math.sqrt(self.m2 / self.count), self.min_val, self.max_val


class _SlidingBurstWindow:
    """O(1)-RAM 32-event sliding path-novelty and burst-rate tracker."""

    __slots__ = ("size", "path_window", "path_counts", "ts_window", "q1", "q10", "monotonic", "prev_ts")

    def __init__(self, size: int = 32) -> None:
        self.size = size
        self.path_window: collections.deque[str] = collections.deque()
        self.path_counts: collections.Counter[str] = collections.Counter()
        self.ts_window: collections.deque[int] = collections.deque(maxlen=size)
        self.q1: collections.deque[int] = collections.deque(maxlen=size)
        self.q10: collections.deque[int] = collections.deque(maxlen=size)
        self.monotonic = True
        self.prev_ts = 0

    def evaluate_and_record(self, ts_ms: int, path_key: str, ev_idx: int) -> tuple[bool, int, int]:
        path_novel = self.path_counts[path_key] == 0
        if ev_idx > 0 and ts_ms < self.prev_ts:
            self.monotonic = False

        if self.monotonic:
            q1 = self.q1
            while q1 and ts_ms - q1[0] > 1000:
                q1.popleft()
            b1 = len(q1)
            q10 = self.q10
            while q10 and ts_ms - q10[0] > 10000:
                q10.popleft()
            b10 = len(q10)
            q1.append(ts_ms)
            q10.append(ts_ms)
        else:
            b1 = 0
            b10 = 0
            for prev in self.ts_window:
                delta = ts_ms - prev
                if 0 <= delta <= 10000:
                    b10 += 1
                    if delta <= 1000:
                        b1 += 1

        self.ts_window.append(ts_ms)
        self.prev_ts = ts_ms
        self.path_window.append(path_key)
        self.path_counts[path_key] += 1
        if len(self.path_window) > self.size:
            evicted = self.path_window.popleft()
            self.path_counts[evicted] -= 1
            if self.path_counts[evicted] <= 0:
                del self.path_counts[evicted]
        return path_novel, b1, b10


def _compute_request_flags(
    path_inv: bool,
    query: str,
    method_lo: str,
    ua: str,
    fam: int,
    sec_fetch_coherence: int,
    has_sec_ch_ua: bool,
    status: Any,
) -> int:
    flags = 0
    if path_inv:
        flags |= 1 << 0
    if query:
        flags |= 1 << 1
    if method_lo != "get":
        flags |= 1 << 2
    if not ua:
        flags |= 1 << 3
    if 1 <= fam <= 3 and sec_fetch_coherence == 0 and not has_sec_ch_ua:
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
    return flags


def _build_exposure_event(
    *,
    ts_ms: int,
    method_bucket: int,
    path_depth: int,
    path_len_log2: float,
    query_len_log2: float,
    query_params: int,
    path_entropy: float,
    query_entropy: float,
    path_class: int,
    prefix_bucket: int,
    is_static: bool,
    referer: str,
    url_str: str,
    headers: dict[str, str],
    cache: _ExposureCache,
    has_cookie: bool,
    ua_len_log2: float,
    fam: int,
    sec_fetch_coherence: int,
    has_sec_ch_ua: bool,
    auth_or_origin: int,
    has_query_auth: bool,
    flags: int,
    path_key: str,
    ua_key: str,
    path_novel: bool,
    b1: int,
    b10: int,
    dt_s: float | None,
    ua_changed: bool | None,
    same_path: bool | None,
    same_prefix: bool | None,
) -> dict[str, Any]:
    client_headers = sum(
        1
        for name in headers
        if name not in EXPOSURE_PROXY_HEADERS
        and not name.startswith(EXPOSURE_PROXY_PREFIXES)
    )
    referer_same = False
    if referer:
        ref_host = cache.host_of(referer)
        host_hdr = headers.get("host", "")
        if host_hdr:
            req_host = _fast_host(f"http://{host_hdr}")
        elif url_str:
            req_host = cache.host_of(url_str)
        else:
            req_host = ""
        referer_same = bool(ref_host and ref_host == req_host)
    accept_lo = headers.get("accept", "").lower()
    accept_enc_lo = headers.get("accept-encoding", "").lower()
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
        "has_sec_ch_ua": has_sec_ch_ua,
        "has_accept_language": bool(headers.get("accept-language")),
        "auth_or_origin": auth_or_origin,
        "has_query_auth": has_query_auth,
        "flags": flags,
        "path_hash": path_key,
        "ua_hash": ua_key,
        "path_novel": path_novel,
        "burst_1s": b1,
        "burst_10s": b10,
    }
    if dt_s is not None:
        event["dt_s"] = dt_s
        event["ua_changed"] = ua_changed
        event["same_path"] = same_path
        event["same_prefix"] = same_prefix
    return event


def exposure_features(
    requests: Iterable[dict[str, Any]], *, include_events: bool = True
) -> dict[str, Any]:
    """Compute classifier-style features and summary statistics in O(N) time and O(1) RAM when streaming."""
    events: list[dict[str, Any]] = []
    window_size = 32
    win = _SlidingBurstWindow(window_size)
    cache = _ExposureCache(need_hashes=include_events)
    dt_stats = _WelfordStats()

    n = 0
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
    ua_families: set[int] = set()
    has_ua_coherence_mismatch = False

    prev_ts = 0
    prev_ua_key = ""
    prev_path_key = ""
    prev_prefix_bucket = 0

    for index, req in enumerate(requests):
        if not isinstance(req, dict):
            continue
        method_lo, path, query, url_str, headers, status, ts_ms = _normalize_exposure_request(
            req, index
        )
        ua = headers.get("user-agent", "")
        referer = headers.get("referer", "")

        path_lo, path_depth, path_len_log2, path_entropy, prefix_bucket, path_inv, path_key = (
            cache.path_info(path)
        )
        ua_len_log2, fam, ua_key = cache.ua_info(ua)
        query_lo, query_len_log2, query_params, query_entropy, has_query_auth = cache.query_info(
            query
        )
        ua_families.add(fam)

        sec_fetch_coherence = (
            bool(headers.get("sec-fetch-site"))
            + bool(headers.get("sec-fetch-mode"))
            + bool(headers.get("sec-fetch-dest"))
            + bool(headers.get("accept-language"))
        )
        has_sec_ch_ua = bool(headers.get("sec-ch-ua"))
        has_auth = bool(headers.get("authorization")) or has_query_auth
        is_static = _exp_is_static(method_lo, path_lo, query)
        flags = _compute_request_flags(
            path_inv, query, method_lo, ua, fam, sec_fetch_coherence, has_sec_ch_ua, status
        )
        if flags & (1 << 4):
            has_ua_coherence_mismatch = True

        method_bucket = _exp_method_bucket(method_lo)
        path_class = _exp_path_class(path_lo, query_lo, is_static)
        has_cookie = bool(headers.get("cookie"))
        auth_or_origin = (1 if headers.get("origin") else 0) + (2 if has_auth else 0)

        ev_idx = n
        if ev_idx > 0:
            dt_val = max(0, ts_ms - prev_ts) / 1000.0
            dt_s: float | None = dt_val
            dt_stats.push(dt_val)
            ua_changed: bool | None = ua_key != prev_ua_key
            same_path: bool | None = path_key == prev_path_key
            same_prefix: bool | None = prefix_bucket == prev_prefix_bucket
            if ua_changed:
                ua_switches += 1
        else:
            dt_s = None
            ua_changed = None
            same_path = None
            same_prefix = None

        path_novel, b1, b10 = win.evaluate_and_record(ts_ms, path_key, ev_idx)

        if include_events:
            events.append(
                _build_exposure_event(
                    ts_ms=ts_ms,
                    method_bucket=method_bucket,
                    path_depth=path_depth,
                    path_len_log2=path_len_log2,
                    query_len_log2=query_len_log2,
                    query_params=query_params,
                    path_entropy=path_entropy,
                    query_entropy=query_entropy,
                    path_class=path_class,
                    prefix_bucket=prefix_bucket,
                    is_static=is_static,
                    referer=referer,
                    url_str=url_str,
                    headers=headers,
                    cache=cache,
                    has_cookie=has_cookie,
                    ua_len_log2=ua_len_log2,
                    fam=fam,
                    sec_fetch_coherence=sec_fetch_coherence,
                    has_sec_ch_ua=has_sec_ch_ua,
                    auth_or_origin=auth_or_origin,
                    has_query_auth=has_query_auth,
                    flags=flags,
                    path_key=path_key,
                    ua_key=ua_key,
                    path_novel=path_novel,
                    b1=b1,
                    b10=b10,
                    dt_s=dt_s,
                    ua_changed=ua_changed,
                    same_path=same_path,
                    same_prefix=same_prefix,
                )
            )

        n += 1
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
        prev_ua_key = ua_key
        prev_path_key = path_key
        prev_prefix_bucket = prefix_bucket

    mean_dt, std_dt, min_dt, max_dt = dt_stats.finalize()
    summary: models.ExposureSummary = {
        "events": n,
        "window_fill": n / window_size if n else 0.0,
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
    return {
        "events": events,
        "summary": summary,
        "ua_families": sorted(ua_families),
        "has_ua_coherence_mismatch": has_ua_coherence_mismatch,
    }


def exposure_risks(
    summary: dict[str, Any],
    events: list[dict[str, Any]],
    *,
    ua_families: Iterable[int] | None = None,
    has_ua_coherence_mismatch: bool | None = None,
) -> list[dict[str, str]]:
    """Transparent, doctrine-backed risk rules over the extracted features."""
    risks: list[dict[str, str]] = []

    def add(severity: str, name: str, detail: str, fix: str) -> None:
        risks.append({"severity": severity, "risk": name, "detail": detail, "fix": fix})

    n = int(summary.get("events", 0))
    if n == 0:
        return risks
    families = (
        {int(e["ua_family"]) for e in events}
        if events
        else ({int(f) for f in ua_families} if ua_families is not None else set())
    )
    mismatch = (
        any(e["flags"] & (1 << 4) for e in events)
        if events
        else bool(has_ua_coherence_mismatch)
    )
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
    if mismatch:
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


def _stream_exposure_log(log_path: Path) -> Iterator[dict[str, Any]]:
    """Lazily yield JSONL request records in O(1) memory."""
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
                yield item


def cmd_exposure(args: Any) -> int:
    from . import io_utils

    requests: Iterable[dict[str, Any]]
    if args.plan:
        plan = io_utils.load_json(Path(args.plan))
        if not isinstance(plan, dict) or plan.get("schema") != "metamorph/stealth-plan@1":
            config.die(f"exposure: invalid stealth plan {args.plan}", 2)
        requests = plan_requests_from_stealth(plan)
        source = f"stealth-plan:{args.plan}"
    elif args.log:
        log_path = Path(args.log)
        if not log_path.is_file():
            config.die(f"exposure: log file not found: {log_path}", 2)
        requests = _stream_exposure_log(log_path)
        source = f"session-log:{args.log}"
    else:
        config.die("exposure: provide --log <session.jsonl> or --plan <stealth-plan.json>", 2)

    try:
        features = exposure_features(requests, include_events=False)
    except (OSError, ValueError) as exc:
        config.die(f"exposure: {exc}", 2)
    risks = exposure_risks(
        features["summary"],
        features["events"],
        ua_families=features.get("ua_families"),
        has_ua_coherence_mismatch=features.get("has_ua_coherence_mismatch"),
    )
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


_DEC_SMALL: tuple[bytes, ...] | None = None
_DEC_SUFFIXES_1000: tuple[bytes, ...] | None = None
_HEX_SMALL: tuple[bytes, ...] | None = None
_HEX_SUFFIXES_256: tuple[bytes, ...] | None = None


def _get_pow_tables(nonce_format: str) -> tuple[int, tuple[bytes, ...], tuple[bytes, ...]]:
    global _DEC_SMALL, _DEC_SUFFIXES_1000, _HEX_SMALL, _HEX_SUFFIXES_256
    if nonce_format == "hex":
        if _HEX_SMALL is None or _HEX_SUFFIXES_256 is None:
            _HEX_SMALL = tuple(f"{i:x}".encode("ascii") for i in range(256))
            _HEX_SUFFIXES_256 = tuple(f"{i:02x}".encode("ascii") for i in range(256))
        return 256, _HEX_SMALL, _HEX_SUFFIXES_256
    if _DEC_SMALL is None or _DEC_SUFFIXES_1000 is None:
        _DEC_SMALL = tuple(str(i).encode("ascii") for i in range(1000))
        _DEC_SUFFIXES_1000 = tuple(f"{i:03d}".encode("ascii") for i in range(1000))
    return 1000, _DEC_SMALL, _DEC_SUFFIXES_1000


def _pow_digest_matches(dg: bytes, full_bytes: int, zero_prefix: bytes, mask: int) -> bool:
    if full_bytes == 0:
        return (dg[0] & mask) == 0
    if dg[0]:
        return False
    if full_bytes == 1:
        return mask == 0 or (dg[1] & mask) == 0
    if dg[1]:
        return False
    if full_bytes == 2:
        return mask == 0 or (dg[2] & mask) == 0
    if not dg.startswith(zero_prefix):
        return False
    return mask == 0 or (dg[full_bytes] & mask) == 0


def _pow_mine_range(
    challenge: str,
    difficulty: int,
    start: int,
    stop: int,
    nonce_format: str,
    *,
    base: Any = None,
) -> tuple[str, str, int] | None:
    """Mine [start, stop) using precomputed suffix blocks and byte-0 short-circuiting."""
    if start >= stop:
        return None
    if base is None:
        base = hashlib.sha256(challenge.encode("utf-8"))
    full_bytes, rem_bits = divmod(difficulty, 8)
    zero_prefix = b"\x00" * full_bytes
    mask = (0xFF << (8 - rem_bits)) & 0xFF
    block_size, small_table, suffix_table = _get_pow_tables(nonce_format)
    blk_fmt = b"%x" if nonce_format == "hex" else b"%d"
    base_copy = base.copy

    cur = start
    # Handle small nonces (< block_size) directly without leading-zero padding.
    if cur < block_size:
        small_end = min(stop, block_size)
        for attempt in range(cur, small_end):
            nonce_b = small_table[attempt]
            h = base_copy()
            h.update(nonce_b)
            dg = h.digest()
            if (not dg[0] or full_bytes == 0) and _pow_digest_matches(
                dg, full_bytes, zero_prefix, mask
            ):
                return nonce_b.decode("ascii"), dg.hex(), attempt - start + 1
        cur = small_end
        if cur >= stop:
            return None

    # Fast 1,000-suffix (decimal) / 256-suffix (hex) block loop (zero enumerate tuple overhead).
    ch_bytes = challenge.encode("utf-8")
    use_direct = len(ch_bytes) <= 256
    s256 = hashlib.sha256

    while cur < stop:
        blk, off = divmod(cur, block_size)
        blk_end = min(stop - blk * block_size, block_size)
        prefix_b = blk_fmt % blk
        slice_sfx = (
            suffix_table if (off == 0 and blk_end == block_size) else suffix_table[off:blk_end]
        )

        if use_direct:
            full_pref = ch_bytes + prefix_b
            if full_bytes >= 2:
                if full_bytes == 2 and mask == 0:
                    for sfx in slice_sfx:
                        if not s256(full_pref + sfx).digest()[0]:
                            dg = s256(full_pref + sfx).digest()
                            if not dg[1]:
                                attempt = cur + slice_sfx.index(sfx)
                                return (prefix_b + sfx).decode("ascii"), dg.hex(), attempt - start + 1
                elif full_bytes == 2:
                    for sfx in slice_sfx:
                        if not s256(full_pref + sfx).digest()[0]:
                            dg = s256(full_pref + sfx).digest()
                            if not dg[1] and not (dg[2] & mask):
                                attempt = cur + slice_sfx.index(sfx)
                                return (prefix_b + sfx).decode("ascii"), dg.hex(), attempt - start + 1
                else:
                    for sfx in slice_sfx:
                        if not s256(full_pref + sfx).digest()[0]:
                            dg = s256(full_pref + sfx).digest()
                            if (
                                not dg[1]
                                and dg.startswith(zero_prefix)
                                and (mask == 0 or not (dg[full_bytes] & mask))
                            ):
                                attempt = cur + slice_sfx.index(sfx)
                                return (prefix_b + sfx).decode("ascii"), dg.hex(), attempt - start + 1
            elif full_bytes == 1:
                if mask == 0:
                    for sfx in slice_sfx:
                        if not s256(full_pref + sfx).digest()[0]:
                            dg = s256(full_pref + sfx).digest()
                            attempt = cur + slice_sfx.index(sfx)
                            return (prefix_b + sfx).decode("ascii"), dg.hex(), attempt - start + 1
                else:
                    for sfx in slice_sfx:
                        if not s256(full_pref + sfx).digest()[0]:
                            dg = s256(full_pref + sfx).digest()
                            if not (dg[1] & mask):
                                attempt = cur + slice_sfx.index(sfx)
                                return (prefix_b + sfx).decode("ascii"), dg.hex(), attempt - start + 1
            else:
                for sfx in slice_sfx:
                    dg = s256(full_pref + sfx).digest()
                    if not (dg[0] & mask):
                        attempt = cur + slice_sfx.index(sfx)
                        return (prefix_b + sfx).decode("ascii"), dg.hex(), attempt - start + 1
        else:
            blk_hash = base_copy()
            blk_hash.update(prefix_b)
            blk_copy = blk_hash.copy
            if full_bytes >= 2:
                for sfx in slice_sfx:
                    h = blk_copy()
                    h.update(sfx)
                    dg = h.digest()
                    if not dg[0] and not dg[1] and _pow_digest_matches(
                        dg, full_bytes, zero_prefix, mask
                    ):
                        attempt = cur + slice_sfx.index(sfx)
                        return (prefix_b + sfx).decode("ascii"), dg.hex(), attempt - start + 1
            elif full_bytes == 1:
                for sfx in slice_sfx:
                    h = blk_copy()
                    h.update(sfx)
                    dg = h.digest()
                    if not dg[0] and (mask == 0 or not (dg[1] & mask)):
                        attempt = cur + slice_sfx.index(sfx)
                        return (prefix_b + sfx).decode("ascii"), dg.hex(), attempt - start + 1
            else:
                for sfx in slice_sfx:
                    h = blk_copy()
                    h.update(sfx)
                    dg = h.digest()
                    if not (dg[0] & mask):
                        attempt = cur + slice_sfx.index(sfx)
                        return (prefix_b + sfx).decode("ascii"), dg.hex(), attempt - start + 1

        cur += blk_end - off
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
    """Mine [start, stop) with hoisted base SHA-256 state, checking stop flag every 8,000 nonces."""
    checked = 0
    step = 8000
    base = hashlib.sha256(challenge.encode("utf-8"))
    for sub_start in range(start, stop, step):
        if _POW_STOP is not None and _POW_STOP.value:
            return None, None, checked
        sub_stop = min(sub_start + step, stop)
        res = _pow_mine_range(
            challenge, difficulty, sub_start, sub_stop, nonce_format, base=base
        )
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
    *,
    workers: int | None = None,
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
    if workers is not None and (isinstance(workers, bool) or not isinstance(workers, int) or workers < 1):
        raise ValueError("workers must be a positive integer")

    started = time.perf_counter()
    eff_workers = (
        min(workers, 32)
        if workers is not None
        else min(os.cpu_count() or 1, 16)
    )
    main_file = getattr(sys.modules.get("__main__"), "__file__", None)
    can_spawn = isinstance(main_file, str) and not main_file.startswith("<") and Path(main_file).is_file()
    if diff >= 20 and max_attempts >= 200_000 and eff_workers > 1 and can_spawn:
        import multiprocessing as mp
        from concurrent.futures import FIRST_COMPLETED, Future, ProcessPoolExecutor, wait

        chunk_size = max(16_384, min(250_000, max_attempts // (eff_workers * 2)))
        pool_exhausted = False
        hit: tuple[str, str] | None = None
        total_checked = 0
        try:
            mp_ctx = mp.get_context("spawn")
            stop_flag: Any = mp_ctx.RawValue("b", 0)
            with ProcessPoolExecutor(
                max_workers=eff_workers,
                mp_context=mp_ctx,
                initializer=_pow_worker_init,
                initargs=(stop_flag,),
            ) as pool:
                next_start = 0
                in_flight: set[Future[tuple[str | None, str | None, int]]] = set()
                while len(in_flight) < eff_workers and next_start < max_attempts:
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
                        while len(in_flight) < eff_workers and next_start < max_attempts:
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
    anubis = bool(getattr(args, "anubis", False))
    unit = "hex" if anubis else str(getattr(args, "difficulty_unit", "bits") or "bits")
    if unit not in ("bits", "hex"):
        config.die(f"pow: unsupported --difficulty-unit {unit!r} (choose bits or hex)", 2)

    if args.challenge:
        challenge = args.challenge
        if args.difficulty is None:
            config.die("pow: --difficulty is required when using --challenge", 2)
        raw_difficulty = args.difficulty
    else:
        try:
            if args.from_file and args.from_file != "-":
                raw = Path(args.from_file).read_text(encoding="utf-8")
            else:
                raw = sys.stdin.read()
        except OSError as exc:
            config.die(f"pow: cannot read challenge: {exc}", 2)
        try:
            challenge, raw_difficulty = pow_parse_challenge(raw)
        except ValueError as exc:
            config.die(f"pow: {exc}", 2)
        if args.difficulty is not None:
            raw_difficulty = args.difficulty

    try:
        raw_diff_int = _validate_difficulty(raw_difficulty)
        difficulty = _validate_difficulty(raw_diff_int * 4 if unit == "hex" else raw_diff_int)
    except ValueError as exc:
        config.die(f"pow: {exc}", 2)

    if args.verify:
        if args.nonce is None or args.nonce == "":
            config.die("pow: --verify requires --nonce", 2)
        digest = hashlib.sha256((challenge + args.nonce).encode("utf-8")).hexdigest()
        bits = _leading_zero_bits(digest)
        ok = bits >= difficulty
        if args.json:
            print(
                json.dumps(
                    {
                        "schema": "metamorph/pow-verify@1",
                        "ok": ok,
                        "challenge": challenge,
                        "nonce": args.nonce,
                        "digest": digest,
                        "zero_bits": bits,
                        "required_bits": difficulty,
                        "difficulty_unit": unit,
                        "raw_difficulty": raw_diff_int,
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"pow verify: {'OK' if ok else 'FAIL'} "
                f"(challenge {challenge[:16]}... nonce {args.nonce} -> {bits}/{difficulty} zero bits)"
            )
        return 0 if ok else 1

    nonce_format = getattr(args, "nonce_format", "decimal") or "decimal"
    workers_arg = getattr(args, "workers", None)
    try:
        nonce, digest, attempts, elapsed = pow_solve(
            challenge,
            difficulty,
            max_attempts=args.max_attempts,
            nonce_format=nonce_format,
            workers=workers_arg,
        )
    except (RuntimeError, ValueError) as exc:
        config.die(f"pow: {exc}", 1)

    result: dict[str, Any] = {
        "schema": "metamorph/pow-solution@1",
        "challenge": challenge,
        "difficulty": difficulty,
        "difficulty_unit": unit,
        "raw_difficulty": raw_diff_int,
        "nonce_format": nonce_format,
        "nonce": nonce,
        "digest": digest,
        "attempts": attempts,
        "elapsed_ms": elapsed,
    }
    if args.out:
        from . import io_utils

        io_utils.atomic_write_json(args.out, result)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        unit_note = f" ({raw_diff_int} hex nibbles)" if unit == "hex" else ""
        print(
            f"pow: solved difficulty {difficulty} bits{unit_note} in {elapsed} ms ({attempts} attempts)"
        )
        print(f"  nonce:  {nonce}")
        print(f"  digest: {digest}")
    return 0
