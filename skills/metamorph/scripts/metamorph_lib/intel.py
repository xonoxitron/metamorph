"""Static PoC linting, quarantined fetch, cached CVE/OSV/KEV queries, variant search, and sentinel-watch."""

from __future__ import annotations

import contextlib
import hashlib
import heapq
import json
import os
import re
import threading
import time
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config, io_utils, models

_GITHUB_BREAKER = io_utils.CircuitBreaker(threshold=5, cooldown_s=30.0)
_GITHUB_RETRY = models.RetryPolicy(max_retries=3, base_delay_s=0.25, max_delay_s=15.0)

# --------------------------------------------------------------------------- lint

LINT_RULES: list[tuple[str, str, str]] = [
    ("curl_pipe_shell", r"curl[^\n|]{0,200}\|\s*(?:ba)?sh", "high"),
    ("wget_pipe_shell", r"wget[^\n|]{0,200}\|\s*(?:ba)?sh", "high"),
    ("reverse_shell", r"(?:bash\s+-i\s+>&\s*/dev/tcp|nc\s+-e\s+/bin/(?:ba)?sh|socat\s+exec)", "high"),
    ("powershell_encoded", r"(?:-enc(?:odedcommand)?)\s+[A-Za-z0-9+/=]{16,}", "high"),
    ("powershell_iex", r"(?:Invoke-Expression|\bIEX\b)\s*[\($]|DownloadString\s*\(", "high"),
    ("curl_file_exfil", r"curl[^\n]{0,200}(?:(?:-d|--data(?:-binary|-raw|-urlencode)?)\s+@|-F\s+[^\s]*=@)", "high"),
    ("lolbin_download", r"(?:certutil(?:\.exe)?[^\n]{0,120}-urlcache|bitsadmin(?:\.exe)?[^\n]{0,120}/transfer)", "high"),
    ("python_net_exfil", r"(?:urllib\.request\.urlopen|requests\.(?:post|put)|http\.client\.HTTPS?Connection)\s*\(\s*['\"](?:https?://(?!(?:127\.0\.0\.1|localhost|\[::1\])[:/'\"])[A-Za-z0-9.-]+|(?!(?:https?://|127\.0\.0\.1|localhost|\[::1\]))[A-Za-z0-9-]+\.[A-Za-z]{2,})", "medium"),
    ("env_secret_harvest", r"(?:os\.environ\.(?:items|copy)\s*\(|dict\s*\(\s*os\.environ\s*\)|JSON\.stringify\s*\(\s*process\.env\s*\))", "medium"),
    ("obfuscated_payload", r"(?:bytes\.fromhex\s*\(\s*['\"][0-9a-fA-F]{40,}['\"]\s*\)|(?:chr\s*\(\s*\d{2,3}\s*\)\s*\+\s*){6,})", "medium"),
    ("native_shell_exec", r"(?:exec\.Command|Command::new)\s*\(\s*\"(?:sh|bash|cmd|cmd\.exe|powershell|powershell\.exe)\"", "medium"),
    ("eval_call", r"\beval\s*\(", "medium"),
    ("exec_call", r"\b(?:exec|system|popen|subprocess\.(?:call|run|Popen))\s*\(", "medium"),
    ("os_system", r"os\.system\s*\(", "medium"),
    ("npm_install_hook", r'"(?:pre|post)?install"\s*:\s*"', "high"),
    ("python_setup_hook", r"cmdclass\s*=|install_requires\s*=\s*\[[^\]]{0,2000}os\.system", "medium"),
    ("docker_privileged", r"--privileged", "medium"),
    ("miner", r"(?:xmrig|stratum\+tcp|minerd|monero)", "high"),
    ("webhook_beacon", r"(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com)", "high"),
    ("paste_service", r"(?:pastebin\.com/raw|transfer\.sh|0x0\.st|termbin\.com)", "medium"),
    ("ssh_key_access", r"(?:\.ssh/id_rsa|\.ssh/authorized_keys|\.aws/credentials|wallet\.dat)", "high"),
    ("chmod_777", r"chmod\s+(?:-R\s+)?777", "low"),
    ("setuid", r"chmod\s+[ug]?\+s|setuid\(", "medium"),
    ("ld_preload", r"LD_PRELOAD", "medium"),
    ("base64_blob", r"[A-Za-z0-9+/]{200,}={0,2}", "medium"),
    ("long_hex_blob", r"(?:\\x[0-9a-fA-F]{2}){100,}", "medium"),
    ("hidden_elf", r"\x7fELF", "medium"),
]

_COMPILED_LINT_RULES: list[tuple[str, re.Pattern[str], str, tuple[str, ...], bool]] | None = None
_LINT_ANCHORS: dict[str, tuple[str, ...]] = {
    "curl_pipe_shell": ("curl",),
    "wget_pipe_shell": ("wget",),
    "reverse_shell": ("/dev/tcp", "nc ", "nc\t", "socat"),
    "powershell_encoded": ("-enc",),
    "powershell_iex": ("invoke-expression", "iex", "downloadstring"),
    "curl_file_exfil": ("curl",),
    "lolbin_download": ("certutil", "bitsadmin"),
    "python_net_exfil": ("urlopen", "requests.post", "requests.put", "http.client."),
    "env_secret_harvest": ("os.environ", "process.env"),
    "obfuscated_payload": ("fromhex", "chr("),
    "native_shell_exec": ("exec.command", "command::new"),
    "eval_call": ("eval",),
    "exec_call": ("exec", "system", "popen", "subprocess."),
    "os_system": ("os.system",),
    "npm_install_hook": ('install"',),
    "python_setup_hook": ("cmdclass", "install_requires"),
    "docker_privileged": ("--privileged",),
    "miner": ("xmrig", "stratum+tcp", "minerd", "monero"),
    "webhook_beacon": ("discord", "api.telegram.org/bot", "hooks.slack.com"),
    "paste_service": ("pastebin.com/raw", "transfer.sh", "0x0.st", "termbin.com"),
    "ssh_key_access": (".ssh/id_rsa", ".ssh/authorized_keys", ".aws/credentials", "wallet.dat"),
    "chmod_777": ("chmod",),
    "setuid": ("chmod", "setuid("),
    "ld_preload": ("ld_preload",),
    "long_hex_blob": ("\\x",),
    "hidden_elf": ("\x7fELF",),
}
_CASE_SENSITIVE_LINT_RULES: frozenset[str] = frozenset({"hidden_elf"})
_BASE64_FINDING_CAP = 50
_RULE_FINDING_CAP = 10
_LINT_MAX_BYTES = 8 * 1024 * 1024
_LINT_SKIP_DIRS: frozenset[str] = frozenset({".git", "node_modules", "__pycache__"})


def _get_compiled_lint_rules() -> list[tuple[str, re.Pattern[str], str, tuple[str, ...], bool]]:
    global _COMPILED_LINT_RULES
    if _COMPILED_LINT_RULES is None:
        rules: list[tuple[str, re.Pattern[str], str, tuple[str, ...], bool]] = []
        for name, pat, sev in LINT_RULES:
            case_sens = name in _CASE_SENSITIVE_LINT_RULES
            flags = 0 if case_sens else re.IGNORECASE
            rules.append((name, re.compile(pat, flags), sev, _LINT_ANCHORS.get(name, ()), case_sens))
        _COMPILED_LINT_RULES = rules
    return _COMPILED_LINT_RULES


def lint_text(text: str, name: str = "artifact") -> dict[str, Any]:
    """Scan text for weaponized PoC patterns in O(N) time with case-insensitive anchors."""
    findings: list[dict[str, Any]] = []
    base64_total = 0
    text_lo = text.lower()
    for rule, rx, severity, anchors, case_sens in _get_compiled_lint_rules():
        if anchors:
            hay = text if case_sens else text_lo
            if not any(a in hay for a in anchors):
                continue
        if rule == "base64_blob":
            if len(text) < 200:
                continue
            for line_no, raw_ln in enumerate(text.splitlines(), 1):
                if len(raw_ln) < 200:
                    continue
                for m in rx.finditer(raw_ln):
                    base64_total += 1
                    if base64_total > _BASE64_FINDING_CAP:
                        continue
                    findings.append(
                        {
                            "rule": rule,
                            "severity": severity,
                            "line": line_no,
                            "sample": m.group(0)[:80],
                        }
                    )
            continue
        line = 1
        last_pos = 0
        for rule_hits, m in enumerate(rx.finditer(text), 1):
            if rule_hits > _RULE_FINDING_CAP:
                break
            pos = m.start()
            line += text.count("\n", last_pos, pos)
            last_pos = pos
            findings.append(
                {
                    "rule": rule,
                    "severity": severity,
                    "line": line,
                    "sample": m.group(0)[:80].replace("\n", "\\n"),
                }
            )
    severe = any(f["severity"] == "high" for f in findings)
    verdict = "malicious" if severe else ("suspicious" if findings else "clean")
    result: dict[str, Any] = {"artifact": name, "verdict": verdict, "findings": findings}
    if base64_total > _BASE64_FINDING_CAP:
        result["base64_blobs_total"] = base64_total
    return result


def cmd_lint(args: Any) -> int:
    path = Path(args.path)
    if not path.exists() and not path.is_symlink():
        config.die(f"no such path: {path}")
    targets: Iterable[Path]
    if path.is_symlink():
        config.die(f"refusing to lint symlink: {path}")
    elif path.is_file():
        targets = (path,)
    elif path.is_dir():
        targets = io_utils.walk_files(path, skip_dirs=_LINT_SKIP_DIRS)
    else:
        config.die(f"unsupported path type: {path}")

    worst = 0
    rank = {"clean": 0, "suspicious": 1, "malicious": 2}
    inv_rank = {0: "clean", 1: "suspicious", 2: "malicious"}
    as_json = bool(getattr(args, "json", False))
    results_json: list[dict[str, Any]] = []
    for t in targets:
        try:
            data, _ = io_utils.read_bounded_bytes(t, _LINT_MAX_BYTES)
        except OSError as exc:
            if not as_json:
                print(f"  skip {t} ({exc})")
            continue
        result = lint_text(data.decode("latin-1"), str(t))
        worst = max(worst, rank[result["verdict"]])
        if as_json:
            results_json.append(result)
        else:
            print(f"{t}: {result['verdict']}")
            for f in result["findings"]:
                print(f"  L{f['line']:<5d} {f['severity']:<8} {f['rule']}  ({f['sample']})")
            if "base64_blobs_total" in result:
                print(
                    f"  ... ({result['base64_blobs_total'] - _BASE64_FINDING_CAP} more base64_blob hits omitted)"
                )
    if as_json:
        print(
            json.dumps(
                {
                    "schema": "metamorph/lint-report@1",
                    "verdict": inv_rank[worst],
                    "results": results_json,
                },
                indent=2,
            )
        )
    fail_on = getattr(args, "fail_on", "none")
    if fail_on != "none" and worst >= rank[fail_on]:
        return 3
    return 0


# --------------------------------------------------------------------------- fetch

_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")
_DEFAULT_FETCH_MAX_BYTES = 50 * 1024 * 1024


def _fetch_bytes(
    url: str,
    timeout: float = 30.0,
    max_bytes: int = _DEFAULT_FETCH_MAX_BYTES,
    *,
    block_private: bool = False,
) -> tuple[bytes, str, int, dict[str, str]]:
    status, final_url, headers, data = io_utils.http_request(
        url,
        method="GET",
        headers={"User-Agent": config.UA, "Accept": "*/*"},
        timeout=timeout,
        max_bytes=max_bytes,
        block_private=block_private,
    )
    return data, final_url, status, headers


def url_slug(url: str) -> str:
    import urllib.parse

    path = urllib.parse.urlparse(url).path
    base = Path(path).name or "artifact"
    base = _SLUG_RE.sub("-", base).strip("-") or "artifact"
    return base[:80]


def cmd_fetch(args: Any) -> int:
    import http.client
    import urllib.error

    max_bytes = int(getattr(args, "max_bytes", _DEFAULT_FETCH_MAX_BYTES))
    if max_bytes <= 0:
        config.die("--max-bytes must be positive", 2)
    block_private = bool(getattr(args, "block_private", False))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        # Preserve 2-arg positional call signature compatibility for unit test mocks on _fetch_bytes.
        if max_bytes == _DEFAULT_FETCH_MAX_BYTES and not block_private:
            data, final_url, status, headers = _fetch_bytes(args.url, timeout=args.timeout)
        else:
            data, final_url, status, headers = _fetch_bytes(
                args.url,
                timeout=args.timeout,
                max_bytes=max_bytes,
                block_private=block_private,
            )
    except urllib.error.HTTPError as exc:
        code = exc.code
        with contextlib.suppress(Exception):
            exc.close()
        config.die(f"HTTP {code} for {args.url}", 2)
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        reason = getattr(exc, "reason", exc)
        config.die(f"fetch failed: {reason}", 2)

    digest = io_utils.sha256_bytes(data)
    slug = url_slug(args.url)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    folder = out / f"{stamp}__{slug}__{digest[:8]}"
    folder.mkdir(parents=True, exist_ok=True)
    artifact = folder / "artifact"
    io_utils.atomic_write_bytes(artifact, data)

    lint = lint_text(data[:_LINT_MAX_BYTES].decode("latin-1"), str(artifact))
    headers_ci = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    rel_path = (
        artifact.relative_to(out.parent).as_posix()
        if out.parent in artifact.parents
        else str(artifact)
    )
    provenance = {
        "schema": "metamorph/poc-artifact@1",
        "name": slug,
        "path": rel_path,
        "sha256": digest,
        "size": len(data),
        "source_url": io_utils.redact_secrets(str(args.url)),
        "final_url": io_utils.redact_secrets(str(final_url)),
        "fetched_at": config.now_iso(),
        "content_type": headers_ci.get("content-type", ""),
        "http_status": status,
        "license": "unknown",
        "lint": {"verdict": lint["verdict"], "findings": lint["findings"]},
    }
    io_utils.atomic_write_json(folder / "provenance.json", provenance, mode=0o600)
    lines = [
        f"{f['severity']}  {f['rule']}  L{f['line']}  {f['sample']}"
        for f in lint["findings"]
    ]
    io_utils.atomic_write_text(
        folder / "lint.txt", "\n".join(lines) + ("\n" if lines else "")
    )
    print(f"saved:      {artifact}")
    print(f"sha256:     {digest}")
    print(f"size:       {len(data)} bytes")
    print(f"final url:  {final_url}")
    print(f"lint:       {lint['verdict']} ({len(lint['findings'])} finding(s))")
    if lint["verdict"] == "malicious":
        print("warning:    artifact shows weaponized patterns; do not execute on the host")
    return 0


# --------------------------------------------------------------------------- query & cache

_DEFAULT_CACHE_TTL_S = 24 * 3600


def _cache_path(source: str, key: str) -> Path:
    name = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return config.CACHE / source / f"{name}.json"


def cached_json(
    source: str,
    key: str,
    url: str,
    payload: dict[str, Any] | None = None,
    refresh: bool = False,
    timeout: float = 30.0,
    ttl_seconds: int = _DEFAULT_CACHE_TTL_S,
) -> Any:
    """Fetch JSON over HTTP(S) with gzip, TTL expiration, SHA-256 keys, and atomic compact cache."""
    path = _cache_path(source, key)
    if not refresh and path.is_file():
        fresh = True
        if ttl_seconds > 0:
            try:
                age = time.time() - path.stat().st_mtime
                fresh = age <= ttl_seconds
            except OSError:
                fresh = False
        if fresh:
            cached = io_utils.load_json(path)
            if cached is not None:
                return cached

    headers = {"User-Agent": config.UA, "Accept": "application/json"}
    body: bytes | None = None
    method = "GET"
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        method = "POST"
    _, _, _, raw = io_utils.http_request(
        url,
        method=method,
        headers=headers,
        data=body,
        timeout=timeout,
        max_bytes=25 * 1024 * 1024,
        allow_redirects=(payload is None),
    )
    data = json.loads(raw.decode("utf-8"))
    io_utils.ensure_private_dir(path.parent)
    io_utils.atomic_write_json(path, data, compact=True, mode=0o600)
    return data


def cmd_query(args: Any) -> int:
    import urllib.parse

    if args.cve:
        cve = str(args.cve).strip().upper()
        if not config.CVE_ID_RE.match(cve):
            config.die(f"invalid CVE identifier: {args.cve} (expected CVE-YYYY-NNNN+)", 2)
        quoted = urllib.parse.quote(cve, safe="")
        try:
            data = cached_json(
                "cveorg",
                cve,
                f"https://cveawg.mitre.org/api/cve/{quoted}",
                refresh=args.refresh,
            )
        except Exception as exc:  # noqa: BLE001
            config.die(f"CVE.org query failed: {exc}", 2)
        rendered = json.dumps(data, indent=2)
        max_chars = max(256, int(args.max_chars))
        if len(rendered) <= max_chars:
            print(rendered)
        else:
            meta = data.get("cveMetadata") if isinstance(data, dict) else None
            envelope: dict[str, Any] = {
                "cve": cve,
                "truncated": True,
                "total_chars": len(rendered),
                "max_chars": max_chars,
                "cveMetadata": meta,
                "preview": rendered[: max(0, max_chars - 256)],
            }
            print(json.dumps(envelope, indent=2))
        return 0
    if args.purl:
        payload: dict[str, Any] = {"package": {"purl": args.purl}}
        if args.version:
            payload["version"] = args.version
        try:
            data = cached_json(
                "osv",
                f"{args.purl}@{args.version or ''}",
                "https://api.osv.dev/v1/query",
                payload=payload,
                refresh=args.refresh,
            )
        except Exception as exc:  # noqa: BLE001
            config.die(f"OSV query failed: {exc}", 2)
        vulns = data.get("vulns", []) if isinstance(data, dict) else []
        summary = [
            {
                "id": v.get("id"),
                "summary": v.get("summary"),
                "aliases": v.get("aliases", []),
            }
            for v in vulns
            if isinstance(v, dict)
        ]
        print(
            json.dumps(
                {"purl": args.purl, "count": len(summary), "vulns": summary}, indent=2
            )
        )
        return 0
    config.die("query needs --cve or --purl")


# --------------------------------------------------------------------------- kev

_KEV_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")


def _kev_tokens(entry: dict[str, Any]) -> set[str]:
    text = " ".join(
        (
            str(entry.get("vendorProject", "")),
            str(entry.get("product", "")),
            str(entry.get("vulnerabilityName", "")),
            str(entry.get("shortDescription", "")),
        )
    ).lower()
    return set(_KEV_TOKEN_RE.findall(text))


def filter_kev(
    entries: Iterable[dict[str, Any]],
    product: str | None = None,
    vendor: str | None = None,
    cve: str | None = None,
    related: str | None = None,
    ransomware: bool = False,
    since: str | None = None,
    limit: int = 25,
) -> list[dict[str, Any]]:
    """Filter and rank CISA KEV entries in a single fused pass + O(N log K) selection."""
    if limit <= 0:
        return []
    cve_up = cve.upper() if cve else None
    vendor_lo = vendor.lower() if vendor else None
    product_lo = product.lower() if product else None
    related_up = related.upper() if related else None

    # Locate related base entry BEFORE applying filters so combining flags never drops base.
    base: dict[str, Any] | None = None
    filtered: list[dict[str, Any]] = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        eid = str(e.get("cveID", "")).upper()
        if related_up and base is None and eid == related_up:
            base = e
        if cve_up and eid != cve_up:
            continue
        if vendor_lo or product_lo:
            vp = f"{e.get('vendorProject', '')} {e.get('product', '')}".lower()
            if vendor_lo and vendor_lo not in vp:
                continue
            if product_lo and product_lo not in vp:
                continue
        if ransomware and str(e.get("knownRansomwareCampaignUse", "")).lower() != "known":
            continue
        if since and str(e.get("dateAdded", "")) < since:
            continue
        filtered.append(e)

    if related_up:
        if base is None:
            return []
        base_tokens = _kev_tokens(base)
        base_vendor = str(base.get("vendorProject", "")).lower()
        base_product = str(base.get("product", "")).lower()
        scored: list[tuple[int, str, int, dict[str, Any]]] = []
        for idx, e in enumerate(filtered):
            if e is base:
                continue
            score = 0
            if base_vendor == str(e.get("vendorProject", "")).lower():
                score += 5
            if base_product == str(e.get("product", "")).lower():
                score += 3
            score += len(base_tokens & _kev_tokens(e))
            if score:
                scored.append((score, str(e.get("dateAdded", "")), -idx, e))
        # Descending score, descending dateAdded tie-break.
        top_neighbors = heapq.nlargest(
            max(0, limit - 1), scored, key=lambda item: (item[0], item[1], item[2])
        )
        return ([base] + [item[3] for item in top_neighbors])[:limit]

    return heapq.nlargest(limit, filtered, key=lambda e: str(e.get("dateAdded", "")))


def cmd_kev(args: Any) -> int:
    try:
        data = cached_json(
            "kev",
            "known_exploited_vulnerabilities",
            config.KEV_URL,
            refresh=args.refresh,
        )
    except Exception as exc:  # noqa: BLE001
        config.die(f"KEV catalog fetch failed: {exc}", 2)
    is_dict = isinstance(data, dict)
    entries = data.get("vulnerabilities", []) if is_dict else []
    if not isinstance(entries, list):
        entries = []
    rows = filter_kev(
        entries,
        product=args.product,
        vendor=args.vendor,
        cve=args.cve,
        related=args.related,
        ransomware=args.ransomware,
        since=args.since,
        limit=args.limit,
    )
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    released = data.get("dateReleased", "unknown") if is_dict else "unknown"
    print(f"KEV catalog: {len(entries)} entries, released {released}")
    print(
        f"{'CVE':<16} {'Vendor':<14} {'Product':<24} {'Added':<12} {'Ransomware':<12} Name"
    )
    for e in rows:
        print(
            f"{str(e.get('cveID', ''))[:16]:<16} "
            f"{str(e.get('vendorProject', ''))[:14]:<14} "
            f"{str(e.get('product', ''))[:24]:<24} "
            f"{str(e.get('dateAdded', ''))[:12]:<12} "
            f"{str(e.get('knownRansomwareCampaignUse', ''))[:12]:<12} "
            f"{str(e.get('vulnerabilityName', ''))[:70]}"
        )
    print(f"\n{len(rows)} match(es). Use --related <CVE> to expand to adjacent targets.")
    return 0


# --------------------------------------------------------------------------- variant search

COMMON_TOKENS: frozenset[str] = frozenset({
    "memcpy",
    "memmove",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "sizeof",
    "uint8_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "int32_t",
    "size_t",
    "ssize_t",
    "struct",
    "const",
    "return",
    "static",
    "void",
    "char",
    "true",
    "false",
    "null",
    "nullptr",
})
CODE_EXTS: tuple[str, ...] = (
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".cxx",
    ".py",
    ".js",
    ".ts",
    ".go",
    ".rs",
    ".java",
    ".php",
    ".rb",
    ".cs",
)
_VARIANT_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", "build", "dist", "__pycache__"}
)
_BACKTICK_SPAN_RE = re.compile(r"`([^`]+)`")
_FILE_EXT_TOKEN_RE = re.compile(
    r"\b[A-Za-z0-9_./-]+\.(?:c|h|cc|cpp|py|js|ts|go|rs|md|json|yml|yaml|txt)\b", re.IGNORECASE
)
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")


def root_cause_tokens(text: str) -> list[str]:
    tokens: set[str] = set()
    for span in _BACKTICK_SPAN_RE.findall(text or ""):
        cleaned = _FILE_EXT_TOKEN_RE.sub(" ", span)
        for token in _IDENT_RE.findall(cleaned):
            if token.lower() not in COMMON_TOKENS:
                tokens.add(token)
    return sorted(tokens)


def _normalize_extensions(extensions: Iterable[str] | None) -> frozenset[str]:
    if not extensions:
        return frozenset(CODE_EXTS)
    normed: set[str] = set()
    for raw in extensions:
        item = raw.strip().lower()
        if not item:
            continue
        normed.add(item if item.startswith(".") else "." + item)
    return frozenset(normed) if normed else frozenset(CODE_EXTS)


def _compile_variant_pattern(pattern: str, *, regex: bool) -> re.Pattern[str]:
    try:
        return re.compile(pattern if regex else re.escape(pattern))
    except re.error as exc:
        raise ValueError(f"invalid regex {pattern!r}: {exc}") from exc


def find_variants(
    root: Path | str,
    patterns: list[str],
    extensions: Iterable[str] | None = None,
    max_files: int = 200,
    max_matches: int = 200,
    regex: bool = False,
) -> dict[str, Any]:
    """Search source files (or a single file) with os.scandir and whole-file prefiltering."""
    exts = _normalize_extensions(extensions)
    compiled: list[tuple[str, re.Pattern[str]]] = [
        (pattern, _compile_variant_pattern(pattern, regex=regex)) for pattern in patterns
    ]

    prefilter: re.Pattern[str] | None = None
    if len(compiled) > 1:
        with contextlib.suppress(re.error):
            prefilter = re.compile("|".join(f"(?:{rx.pattern})" for _, rx in compiled))
    elif len(compiled) == 1:
        prefilter = compiled[0][1]

    max_file_bytes = 2 * 1024 * 1024
    root_path = Path(root)
    is_single_file = root_path.is_file() and not root_path.is_symlink()
    if is_single_file:
        candidates: Iterable[Path] = [root_path]
    elif root_path.is_dir():
        candidates = io_utils.walk_files(
            root_path, skip_dirs=_VARIANT_SKIP_DIRS, exts=exts, max_size=max_file_bytes
        )
    else:
        candidates = []

    matches: list[dict[str, Any]] = []
    files_scanned = 0
    for path in candidates:
        if files_scanned >= max_files or len(matches) >= max_matches:
            break
        if is_single_file:
            try:
                raw_bytes, _ = io_utils.read_bounded_bytes(path, max_file_bytes)
            except OSError:
                continue
            text = raw_bytes.decode("utf-8", errors="replace")
        else:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        files_scanned += 1

        # Whole-file C-level prefilter avoids splitting lines on non-matching files.
        if not regex:
            if not any(p in text for p in patterns):
                continue
        elif prefilter is not None and not prefilter.search(text):
            continue

        rel_label = path.name if is_single_file else path.relative_to(root_path).as_posix()
        for line_no, raw_line in enumerate(text.splitlines(), 1):
            if not regex:
                if not any(p in raw_line for p in patterns):
                    continue
                for pattern in patterns:
                    if pattern in raw_line:
                        matches.append(
                            {
                                "pattern": pattern,
                                "file": rel_label,
                                "line": line_no,
                                "snippet": raw_line.strip()[:240],
                            }
                        )
                        if len(matches) >= max_matches:
                            break
            else:
                if prefilter is not None and not prefilter.search(raw_line):
                    continue
                for pattern, rx in compiled:
                    if rx.search(raw_line):
                        matches.append(
                            {
                                "pattern": pattern,
                                "file": rel_label,
                                "line": line_no,
                                "snippet": raw_line.strip()[:240],
                            }
                        )
                        if len(matches) >= max_matches:
                            break
            if len(matches) >= max_matches:
                break

    by_pattern: dict[str, int] = {}
    for m in matches:
        pat = str(m["pattern"])
        by_pattern[pat] = by_pattern.get(pat, 0) + 1
    return {
        "root": str(root_path.resolve()),
        "files_scanned": files_scanned,
        "patterns": patterns,
        "counts": by_pattern,
        "matches": matches,
    }


def cmd_variant(args: Any) -> int:
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        config.die(f"not a dossier: {d}")
    out_target = getattr(args, "out", None)
    no_write = bool(getattr(args, "no_write", False))
    if out_target is not None:
        if not str(out_target).strip():
            config.die("--out path cannot be empty", 2)
        if no_write:
            config.die("--out and --no-write are mutually exclusive", 2)
    src = Path(args.path)
    if not src.exists():
        config.die(f"source path not found: {src}", 2)
    if args.query:
        patterns = [args.query]
    else:
        patterns = root_cause_tokens(io_utils.read_text(d / "root-cause.md"))
    if not patterns:
        config.die("no query and no identifiers found in root-cause.md; pass --query", 2)
    exts = (
        tuple(
            "." + x.strip().lstrip(".").lower()
            for x in args.extensions.split(",")
            if x.strip()
        )
        if args.extensions
        else None
    )
    try:
        result = find_variants(
            src, patterns, exts, max_files=args.max_files, regex=args.regex
        )
    except ValueError as exc:
        config.die(str(exc), 2)
    result["schema"] = "metamorph/variant-candidates@1"
    result["generated_at"] = config.now_iso()
    out: Path | None = None
    if not no_write:
        out = Path(out_target) if out_target is not None else (d / "variant-candidates.json")
        io_utils.atomic_write_json(out, result)
        io_utils.append_memory(
            d,
            "variant",
            f"query {', '.join(patterns)} -> {len(result['matches'])} matches across {result['files_scanned']} files",
            source="variant",
        )
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print(
        f"variant candidates: {len(result['matches'])} match(es) across {result['files_scanned']} file(s)"
    )
    for pattern, count in sorted(result["counts"].items(), key=lambda kv: -kv[1]):
        print(f"  {pattern:<24} {count}")
    if out is not None:
        print(f"written: {out}")
    return 0


# --------------------------------------------------------------------------- sentinel watch

SENTINEL_KEYWORDS: list[str] = [
    "trap",
    "canary",
    "fingerprint",
    "maze",
    "waf",
    "vlm",
    "ssh",
    "discovery",
    "honeypot",
    "policy",
    "probe",
    "deception",
    "sentinel",
    "behavioral",
    "sidecar",
    "verdict",
]

_REPO_SEG_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_CODE_EXTS_SENTINEL: tuple[str, ...] = (
    ".rs",
    ".go",
    ".py",
    ".js",
    ".ts",
    ".c",
    ".h",
    ".cpp",
    ".java",
    ".sh",
    ".toml",
    ".yaml",
    ".yml",
)


def _repo_ok(repo: Any) -> bool:
    """Validate GitHub owner/name strictly, rejecting '.' and '..' path segments."""
    if not isinstance(repo, str) or repo.count("/") != 1:
        return False
    owner, name = repo.split("/")
    if owner in ("", ".", "..") or name in ("", ".", ".."):
        return False
    return bool(_REPO_SEG_RE.fullmatch(owner) and _REPO_SEG_RE.fullmatch(name))


def _sha_ok(sha: Any) -> bool:
    return isinstance(sha, str) and config.GIT_SHA_RE.fullmatch(sha) is not None


def sentinel_config_load(path: Path | str) -> dict[str, Any] | None:
    data = io_utils.load_json(path)
    if not isinstance(data, dict):
        return None
    if data.get("schema") != "metamorph/sentinel-watch@1":
        return None
    if not isinstance(data.get("repos"), list):
        data["repos"] = []
    return data


def sentinel_config_save(path: Path | str, data: dict[str, Any]) -> None:
    data["schema"] = "metamorph/sentinel-watch@1"
    data["updated"] = config.now_iso()
    io_utils.atomic_write_json(path, data)


def _github_request(
    path: str,
    *,
    api_url: str = "https://api.github.com",
    token_env: str = "GITHUB_TOKEN",  # noqa: S107
    etag: str | None = None,
    pool: io_utils.OriginHttpPool | None = None,
    retry_policy: models.RetryPolicy | None = None,
    sem: threading.Semaphore | None = None,
) -> tuple[int, Any, str | None]:
    import http.client
    import urllib.error

    token = os.environ.get(token_env)
    extra_secrets = (token,) if token else ()
    headers: dict[str, str] = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "metamorph-sentinel-watch",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    if etag:
        headers["If-None-Match"] = etag
    origin = api_url.rstrip("/")
    url = origin + path
    pol = retry_policy if retry_policy is not None else _GITHUB_RETRY

    try:
        if pool is not None:
            active_pool = pool

            def _do_pool() -> tuple[int, str, dict[str, str], bytes]:
                if sem is not None:
                    with sem:
                        return active_pool.request(
                            url,
                            method="GET",
                            headers=headers,
                            timeout=30.0,
                            max_bytes=16 * 1024 * 1024,
                        )
                return active_pool.request(
                    url,
                    method="GET",
                    headers=headers,
                    timeout=30.0,
                    max_bytes=16 * 1024 * 1024,
                )

            status, _, resp_headers, raw = io_utils.retry_http_call(
                _do_pool,
                policy=pol,
                origin=origin,
                breaker=_GITHUB_BREAKER,
                status_extractor=lambda res: (res[0], res[2]),
            )
            if status == 304:
                return 304, None, resp_headers.get("etag") or etag
            if status >= 400:
                detail = io_utils.redact_secrets(
                    raw.decode("utf-8", errors="replace")[:300], extra_secrets
                )
                raise RuntimeError(f"GitHub HTTP {status}: {detail}")
            return (
                status,
                json.loads(raw.decode("utf-8", errors="replace")),
                resp_headers.get("etag"),
            )

        def _do_oneshot() -> tuple[int, str, dict[str, str], bytes]:
            if sem is not None:
                with sem:
                    return io_utils.http_request(
                        url,
                        method="GET",
                        headers=headers,
                        timeout=30.0,
                        max_bytes=16 * 1024 * 1024,
                    )
            return io_utils.http_request(
                url,
                method="GET",
                headers=headers,
                timeout=30.0,
                max_bytes=16 * 1024 * 1024,
            )

        status, _, resp_headers, raw = io_utils.retry_http_call(
            _do_oneshot,
            policy=pol,
            origin=origin,
            breaker=_GITHUB_BREAKER,
        )
        return (
            status,
            json.loads(raw.decode("utf-8", errors="replace")),
            resp_headers.get("etag"),
        )
    except urllib.error.HTTPError as exc:
        try:
            if exc.code == 304:
                return 304, None, etag
            detail = io_utils.redact_secrets(
                io_utils.read_http_error_body(exc, max_bytes=4096).decode(
                    "utf-8", errors="replace"
                )[:300],
                extra_secrets,
            )
            raise RuntimeError(f"GitHub HTTP {exc.code}: {detail}") from exc
        finally:
            with contextlib.suppress(Exception):
                exc.close()
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        reason = io_utils.redact_secrets(str(getattr(exc, "reason", exc)), extra_secrets)
        raise RuntimeError(f"cannot reach GitHub: {reason}") from exc


def github_json(
    path: str,
    api_url: str = "https://api.github.com",
    token_env: str = "GITHUB_TOKEN",  # noqa: S107
) -> Any:
    _, payload, _ = _github_request(path, api_url=api_url, token_env=token_env)
    return payload


def _compile_keyword_regex(words: list[str]) -> re.Pattern[str]:
    escaped = "|".join(re.escape(w) for w in sorted(set(words), key=len, reverse=True) if w)
    # Match on non-alphanumeric boundaries so TRAP_HEADERS matches 'trap' while 'bootstrap' does not.
    return re.compile(rf"(?<![A-Za-z0-9])(?:{escaped})(?![A-Za-z0-9])", re.IGNORECASE)


def _analyze_commit_files(
    commit: dict[str, Any],
    files: list[Any],
    kw_re: re.Pattern[str],
) -> dict[str, Any] | None:
    sha = str(commit.get("sha", ""))
    raw_commit = commit.get("commit")
    commit_obj: dict[str, Any] = raw_commit if isinstance(raw_commit, dict) else {}
    message = str(commit_obj.get("message") or "").strip()
    valid_files = [item for item in files if isinstance(item, dict)]
    names = [str(item.get("filename", "")) for item in valid_files]
    code_names = [
        name
        for name in names
        if (
            name.endswith(_CODE_EXTS_SENTINEL)
            or "/src/" in name
            or name.startswith("crates/")
        )
        and not name.startswith(("docs/", "docs-site/", "assets/"))
    ]
    code_set = set(code_names)
    code_patches = "\n".join(
        str(item.get("patch", ""))
        for item in valid_files
        if str(item.get("filename", "")) in code_set
    )
    code_haystack = "\n".join(code_names) + "\n" + code_patches
    matched_code = sorted({m.group(0).lower() for m in kw_re.finditer(code_haystack)})

    patches = "\n".join(str(item.get("patch", "")) for item in valid_files)
    haystack = message + "\n" + "\n".join(names) + "\n" + patches
    matched = sorted({m.group(0).lower() for m in kw_re.finditer(haystack)})
    if not matched:
        return None
    excerpt: list[str] = []
    for line in patches.splitlines():
        if kw_re.search(line):
            excerpt.append(line[:240])
            if len(excerpt) >= 20:
                break
    raw_author = commit_obj.get("author")
    author: dict[str, Any] = raw_author if isinstance(raw_author, dict) else {}
    return {
        "sha": sha,
        "date": author.get("date"),
        "subject": message.splitlines()[0] if message else "",
        "url": commit.get("html_url"),
        "keywords": matched,
        "scope": "code" if matched_code else "docs",
        "files": names[:40],
        "diff_excerpt": excerpt,
    }


def _fetch_commit_hits(
    repo: str,
    commits: list[dict[str, Any]],
    kw_re: re.Pattern[str],
    *,
    api_url: str,
    token_env: str,
    pool: io_utils.OriginHttpPool,
    sem: threading.Semaphore | None = None,
) -> list[dict[str, Any]]:
    from concurrent.futures import ThreadPoolExecutor

    for c_obj in commits:
        s = c_obj.get("sha")
        if not _sha_ok(s):
            raise RuntimeError(f"invalid commit sha from API: {s}")

    def fetch_one(c_obj: dict[str, Any]) -> dict[str, Any] | None:
        sha = str(c_obj.get("sha", ""))
        _, det, _ = _github_request(
            f"/repos/{repo}/commits/{sha}",
            api_url=api_url,
            token_env=token_env,
            pool=pool,
            sem=sem,
        )
        raw_files = det.get("files") if isinstance(det, dict) else None
        files: list[Any] = raw_files if isinstance(raw_files, list) else []
        return _analyze_commit_files(c_obj, files, kw_re)

    if not commits:
        return []
    if len(commits) == 1:
        single = fetch_one(commits[0])
        return [single] if single else []
    with ThreadPoolExecutor(max_workers=min(4, len(commits))) as ex:
        return [hit for hit in ex.map(fetch_one, commits) if hit]


def _sentinel_scan_compare(
    repo: str,
    baseline: str,
    kw_re: re.Pattern[str],
    limit: int,
    api_url: str,
    token_env: str,
    etag: str | None,
    pool: io_utils.OriginHttpPool,
    sem: threading.Semaphore | None,
) -> dict[str, Any] | None:
    status, cmp_data, new_etag = _github_request(
        f"/repos/{repo}/compare/{baseline}...HEAD",
        api_url=api_url,
        token_env=token_env,
        etag=etag,
        pool=pool,
        sem=sem,
    )
    if status == 304:
        return {
            "repo": repo,
            "baseline": baseline,
            "newest": baseline,
            "initialized": False,
            "baseline_missing": False,
            "truncated": False,
            "baseline_gap": False,
            "not_modified": True,
            "etag": new_etag,
            "checked": 0,
            "hits": [],
        }
    if not isinstance(cmp_data, dict) or not isinstance(cmp_data.get("commits"), list):
        return None

    all_cmp = [c for c in cmp_data["commits"] if isinstance(c, dict)]
    ahead_by = cmp_data.get("ahead_by")
    compare_capped = isinstance(ahead_by, int) and ahead_by > len(all_cmp)
    limit_capped = len(all_cmp) > limit
    truncated = compare_capped or limit_capped

    # Step forward chronologically from baseline (`[:limit]`) so `--apply` NEVER skips unexamined commits.
    scanned = all_cmp[:limit]
    raw_cmp_files = cmp_data.get("files")
    cmp_files: list[Any] = raw_cmp_files if isinstance(raw_cmp_files, list) else []

    if compare_capped:
        # GitHub /compare caps at 250 newest commits; hold baseline_gap=True so --apply never jumps past unexamined commits.
        newest_sha: str | None = baseline
    elif scanned and _sha_ok(scanned[-1].get("sha")):
        newest_sha = str(scanned[-1]["sha"])
    else:
        newest_sha = baseline

    hits: list[dict[str, Any]] = []
    if len(scanned) == 1 and not truncated:
        hit = _analyze_commit_files(scanned[0], cmp_files, kw_re)
        if hit:
            hits.append(hit)
    elif scanned:
        hits = _fetch_commit_hits(
            repo,
            list(reversed(scanned)),
            kw_re,
            api_url=api_url,
            token_env=token_env,
            pool=pool,
            sem=sem,
        )
    return {
        "repo": repo,
        "baseline": baseline,
        "newest": newest_sha,
        "initialized": False,
        "baseline_missing": False,
        "truncated": truncated,
        "baseline_gap": compare_capped,
        "total_commits": ahead_by if isinstance(ahead_by, int) else len(all_cmp),
        "etag": new_etag,
        "checked": len(scanned),
        "hits": hits,
    }


def _sentinel_scan_commits(
    repo: str,
    baseline: str | None,
    kw_re: re.Pattern[str],
    limit: int,
    api_url: str,
    token_env: str,
    etag: str | None,
    pool: io_utils.OriginHttpPool,
    sem: threading.Semaphore | None,
) -> dict[str, Any]:
    status, commits, new_etag = _github_request(
        f"/repos/{repo}/commits?per_page={limit}",
        api_url=api_url,
        token_env=token_env,
        etag=etag,
        pool=pool,
        sem=sem,
    )
    if status == 304:
        return {
            "repo": repo,
            "baseline": baseline,
            "newest": baseline,
            "initialized": False,
            "baseline_missing": False,
            "truncated": False,
            "baseline_gap": False,
            "not_modified": True,
            "etag": new_etag,
            "checked": 0,
            "hits": [],
        }
    if type(commits) is not list:
        raise RuntimeError("unexpected commits payload")

    valid_commits = [c for c in commits if isinstance(c, dict)]
    initialized = False
    baseline_missing = False
    pending: list[dict[str, Any]] = []
    if not baseline:
        first_sha = valid_commits[0].get("sha") if valid_commits else None
        if first_sha is not None and not _sha_ok(first_sha):
            raise RuntimeError(f"invalid commit sha from API: {first_sha}")
        baseline = str(first_sha) if first_sha else None
        initialized = True
    else:
        for commit in valid_commits:
            if commit.get("sha") == baseline:
                break
            pending.append(commit)
        else:
            baseline_missing = True

    hits = _fetch_commit_hits(
        repo,
        pending,
        kw_re,
        api_url=api_url,
        token_env=token_env,
        pool=pool,
        sem=sem,
    )
    newest_sha: str | None = (
        str(valid_commits[0]["sha"])
        if valid_commits and _sha_ok(valid_commits[0].get("sha"))
        else baseline
    )
    return {
        "repo": repo,
        "baseline": baseline,
        "newest": newest_sha,
        "initialized": initialized,
        "baseline_missing": baseline_missing,
        "truncated": baseline_missing,
        "baseline_gap": baseline_missing,
        "etag": new_etag,
        "checked": len(pending),
        "hits": hits,
    }


def sentinel_scan(
    repo: str,
    baseline: str | None = None,
    keywords: list[str] | None = None,
    limit: int = 20,
    api_url: str = "https://api.github.com",
    token_env: str = "GITHUB_TOKEN",  # noqa: S107
    *,
    etag: str | None = None,
    pool: io_utils.OriginHttpPool | None = None,
    sem: threading.Semaphore | None = None,
) -> dict[str, Any]:
    """Scan a repository for security-relevant commits with compare/ETag/truncation safety."""
    if not _repo_ok(repo):
        raise RuntimeError(f"repo must be owner/name: {repo}")
    if baseline is not None and baseline != "" and not _sha_ok(baseline):
        raise RuntimeError(f"invalid baseline commit sha: {baseline}")
    words = [str(w).lower() for w in (keywords or SENTINEL_KEYWORDS) if str(w).strip()]
    kw_re = _compile_keyword_regex(words or SENTINEL_KEYWORDS)

    pool_cm: contextlib.AbstractContextManager[io_utils.OriginHttpPool] = (
        contextlib.nullcontext(pool) if pool is not None else io_utils.OriginHttpPool(timeout=30.0)
    )
    with pool_cm as active_pool:
        if baseline:
            try:
                cmp_result = _sentinel_scan_compare(
                    repo,
                    baseline,
                    kw_re,
                    limit,
                    api_url,
                    token_env,
                    etag,
                    active_pool,
                    sem,
                )
                if cmp_result is not None:
                    return cmp_result
            except RuntimeError as exc:
                if "HTTP 404" not in str(exc) and "HTTP 422" not in str(exc):
                    raise

        return _sentinel_scan_commits(
            repo,
            baseline,
            kw_re,
            limit,
            api_url,
            token_env,
            etag,
            active_pool,
            sem,
        )


def _sentinel_init_baselines(
    data: dict[str, Any],
    path: Path,
    *,
    api_url: str,
    token_env: str,
    force_init: bool,
) -> int:
    for idx, entry in enumerate(list(data["repos"])):
        if isinstance(entry, str):
            entry_dict: dict[str, Any] = {"repo": entry, "baseline": None}
            data["repos"][idx] = entry_dict
        elif isinstance(entry, dict):
            entry_dict = entry
            if entry_dict.get("enabled") is False:
                continue
        else:
            continue
        repo = entry_dict.get("repo")
        if not _repo_ok(repo):
            config.die(f"{repo}: repo must be owner/name", 2)
        if entry_dict.get("baseline") and not force_init:
            continue
        try:
            commits = github_json(
                f"/repos/{repo}/commits?per_page=1",
                api_url=api_url,
                token_env=token_env,
            )
            if isinstance(commits, list) and commits and isinstance(commits[0], dict):
                sha = commits[0].get("sha")
                if not _sha_ok(sha):
                    raise RuntimeError(f"invalid commit sha from API: {sha}")
                entry_dict["baseline"] = sha
                entry_dict.pop("etag", None)
        except RuntimeError as exc:
            config.die(f"{repo}: {exc}", 2)
    sentinel_config_save(path, data)
    print(f"baselines initialized in {path}")
    return 0


def _sentinel_collect_targets(
    data: dict[str, Any],
) -> list[tuple[int, str, str | None, list[str] | None, str | None]]:
    active: list[tuple[int, str, str | None, list[str] | None, str | None]] = []
    for idx, entry in enumerate(list(data["repos"])):
        if isinstance(entry, dict) and entry.get("enabled") is False:
            continue
        if isinstance(entry, str):
            active.append((idx, entry, None, None, None))
        elif isinstance(entry, dict):
            active.append(
                (
                    idx,
                    str(entry.get("repo", "")),
                    entry.get("baseline"),
                    entry.get("keywords"),
                    entry.get("etag"),
                )
            )
    return active


def _sentinel_print_results(results: list[dict[str, Any]]) -> None:
    for result in results:
        if result.get("error"):
            print(f"{result['repo']}: ERROR {result['error']}")
            continue
        if result.get("not_modified"):
            print(f"{result['repo']}: not modified (304)")
            continue
        state = "new" if result["initialized"] else f"{result['checked']} checked"
        code_hits = sum(1 for h in result["hits"] if h.get("scope") == "code")
        missing_note = " (baseline missing)" if result.get("baseline_missing") else ""
        trunc_note = " (truncated)" if result.get("truncated") else ""
        print(
            f"{result['repo']}: {state}, {len(result['hits'])} security hit(s), "
            f"{code_hits} code hit(s){missing_note}{trunc_note}"
        )
        for hit in result["hits"]:
            print(
                f"  {hit['sha'][:8]} {hit['subject']} "
                f"[{', '.join(hit['keywords'])}] ({hit['scope']})"
            )
            for line in hit["diff_excerpt"][:5]:
                print(f"    {line}")


def _sentinel_apply_results(
    data: dict[str, Any], scanned: list[tuple[int, dict[str, Any]]], *, apply_flag: bool
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for idx, result in scanned:
        results.append(result)
        if not apply_flag or result.get("error"):
            continue
        raw_entry = data["repos"][idx]
        if isinstance(raw_entry, str):
            raw_entry = {"repo": raw_entry, "baseline": None}
            data["repos"][idx] = raw_entry
        if not isinstance(raw_entry, dict):
            continue
        if result.get("baseline_gap"):
            config.log_warn(
                f"{result['repo']}: truncated history gap; baseline not advanced past unexamined commits"
            )
            continue
        old_baseline = raw_entry.get("baseline")
        new_baseline = result.get("newest")
        raw_entry["baseline"] = new_baseline
        if new_baseline != old_baseline:
            raw_entry.pop("etag", None)
        elif result.get("etag"):
            raw_entry["etag"] = result["etag"]
    return results


def _sentinel_load_or_init_config(args: Any, path: Path) -> dict[str, Any]:
    data = sentinel_config_load(path) if path.exists() else None
    if data is None:
        if not args.repo:
            config.die("missing sentinel-watch config and no --repo given", 2)
        data = {"schema": "metamorph/sentinel-watch@1", "repos": []}
    if args.repo and not any(
        (r.get("repo") if isinstance(r, dict) else r) == args.repo for r in data["repos"]
    ):
        data["repos"].append({"repo": args.repo, "baseline": None})
    if not data["repos"]:
        config.die("no repos configured", 2)
    return data


def cmd_sentinel_watch(args: Any) -> int:
    from concurrent.futures import ThreadPoolExecutor

    if args.limit < 1:
        config.die("--limit must be >= 1", 2)
    if args.interval < 0:
        config.die("--interval must be >= 0", 2)
    if args.loop < 0:
        config.die("--loop must be >= 0", 2)

    path = Path(args.config)
    token_env = args.token_env
    api_url = args.api_url
    force_init = bool(getattr(args, "force", False))
    with io_utils.file_lock(path):
        data = _sentinel_load_or_init_config(args, path)
        if args.init:
            return _sentinel_init_baselines(
                data, path, api_url=api_url, token_env=token_env, force_init=force_init
            )

    if args.loop == 0:
        return 0

    rounds = int(args.loop)
    gh_sem = threading.Semaphore(4)
    with io_utils.OriginHttpPool(timeout=30.0) as shared_pool:
        while rounds > 0:
            rounds -= 1
            active_indices = _sentinel_collect_targets(data)

            def scan_one(
                item: tuple[int, str, str | None, list[str] | None, str | None],
            ) -> tuple[int, dict[str, Any]]:
                idx, repo, baseline, keywords, etag = item
                try:
                    res = sentinel_scan(
                        repo,
                        baseline,
                        keywords,
                        args.limit,
                        api_url,
                        token_env,
                        etag=etag,
                        pool=shared_pool,
                        sem=gh_sem,
                    )
                    return idx, res
                except RuntimeError as exc:
                    return idx, {"repo": repo, "error": str(exc), "hits": []}

            if len(active_indices) > 1:
                with ThreadPoolExecutor(max_workers=min(4, len(active_indices))) as pool_exec:
                    scanned = list(pool_exec.map(scan_one, active_indices))
            else:
                scanned = [scan_one(item) for item in active_indices]

            results = _sentinel_apply_results(data, scanned, apply_flag=bool(args.apply))
            report = {
                "schema": "metamorph/sentinel-watch-report@1",
                "generated_at": config.now_iso(),
                "api_url": api_url,
                "results": results,
            }
            if args.out:
                io_utils.atomic_write_json(args.out, report)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                _sentinel_print_results(results)
            if args.apply:
                with io_utils.file_lock(path):
                    sentinel_config_save(path, data)
            hits_total = sum(len(r.get("hits", [])) for r in results)
            code_hits_total = sum(
                1 for r in results for h in r.get("hits", []) if h.get("scope") == "code"
            )
            if any(r.get("error") for r in results):
                return 2
            if args.check and (code_hits_total or (args.include_docs and hits_total)):
                return 1
            if rounds > 0 and args.interval > 0:
                time.sleep(args.interval)
    return 0


# --------------------------------------------------------------------------- boresight import

BORESIGHT_PRIOR_ART_SCHEMA = "xonoxitron.metamorph.prior-art.v1"
_IMPORT_INTEL_MAX_BYTES = 16 * 1024 * 1024


def _strip_placeholder_rows(rows: Any) -> list[dict[str, Any]]:
    if not isinstance(rows, list):
        return []
    return [
        r
        for r in rows
        if isinstance(r, dict) and not config.has_placeholder(json.dumps(r))
    ]


def import_boresight_intel(d: Path | str, source_file: Path | str) -> dict[str, Any]:
    """Ingest a `xonoxitron.metamorph.prior-art.v1` JSON bundle offline into Stage E/R."""
    root = Path(d)
    if not (root / "dossier.json").exists():
        raise ValueError(f"not a dossier: {root}")
    src = Path(source_file)
    if src.is_symlink() or not src.is_file():
        raise ValueError(f"boresight intel file not found or symlink: {src}")
    raw_bytes, truncated = io_utils.read_bounded_bytes(src, _IMPORT_INTEL_MAX_BYTES)
    if truncated:
        raise ValueError(f"boresight intel file exceeds {_IMPORT_INTEL_MAX_BYTES} bytes: {src}")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"invalid JSON in {src}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("boresight intel payload must be a JSON object")
    if payload.get("schema") != BORESIGHT_PRIOR_ART_SCHEMA:
        raise ValueError(
            f"unsupported schema {payload.get('schema')!r}; expected {BORESIGHT_PRIOR_ART_SCHEMA!r}"
        )

    target = str(payload.get("target") or "").strip()
    scenario = str(payload.get("scenario") or "").strip()
    vuln_class = str(payload.get("vuln_class") or "").strip()
    if not target or not scenario or not vuln_class:
        raise ValueError("boresight intel payload missing non-empty target, scenario, or vuln_class")
    source_engine = str(payload.get("source_engine") or "boresight").strip()
    generated_at = str(payload.get("generated_at") or config.now_iso()).strip()

    kev_variants = payload.get("kev_and_cve_variants")
    prior_art = payload.get("prior_art_reports")
    bypasses = payload.get("defense_bypass_precedents")
    if not isinstance(kev_variants, list) or not isinstance(prior_art, list) or not isinstance(
        bypasses, list
    ):
        raise ValueError(
            "boresight intel payload requires list fields: "
            "kev_and_cve_variants, prior_art_reports, defense_bypass_precedents"
        )

    cmap_path = root / "cve-map.json"
    with io_utils.file_lock(cmap_path):
        existing = io_utils.load_json(cmap_path)
        cmap: dict[str, Any] = dict(existing) if isinstance(existing, dict) else {}
        cmap["schema"] = "metamorph/cve-map@1"
        raw_tb = str(cmap.get("target_build") or "").strip()
        if not raw_tb or config.has_placeholder(raw_tb):
            cmap["target_build"] = f"{target} ({source_engine})"

        queries = _strip_placeholder_rows(cmap.get("queries"))
        queries.append(
            {
                "source": source_engine,
                "query": f"boresight:{vuln_class}:{target}",
                "timestamp": generated_at,
                "hits": len(kev_variants),
                "offline": True,
            }
        )
        cmap["queries"] = queries

        matches = _strip_placeholder_rows(cmap.get("matches"))
        seen_cves = {str(m.get("id", "")).upper() for m in matches if m.get("id")}
        added_cves = 0
        for item in kev_variants:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("cve_id") or "").strip().upper()
            if not cid or not config.CVE_ID_RE.match(cid) or cid in seen_cves:
                continue
            seen_cves.add(cid)
            is_kev = bool(item.get("kev"))
            matches.append(
                {
                    "id": cid,
                    "component": str(item.get("technology") or target),
                    "affected_range": str(item.get("version_fit") or "review-required"),
                    "in_range": True,
                    "source": source_engine,
                    "kev": is_kev,
                    "epss": item.get("epss_percent"),
                    "cvss": item.get("cvss"),
                    "severity": item.get("severity"),
                    "notes": str(item.get("name") or scenario)[:200],
                    "confidence": "high" if is_kev else "medium",
                }
            )
            added_cves += 1
        cmap["matches"] = matches

        no_match = _strip_placeholder_rows(cmap.get("no_match"))
        if not matches and not no_match:
            no_match.append(
                {
                    "component": target,
                    "reason": (
                        f"no CVE/KEV variants in offline {source_engine} bundle for {vuln_class}"
                    ),
                    "queries_run": [f"{source_engine}:{vuln_class}"],
                }
            )
        cmap["no_match"] = no_match

        kev_matches = sorted(
            {str(m["id"]).upper() for m in matches if m.get("kev") and m.get("id")}
        )
        cmap["kev_sweep"] = {
            "checked": True,
            "source": f"CISA KEV (offline via {source_engine})",
            "timestamp": generated_at,
            "matches": kev_matches,
            "offline": True,
        }
        io_utils.atomic_write_json(cmap_path, cmap, mode=0o600)

    prior_art_logged = 0
    for rep in prior_art:
        if not isinstance(rep, dict):
            continue
        title = str(rep.get("title") or "").strip()
        if not title:
            continue
        rid = rep.get("report_id", "?")
        prog = str(rep.get("program") or "unknown")
        sev = str(rep.get("severity") or "n/a")
        io_utils.append_memory(
            root,
            "prior-art",
            f"H1#{rid} [{prog} | {sev}] {title}",
            source="boresight",
        )
        prior_art_logged += 1

    bypasses_logged = 0
    for bp in bypasses:
        if not isinstance(bp, dict):
            continue
        title = str(bp.get("title") or "").strip()
        if not title:
            continue
        rid = bp.get("report_id", "?")
        prog = str(bp.get("program") or "unknown")
        got_past_raw = bp.get("got_past")
        got_past = (
            ",".join(str(x) for x in got_past_raw if x)
            if isinstance(got_past_raw, list)
            else ""
        )
        io_utils.append_memory(
            root,
            "bypass",
            f"H1#{rid} [{prog}] got_past={got_past or 'n/a'}: {title}",
            source="boresight",
        )
        bypasses_logged += 1

    return {
        "schema": "metamorph/intel-import@1",
        "imported_at": config.now_iso(),
        "source_schema": BORESIGHT_PRIOR_ART_SCHEMA,
        "source_engine": source_engine,
        "target": target,
        "vuln_class": vuln_class,
        "cve_matches_added": added_cves,
        "cve_matches_total": len(matches),
        "kev_matches": len(kev_matches),
        "prior_art_logged": prior_art_logged,
        "bypasses_logged": bypasses_logged,
    }


SHEARWALL_AGENT_REPORT_SCHEMA = "shearwall.agent-report/v1"
_CVE_SEARCH_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE_SEARCH_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)


def _read_bounded_json_obj(source_file: Path | str, label: str) -> dict[str, Any]:
    src = Path(source_file)
    if src.is_symlink() or not src.is_file():
        raise ValueError(f"{label} file not found or symlink: {src}")
    raw_bytes, truncated = io_utils.read_bounded_bytes(src, _IMPORT_INTEL_MAX_BYTES)
    if truncated:
        raise ValueError(f"{label} file exceeds {_IMPORT_INTEL_MAX_BYTES} bytes: {src}")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"invalid JSON in {src}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"{label} payload must be a JSON object")
    return payload


def _sarif_severity_from_result(
    res: dict[str, Any], rule: dict[str, Any] | None
) -> tuple[str, float | None]:
    """Resolve SARIF 2.1.0 severity deterministically (security-severity -> explicit -> level)."""
    raw_r_props = res.get("properties")
    r_props: dict[str, Any] = raw_r_props if isinstance(raw_r_props, dict) else {}
    raw_rule_props = rule.get("properties") if isinstance(rule, dict) else None
    rule_props: dict[str, Any] = raw_rule_props if isinstance(raw_rule_props, dict) else {}
    for cand in (r_props.get("security-severity"), rule_props.get("security-severity")):
        if cand is None or isinstance(cand, bool):
            continue
        try:
            num = float(cand)
        except (TypeError, ValueError):
            continue
        if num >= 9.0:
            return "critical", num
        if num >= 7.0:
            return "high", num
        if num >= 4.0:
            return "medium", num
        if num > 0.0:
            return "low", num
        return "info", 0.0

    for cand_s in (
        r_props.get("severity"),
        r_props.get("baseSeverity"),
        rule_props.get("problem.severity"),
        rule_props.get("baseSeverity"),
    ):
        if isinstance(cand_s, str):
            norm = cand_s.strip().lower()
            if norm in ("critical", "high", "medium", "low", "info"):
                return norm, None

    raw_def_cfg = rule.get("defaultConfiguration") if isinstance(rule, dict) else None
    default_cfg: dict[str, Any] = raw_def_cfg if isinstance(raw_def_cfg, dict) else {}
    lvl = str(res.get("level") or default_cfg.get("level") or "warning").strip().lower()
    if lvl == "error":
        return "high", None
    if lvl == "warning":
        return "medium", None
    if lvl == "note":
        return "low", None
    return "info", None


def _merge_target_surfaces(
    root: Path,
    components_to_add: list[dict[str, Any]],
    surfaces_to_add: list[dict[str, Any]],
) -> int:
    """Merge newly discovered components/surfaces into target-map.json without clobbering."""
    tmap_path = root / "target-map.json"
    added = 0
    with io_utils.file_lock(tmap_path):
        existing = io_utils.load_json(tmap_path)
        tmap: dict[str, Any] = dict(existing) if isinstance(existing, dict) else {}
        if not tmap.get("schema"):
            tmap["schema"] = "metamorph/target-map@1"

        comps = _strip_placeholder_rows(tmap.get("components"))
        seen_comps = {str(c.get("name", "")).lower() for c in comps if c.get("name")}
        for comp in components_to_add:
            cname = str(comp.get("name") or "").strip()
            if not cname or cname.lower() in seen_comps:
                continue
            seen_comps.add(cname.lower())
            comps.append(comp)
            added += 1
        if comps:
            tmap["components"] = comps

        surfaces = _strip_placeholder_rows(tmap.get("surfaces"))
        seen_surfs = {
            (str(s.get("kind", "")).lower(), str(s.get("location", "")).lower())
            for s in surfaces
        }
        for surf in surfaces_to_add:
            loc = str(surf.get("location") or "").strip()
            kind = str(surf.get("kind") or "code").strip()
            key = (kind.lower(), loc.lower())
            if not loc or key in seen_surfs:
                continue
            seen_surfs.add(key)
            surfaces.append(surf)
            added += 1
        if surfaces:
            tmap["surfaces"] = surfaces
        io_utils.atomic_write_json(tmap_path, tmap, mode=0o600)
    return added


def _merge_hypotheses(root: Path, candidates: list[dict[str, Any]]) -> int:
    """Seed Stage M2 hypotheses.json without overwriting existing non-placeholder entries."""
    if not candidates:
        return 0
    hpath = root / "hypotheses.json"
    added = 0
    with io_utils.file_lock(hpath):
        existing = io_utils.load_json(hpath)
        doc: dict[str, Any] = dict(existing) if isinstance(existing, dict) else {}
        if not doc.get("schema"):
            doc["schema"] = "metamorph/hypotheses@1"
        rows = _strip_placeholder_rows(doc.get("hypotheses"))
        seen_stmts = {" ".join(str(h.get("statement", "")).lower().split()) for h in rows}
        seen_ids = {str(h.get("id", "")) for h in rows}
        for cand in candidates:
            stmt_key = " ".join(str(cand.get("statement", "")).lower().split())
            cid = str(cand.get("id", ""))
            if not stmt_key or stmt_key in seen_stmts or cid in seen_ids:
                continue
            seen_stmts.add(stmt_key)
            seen_ids.add(cid)
            rows.append(cand)
            added += 1
        doc["hypotheses"] = rows
        io_utils.atomic_write_json(hpath, doc, mode=0o600)
    return added


def import_sarif_intel(d: Path | str, source_file: Path | str) -> dict[str, Any]:
    """Ingest OASIS SARIF 2.1.0 findings (IRONFORGE, SHEARWALL, BORESIGHT, etc.) into M/E/M2."""
    root = Path(d)
    if not (root / "dossier.json").exists():
        raise ValueError(f"not a dossier: {root}")
    payload = _read_bounded_json_obj(source_file, "SARIF")
    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("SARIF payload must contain a non-empty 'runs' list")

    generated_at = config.now_iso()
    tools_seen: list[str] = []
    cve_entries: dict[str, dict[str, Any]] = {}
    components_to_add: list[dict[str, Any]] = []
    surfaces_to_add: list[dict[str, Any]] = []
    hypotheses_to_add: list[dict[str, Any]] = []
    results_imported = 0
    skipped_suppressed = 0
    skipped_non_fail = 0
    review_results = 0

    for run in runs:
        if not isinstance(run, dict):
            continue
        raw_tool = run.get("tool")
        tool: dict[str, Any] = raw_tool if isinstance(raw_tool, dict) else {}
        raw_driver = tool.get("driver")
        driver: dict[str, Any] = raw_driver if isinstance(raw_driver, dict) else {}
        tool_name = str(driver.get("name") or "sarif").strip()
        tool_ver = str(driver.get("semanticVersion") or driver.get("version") or "").strip()
        engine = f"{tool_name}/{tool_ver}" if tool_ver else tool_name
        if engine not in tools_seen:
            tools_seen.append(engine)

        raw_rules_val = driver.get("rules")
        raw_rules: list[Any] = raw_rules_val if isinstance(raw_rules_val, list) else []
        rules_by_id: dict[str, dict[str, Any]] = {}
        rules_by_idx: list[dict[str, Any]] = []
        for rule in raw_rules:
            if isinstance(rule, dict):
                rules_by_idx.append(rule)
                rid_key = str(rule.get("id") or "").strip()
                if rid_key:
                    rules_by_id[rid_key] = rule
            else:
                rules_by_idx.append({})

        raw_results_val = run.get("results")
        raw_results: list[Any] = raw_results_val if isinstance(raw_results_val, list) else []
        for res in raw_results:
            if not isinstance(res, dict):
                continue
            supps = res.get("suppressions")
            if isinstance(supps, list) and supps:
                skipped_suppressed += 1
                continue
            kind = str(res.get("kind") or "fail").strip()
            if kind in ("pass", "notApplicable", "informational"):
                skipped_non_fail += 1
                continue

            rid = str(res.get("ruleId") or "").strip()
            ridx = res.get("ruleIndex")
            rule_obj: dict[str, Any] | None = rules_by_id.get(rid) if rid else None
            if (
                rule_obj is None
                and isinstance(ridx, int)
                and not isinstance(ridx, bool)
                and 0 <= ridx < len(rules_by_idx)
            ):
                rule_obj = rules_by_idx[ridx] or None
                if not rid and rule_obj:
                    rid = str(rule_obj.get("id") or "").strip()
            if not rid:
                rid = f"{tool_name}-finding-{results_imported + 1}"

            sev, num_score = _sarif_severity_from_result(res, rule_obj)
            is_review = kind == "review"
            if is_review:
                review_results += 1
                if sev in ("critical", "high", "medium"):
                    sev = "low"

            raw_msg_obj = res.get("message")
            msg_obj: dict[str, Any] = raw_msg_obj if isinstance(raw_msg_obj, dict) else {}
            msg_text = str(msg_obj.get("text") or "").strip()
            raw_r_props = res.get("properties")
            r_props: dict[str, Any] = raw_r_props if isinstance(raw_r_props, dict) else {}
            raw_rule_props = rule_obj.get("properties") if isinstance(rule_obj, dict) else None
            rule_props: dict[str, Any] = raw_rule_props if isinstance(raw_rule_props, dict) else {}
            full_desc = ""
            help_text = ""
            if isinstance(rule_obj, dict):
                fd = rule_obj.get("fullDescription")
                if isinstance(fd, dict):
                    full_desc = str(fd.get("text") or "")
                hlp = rule_obj.get("help")
                if isinstance(hlp, dict):
                    help_text = str(hlp.get("text") or "") + " " + str(hlp.get("markdown") or "")
            tags = [str(t) for t in (rule_props.get("tags") or []) if isinstance(t, str)]
            is_kev = bool(
                rule_props.get("kevPriority") is True
                or r_props.get("kevPriority") is True
                or r_props.get("kev") is True
                or any(t.lower() == "cisa-kev" for t in tags)
            )

            blob_parts = [
                rid,
                msg_text,
                full_desc,
                help_text,
                " ".join(tags),
                str(r_props.get("cveId") or ""),
                " ".join(str(x) for x in (r_props.get("cves") or []) if isinstance(x, str)),
                " ".join(str(x) for x in (r_props.get("cweIds") or []) if isinstance(x, str)),
            ]
            blob = " ".join(blob_parts)
            found_cves = sorted({m.upper() for m in _CVE_SEARCH_RE.findall(blob)})
            found_cwes = sorted({m.upper() for m in _CWE_SEARCH_RE.findall(blob)})

            loc_str = ""
            locs = res.get("locations") if isinstance(res.get("locations"), list) else []
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation")
                if isinstance(phys, dict):
                    art = phys.get("artifactLocation")
                    if isinstance(art, dict) and art.get("uri"):
                        loc_str = str(art["uri"])
                        reg = phys.get("region")
                        if isinstance(reg, dict) and isinstance(reg.get("startLine"), int):
                            loc_str = f"{loc_str}:{reg['startLine']}"
                if not loc_str:
                    llocs = locs[0].get("logicalLocations")
                    if isinstance(llocs, list) and llocs and isinstance(llocs[0], dict):
                        loc_str = str(
                            llocs[0].get("fullyQualifiedName") or llocs[0].get("name") or ""
                        )

            results_imported += 1
            if loc_str:
                surfaces_to_add.append(
                    {
                        "kind": "sarif-finding",
                        "location": loc_str,
                        "rule_id": rid,
                        "severity": sev,
                        "source": engine,
                    }
                )
            for cid in found_cves:
                if cid not in cve_entries:
                    cve_entries[cid] = {
                        "id": cid,
                        "component": loc_str or tool_name,
                        "affected_range": "review-required",
                        "in_range": True,
                        "source": engine,
                        "kev": is_kev,
                        "cvss": num_score,
                        "severity": sev,
                        "notes": (msg_text or rid)[:200],
                        "confidence": "high" if (is_kev or sev == "critical") else "medium",
                    }
            if not is_review and sev in ("critical", "high") and len(hypotheses_to_add) < 25:
                hyp_id = f"H-SARIF-{len(hypotheses_to_add) + 1:03d}"
                prim = found_cwes[0] if found_cwes else rid
                hypotheses_to_add.append(
                    {
                        "id": hyp_id,
                        "statement": f"[{engine}] {rid} at {loc_str or 'target'}: {msg_text[:180]}",
                        "primitive": prim,
                        "probability": 0.8 if (sev == "critical" or is_kev) else 0.65,
                        "impact": 5 if sev == "critical" else 4,
                        "reliability": 0.8,
                        "cost_hours": 2,
                        "status": "open",
                        "evidence": [f"sarif:{Path(source_file).name}:{rid}"],
                    }
                )

        components_to_add.append(
            {
                "name": tool_name,
                "version": tool_ver or "sarif-2.1.0",
                "source": f"sarif:{Path(source_file).name}",
            }
        )

    cmap_path = root / "cve-map.json"
    with io_utils.file_lock(cmap_path):
        existing = io_utils.load_json(cmap_path)
        cmap: dict[str, Any] = dict(existing) if isinstance(existing, dict) else {}
        cmap["schema"] = "metamorph/cve-map@1"
        raw_tb = str(cmap.get("target_build") or "").strip()
        if not raw_tb or config.has_placeholder(raw_tb):
            cmap["target_build"] = f"sarif-import ({', '.join(tools_seen) or 'sarif'})"
        queries = _strip_placeholder_rows(cmap.get("queries"))
        queries.append(
            {
                "source": ", ".join(tools_seen) or "sarif",
                "query": f"sarif:{Path(source_file).name}",
                "timestamp": generated_at,
                "hits": results_imported,
                "offline": True,
            }
        )
        cmap["queries"] = queries
        matches = _strip_placeholder_rows(cmap.get("matches"))
        seen_cves = {str(m.get("id", "")).upper() for m in matches if m.get("id")}
        added_cves = 0
        for cid, entry in cve_entries.items():
            if cid in seen_cves:
                continue
            seen_cves.add(cid)
            matches.append(entry)
            added_cves += 1
        cmap["matches"] = matches
        no_match = _strip_placeholder_rows(cmap.get("no_match"))
        if not matches and not no_match:
            no_match.append(
                {
                    "component": ", ".join(tools_seen) or "sarif",
                    "reason": f"no CVE IDs extracted from offline SARIF {Path(source_file).name}",
                    "queries_run": [f"sarif:{Path(source_file).name}"],
                }
            )
        cmap["no_match"] = no_match
        kev_matches = sorted(
            {str(m["id"]).upper() for m in matches if m.get("kev") and m.get("id")}
        )
        cmap["kev_sweep"] = {
            "checked": True,
            "source": f"SARIF offline import ({', '.join(tools_seen) or 'sarif'})",
            "timestamp": generated_at,
            "matches": kev_matches,
            "offline": True,
        }
        io_utils.atomic_write_json(cmap_path, cmap, mode=0o600)

    surfaces_added = _merge_target_surfaces(root, components_to_add, surfaces_to_add)
    hypotheses_added = _merge_hypotheses(root, hypotheses_to_add)
    io_utils.append_memory(
        root,
        "intel",
        f"SARIF import ({', '.join(tools_seen) or 'sarif'}): {results_imported} result(s), "
        f"+{added_cves} CVE(s), +{hypotheses_added} hypothesis(es)",
        source="sarif",
    )

    return {
        "schema": "metamorph/intel-import@1",
        "imported_at": generated_at,
        "source_schema": "sarif-2.1.0",
        "tools": tools_seen,
        "results_imported": results_imported,
        "skipped_suppressed": skipped_suppressed,
        "skipped_non_fail": skipped_non_fail,
        "review_results": review_results,
        "cve_matches_added": added_cves,
        "cve_matches_total": len(matches),
        "kev_matches": len(kev_matches),
        "surfaces_added": surfaces_added,
        "hypotheses_added": hypotheses_added,
    }


def import_shearwall_intel(d: Path | str, source_file: Path | str) -> dict[str, Any]:
    """Ingest a `shearwall.agent-report/v1` posture report into Stage M/E/M2."""
    root = Path(d)
    if not (root / "dossier.json").exists():
        raise ValueError(f"not a dossier: {root}")
    payload = _read_bounded_json_obj(source_file, "SHEARWALL")
    sv = str(payload.get("schema_version") or payload.get("schema") or "").strip()
    if sv != SHEARWALL_AGENT_REPORT_SCHEMA:
        raise ValueError(
            f"unsupported SHEARWALL schema {sv!r}; expected {SHEARWALL_AGENT_REPORT_SCHEMA!r}"
        )
    queue = payload.get("priority_queue")
    if not isinstance(queue, list):
        raise ValueError("SHEARWALL agent-report requires a 'priority_queue' list")

    generated_at = str(payload.get("generated_at") or config.now_iso()).strip()
    tool_ver = str(payload.get("tool_version") or "0.1.0").strip()
    tier = str(payload.get("tier") or "unknown").strip()
    profile = str(payload.get("profile") or "default").strip()
    grade = str(payload.get("grade") or "?").strip()
    posture_score = payload.get("posture_score")
    source_engine = f"shearwall/{tool_ver}"

    components_to_add = [
        {
            "name": f"shearwall-{tier}-{profile}",
            "version": f"grade-{grade}",
            "source": source_engine,
        }
    ]
    surfaces_to_add: list[dict[str, Any]] = []
    hypotheses_to_add: list[dict[str, Any]] = []
    cve_entries: dict[str, dict[str, Any]] = {}

    controls_imported = 0
    for item in queue:
        if not isinstance(item, dict):
            continue
        ctrl_id = str(item.get("control_id") or "").strip()
        if not ctrl_id:
            continue
        controls_imported += 1
        title = str(item.get("title") or ctrl_id).strip()
        domain = str(item.get("domain") or "hardening").strip()
        sev = str(item.get("severity") or "medium").strip().lower()
        observed = str(item.get("observed") or "").strip()
        expected = str(item.get("expected") or "").strip()
        surfaces_to_add.append(
            {
                "kind": f"shearwall-{domain}",
                "location": f"{tier}/{domain}/{ctrl_id}",
                "severity": sev,
                "observed": observed[:160],
                "source": source_engine,
            }
        )
        src_refs = item.get("source_refs") if isinstance(item.get("source_refs"), list) else []
        ref_blob = " ".join(
            [title, observed, expected, json.dumps(src_refs)]
        )
        for cid in sorted({m.upper() for m in _CVE_SEARCH_RE.findall(ref_blob)}):
            if cid not in cve_entries:
                cve_entries[cid] = {
                    "id": cid,
                    "component": f"{tier}/{domain}",
                    "affected_range": "posture-gap",
                    "in_range": True,
                    "source": source_engine,
                    "kev": False,
                    "severity": sev,
                    "notes": f"{ctrl_id}: {title}"[:200],
                    "confidence": "medium",
                }
        if sev in ("critical", "high") and len(hypotheses_to_add) < 25:
            hypotheses_to_add.append(
                {
                    "id": f"H-SW-{ctrl_id}",
                    "statement": (
                        f"Exploit unhardened control {ctrl_id} ({domain}): "
                        f"observed={observed[:120] or 'gap'} vs expected={expected[:120] or 'hardened'}"
                    ),
                    "primitive": f"posture_gap:{domain}",
                    "probability": 0.75 if sev == "critical" else 0.6,
                    "impact": 5 if sev == "critical" else 4,
                    "reliability": 0.85,
                    "cost_hours": 2,
                    "status": "open",
                    "evidence": [f"shearwall:{ctrl_id}"],
                }
            )

    cmap_path = root / "cve-map.json"
    with io_utils.file_lock(cmap_path):
        existing = io_utils.load_json(cmap_path)
        cmap: dict[str, Any] = dict(existing) if isinstance(existing, dict) else {}
        cmap["schema"] = "metamorph/cve-map@1"
        raw_tb = str(cmap.get("target_build") or "").strip()
        if not raw_tb or config.has_placeholder(raw_tb):
            cmap["target_build"] = f"{tier}/{profile} ({source_engine})"
        queries = _strip_placeholder_rows(cmap.get("queries"))
        queries.append(
            {
                "source": source_engine,
                "query": f"shearwall:{tier}:{profile}",
                "timestamp": generated_at,
                "hits": controls_imported,
                "offline": True,
            }
        )
        cmap["queries"] = queries
        matches = _strip_placeholder_rows(cmap.get("matches"))
        seen_cves = {str(m.get("id", "")).upper() for m in matches if m.get("id")}
        added_cves = 0
        for cid, entry in cve_entries.items():
            if cid in seen_cves:
                continue
            seen_cves.add(cid)
            matches.append(entry)
            added_cves += 1
        cmap["matches"] = matches
        no_match = _strip_placeholder_rows(cmap.get("no_match"))
        if not matches and not no_match:
            no_match.append(
                {
                    "component": f"{tier}/{profile}",
                    "reason": f"SHEARWALL posture report ({controls_imported} open control gap(s), no CVEs)",
                    "queries_run": [f"shearwall:{tier}:{profile}"],
                }
            )
        cmap["no_match"] = no_match
        kev_matches = sorted(
            {str(m["id"]).upper() for m in matches if m.get("kev") and m.get("id")}
        )
        cmap["kev_sweep"] = {
            "checked": True,
            "source": f"SHEARWALL posture import ({source_engine})",
            "timestamp": generated_at,
            "matches": kev_matches,
            "offline": True,
        }
        io_utils.atomic_write_json(cmap_path, cmap, mode=0o600)

    surfaces_added = _merge_target_surfaces(root, components_to_add, surfaces_to_add)
    hypotheses_added = _merge_hypotheses(root, hypotheses_to_add)
    io_utils.append_memory(
        root,
        "intel",
        f"SHEARWALL import ({tier}/{profile}, Grade {grade}): {controls_imported} control gap(s), "
        f"+{added_cves} CVE(s), +{hypotheses_added} hypothesis(es)",
        source="shearwall",
    )

    return {
        "schema": "metamorph/intel-import@1",
        "imported_at": config.now_iso(),
        "source_schema": SHEARWALL_AGENT_REPORT_SCHEMA,
        "source_engine": source_engine,
        "tier": tier,
        "profile": profile,
        "grade": grade,
        "posture_score": posture_score,
        "controls_imported": controls_imported,
        "cve_matches_added": added_cves,
        "cve_matches_total": len(matches),
        "surfaces_added": surfaces_added,
        "hypotheses_added": hypotheses_added,
    }


def cmd_import_intel(args: Any) -> int:
    from_bs = getattr(args, "from_boresight", None)
    from_sarif = getattr(args, "from_sarif", None)
    from_sw = getattr(args, "from_shearwall", None)
    chosen = sum(bool(x) for x in (from_bs, from_sarif, from_sw))
    if chosen != 1:
        config.die(
            "import-intel requires exactly one of --from-boresight, --from-sarif, or --from-shearwall",
            2,
        )
    try:
        if from_bs:
            report = import_boresight_intel(Path(args.dir), Path(str(from_bs)))
        elif from_sarif:
            report = import_sarif_intel(Path(args.dir), Path(str(from_sarif)))
        else:
            report = import_shearwall_intel(Path(args.dir), Path(str(from_sw)))
    except ValueError as exc:
        config.die(str(exc), 2)
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return 0
    if from_bs:
        print(
            f"imported {report['source_engine']} ({report['target']} / {report['vuln_class']}): "
            f"+{report['cve_matches_added']} CVE(s) (total {report['cve_matches_total']}, "
            f"KEV {report['kev_matches']}), {report['prior_art_logged']} prior-art, "
            f"{report['bypasses_logged']} bypass(es)"
        )
    elif from_sarif:
        print(
            f"imported SARIF ({', '.join(report['tools']) or 'sarif'}): "
            f"{report['results_imported']} result(s), +{report['cve_matches_added']} CVE(s) "
            f"(KEV {report['kev_matches']}), +{report['surfaces_added']} surface(s), "
            f"+{report['hypotheses_added']} hypothesis(es)"
        )
    else:
        print(
            f"imported {report['source_engine']} ({report['tier']}/{report['profile']} Grade {report['grade']}): "
            f"{report['controls_imported']} control gap(s), +{report['cve_matches_added']} CVE(s), "
            f"+{report['surfaces_added']} surface(s), +{report['hypotheses_added']} hypothesis(es)"
        )
    return 0
