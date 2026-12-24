"""Static PoC linting, quarantined fetch, cached CVE/OSV/KEV queries, variant search, and sentinel-watch."""

from __future__ import annotations

import contextlib
import hashlib
import heapq
import json
import os
import re
import stat
import time
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config, io_utils

# --------------------------------------------------------------------------- lint

LINT_RULES: list[tuple[str, str, str]] = [
    ("curl_pipe_shell", r"curl[^\n|]{0,200}\|\s*(?:ba)?sh", "high"),
    ("wget_pipe_shell", r"wget[^\n|]{0,200}\|\s*(?:ba)?sh", "high"),
    ("reverse_shell", r"(?:bash\s+-i\s+>&\s*/dev/tcp|nc\s+-e\s+/bin/(?:ba)?sh|socat\s+exec)", "high"),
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

_COMPILED_LINT_RULES: list[tuple[str, re.Pattern[str], str, tuple[str, ...]]] | None = None
_LINT_ANCHORS: dict[str, tuple[str, ...]] = {
    "curl_pipe_shell": ("curl",),
    "wget_pipe_shell": ("wget",),
    "reverse_shell": ("/dev/tcp", "nc ", "nc\t", "socat"),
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
    "ld_preload": ("LD_PRELOAD",),
    "long_hex_blob": ("\\x",),
    "hidden_elf": ("\x7fELF",),
}
_BASE64_FINDING_CAP = 50
_LINT_MAX_BYTES = 8 * 1024 * 1024
_LINT_SKIP_DIRS: frozenset[str] = frozenset({".git", "node_modules", "__pycache__"})


def _get_compiled_lint_rules() -> list[tuple[str, re.Pattern[str], str, tuple[str, ...]]]:
    global _COMPILED_LINT_RULES
    if _COMPILED_LINT_RULES is None:
        _COMPILED_LINT_RULES = [
            (name, re.compile(pat), sev, _LINT_ANCHORS.get(name, ()))
            for name, pat, sev in LINT_RULES
        ]
    return _COMPILED_LINT_RULES


def lint_text(text: str, name: str = "artifact") -> dict[str, Any]:
    """Scan text for weaponized PoC patterns in O(N) time with C-level anchor prechecks."""
    findings: list[dict[str, Any]] = []
    base64_total = 0
    for rule, rx, severity, anchors in _get_compiled_lint_rules():
        if anchors and not any(a in text for a in anchors):
            continue
        line = 1
        last_pos = 0
        for m in rx.finditer(text):
            if rule == "base64_blob":
                base64_total += 1
                if base64_total > _BASE64_FINDING_CAP:
                    continue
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
            if rule != "base64_blob":
                break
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
    targets: list[Path]
    if path.is_symlink():
        config.die(f"refusing to lint symlink: {path}")
    elif path.is_file():
        targets = [path]
    elif path.is_dir():
        targets = list(io_utils.walk_files(path, skip_dirs=_LINT_SKIP_DIRS))
    else:
        config.die(f"unsupported path type: {path}")

    worst = 0
    rank = {"clean": 0, "suspicious": 1, "malicious": 2}
    for t in targets:
        try:
            data, _ = io_utils.read_bounded_bytes(t, _LINT_MAX_BYTES)
        except OSError as exc:
            print(f"  skip {t} ({exc})")
            continue
        result = lint_text(data.decode("latin-1"), str(t))
        worst = max(worst, rank[result["verdict"]])
        print(f"{t}: {result['verdict']}")
        for f in result["findings"]:
            print(f"  L{f['line']:<5d} {f['severity']:<8} {f['rule']}  ({f['sample']})")
        if "base64_blobs_total" in result:
            print(
                f"  ... ({result['base64_blobs_total'] - _BASE64_FINDING_CAP} more base64_blob hits omitted)"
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
        config.die(f"HTTP {exc.code} for {args.url}", 2)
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
        str(artifact.relative_to(out.parent))
        if out.parent in artifact.parents
        else str(artifact)
    )
    provenance = {
        "schema": "metamorph/poc-artifact@1",
        "name": slug,
        "path": rel_path,
        "sha256": digest,
        "size": len(data),
        "source_url": args.url,
        "final_url": final_url,
        "fetched_at": config.now_iso(),
        "content_type": headers_ci.get("content-type", ""),
        "http_status": status,
        "license": "unknown",
        "lint": {"verdict": lint["verdict"], "findings": lint["findings"]},
    }
    io_utils.atomic_write_json(folder / "provenance.json", provenance)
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
    io_utils.atomic_write_json(path, data, compact=True)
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


def find_variants(
    root: Path | str,
    patterns: list[str],
    extensions: Iterable[str] | None = None,
    max_files: int = 200,
    max_matches: int = 200,
    regex: bool = False,
) -> dict[str, Any]:
    """Search source files (or a single file) for literal or regex patterns."""
    exts = _normalize_extensions(extensions)
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for pattern in patterns:
        try:
            compiled.append((pattern, re.compile(pattern if regex else re.escape(pattern))))
        except re.error as exc:
            raise ValueError(f"invalid regex {pattern!r}: {exc}") from exc

    prefilter: re.Pattern[str] | None = None
    if len(compiled) > 1:
        try:
            prefilter = re.compile("|".join(f"(?:{rx.pattern})" for _, rx in compiled))
        except re.error:
            prefilter = None

    root_path = Path(root)
    is_single_file = root_path.is_file() and not root_path.is_symlink()
    if is_single_file:
        candidates: Iterable[Path] = [root_path]
    elif root_path.is_dir():
        candidates = io_utils.walk_files(root_path, skip_dirs=_VARIANT_SKIP_DIRS)
    else:
        candidates = []

    matches: list[dict[str, Any]] = []
    files_scanned = 0
    for path in candidates:
        if files_scanned >= max_files or len(matches) >= max_matches:
            break
        if not is_single_file and path.suffix.lower() not in exts:
            continue
        try:
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > 2 * 1024 * 1024:
                continue
        except OSError:
            continue
        files_scanned += 1
        rel_label = path.name if is_single_file else str(path.relative_to(root_path))
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for line_no, raw_line in enumerate(fh, 1):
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
        except OSError:
            continue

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
    out = d / "variant-candidates.json"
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
    token_env: str = "GITHUB_TOKEN",
    etag: str | None = None,
    pool: io_utils.OriginHttpPool | None = None,
) -> tuple[int, Any, str | None]:
    import http.client
    import urllib.error

    token = os.environ.get(token_env)
    headers: dict[str, str] = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "metamorph-sentinel-watch",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    if etag:
        headers["If-None-Match"] = etag
    url = api_url.rstrip("/") + path
    try:
        if pool is not None:
            status, _, resp_headers, raw = pool.request(
                url,
                method="GET",
                headers=headers,
                timeout=30.0,
                max_bytes=16 * 1024 * 1024,
            )
            if status == 304:
                return 304, None, resp_headers.get("etag") or etag
            if status >= 400:
                detail = raw.decode("utf-8", errors="replace")[:300]
                raise RuntimeError(f"GitHub HTTP {status}: {detail}")
            return status, json.loads(raw.decode("utf-8", errors="replace")), resp_headers.get("etag")
        status, _, resp_headers, raw = io_utils.http_request(
            url,
            method="GET",
            headers=headers,
            timeout=30.0,
            max_bytes=16 * 1024 * 1024,
        )
        return status, json.loads(raw.decode("utf-8", errors="replace")), resp_headers.get("etag")
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return 304, None, etag
        detail = ""
        with contextlib.suppress(OSError, http.client.HTTPException):
            detail = exc.read(4096).decode("utf-8", errors="replace")[:300]
        raise RuntimeError(f"GitHub HTTP {exc.code}: {detail}") from exc
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        reason = getattr(exc, "reason", exc)
        raise RuntimeError(f"cannot reach GitHub: {reason}") from exc


def github_json(
    path: str,
    api_url: str = "https://api.github.com",
    token_env: str = "GITHUB_TOKEN",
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


def sentinel_scan(
    repo: str,
    baseline: str | None = None,
    keywords: list[str] | None = None,
    limit: int = 20,
    api_url: str = "https://api.github.com",
    token_env: str = "GITHUB_TOKEN",
    *,
    etag: str | None = None,
) -> dict[str, Any]:
    """Scan a repository for security-relevant commits using compare/ETag/keep-alive/concurrency."""
    from concurrent.futures import ThreadPoolExecutor

    if not _repo_ok(repo):
        raise RuntimeError(f"repo must be owner/name: {repo}")
    if baseline is not None and baseline != "" and not _sha_ok(baseline):
        raise RuntimeError(f"invalid baseline commit sha: {baseline}")
    words = [str(w).lower() for w in (keywords or SENTINEL_KEYWORDS) if str(w).strip()]
    kw_re = _compile_keyword_regex(words or SENTINEL_KEYWORDS)

    with io_utils.OriginHttpPool(timeout=30.0) as pool:
        # Fast-path: single GitHub compare request when baseline is known.
        if baseline:
            try:
                status, cmp_data, new_etag = _github_request(
                    f"/repos/{repo}/compare/{baseline}...HEAD",
                    api_url=api_url,
                    token_env=token_env,
                    etag=etag,
                    pool=pool,
                )
                if status == 304:
                    return {
                        "repo": repo,
                        "baseline": baseline,
                        "newest": baseline,
                        "initialized": False,
                        "baseline_missing": False,
                        "not_modified": True,
                        "etag": new_etag,
                        "checked": 0,
                        "hits": [],
                    }
                if isinstance(cmp_data, dict) and isinstance(cmp_data.get("commits"), list):
                    cmp_commits = [
                        c for c in cmp_data["commits"] if isinstance(c, dict)
                    ][-limit:]
                    raw_cmp_files = cmp_data.get("files")
                    cmp_files: list[Any] = (
                        raw_cmp_files if isinstance(raw_cmp_files, list) else []
                    )
                    newest: str | None = (
                        str(cmp_commits[-1].get("sha"))
                        if cmp_commits and _sha_ok(cmp_commits[-1].get("sha"))
                        else baseline
                    )
                    hits: list[dict[str, Any]] = []
                    if len(cmp_commits) == 1:
                        hit = _analyze_commit_files(cmp_commits[0], cmp_files, kw_re)
                        if hit:
                            hits.append(hit)
                    elif cmp_commits:
                        # Fetch per-commit files concurrently when multiple commits exist.
                        shas = [str(c.get("sha", "")) for c in reversed(cmp_commits)]
                        for s in shas:
                            if not _sha_ok(s):
                                raise RuntimeError(f"invalid commit sha from API: {s}")

                        def fetch_cmp_detail(c_obj: dict[str, Any]) -> dict[str, Any] | None:
                            s = str(c_obj.get("sha", ""))
                            _, det, _ = _github_request(
                                f"/repos/{repo}/commits/{s}",
                                api_url=api_url,
                                token_env=token_env,
                                pool=pool,
                            )
                            raw_det_files = det.get("files") if isinstance(det, dict) else None
                            det_files: list[Any] = (
                                raw_det_files if isinstance(raw_det_files, list) else []
                            )
                            return _analyze_commit_files(c_obj, det_files, kw_re)

                        with ThreadPoolExecutor(max_workers=4) as ex:
                            for maybe_hit in ex.map(fetch_cmp_detail, list(reversed(cmp_commits))):
                                if maybe_hit:
                                    hits.append(maybe_hit)
                    return {
                        "repo": repo,
                        "baseline": baseline,
                        "newest": newest,
                        "initialized": False,
                        "baseline_missing": False,
                        "etag": new_etag,
                        "checked": len(cmp_commits),
                        "hits": hits,
                    }
            except RuntimeError as exc:
                # Fall back to /commits when compare endpoint is absent or baseline not on default branch.
                if "HTTP 404" not in str(exc) and "HTTP 422" not in str(exc):
                    raise

        status, commits, new_etag = _github_request(
            f"/repos/{repo}/commits?per_page={limit}",
            api_url=api_url,
            token_env=token_env,
            etag=etag,
            pool=pool,
        )
        if status == 304:
            return {
                "repo": repo,
                "baseline": baseline,
                "newest": baseline,
                "initialized": False,
                "baseline_missing": False,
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

        for commit in pending:
            sha = commit.get("sha")
            if not _sha_ok(sha):
                raise RuntimeError(f"invalid commit sha from API: {sha}")

        def fetch_detail(commit: dict[str, Any]) -> dict[str, Any] | None:
            sha = str(commit.get("sha", ""))
            _, detail, _ = _github_request(
                f"/repos/{repo}/commits/{sha}",
                api_url=api_url,
                token_env=token_env,
                pool=pool,
            )
            raw_files = detail.get("files") if isinstance(detail, dict) else None
            files: list[Any] = raw_files if isinstance(raw_files, list) else []
            return _analyze_commit_files(commit, files, kw_re)

        hits = []
        if pending:
            with ThreadPoolExecutor(max_workers=4) as executor:
                for maybe_hit in executor.map(fetch_detail, pending):
                    if maybe_hit:
                        hits.append(maybe_hit)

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
            "etag": new_etag,
            "checked": len(pending),
            "hits": hits,
        }


def cmd_sentinel_watch(args: Any) -> int:
    if args.limit < 1:
        config.die("--limit must be >= 1", 2)
    if args.interval < 0:
        config.die("--interval must be >= 0", 2)
    if args.loop < 0:
        config.die("--loop must be >= 0", 2)

    path = Path(args.config)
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

    token_env = args.token_env
    api_url = args.api_url
    force_init = bool(getattr(args, "force", False))

    if args.init:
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
                print(f"{repo}: ERROR repo must be owner/name")
                return 2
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
                print(f"{repo}: ERROR {exc}")
                return 2
        sentinel_config_save(path, data)
        print(f"baselines initialized in {path}")
        return 0

    if args.loop == 0:
        return 0

    rounds = int(args.loop)
    while rounds > 0:
        rounds -= 1
        active_indices: list[tuple[int, str, str | None, list[str] | None, str | None]] = []
        for idx, entry in enumerate(list(data["repos"])):
            if isinstance(entry, dict) and entry.get("enabled") is False:
                continue
            if isinstance(entry, str):
                repo = entry
                baseline = None
                keywords = None
                etag = None
            elif isinstance(entry, dict):
                repo = str(entry.get("repo", ""))
                baseline = entry.get("baseline")
                keywords = entry.get("keywords")
                etag = entry.get("etag")
            else:
                continue
            active_indices.append((idx, repo, baseline, keywords, etag))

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
                )
                return idx, res
            except RuntimeError as exc:
                return idx, {"repo": repo, "error": str(exc), "hits": []}

        results: list[dict[str, Any]] = []
        if len(active_indices) > 1:
            from concurrent.futures import ThreadPoolExecutor

            with ThreadPoolExecutor(max_workers=min(4, len(active_indices))) as pool:
                scanned = list(pool.map(scan_one, active_indices))
        else:
            scanned = [scan_one(item) for item in active_indices]

        for idx, result in scanned:
            results.append(result)
            if args.apply and not result.get("error"):
                raw_entry = data["repos"][idx]
                if isinstance(raw_entry, str):
                    raw_entry = {"repo": raw_entry, "baseline": None}
                    data["repos"][idx] = raw_entry
                if isinstance(raw_entry, dict):
                    old_baseline = raw_entry.get("baseline")
                    new_baseline = result.get("newest")
                    raw_entry["baseline"] = new_baseline
                    if new_baseline != old_baseline:
                        raw_entry.pop("etag", None)
                    elif result.get("etag"):
                        raw_entry["etag"] = result["etag"]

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
            for result in results:
                if result.get("error"):
                    print(f"{result['repo']}: ERROR {result['error']}")
                    continue
                if result.get("not_modified"):
                    print(f"{result['repo']}: not modified (304)")
                    continue
                state = "new" if result["initialized"] else f"{result['checked']} checked"
                code_hits = sum(1 for h in result["hits"] if h.get("scope") == "code")
                missing_note = " (baseline missing)" if result["baseline_missing"] else ""
                print(
                    f"{result['repo']}: {state}, {len(result['hits'])} security hit(s), "
                    f"{code_hits} code hit(s){missing_note}"
                )
                for hit in result["hits"]:
                    print(
                        f"  {hit['sha'][:8]} {hit['subject']} "
                        f"[{', '.join(hit['keywords'])}] ({hit['scope']})"
                    )
                    for line in hit["diff_excerpt"][:5]:
                        print(f"    {line}")
        if args.apply:
            sentinel_config_save(path, data)
        hits_total = sum(len(r.get("hits", [])) for r in results)
        code_hits_total = sum(
            1
            for r in results
            for h in r.get("hits", [])
            if h.get("scope") == "code"
        )
        if any(r.get("error") for r in results):
            return 2
        if args.check and (code_hits_total or (args.include_docs and hits_total)):
            return 1
        if rounds > 0 and args.interval > 0:
            time.sleep(args.interval)
    return 0
