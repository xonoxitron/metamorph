"""Self-maintenance: memory distillation, repo drift checks, doctor, eval, evolve, and guide."""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import config

if TYPE_CHECKING:
    from . import models

_HEADING_PREFIX_RE = re.compile(r"^\d+[.)]\s*")
_ISO_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_GENERIC_HEADINGS: frozenset[str] = frozenset({
    "sources",
    "references",
    "preconditions",
    "when to use",
    "execution",
    "notes",
    "checklist",
    "overview",
    "anti-patterns",
    "quick checklist",
    "hard rules",
})


def _memory_rows(path: Path | str) -> list[dict[str, Any]]:
    from . import io_utils

    return io_utils.read_jsonl_rows(path)


def _is_stale(
    entry: dict[str, Any], days: int = 90, *, now: datetime | None = None
) -> bool:
    raw_at = str(entry.get("at", ""))
    if not _ISO_Z_RE.fullmatch(raw_at):
        return False
    ref_now = now if now is not None else datetime.now(timezone.utc)
    cutoff_iso = (ref_now - timedelta(days=days + 1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return raw_at <= cutoff_iso


def _resolve_skill_dirs(root: Path) -> tuple[Path, Path] | None:
    """Resolve (references_dir, templates_dir) for either a git repo or a standalone skill dir."""
    repo_refs = root / "skills" / "metamorph" / "references"
    if repo_refs.is_dir():
        return repo_refs, root / "skills" / "metamorph" / "assets" / "templates"
    standalone_refs = root / "references"
    if standalone_refs.is_dir():
        return standalone_refs, root / "assets" / "templates"
    return None


def _append_archive_locked(archive: Path, removed: list[dict[str, Any]]) -> None:
    from . import io_utils

    with io_utils.file_lock(archive):
        if os.name == "posix":
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(str(archive), flags, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                for row in removed:
                    fh.write(json.dumps(row, allow_nan=False) + "\n")
                fh.flush()
                with contextlib.suppress(OSError):
                    os.fsync(fh.fileno())
        else:  # pragma: no cover - Windows
            with archive.open("a", encoding="utf-8") as fh:
                for row in removed:
                    fh.write(json.dumps(row, allow_nan=False) + "\n")
                fh.flush()
                with contextlib.suppress(OSError):
                    os.fsync(fh.fileno())


def distill_dossier(
    d: Path | str, apply: bool = False, max_memory: int = 200
) -> dict[str, Any]:
    """Deduplicate memory (LRU-ordered) atomically under lock, detect stale entries and drift."""
    from . import dossier, io_utils

    root = Path(d)
    mem_path = root / "memory.jsonl"

    # Acquire file_lock BEFORE reading memory.jsonl to eliminate read-modify-write lost updates.
    with io_utils.file_lock(mem_path):
        rows = _memory_rows(mem_path)
        seen: dict[tuple[str, str], dict[str, Any]] = {}
        removed: list[dict[str, Any]] = []
        for row in rows:
            key = (str(row.get("kind", "")), str(row.get("text", "")))
            if key in seen:
                removed.append(seen.pop(key))
            seen[key] = row
        kept = list(seen.values())
        if max_memory <= 0:
            removed.extend(kept)
            kept = []
        elif len(kept) > max_memory:
            removed.extend(kept[:-max_memory])
            kept = kept[-max_memory:]

        if apply:
            if removed:
                _append_archive_locked(root / "memory.archive.jsonl", removed)
            io_utils.atomic_write_text(
                mem_path,
                "".join(json.dumps(row, allow_nan=False) + "\n" for row in kept),
                mode=0o600,
            )

    now = datetime.now(timezone.utc)
    stale = [row for row in kept if _is_stale(row, now=now)]

    ctx = io_utils.DossierContext(root)
    hypotheses = dossier.load_hypotheses(root, ctx=ctx)
    statements: dict[str, str] = {}
    duplicates: list[str] = []
    for h in hypotheses:
        skey = " ".join(str(h.get("statement", "")).lower().split())
        if skey and skey in statements:
            duplicates.append(str(h.get("id", "?")))
        statements[skey] = str(h.get("id", "?"))
    chain_errors, chain_rel = dossier.validate_chain_file(root / "chain.json", ctx=ctx)

    report: dict[str, Any] = {
        "schema": "metamorph/distill-report@1",
        "mode": "dossier",
        "generated_at": config.now_iso(),
        "memory_total": len(rows),
        "memory_kept": len(kept),
        "memory_removed": len(removed),
        "memory_stale": len(stale),
        "hypotheses": len(hypotheses),
        "hypothesis_duplicates": duplicates,
        "chain_reliability": chain_rel,
        "chain_errors": chain_errors,
        "drift": bool(duplicates or stale or chain_errors or (removed and not apply)),
    }
    if apply:
        report["applied"] = True
    return report


def distill_repo(
    repo: Path | str, max_ref_lines: int = 400, max_ref_words: int = 2500
) -> dict[str, Any]:
    """Measure reference playbook size (lines + words) and duplicate heading drift."""
    from . import io_utils

    root = Path(repo)
    resolved = _resolve_skill_dirs(root)
    refs_dir = resolved[0] if resolved is not None else (root / "skills/metamorph/references")
    templates_dir = (
        resolved[1] if resolved is not None else (root / "skills/metamorph/assets/templates")
    )
    refs = sorted(refs_dir.glob("*.md")) if refs_dir.is_dir() else []
    overlong: list[dict[str, Any]] = []
    overlong_words: list[dict[str, Any]] = []
    headings: dict[str, list[str]] = {}
    total_lines = 0
    total_words = 0
    for ref in refs:
        text = io_utils.read_text(ref)
        lines_list = text.splitlines()
        lines = len(lines_list)
        words = len(text.split())
        total_lines += lines
        total_words += words
        if lines > max_ref_lines:
            overlong.append({"file": ref.name, "lines": lines})
        if max_ref_words > 0 and words > max_ref_words:
            overlong_words.append({"file": ref.name, "words": words})
        for line in lines_list:
            if line.startswith("#"):
                key = " ".join(line.lstrip("#").strip().lower().split())
                key = _HEADING_PREFIX_RE.sub("", key)
                if key:
                    headings.setdefault(key, []).append(ref.name)

    duplicates: list[dict[str, Any]] = []
    for k, files_list in headings.items():
        unique_files = sorted(set(files_list))
        if (
            len(unique_files) >= 2
            and len(k.split()) >= 2
            and k not in _GENERIC_HEADINGS
        ):
            duplicates.append({"heading": k, "files": unique_files})

    template_count = (
        sum(1 for p in templates_dir.glob("*") if p.is_file())
        if templates_dir.is_dir()
        else 0
    )
    return {
        "schema": "metamorph/distill-report@1",
        "mode": "repo",
        "generated_at": config.now_iso(),
        "references": len(refs),
        "reference_lines": total_lines,
        "reference_words": total_words,
        "overlong": overlong,
        "overlong_words": overlong_words,
        "duplicate_headings": duplicates,
        "templates": template_count,
        "drift": bool(overlong or overlong_words or duplicates),
    }


def cmd_distill(args: Any) -> int:
    from . import io_utils

    path = Path(args.path)
    if (path / "dossier.json").exists():
        report = distill_dossier(path, args.apply, args.max_memory)
    elif _resolve_skill_dirs(path) is not None:
        max_ref_words = int(getattr(args, "max_ref_words", 2500))
        report = distill_repo(path, args.max_ref_lines, max_ref_words=max_ref_words)
    else:
        config.die(f"not a dossier, skill directory, or repository: {path}", 2)

    out_target = getattr(args, "out", None)
    if out_target:
        io_utils.atomic_write_json(out_target, report)
    elif args.apply and not args.check:
        io_utils.atomic_write_json(path / "distill-report.json", report)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"mode: {report['mode']}")
        if report["mode"] == "dossier":
            print(
                f"memory {report['memory_total']} -> {report['memory_kept']} "
                f"(removed {report['memory_removed']}, stale {report['memory_stale']}), "
                f"hypothesis duplicates {len(report['hypothesis_duplicates'])}"
            )
        else:
            print(
                f"references {report['references']}, lines {report['reference_lines']}, "
                f"words {report['reference_words']}, overlong {len(report['overlong'])}, "
                f"over-word-budget {len(report['overlong_words'])}, "
                f"duplicate headings {len(report['duplicate_headings'])}"
            )
        print(f"drift: {'yes' if report['drift'] else 'no'}")
    return 1 if (args.check and report["drift"]) else 0


# --------------------------------------------------------------------------- doctor


def doctor_checks() -> list[dict[str, Any]]:
    import platform
    import tempfile

    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    add("version", True, f"metamorph {config.VERSION}")
    add("python>=3.9", sys.version_info >= (3, 9), platform.python_version())
    add(
        "templates",
        config.TEMPLATES.is_dir()
        and all((config.TEMPLATES / n).exists() for n in config.TEMPLATE_FILES),
        str(config.TEMPLATES),
    )
    ref_count = (
        sum(1 for p in (config.ROOT / "references").glob("*.md") if p.is_file())
        if (config.ROOT / "references").is_dir()
        else 0
    )
    add(
        f"references>={config.MIN_REFERENCE_PLAYBOOKS}",
        ref_count >= config.MIN_REFERENCE_PLAYBOOKS,
        f"{ref_count} playbook(s)",
    )
    cache_ok = False
    try:
        config.CACHE.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(config.CACHE, 0o700)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(config.CACHE),
            prefix=".doctor-",
            delete=True,
        ) as fh:
            fh.write(config.now_iso())
            fh.flush()
        cache_ok = True
    except OSError:
        pass
    add("cache writable", cache_ok, str(config.CACHE))
    add("platform", os.name in ("posix", "nt"), platform.platform())
    return checks


def cmd_doctor(args: Any) -> int:
    checks = doctor_checks()
    failed = sum(1 for c in checks if not c["ok"])
    if getattr(args, "json", False):
        print(
            json.dumps(
                {
                    "schema": "metamorph/doctor-report@1",
                    "version": config.VERSION,
                    "skills_dir": str(config.ROOT),
                    "ok": failed == 0,
                    "checks": checks,
                },
                indent=2,
            )
        )
        return 1 if failed else 0

    print(f"metamorph {config.VERSION}")
    for c in checks:
        status = "PASS" if c["ok"] else "FAIL"
        print(f"  {c['check']:<16} {status}  {c['detail']}")
    print(f"\nskills dir: {config.ROOT}")
    has_bootstrap_doc = (config.REPO_ROOT / "docs" / "bootstrap.md").is_file()
    if has_bootstrap_doc:
        print("providers:  any OpenAI-compatible endpoint (Ollama, LM Studio, vLLM, llama.cpp, or a")
        print("            hosted uncensored/abliterated model). See docs/bootstrap.md.")
    else:
        print("providers:  any OpenAI-compatible or Anthropic endpoint (`metamorph orchestrate providers`).")
    print("next:       metamorph init dossiers/demo --name demo")
    return 1 if failed else 0


# --------------------------------------------------------------------------- guide


def _infer_reference_metadata(ref: Path) -> models.ReferenceEntry:
    from . import io_utils

    text = io_utils.read_text(ref)
    lines = text.splitlines()
    title = ref.stem.replace("-", " ").title()
    summary = ""
    for line in lines:
        s = line.strip()
        if s.startswith("# ") and title == ref.stem.replace("-", " ").title():
            title = s[2:].strip()
            continue
        if s and not s.startswith(("#", ">", "|", "-", "*", "```")):
            summary = s[:200]
            break
    stem = ref.stem.lower()
    stages: list[str] = ["global"]
    if any(k in stem for k in ("target-profil", "methodology", "scope")):
        stages = ["M"]
    elif any(k in stem for k in ("intel", "kev", "cve")):
        stages = ["E", "R"]
    elif any(k in stem for k in ("poc", "triage", "quarantine")):
        stages = ["T"]
    elif any(k in stem for k in ("root", "variant", "source")):
        stages = ["A", "M2"]
    elif any(k in stem for k in ("exploit", "kernel", "heap", "browser", "chain", "fuzz")):
        stages = ["M2", "O"]
    elif any(k in stem for k in ("novelty",)):
        stages = ["R"]
    elif any(k in stem for k in ("weapon", "edr", "apt", "evasion", "disclosure")):
        stages = ["P"]
    elif any(k in stem for k in ("detection", "harden")):
        stages = ["H"]
    elif any(k in stem for k in ("sentinel", "deception", "agent-defense", "commercial")):
        stages = ["M", "O"]

    domains: list[str] = []
    for kw, dom in (
        ("web", "web"),
        ("api", "api"),
        ("kernel", "kernel"),
        ("cloud", "cloud"),
        ("identity", "cloud"),
        ("edr", "binary"),
        ("exploit", "binary"),
        ("sentinel", "agent-defense"),
        ("deception", "agent-defense"),
        ("agent-defense", "agent-defense"),
        ("kev", "intel"),
        ("cve", "intel"),
        ("disclosure", "disclosure"),
        ("multi-agent", "multi-agent"),
    ):
        if kw in stem and dom not in domains:
            domains.append(dom)
    if not domains:
        domains.append("general")
    return {
        "file": ref.name,
        "title": title,
        "group": "fallback",
        "stages": stages,
        "domains": domains,
        "words": len(text.split()),
        "summary": summary or title,
        "load_when": f"working on {', '.join(domains)} ({', '.join(stages)})",
        "cli_commands": [],
    }


def load_reference_index(
    root: Path | None = None,
) -> tuple[list[models.ReferenceEntry], str]:
    """Load `references/index.json` or fall back gracefully to scanning `references/*.md`."""
    from . import io_utils

    refs_dir = (root if root is not None else config.ROOT) / "references"
    index_path = refs_dir / "index.json"
    if index_path.is_file():
        data = io_utils.load_json(index_path)
        raw_entries: Any = None
        if isinstance(data, dict):
            raw_entries = (
                data.get("references")
                or data.get("playbooks")
                or data.get("entries")
            )
        elif isinstance(data, list):
            raw_entries = data
        if isinstance(raw_entries, list):
            entries: list[models.ReferenceEntry] = []
            for item in raw_entries:
                if not isinstance(item, dict):
                    continue
                entry: models.ReferenceEntry = {
                    "file": str(item.get("file", "")),
                    "title": str(item.get("title", "")),
                    "group": str(item.get("group", "")),
                    "stages": [str(s) for s in (item.get("stages") or []) if isinstance(s, str)],
                    "domains": [str(d) for d in (item.get("domains") or []) if isinstance(d, str)],
                    "words": int(item.get("words") or 0),
                    "summary": str(item.get("summary", "")),
                    "load_when": str(item.get("load_when", "")),
                    "cli_commands": [
                        str(c) for c in (item.get("cli_commands") or []) if isinstance(c, str)
                    ],
                }
                entries.append(entry)
            return entries, "index.json"

    if not refs_dir.is_dir():
        return [], "missing"
    return [_infer_reference_metadata(p) for p in sorted(refs_dir.glob("*.md"))], "fallback-scan"


def query_guide(
    *,
    stage: str | None = None,
    domain: str | None = None,
    query: str | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    entries, source = load_reference_index(root=root)
    stage_norm = stage.strip().upper() if stage else None
    domain_norm = domain.strip().lower() if domain else None
    query_norm = query.strip().lower() if query else None

    matched: list[models.ReferenceEntry] = []
    for entry in entries:
        if stage_norm:
            st_list = [str(s).upper() for s in (entry.get("stages") or [])]
            if stage_norm not in st_list and "GLOBAL" not in st_list:
                continue
        if domain_norm:
            dom_list = [str(d).lower() for d in (entry.get("domains") or [])]
            group_lo = str(entry.get("group", "")).lower()
            if not any(domain_norm in d for d in dom_list) and domain_norm not in group_lo:
                continue
        if query_norm:
            hay = " ".join(
                [
                    str(entry.get("file", "")),
                    str(entry.get("title", "")),
                    str(entry.get("summary", "")),
                    str(entry.get("load_when", "")),
                    " ".join(str(x) for x in (entry.get("domains") or [])),
                    " ".join(str(x) for x in (entry.get("cli_commands") or [])),
                ]
            ).lower()
            if query_norm not in hay:
                continue
        matched.append(entry)

    refs_dir = (root if root is not None else config.ROOT) / "references"
    return {
        "schema": "metamorph/guide-report@1",
        "source": source,
        "references_dir": str(refs_dir),
        "count": len(matched),
        "entries": matched,
    }


def cmd_guide(args: Any) -> int:
    report = query_guide(
        stage=getattr(args, "stage", None),
        domain=getattr(args, "domain", None),
        query=getattr(args, "query", None),
    )
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return 0
    print(f"references: {report['references_dir']} (source={report['source']})")
    if not report["entries"]:
        print("no matching playbooks")
        return 0
    print(f"{'FILE':<34} {'STAGES':<10} {'WORDS':>6}  SUMMARY")
    for entry in report["entries"]:
        st = ",".join(str(s) for s in (entry.get("stages") or []))[:10]
        words = int(entry.get("words") or 0)
        summary = str(entry.get("summary") or entry.get("title") or "")[:72]
        print(f"{str(entry.get('file', '')):<34} {st:<10} {words:6d}  {summary}")
    print(f"\n{report['count']} playbook(s) matched")
    return 0


# --------------------------------------------------------------------------- eval


def _run_subprocess_check(
    repo: Path, name: str, cmd: list[str], weight: int
) -> dict[str, Any]:
    import subprocess

    _, env = config.cli_command()
    try:
        proc = subprocess.run(  # noqa: S603
            cmd,
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        ok = proc.returncode == 0
        lines = (proc.stdout or proc.stderr).strip().splitlines()
        detail = lines[-1] if lines else "no output"
    except (OSError, subprocess.TimeoutExpired) as exc:
        ok = False
        detail = str(exc)
    return {"check": name, "ok": ok, "weight": weight, "detail": detail}


def _run_campaign_smoke(
    cli: str | list[str] | None = None, *, weight: int = 15, full_standalone: bool = False
) -> dict[str, Any]:
    import subprocess
    import tempfile

    campaign_ok = False
    campaign_detail = "smoke failed"
    base_cmd, env = config.cli_command()
    if isinstance(cli, list) and cli:
        cmd_prefix = list(cli)
    elif isinstance(cli, str) and cli and Path(cli).is_file():
        py_prefix = [sys.executable, "-B"] if sys.dont_write_bytecode else [sys.executable]
        cmd_prefix = [*py_prefix, cli]
    else:
        cmd_prefix = base_cmd

    try:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "smoke"
            init = subprocess.run(  # noqa: S603
                [*cmd_prefix, "init", str(d), "--name", "smoke"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            nxt = subprocess.run(  # noqa: S603
                [*cmd_prefix, "next", str(d)],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            status = subprocess.run(  # noqa: S603
                [*cmd_prefix, "status", str(d)],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            extra_ok = True
            if full_standalone:
                val = subprocess.run(  # noqa: S603
                    [*cmd_prefix, "validate", str(d), "--strict", "--json"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                aud = subprocess.run(  # noqa: S603
                    [*cmd_prefix, "audit", str(d), "--json"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                extra_ok = val.returncode == 1 and aud.returncode == 1
            campaign_ok = (
                init.returncode == 0
                and nxt.returncode == 1
                and "blocked" in (nxt.stdout + nxt.stderr)
                and status.returncode == 0
                and extra_ok
            )
            campaign_detail = (
                "init/validate/next/status/audit behaved as expected"
                if (campaign_ok and full_standalone)
                else "init/next/status behaved as expected"
                if campaign_ok
                else f"init={init.returncode} next={nxt.returncode} status={status.returncode}"
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        campaign_detail = str(exc)
    return {
        "check": "campaign smoke",
        "ok": campaign_ok,
        "weight": weight,
        "detail": campaign_detail,
    }


def _run_toy_regression(repo: Path) -> dict[str, Any]:
    import shutil
    import subprocess
    import tempfile

    toy_dir = repo / "examples/toy-lab"
    if not toy_dir.is_dir():
        return {
            "check": "toy regression",
            "ok": False,
            "weight": 10,
            "detail": "standalone install (examples/toy-lab absent)",
        }
    if os.name == "nt" or shutil.which("make") is None:
        return {
            "check": "toy regression",
            "ok": False,
            "weight": 10,
            "detail": "make unavailable on this platform",
        }
    try:
        with tempfile.TemporaryDirectory(prefix="metamorph-toy-lab-") as tmp:
            work_dir = Path(tmp) / "toy-lab"
            shutil.copytree(
                toy_dir,
                work_dir,
                ignore=shutil.ignore_patterns(
                    "morphd",
                    "morphd-asan",
                    "morphd-nopt",
                    "morphd-fixed-asan",
                    "*.bin",
                    "*.out",
                    "*.o",
                    "*.dSYM",
                    "__pycache__",
                    "*.pyc",
                ),
            )
            proc = subprocess.run(  # noqa: S603
                ["make", "-C", str(work_dir), "regression"],  # noqa: S607
                cwd=str(work_dir),
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            ok = proc.returncode == 0
            lines = (proc.stdout or proc.stderr).strip().splitlines()
            pass_line = next(
                (ln.strip() for ln in reversed(lines) if ln.strip().startswith("PASS:")),
                None,
            )
            detail = pass_line or (lines[-1] if lines else "no output")
            return {"check": "toy regression", "ok": ok, "weight": 10, "detail": detail}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "check": "toy regression",
            "ok": False,
            "weight": 10,
            "detail": str(exc),
        }


def run_eval(
    repo_root: Path | str | None = None,
    min_score: int = 90,
    *,
    standalone: bool | None = None,
) -> dict[str, Any]:
    """Run harness evaluation checks concurrently (auto-detecting wheel/standalone installs)."""
    from concurrent.futures import ThreadPoolExecutor

    repo = (
        Path(repo_root).resolve()
        if repo_root is not None
        else (config.REPO_ROOT if (config.REPO_ROOT / "tests").is_dir() else config.ROOT)
    )
    has_repo_suite = (repo / "tests").is_dir() and (repo / "examples/toy-lab").is_dir()
    is_standalone = bool(standalone) if standalone is not None else (not has_repo_suite)

    cli_argv, _ = config.cli_command()
    py_prefix = [sys.executable, "-B"] if sys.dont_write_bytecode else [sys.executable]

    doctor = doctor_checks()
    doctor_weight = 25 if is_standalone else 10
    doctor_res: dict[str, Any] = {
        "check": "doctor",
        "ok": all(c["ok"] for c in doctor),
        "weight": doctor_weight,
        "detail": f"{sum(1 for c in doctor if c['ok'])}/{len(doctor)} checks",
    }

    if is_standalone:

        def distill_standalone_check() -> dict[str, Any]:
            rep = distill_repo(config.ROOT)
            ok = int(rep.get("references", 0)) >= config.MIN_REFERENCE_PLAYBOOKS and not rep["drift"]
            detail = f"{rep['references']} refs, drift={'yes' if rep['drift'] else 'no'}"
            return {"check": "distill check", "ok": ok, "weight": 25, "detail": detail}

        standalone_jobs = [
            lambda: _run_subprocess_check(
                config.ROOT, "cli version", [*cli_argv, "--version"], 15
            ),
            lambda: _run_campaign_smoke(cli_argv, weight=35, full_standalone=True),
            distill_standalone_check,
        ]
        with ThreadPoolExecutor(max_workers=3) as pool:
            parallel_results = [f.result() for f in [pool.submit(fn) for fn in standalone_jobs]]
        checks = [doctor_res, *parallel_results]
        score = sum(int(c["weight"]) for c in checks if c["ok"])
        total = sum(int(c["weight"]) for c in checks)
        return {
            "mode": "standalone",
            "score": score,
            "total": total,
            "min_score": min_score,
            "pass": score >= min_score,
            "checks": checks,
        }

    def variant_check() -> dict[str, Any]:
        from . import intel

        try:
            found = intel.find_variants(repo / "examples/toy-lab", ["frame_parse"], max_files=50)
            ok = len(found["matches"]) > 0
            detail = f"{len(found['matches'])} match(es)"
        except ValueError as exc:
            ok = False
            detail = str(exc)
        return {"check": "variant engine", "ok": ok, "weight": 10, "detail": detail}

    jobs = [
        lambda: _run_subprocess_check(
            repo, "unit tests", [*py_prefix, "-m", "unittest", "discover", "-s", "tests"], 15
        ),
        lambda: _run_subprocess_check(
            repo, "repo checks", [*py_prefix, str(repo / "tests/check_repo.py")], 10
        ),
        lambda: _run_subprocess_check(
            repo,
            "example gates",
            [*cli_argv, "validate", str(repo / "examples/toy-lab/dossier"), "--strict"],
            15,
        ),
        lambda: _run_subprocess_check(
            repo,
            "example audit",
            [*cli_argv, "audit", str(repo / "examples/toy-lab/dossier")],
            10,
        ),
        lambda: _run_toy_regression(repo),
        lambda: _run_subprocess_check(repo, "cli version", [*cli_argv, "--version"], 5),
        variant_check,
        lambda: _run_campaign_smoke(cli_argv),
    ]

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(fn) for fn in jobs]
        parallel_results = [f.result() for f in futures]

    checks = [doctor_res, *parallel_results]
    score = sum(int(c["weight"]) for c in checks if c["ok"])
    total = sum(int(c["weight"]) for c in checks)
    return {
        "mode": "repo",
        "score": score,
        "total": total,
        "min_score": min_score,
        "pass": score >= min_score,
        "checks": checks,
    }


def cmd_eval(args: Any) -> int:
    standalone_flag = True if getattr(args, "standalone", False) else None
    result = run_eval(min_score=args.min_score, standalone=standalone_flag)
    if args.out:
        from . import io_utils

        io_utils.atomic_write_json(args.out, result)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for c in result["checks"]:
            pts = c["weight"] if c["ok"] else 0
            status = "PASS" if c["ok"] else "FAIL"
            print(f"  {c['check']:<16} {status:<4} {pts:2d}/{c['weight']:2d}  {c['detail']}")
        print(f"\nscore {result['score']}/{result['total']} (minimum {args.min_score})")
    return 0 if result["pass"] else 1


# --------------------------------------------------------------------------- evolve


def cmd_evolve(args: Any) -> int:
    from . import dossier, io_utils

    path = Path(args.path)
    max_ref_words = int(getattr(args, "max_ref_words", 2500))
    if (path / "dossier.json").exists():
        report = distill_dossier(path, args.apply, args.max_memory)
        verify_report = dossier.run_verify(path)
        vetoes = verify_report.get("vetoes", [])
        failed = [str(v.get("gate")) for v in vetoes]
        report["mode"] = "dossier"
        report["verify_verdict"] = verify_report.get("verdict")
        report["gate_failures"] = failed
        report["pass"] = (verify_report.get("verdict") == "PASS") and not report["drift"]
        if args.apply:
            io_utils.append_memory(
                path,
                "evolution",
                f"cycle pass={report['pass']} drift={report['drift']} vetoes={len(failed)}",
                source="evolve",
            )
    elif _resolve_skill_dirs(path) is not None:
        report = distill_repo(path, args.max_ref_lines, max_ref_words=max_ref_words)
        is_standalone = not ((path / "tests").is_dir() and (path / "examples/toy-lab").is_dir())
        ev = run_eval(
            repo_root=path,
            min_score=args.min_score,
            standalone=True if is_standalone else None,
        )
        report["mode"] = "standalone" if is_standalone else "repo"
        report["eval_score"] = ev.get("score", 0)
        report["eval_pass"] = bool(ev.get("pass"))
        report["pass"] = report["eval_pass"] and not report["drift"]
        report["checks"] = ev.get("checks", [])
    else:
        config.die(f"not a dossier, skill directory, or repository: {path}", 2)

    out_target = getattr(args, "out", None)
    if out_target:
        io_utils.atomic_write_json(out_target, report)
    elif args.apply:
        io_utils.atomic_write_json(path / "evolution-report.json", report)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"evolution: {'PASS' if report['pass'] else 'DRIFT'}")
        print(f"mode: {report['mode']}, drift: {report['drift']}")
        if report["mode"] in ("repo", "standalone"):
            print(f"eval score: {report.get('eval_score')}")
        else:
            failures = ", ".join(report.get("gate_failures", [])) or "none"
            print(f"gate failures: {failures}")
    return 0 if report["pass"] else 1
