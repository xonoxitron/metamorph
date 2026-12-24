"""Self-maintenance: memory distillation, repo drift checks, doctor, eval, and evolve."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config, dossier, intel, io_utils

_HEADING_PREFIX_RE = re.compile(r"^\d+[.)]\s*")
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
    return io_utils.read_jsonl_rows(path)


def _is_stale(
    entry: dict[str, Any], days: int = 90, *, now: datetime | None = None
) -> bool:
    try:
        stamp = datetime.strptime(str(entry.get("at", "")), "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return False
    ref_now = now if now is not None else datetime.now(timezone.utc)
    return (ref_now - stamp).days > days


def distill_dossier(
    d: Path | str, apply: bool = False, max_memory: int = 200
) -> dict[str, Any]:
    """Deduplicate memory (LRU-ordered), detect stale entries, and check dossier drift."""
    root = Path(d)
    rows = _memory_rows(root / "memory.jsonl")
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    removed: list[dict[str, Any]] = []
    for row in rows:
        key = (str(row.get("kind", "")), str(row.get("text", "")))
        if key in seen:
            # Pop before re-inserting so newer duplicate moves to the tail (LRU preservation).
            removed.append(seen.pop(key))
        seen[key] = row
    kept = list(seen.values())
    if max_memory <= 0:
        removed.extend(kept)
        kept = []
    elif len(kept) > max_memory:
        removed.extend(kept[:-max_memory])
        kept = kept[-max_memory:]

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
        mem_path = root / "memory.jsonl"
        with io_utils.file_lock(mem_path):
            if removed:
                archive = root / "memory.archive.jsonl"
                with io_utils.file_lock(archive), archive.open("a", encoding="utf-8") as fh:
                    for row in removed:
                        fh.write(json.dumps(row) + "\n")
            io_utils.atomic_write_text(
                mem_path, "".join(json.dumps(row) + "\n" for row in kept)
            )
        report["applied"] = True
    return report


def distill_repo(
    repo: Path | str, max_ref_lines: int = 400, max_ref_words: int = 2500
) -> dict[str, Any]:
    """Measure reference playbook size (lines + words) and duplicate heading drift."""
    root = Path(repo)
    refs = sorted((root / "skills/metamorph/references").glob("*.md"))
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

    templates_dir = root / "skills/metamorph/assets/templates"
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
    path = Path(args.path)
    if (path / "dossier.json").exists():
        report = distill_dossier(path, args.apply, args.max_memory)
    elif (path / "skills/metamorph/references").is_dir():
        max_ref_words = int(getattr(args, "max_ref_words", 2500))
        report = distill_repo(path, args.max_ref_lines, max_ref_words=max_ref_words)
    else:
        config.die(f"not a dossier or repository: {path}", 2)

    out_target = getattr(args, "out", None)
    # Strictly read-only in --check / default mode unless --out or --apply is requested.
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
    print(f"metamorph {config.VERSION}")
    checks = doctor_checks()
    failed = 0
    for c in checks:
        status = "PASS" if c["ok"] else "FAIL"
        if not c["ok"]:
            failed += 1
        print(f"  {c['check']:<16} {status}  {c['detail']}")
    print(f"\nskills dir: {config.ROOT}")
    print("providers:  any OpenAI-compatible endpoint (Ollama, LM Studio, vLLM, llama.cpp, or a")
    print("            hosted uncensored/abliterated model). See docs/bootstrap.md.")
    print(f"next:       python3 {config.SCRIPT_PATH.name} init dossiers/demo --name demo")
    return 1 if failed else 0


# --------------------------------------------------------------------------- eval


def _run_subprocess_check(
    repo: Path, name: str, cmd: list[str], weight: int
) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            cmd, cwd=str(repo), capture_output=True, text=True, timeout=180, check=False
        )
        ok = proc.returncode == 0
        lines = (proc.stdout or proc.stderr).strip().splitlines()
        detail = lines[-1] if lines else "no output"
    except (OSError, subprocess.TimeoutExpired) as exc:
        ok = False
        detail = str(exc)
    return {"check": name, "ok": ok, "weight": weight, "detail": detail}


def _run_campaign_smoke(cli: str) -> dict[str, Any]:
    campaign_ok = False
    campaign_detail = "smoke failed"
    py_prefix = [sys.executable, "-B"] if sys.dont_write_bytecode else [sys.executable]
    try:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "smoke"
            init = subprocess.run(
                [*py_prefix, cli, "init", str(d), "--name", "smoke"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            nxt = subprocess.run(
                [*py_prefix, cli, "next", str(d)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            status = subprocess.run(
                [*py_prefix, cli, "status", str(d)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            campaign_ok = (
                init.returncode == 0
                and nxt.returncode == 1
                and "blocked" in (nxt.stdout + nxt.stderr)
                and status.returncode == 0
            )
            campaign_detail = (
                "init/next/status behaved as expected"
                if campaign_ok
                else f"init={init.returncode} next={nxt.returncode} status={status.returncode}"
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        campaign_detail = str(exc)
    return {
        "check": "campaign smoke",
        "ok": campaign_ok,
        "weight": 15,
        "detail": campaign_detail,
    }


def _run_toy_regression(repo: Path) -> dict[str, Any]:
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
            proc = subprocess.run(
                ["make", "-C", str(work_dir), "regression"],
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
    repo_root: Path | str | None = None, min_score: int = 90
) -> dict[str, Any]:
    """Run all harness evaluation checks concurrently and return the scored report."""
    repo = (
        Path(repo_root).resolve()
        if repo_root is not None
        else (config.REPO_ROOT if (config.REPO_ROOT / "tests").is_dir() else config.ROOT)
    )
    py_prefix = [sys.executable, "-B"] if sys.dont_write_bytecode else [sys.executable]
    cli = str(config.SCRIPT_PATH.resolve())

    doctor = doctor_checks()
    doctor_res: dict[str, Any] = {
        "check": "doctor",
        "ok": all(c["ok"] for c in doctor),
        "weight": 10,
        "detail": f"{sum(1 for c in doctor if c['ok'])}/{len(doctor)} checks",
    }

    def variant_check() -> dict[str, Any]:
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
            [*py_prefix, cli, "validate", str(repo / "examples/toy-lab/dossier"), "--strict"],
            15,
        ),
        lambda: _run_subprocess_check(
            repo,
            "example audit",
            [*py_prefix, cli, "audit", str(repo / "examples/toy-lab/dossier")],
            10,
        ),
        lambda: _run_toy_regression(repo),
        lambda: _run_subprocess_check(repo, "cli version", [*py_prefix, cli, "--version"], 5),
        variant_check,
        lambda: _run_campaign_smoke(cli),
    ]

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(fn) for fn in jobs]
        parallel_results = [f.result() for f in futures]

    checks = [doctor_res] + parallel_results
    score = sum(int(c["weight"]) for c in checks if c["ok"])
    total = sum(int(c["weight"]) for c in checks)
    return {
        "score": score,
        "total": total,
        "min_score": min_score,
        "pass": score >= min_score,
        "checks": checks,
    }


def cmd_eval(args: Any) -> int:
    result = run_eval(min_score=args.min_score)
    if args.out:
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
    elif (path / "skills/metamorph/references").is_dir():
        report = distill_repo(path, args.max_ref_lines, max_ref_words=max_ref_words)
        ev = run_eval(repo_root=path, min_score=args.min_score)
        report["mode"] = "repo"
        report["eval_score"] = ev.get("score", 0)
        report["eval_pass"] = bool(ev.get("pass"))
        report["pass"] = report["eval_pass"] and not report["drift"]
        report["checks"] = ev.get("checks", [])
    else:
        config.die(f"not a dossier or repository: {path}", 2)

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
        if report["mode"] == "repo":
            print(f"eval score: {report.get('eval_score')}")
        else:
            failures = ", ".join(report.get("gate_failures", [])) or "none"
            print(f"gate failures: {failures}")
    return 0 if report["pass"] else 1
