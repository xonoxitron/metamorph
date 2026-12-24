"""Dossier initialization, gates, chain validation, campaign state, audit, verify, score, render."""

from __future__ import annotations

import collections
import json
import math
import re
import shutil
from pathlib import Path
from typing import Any

from . import config, io_utils

# Precompiled regexes shared across validate / audit / verify / score.
_SCOPE_AUTH_RE = re.compile(r"Authorization reference[^:\n]*:[ \t]*\S")
_STATEMENT_HEADING_RE = re.compile(r"^## Statement\b", re.MULTILINE)
_NOVELTY_RESULT_RE = re.compile(r"Result:\s*`?[^`\n\r]*\S", re.IGNORECASE)
_NOVELTY_SPLIT_RE = re.compile(r"[,/]| and ")
_SUCCESS_RATE_RE = re.compile(r"Success rate:\s*`?(\d+)\s*/\s*(\d+)`?")
_RUNG_RE = re.compile(r"Rung:\s*`?(\d+)`?", re.IGNORECASE)
_CONFIDENCE_RE = re.compile(r"Confidence:\s*`?(high|medium|low)`?", re.IGNORECASE)
_CVSS4_VECTOR_RE = re.compile(r"CVSS:4\.0/AV:[NALP]/")
_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")

_VALID_MITIGATION_STATUSES: frozenset[str] = frozenset({
    "bypassed",
    "accepted",
    "not-present",
    "not-present-in-build",
})


# --------------------------------------------------------------------------- shared primitives


def _str_field(obj: dict[str, Any], key: str) -> str:
    """Strictly extract a stripped string field; JSON null / non-strings return ''."""
    val = obj.get(key)
    return val.strip() if isinstance(val, str) else ""


def _parse_success_rate(lab_text: str) -> tuple[int, int] | None:
    m = _SUCCESS_RATE_RE.search(lab_text or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def _reliability_passes(lab_text: str) -> tuple[bool, str]:
    parsed = _parse_success_rate(lab_text)
    if parsed is None:
        return False, "strict: reliability N<20 (found 0)"
    successes, runs = parsed
    if runs < 20:
        return False, f"strict: reliability N<20 (found {runs})"
    if successes <= 0 or successes > runs:
        return False, f"strict: invalid reliability ratio {successes}/{runs} (need 0 < S <= N)"
    return True, f"reliability {successes}/{runs}"


def _parse_rung(manifest: dict[str, Any], lab_text: str) -> int:
    exploit = manifest.get("exploit")
    raw_rung = exploit.get("rung") if isinstance(exploit, dict) else None
    rung: int | None = None
    if not isinstance(raw_rung, bool) and raw_rung is not None:
        try:
            rung = int(raw_rung)
        except (TypeError, ValueError):
            rung = None
    if rung in (None, 0):
        m = _RUNG_RE.search(lab_text or "")
        if m:
            rung = int(m.group(1))
    return rung if rung is not None else 0


def _parse_confidence(nov_text: str) -> str:
    m = _CONFIDENCE_RE.search(nov_text or "")
    if not m:
        return "low"
    return m.group(1).lower()


def _has_scope_auth(scope_text: str) -> bool:
    return (
        bool(scope_text)
        and not config.has_placeholder(scope_text)
        and _SCOPE_AUTH_RE.search(scope_text) is not None
    )


def _has_non_placeholder_files(dir_path: Path) -> tuple[bool, int]:
    """Return (has_at_least_one_completed_file, total_completed_files) without eager list builds."""
    if not dir_path.is_dir():
        return False, 0
    count = 0
    for entry in dir_path.glob("*"):
        if not entry.is_file() or entry.is_symlink():
            continue
        text = io_utils.read_text(entry)
        if text.strip() and not config.has_placeholder(text):
            count += 1
    return count > 0, count


def _extract_section(text: str, heading: str) -> str | None:
    """Return body lines under a level-2 markdown heading (`## <heading>`), or None."""
    target = heading.strip().lower()
    lines: list[str] = []
    in_section = False
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("## "):
            if in_section:
                break
            if stripped[3:].strip().lower().startswith(target):
                in_section = True
            continue
        if in_section:
            lines.append(line)
    return "\n".join(lines) if in_section else None


def _table_has_filled_row(section_body: str, *, min_filled_cells: int = 2) -> bool:
    """Return True if a markdown table in `section_body` has >= 1 filled non-placeholder data row."""
    seen_header = False
    for line in section_body.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            seen_header = False
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if not cells:
            continue
        if all(set(c) <= set("-: ") for c in cells):
            seen_header = True
            continue
        if not seen_header:
            seen_header = True
            continue
        filled = [c for c in cells if c and not config.has_placeholder(c)]
        required = min(min_filled_cells, len(cells))
        if len(filled) >= required:
            return True
    return False


def _section_has_content(
    text: str, heading: str, *, require_table: bool = True, min_filled_cells: int = 2
) -> bool:
    body = _extract_section(text, heading)
    if body is None:
        return False
    has_pipe_table = any(line.strip().startswith("|") for line in body.splitlines())
    if require_table or has_pipe_table:
        return _table_has_filled_row(body, min_filled_cells=min_filled_cells)
    stripped = body.strip()
    return bool(stripped) and not config.has_placeholder(stripped)


def _has_valid_cvss4(cve: Any, raw_text: str) -> tuple[bool, str]:
    if not isinstance(cve, dict) or config.has_placeholder(raw_text):
        return False, "strict: cve-request.json missing, invalid, or still scaffolded"
    containers = cve.get("containers")
    cna = containers.get("cna") if isinstance(containers, dict) else None
    metrics = cna.get("metrics") if isinstance(cna, dict) else None
    if not isinstance(metrics, list):
        return False, "strict: no metrics list in cve-request.json"
    for item in metrics:
        if not isinstance(item, dict):
            continue
        cvss = item.get("cvssV4_0")
        if not isinstance(cvss, dict):
            continue
        vec = cvss.get("vectorString")
        if not isinstance(vec, str) or not _CVSS4_VECTOR_RE.search(vec):
            continue
        score = cvss.get("baseScore")
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return False, "strict: CVSS 4.0 baseScore missing or non-numeric"
        if not math.isfinite(score) or score <= 0.0 or score > 10.0:
            return False, f"strict: CVSS 4.0 baseScore must be in (0, 10] (found {score})"
        return True, f"CVSS 4.0 vector and baseScore {score:.1f} present"
    return False, "strict: no valid CVSS 4.0 metric in cve-request.json"


def _verify_manifest_artifacts(d: Path, manifest: dict[str, Any]) -> tuple[bool, str]:
    """Verify SHA-256 hashes for any artifacts declared in dossier.json."""
    artifacts = manifest.get("artifacts")
    if artifacts is None:
        return True, "dossier.json parses"
    if not isinstance(artifacts, list):
        return False, "dossier.json artifacts field must be a list"
    if not artifacts:
        return True, "dossier.json parses"
    checked = 0
    for idx, entry in enumerate(artifacts, 1):
        if not isinstance(entry, dict):
            return False, f"dossier.json artifact #{idx} is not an object"
        raw_path = _str_field(entry, "path")
        expected = _str_field(entry, "sha256").lower()
        if not raw_path or not config.SHA256_RE.match(expected):
            return False, f"dossier.json artifact #{idx} missing valid path or sha256"
        candidate = d / raw_path
        if not candidate.exists():
            prefix = d.name + "/"
            if raw_path.startswith(prefix):
                candidate = d / raw_path[len(prefix) :]
        if not io_utils.is_safe_regular_file(d, candidate):
            return False, f"dossier.json artifact missing or outside dossier: {raw_path}"
        actual = io_utils.sha256_file(candidate)
        if actual != expected:
            return (
                False,
                (
                    f"artifact SHA-256 mismatch for {raw_path} "
                    f"(expected {expected[:12]}, got {actual[:12]})"
                ),
            )
        checked += 1
    return True, f"dossier.json parses ({checked} artifact hash(es) verified)"


# --------------------------------------------------------------------------- chain


def validate_chain(
    chain: Any, min_reliability: float = 0.5
) -> tuple[list[str], float]:
    """Validate a typed exploitation chain. Returns (errors, reliability product)."""
    errors: list[str] = []
    if not isinstance(chain, dict):
        return ["chain.json is not an object"], 0.0
    if chain.get("schema") != "metamorph/chain@1":
        errors.append("schema must be metamorph/chain@1")
    links = chain.get("links")
    if not isinstance(links, list) or not links:
        return ["chain has no links"], 0.0

    ids: set[str] = set()
    product = 1.0
    valid_product = True
    for index, link in enumerate(links, 1):
        if not isinstance(link, dict):
            errors.append(f"link {index} is not an object")
            valid_product = False
            continue
        lid = _str_field(link, "id")
        if not lid:
            errors.append(f"link {index} has no id")
            valid_product = False
            continue
        if lid in ids:
            errors.append(f"duplicate link id: {lid}")
        ids.add(lid)
        for field in ("layer", "boundary", "primitive", "consumer", "detection"):
            if not _str_field(link, field):
                errors.append(f"{lid} missing {field}")
        raw_rel = link.get("reliability")
        rel: float | None = None
        if isinstance(raw_rel, bool) or not isinstance(raw_rel, (int, float)):
            errors.append(f"{lid} reliability is not numeric")
            valid_product = False
        else:
            rel = float(raw_rel)
            if not math.isfinite(rel) or not (0.0 <= rel <= 1.0):
                errors.append(f"{lid} reliability outside 0..1")
                valid_product = False
            else:
                product *= rel
        mitigations = link.get("mitigations")
        if not isinstance(mitigations, list):
            errors.append(f"{lid} has no mitigations list")
        else:
            for mitigation in mitigations:
                if not isinstance(mitigation, dict):
                    errors.append(f"{lid} mitigation is not an object")
                    continue
                name = _str_field(mitigation, "name")
                status = _str_field(mitigation, "status").lower()
                if not name:
                    errors.append(f"{lid} mitigation missing name")
                if status not in _VALID_MITIGATION_STATUSES:
                    errors.append(
                        f"{lid} mitigation {name or '?'} unhandled (status {status or 'missing'})"
                    )

    edges = chain.get("edges", [])
    if not isinstance(edges, list):
        errors.append("edges is not a list")
        edges = []
    graph: dict[str, list[str]] = {lid: [] for lid in ids}
    undirected: dict[str, set[str]] = {lid: set() for lid in ids}
    valid_edge_count = 0
    for edge in edges:
        if (
            not isinstance(edge, list)
            or len(edge) != 2
            or not isinstance(edge[0], str)
            or not isinstance(edge[1], str)
            or edge[0] not in ids
            or edge[1] not in ids
        ):
            errors.append(f"invalid edge: {edge!r}")
            continue
        src, dst = edge[0], edge[1]
        graph[src].append(dst)
        undirected[src].add(dst)
        undirected[dst].add(src)
        valid_edge_count += 1

    # Multi-link chains must be connected via edges.
    if len(ids) > 1:
        if valid_edge_count == 0:
            errors.append("multi-link chain has no edges connecting links")
        else:
            start = next(iter(sorted(ids)))
            seen_comp: set[str] = {start}
            queue = collections.deque([start])
            while queue:
                cur = queue.popleft()
                for nbr in undirected[cur]:
                    if nbr not in seen_comp:
                        seen_comp.add(nbr)
                        queue.append(nbr)
            disconnected = sorted(ids - seen_comp)
            if disconnected:
                errors.append(
                    f"disconnected link(s) in chain: {', '.join(disconnected)}"
                )

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(node: str) -> None:
        if node in visiting:
            errors.append(f"cycle in chain at {node}")
            return
        if node in visited:
            return
        visiting.add(node)
        for nxt in graph.get(node, []):
            visit(nxt)
        visiting.remove(node)
        visited.add(node)

    for node in sorted(graph):
        visit(node)

    reported_product = product if valid_product else 0.0
    if reported_product < min_reliability:
        errors.append(
            f"chain reliability {reported_product:.2f} below minimum {min_reliability:.2f}"
        )
    return errors, reported_product


def validate_chain_file(
    path: Path | str,
    min_reliability: float = 0.5,
    *,
    ctx: io_utils.DossierContext | None = None,
) -> tuple[list[str], float]:
    chain = ctx.json("chain.json") if ctx is not None else io_utils.load_json(path)
    if chain is None:
        return ["chain.json missing or invalid"], 0.0
    return validate_chain(chain, min_reliability)


# --------------------------------------------------------------------------- init


def cmd_init(args: Any) -> int:
    dest = Path(args.dir).resolve()
    if dest.exists() and not dest.is_dir():
        config.die(f"{dest} exists and is not a directory")
    if dest.exists() and any(dest.iterdir()) and not args.force:
        config.die(f"{dest} is not empty (use --force)")
    dest.mkdir(parents=True, exist_ok=True)
    for sub in ("quarantine", "disclosure", "detection", "90-regression", "lab", "evidence"):
        (dest / sub).mkdir(exist_ok=True)
    (dest / "memory.jsonl").touch()
    copied: list[str] = []
    for name in config.TEMPLATE_FILES:
        src = config.TEMPLATES / name
        if not src.exists():
            continue
        subdir = config.TEMPLATE_SUBDIRS.get(name)
        dst = (dest / subdir / name) if subdir else (dest / name)
        if not dst.exists() or args.force:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            copied.append(name)
    manifest_path = dest / "dossier.json"
    if not manifest_path.exists() or args.force:
        name_val = args.name or dest.name
        manifest: dict[str, Any] = {
            "schema": "metamorph/dossier@1",
            "name": name_val,
            "created": config.now_iso(),
            "tool_version": config.VERSION,
            "target": {"name": "", "build": ""},
            "stages": {key: "pending" for key, _ in config.STAGES},
            "artifacts": [],
            "verdict": {"result": "", "confidence": ""},
            "exploit": {"rung": 0, "reliability": "", "primitive": ""},
        }
        io_utils.atomic_write_json(manifest_path, manifest)
    print(f"dossier: {dest}")
    print(f"templates: {len(copied)}")
    print("next: fill 00-scope.md and target-map.json, then run validate")
    return 0


# --------------------------------------------------------------------------- validate


def parse_novelty_log(text: str) -> tuple[int, set[str]]:
    """Return (rows, sources) from the '## Search log' table.

    Requires non-empty, non-placeholder Source and Query cells, and when the table
    includes Timestamp/Hits columns (>3 cols), requires non-empty non-placeholder
    Timestamp or Hits.
    """
    rows = 0
    sources: set[str] = set()
    in_section = False
    source_idx = 1
    query_idx = 2
    ts_idx: int | None = 3
    hits_idx: int | None = 4
    header_parsed = False

    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("## search log"):
            in_section = True
            continue
        if in_section and stripped.startswith("## "):
            break
        if not in_section or not stripped.startswith("|"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 2:
            continue
        if all(set(c) <= set("-: ") for c in cells):
            continue
        lower_cells = [c.lower() for c in cells]
        if not header_parsed and (
            lower_cells[0] in ("#", "source")
            or ("source" in lower_cells and "query" in lower_cells)
        ):
            header_parsed = True
            for i, col in enumerate(lower_cells):
                if col == "source":
                    source_idx = i
                elif col == "query":
                    query_idx = i
                elif "timestamp" in col or col == "date":
                    ts_idx = i
                elif col == "hits":
                    hits_idx = i
            if len(cells) <= 3:
                ts_idx = None
                hits_idx = None
            continue

        if source_idx >= len(cells) or query_idx >= len(cells):
            continue
        src_val = cells[source_idx]
        qry_val = cells[query_idx]
        if (
            not src_val
            or src_val.lower() == "none"
            or config.has_placeholder(src_val)
            or not qry_val
            or config.has_placeholder(qry_val)
        ):
            continue
        if len(cells) > 3:
            ts_val = cells[ts_idx] if (ts_idx is not None and ts_idx < len(cells)) else ""
            hits_val = cells[hits_idx] if (hits_idx is not None and hits_idx < len(cells)) else ""
            ts_ok = bool(ts_val) and not config.has_placeholder(ts_val)
            hits_ok = bool(hits_val) and not config.has_placeholder(hits_val)
            if not (ts_ok or hits_ok):
                continue
        rows += 1
        for part in _NOVELTY_SPLIT_RE.split(src_val):
            part = part.strip()
            if part:
                sources.add(part.lower())
    return rows, sources


def _load_hypotheses_with_source(
    d: Path | str, *, ctx: io_utils.DossierContext | None = None
) -> tuple[list[dict[str, Any]], str]:
    """Load hypotheses and return (rows, source_relpath), preferring non-empty hypotheses.jsonl."""
    root = Path(d)
    jsonl = root / "hypotheses.jsonl"
    if jsonl.exists():
        rows = io_utils.read_jsonl_rows(jsonl)
        if rows:
            return rows, "hypotheses.jsonl"
    data = ctx.json("hypotheses.json") if ctx is not None else io_utils.load_json(
        root / "hypotheses.json"
    )
    if isinstance(data, dict):
        return [h for h in (data.get("hypotheses") or []) if isinstance(h, dict)], "hypotheses.json"
    return [], "hypotheses.json"


def load_hypotheses(
    d: Path | str, *, ctx: io_utils.DossierContext | None = None
) -> list[dict[str, Any]]:
    """Load hypotheses from hypotheses.jsonl (if non-empty) else hypotheses.json."""
    rows, _ = _load_hypotheses_with_source(d, ctx=ctx)
    return rows


def _has_evidence(ev: Any) -> bool:
    """Return True if hypothesis evidence contains at least one non-empty entry."""
    if isinstance(ev, str):
        return bool(ev.strip())
    if isinstance(ev, list):
        return any(
            (isinstance(x, str) and bool(x.strip()))
            or (isinstance(x, dict) and bool(x))
            for x in ev
        )
    if isinstance(ev, dict):
        return bool(ev)
    return False


def check_dossier(
    d: Path | str,
    strict: bool = False,
    *,
    min_reliability: float = 0.5,
    ctx: io_utils.DossierContext | None = None,
) -> list[config.GateResult]:
    """Evaluate all dossier stage gates using a single cached DossierContext."""
    root = Path(d)
    c = ctx if ctx is not None else io_utils.DossierContext(root)
    results: list[config.GateResult] = []

    def add(gate: str, ok: bool, detail: str) -> None:
        results.append({"gate": gate, "ok": bool(ok), "detail": detail})

    manifest = c.json("dossier.json")
    if not isinstance(manifest, dict) or not (
        manifest.get("name") or manifest.get("schema")
    ):
        add("manifest", False, "missing/invalid dossier.json")
    else:
        art_ok, art_detail = _verify_manifest_artifacts(root, manifest)
        add("manifest", art_ok, art_detail)

    scope = c.text("00-scope.md")
    scope_ok = _has_scope_auth(scope)
    add(
        "scope",
        scope_ok,
        "authorization reference recorded"
        if scope_ok
        else "00-scope.md missing authorization reference or still scaffolded",
    )

    tmap_raw = c.text("target-map.json")
    tmap = c.json("target-map.json")
    tmap_ok = (
        isinstance(tmap, dict)
        and bool(tmap.get("components"))
        and not config.has_placeholder(tmap_raw)
    )
    add(
        "map",
        tmap_ok,
        "components inventoried"
        if tmap_ok
        else "target-map.json has no components or still scaffolded",
    )

    cmap_raw = c.text("cve-map.json")
    cmap = c.json("cve-map.json")
    kev = cmap.get("kev_sweep") if isinstance(cmap, dict) else None
    kev_ok = isinstance(kev, dict) and kev.get("checked") is True
    cmap_clean = not config.has_placeholder(cmap_raw)
    intel_ok = (
        isinstance(cmap, dict)
        and cmap_clean
        and (bool(cmap.get("matches")) or bool(cmap.get("no_match")))
        and kev_ok
    )
    if not isinstance(cmap, dict):
        intel_detail = "cve-map.json invalid"
    elif not cmap_clean:
        intel_detail = "cve-map.json still contains placeholders"
    elif not kev_ok:
        intel_detail = "cve-map.json missing KEV sweep (kev_sweep.checked = true)"
    elif intel_ok:
        intel_detail = "known-CVE pass and KEV sweep recorded"
    else:
        intel_detail = "cve-map.json has neither matches nor no_match entries"
    add("intel", intel_ok, intel_detail)

    prov_raw = c.text("poc-provenance.json")
    prov = c.json("poc-provenance.json")
    digest = c.text("poc-digest.md")
    prov_ok = False
    detail = "poc-provenance.json invalid"
    if isinstance(prov, dict):
        arts = prov.get("artifacts")
        if not isinstance(arts, list):
            arts = []
        if arts:
            bad = [
                a
                for a in arts
                if not (
                    isinstance(a, dict)
                    and config.SHA256_RE.match(_str_field(a, "sha256").lower())
                    and bool(_str_field(a, "source_url"))
                    and not config.has_placeholder(json.dumps(a))
                )
            ]
            prov_ok = not bad and not config.has_placeholder(prov_raw)
            detail = (
                f"{len(arts)} artifact(s) hashed and sourced"
                if prov_ok
                else f"{len(bad) or 1} artifact(s) missing valid sha256/source or scaffolded"
            )
        else:
            prov_ok = bool(digest.strip()) and not config.has_placeholder(digest)
            detail = (
                "no public PoC; digest documents the gap"
                if prov_ok
                else "no artifacts and no completed digest"
            )
    add("provenance", prov_ok, detail)

    rc = c.text("root-cause.md")
    rc_ok = bool(_STATEMENT_HEADING_RE.search(rc)) and not config.has_placeholder(rc)
    add(
        "rootcause",
        rc_ok,
        "falsifiable statement present"
        if rc_ok
        else "root-cause.md missing statement or still scaffolded",
    )

    hyp_rows, hyp_src = _load_hypotheses_with_source(root, ctx=c)
    hyp_raw = c.text(hyp_src)
    hyp_ok = (
        bool(hyp_rows)
        and not config.has_placeholder(hyp_raw)
        and any(
            bool(_str_field(h, "statement"))
            and not config.has_placeholder(_str_field(h, "statement"))
            for h in hyp_rows
        )
    )
    add(
        "hypotheses",
        hyp_ok,
        "at least one testable hypothesis"
        if hyp_ok
        else f"{hyp_src} missing a testable hypothesis or still scaffolded",
    )

    lab = c.text("lab-validation.md")
    lab_ok = (
        all(k in lab for k in ("## Environment", "## Reproducer", "## Reliability"))
        and "Success rate:" in lab
        and not config.has_placeholder(lab)
    )
    add(
        "validation",
        lab_ok,
        "environment + reproducer + reliability"
        if lab_ok
        else "lab-validation.md incomplete (needs environment, reproducer, reliability, no placeholders)",
    )

    nov = c.text("novelty-dossier.md")
    rows, sources = parse_novelty_log(nov)
    nov_ok = (
        rows >= config.NOVELTY_ROWS_MIN
        and len(sources) >= config.NOVELTY_SOURCES_MIN
        and _NOVELTY_RESULT_RE.search(nov) is not None
        and not config.has_placeholder(nov)
    )
    add(
        "novelty",
        nov_ok,
        f"{rows} queries across {len(sources)} sources"
        if nov_ok
        else (
            f"novelty log has {rows} rows / {len(sources)} sources "
            f"(need {config.NOVELTY_ROWS_MIN}/{config.NOVELTY_SOURCES_MIN}) or still scaffolded"
        ),
    )

    cve_raw = c.text("cve-request.json")
    cve = c.json("cve-request.json")
    cve_ok = False
    if (
        isinstance(cve, dict)
        and not config.has_placeholder(cve_raw)
        and cve.get("dataType") == "CVE_RECORD"
        and cve.get("dataVersion") == "5.1"
    ):
        meta = cve.get("cveMetadata")
        containers = cve.get("containers")
        cna = containers.get("cna") if isinstance(containers, dict) else None
        if isinstance(meta, dict) and isinstance(cna, dict):
            cve_id = _str_field(meta, "cveId")
            affected = cna.get("affected")
            cve_ok = bool(cve_id) and isinstance(affected, list) and bool(affected)
    # If an advisory draft exists in disclosure/advisory.md or root advisory.md, verify it is completed.
    adv_candidates = [
        p for p in (root / "disclosure" / "advisory.md", root / "advisory.md") if p.is_file()
    ]
    adv_ok = True
    if adv_candidates:
        adv_ok = any(
            bool(io_utils.read_text(p).strip())
            and not config.has_placeholder(io_utils.read_text(p))
            for p in adv_candidates
        )
    disclosure_ok = cve_ok and adv_ok
    add(
        "disclosure",
        disclosure_ok,
        "CVE 5.1 request populated"
        if disclosure_ok
        else "cve-request.json or advisory missing fields or still scaffolded",
    )

    if strict:
        det_ok, det_count = _has_non_placeholder_files(root / "detection")
        reg_ok = (root / "90-regression").is_dir() and any(
            p.is_file() and not p.is_symlink() for p in (root / "90-regression").glob("*")
        )
        add(
            "harden",
            det_ok and reg_ok,
            f"detections ({det_count}) + regression present"
            if det_ok and reg_ok
            else "strict: detection/ lacks non-placeholder rule or 90-regression/ empty",
        )

        weapon = c.text("weaponization.md")
        weapon_ok = (
            _section_has_content(weapon, "Burn list", require_table=True, min_filled_cells=2)
            and _section_has_content(weapon, "ATT&CK map", require_table=True, min_filled_cells=2)
            and not config.has_placeholder(weapon)
        )
        add(
            "weapon",
            weapon_ok,
            "burn list + ATT&CK map declared"
            if weapon_ok
            else "strict: weaponization.md missing burn list / ATT&CK map rows or still scaffolded",
        )

        rel_ok, rel_detail = _reliability_passes(lab)
        add("reliability", rel_ok, rel_detail)

        cvss_ok, cvss_detail = _has_valid_cvss4(cve, cve_raw)
        add("cvss", cvss_ok, cvss_detail)

        chain_errors, chain_rel = validate_chain_file(
            root / "chain.json", min_reliability, ctx=c
        )
        add(
            "chain",
            not chain_errors,
            f"typed chain valid, reliability {chain_rel:.2f}"
            if not chain_errors
            else "chain: " + "; ".join(chain_errors[:3]),
        )

        from . import traps

        trap_ok, trap_detail = traps.trap_gate(root, ctx=c)
        add("traps", trap_ok, trap_detail)

    return results


def print_results(results: list[config.GateResult]) -> int:
    width = max((len(r["gate"]) for r in results), default=10)
    failed = 0
    for r in results:
        status = "PASS" if r["ok"] else "FAIL"
        if not r["ok"]:
            failed += 1
        print(f"  {r['gate']:<{width}}  {status}  {r['detail']}")
    print(f"\n{len(results) - failed}/{len(results)} gates passed")
    return failed


def cmd_validate(args: Any) -> int:
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        config.die(f"not a dossier: {d}")
    print(f"validating {d.resolve()}")
    failed = print_results(check_dossier(d, strict=args.strict))
    return 1 if failed else 0


# --------------------------------------------------------------------------- campaign


def ensure_stages(manifest: dict[str, Any]) -> dict[str, str]:
    stages = manifest.setdefault("stages", {})
    if not isinstance(stages, dict):
        stages = {}
        manifest["stages"] = stages
    for key, _ in config.STAGES:
        stages.setdefault(key, "pending")
    return stages


def _build_stage_rows(
    by_gate: dict[str, config.GateResult], stages: dict[str, str]
) -> list[config.StageRow]:
    rows: list[config.StageRow] = []
    for key, name in config.STAGES:
        missing = [
            g for g in config.STAGE_GATES[key] if not (g in by_gate and by_gate[g]["ok"])
        ]
        rows.append(
            {
                "key": key,
                "name": name,
                "status": str(stages.get(key, "pending")),
                "ready": not missing,
                "missing": missing,
            }
        )
    return rows


def stage_rows(
    d: Path | str, *, ctx: io_utils.DossierContext | None = None
) -> list[config.StageRow]:
    """Evaluate every stage against current artifacts (single cached pass)."""
    root = Path(d)
    c = ctx if ctx is not None else io_utils.DossierContext(root)
    results = check_dossier(root, strict=True, ctx=c)
    by_gate = {r["gate"]: r for r in results}
    manifest = c.json("dossier.json")
    manifest_dict = manifest if isinstance(manifest, dict) else {}
    stages = ensure_stages(dict(manifest_dict))
    return _build_stage_rows(by_gate, stages)


def write_manifest(d: Path | str, manifest: dict[str, Any]) -> None:
    manifest_path = Path(d) / "dossier.json"
    io_utils.atomic_write_json(manifest_path, manifest)


def cmd_status(args: Any) -> int:
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        config.die(f"not a dossier: {d}")
    rows = stage_rows(d)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print(f"{'ID':<4} {'STAGE':<10} {'STATUS':<11} MISSING GATES")
    for r in rows:
        missing_str = ", ".join(r["missing"]) or "ready"
        print(f"{r['key']:<4} {r['name']:<10} {r['status']:<11} {missing_str}")
    done = sum(1 for r in rows if r["status"] == "complete")
    current_name = next((r["name"] for r in rows if r["status"] != "complete"), "done")
    print(f"\n{done}/{len(rows)} stages complete. Current: {current_name}")
    return 0


def cmd_next(args: Any) -> int:
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        config.die(f"not a dossier: {d}")
    rows = stage_rows(d)
    current = next((r for r in rows if r["status"] != "complete"), None)
    if current is None:
        print("all stages complete")
        return 0
    print(f"stage: {current['name']} ({current['key']})")
    if current["ready"]:
        print(f"gates: ready; run `metamorph run {d}` to advance")
        return 0
    print(f"blocked by: {', '.join(current['missing'])}")
    return 1


def cmd_run(args: Any) -> int:
    d = Path(args.dir)
    manifest_path = d / "dossier.json"
    if not manifest_path.exists():
        config.die(f"not a dossier: {d}")
    with io_utils.file_lock(manifest_path):
        try:
            manifest = io_utils.load_json_strict(manifest_path, "dossier.json")
        except ValueError as exc:
            config.die(str(exc), 2)
        stages = ensure_stages(manifest)
        # Evaluate gates once outside the loop (only dossier.json changes per step).
        ctx = io_utils.DossierContext(d)
        results = check_dossier(d, strict=True, ctx=ctx)
        by_gate = {r["gate"]: r for r in results}
        advanced = 0
        while True:
            rows = _build_stage_rows(by_gate, stages)
            current = next((r for r in rows if r["status"] != "complete"), None)
            if current is None:
                print("all stages complete")
                break
            if not current["ready"]:
                stages[current["key"]] = "blocked"
                write_manifest(d, manifest)
                print(
                    f"stage {current['name']} ({current['key']}) blocked by: "
                    f"{', '.join(current['missing'])}"
                )
                return 1
            if args.dry_run:
                print(f"stage {current['name']} ({current['key']}) ready")
                return 0
            stages[current["key"]] = "complete"
            history = manifest.setdefault("history", [])
            if isinstance(history, list):
                history.append(
                    {"stage": current["key"], "at": config.now_iso(), "action": "complete"}
                )
            write_manifest(d, manifest)
            print(f"stage {current['name']} ({current['key']}) complete")
            advanced += 1
            if not args.all:
                break
    print(f"{advanced} stage(s) advanced")
    return 0


# --------------------------------------------------------------------------- render


def flatten_manifest(manifest: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}

    def walk(prefix: str, obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(f"{prefix}.{k}" if prefix else str(k), v)
        elif isinstance(obj, list):
            out[prefix] = json.dumps(obj)
        else:
            out[prefix] = "" if obj is None else str(obj)

    walk("", manifest or {})
    return out


def cmd_render(args: Any) -> int:
    d = Path(args.dir)
    manifest_path = d / "dossier.json"
    if not manifest_path.exists():
        config.die(f"not a dossier: {d}")
    try:
        manifest = io_utils.load_json_strict(manifest_path, "dossier.json")
    except ValueError as exc:
        config.die(str(exc), 2)

    raw_tmpl = str(args.template or "")
    if (
        not raw_tmpl
        or "/" in raw_tmpl
        or "\\" in raw_tmpl
        or raw_tmpl in (".", "..")
        or Path(raw_tmpl).is_absolute()
        or Path(raw_tmpl).name != raw_tmpl
    ):
        config.die(f"invalid template name (must be a bare filename): {raw_tmpl}", 2)
    filename = raw_tmpl if raw_tmpl.endswith((".md", ".json")) else raw_tmpl + ".md"
    template = config.TEMPLATES / filename
    if not io_utils._inside(config.TEMPLATES, template) or not template.is_file():
        config.die(f"unknown template: {args.template}")

    text = template.read_text(encoding="utf-8")
    values = flatten_manifest(manifest)
    values.update({"date": config.now_iso(), "tool_version": config.VERSION})
    is_json_tmpl = template.suffix.lower() == ".json"

    def sub(match: re.Match[str]) -> str:
        key = match.group(1).strip()
        if key not in values:
            return match.group(0)
        val = values[key]
        if is_json_tmpl:
            # Escape string contents safely for JSON string interpolation.
            return json.dumps(val)[1:-1]
        return val

    rendered = _TEMPLATE_VAR_RE.sub(sub, text)
    out = Path(args.output) if args.output else (d / "disclosure" / template.name)
    io_utils.atomic_write_text(out, rendered)
    print(f"rendered: {out}")
    return 0


# --------------------------------------------------------------------------- chain & portfolio


def cmd_chain(args: Any) -> int:
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        config.die(f"not a dossier: {d}")
    chain = io_utils.load_json(d / "chain.json")
    if chain is None:
        errors, product = ["chain.json missing or invalid"], 0.0
    else:
        errors, product = validate_chain(chain, args.min_reliability)
    report = {
        "schema": "metamorph/chain-report@1",
        "generated_at": config.now_iso(),
        "reliability": product,
        "min_reliability": args.min_reliability,
        "pass": not errors,
        "errors": errors,
        "links": chain.get("links", []) if isinstance(chain, dict) else [],
    }
    io_utils.atomic_write_json(d / "chain-report.json", report)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if not errors else 1
    print(f"chain reliability: {product:.2f} (minimum {args.min_reliability:.2f})")
    if errors:
        print("REJECT")
        for error in errors:
            print(f"  - {error}")
        return 1
    print(f"PASS: {len(report['links'])} link(s), all consumers, mitigations, and edges valid")
    return 0


def hypothesis_ev(hypothesis: dict[str, Any]) -> float:
    try:
        p = float(hypothesis.get("probability", 0.5))
        impact = float(hypothesis.get("impact", 3))
        reliability = float(hypothesis.get("reliability", 0.5))
        cost = float(hypothesis.get("cost_hours", 1.0))
    except (TypeError, ValueError):
        return 0.0
    cost = max(cost, 0.1)
    return p * impact * reliability / cost


def cmd_hypotheses(args: Any) -> int:
    d = Path(args.dir)
    rows = load_hypotheses(d)
    if not rows:
        config.die(f"no hypotheses found in {d}", 2)
    for row in rows:
        row["ev"] = round(hypothesis_ev(row), 3)
    if args.status:
        rows = [
            r for r in rows if str(r.get("status", "")).lower() == args.status.lower()
        ]
    rows.sort(key=lambda r: r["ev"], reverse=True)
    top_n = max(0, int(args.top))
    rows = rows[:top_n]
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print(f"{'ID':<8} {'STATUS':<10} {'P':<6} {'EV':<6} {'IMP':<4} STATEMENT")
    for row in rows:
        print(
            f"{str(row.get('id', ''))[:8]:<8} "
            f"{str(row.get('status', 'open'))[:10]:<10} "
            f"{row.get('probability', '')!s:<6} "
            f"{row['ev']!s:<6} "
            f"{row.get('impact', '')!s:<4} "
            f"{str(row.get('statement', ''))[:70]}"
        )
    return 0


# --------------------------------------------------------------------------- verify


def run_verify(
    d: Path | str, min_reliability: float = 0.5
) -> dict[str, Any]:
    """Run adversarial verification over a dossier; returns the report dict."""
    root = Path(d)
    ctx = io_utils.DossierContext(root)
    results = check_dossier(root, strict=True, min_reliability=min_reliability, ctx=ctx)
    vetoes: list[dict[str, Any]] = [
        {"gate": r["gate"], "detail": r["detail"]} for r in results if not r["ok"]
    ]
    checks = [{"check": r["gate"], "ok": r["ok"], "detail": r["detail"]} for r in results]

    hypotheses = load_hypotheses(root, ctx=ctx)
    confirmed = [
        h for h in hypotheses if _str_field(h, "status").lower() == "confirmed"
    ]
    evidence_missing = [
        str(h.get("id") or "?") for h in confirmed if not _has_evidence(h.get("evidence"))
    ]
    if evidence_missing:
        vetoes.append(
            {
                "gate": "hypothesis evidence",
                "detail": "confirmed without evidence: " + ", ".join(evidence_missing),
            }
        )

    novelty = ctx.text("novelty-dossier.md")
    prior_ok = _section_has_content(
        novelty, "Nearest prior art", require_table=False, min_filled_cells=2
    )
    if not prior_ok:
        vetoes.append(
            {
                "gate": "prior art",
                "detail": "novelty dossier has no populated Nearest prior art section",
            }
        )

    chain_errors, chain_rel = validate_chain_file(
        root / "chain.json", min_reliability, ctx=ctx
    )
    if chain_errors and not any(v.get("gate") == "chain" for v in vetoes):
        vetoes.append({"gate": "chain", "detail": "; ".join(chain_errors[:3])})

    return {
        "schema": "metamorph/verifier-report@1",
        "generated_at": config.now_iso(),
        "verdict": "PASS" if not vetoes else "REJECT",
        "chain_reliability": chain_rel,
        "vetoes": vetoes,
        "checks": checks,
    }


def cmd_verify(args: Any) -> int:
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
    report = run_verify(d, min_reliability=args.min_reliability)
    if not no_write:
        dest = Path(out_target) if out_target is not None else (d / "verifier-report.json")
        io_utils.atomic_write_json(dest, report)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"verdict: {report['verdict']}")
        print(f"chain reliability: {report['chain_reliability']:.2f}")
        for veto in report["vetoes"]:
            print(f"  VETO {veto['gate']:<18} {veto['detail']}")
        if not report["vetoes"]:
            print("all adversarial checks passed")
    return 0 if not report["vetoes"] else 1


# --------------------------------------------------------------------------- memory


def cmd_memory(args: Any) -> int:
    d = Path(args.dir)
    if args.add:
        if not d.is_dir():
            config.die(f"directory does not exist: {d}")
        kind, text = args.add
        io_utils.append_memory(d, kind, text, source="operator")
        print(f"remembered: {kind}: {text}")
        return 0
    if args.limit < 0:
        config.die("--limit must be >= 0", 2)
    rows = io_utils.read_jsonl_rows(
        d / "memory.jsonl",
        query=args.query,
        kind=args.kind,
        limit=args.limit,
    )
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for row in rows:
        print(f"{row.get('at', '')}  {row.get('kind', '')!s:<10}  {row.get('text', '')}")
    print(f"\n{len(rows)} entr(ies)")
    return 0


# --------------------------------------------------------------------------- audit & score


def cmd_audit(args: Any) -> int:
    """Strict offensive-quality audit of a dossier. Weighted, fail-closed."""
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        config.die(f"not a dossier: {d}")
    ctx = io_utils.DossierContext(d)
    manifest = ctx.json("dossier.json")
    manifest_dict = manifest if isinstance(manifest, dict) else {}
    hypotheses, hyp_src = _load_hypotheses_with_source(d, ctx=ctx)
    hyp_raw = ctx.text(hyp_src)
    scope = ctx.text("00-scope.md")
    root = ctx.text("root-cause.md")
    lab = ctx.text("lab-validation.md")
    weapon = ctx.text("weaponization.md")
    novelty = ctx.text("novelty-dossier.md")

    criteria: list[dict[str, Any]] = []

    def add(name: str, weight: int, ok: bool, detail: str) -> None:
        criteria.append({"check": name, "weight": weight, "ok": bool(ok), "detail": detail})

    add(
        "authorization",
        10,
        _has_scope_auth(scope),
        "scope reference present" if scope else "scope missing",
    )
    add(
        "root cause",
        10,
        bool(_STATEMENT_HEADING_RE.search(root)) and not config.has_placeholder(root),
        "falsifiable statement" if root else "root-cause.md missing",
    )

    hyp_clean = not config.has_placeholder(hyp_raw)
    primitives = sorted(
        {
            _str_field(h, "primitive")
            for h in hypotheses
            if _str_field(h, "primitive")
            and "|" not in _str_field(h, "primitive")
            and not config.has_placeholder(_str_field(h, "primitive"))
        }
    )
    add(
        "primitive named",
        10,
        bool(primitives) and hyp_clean,
        ", ".join(primitives) if (primitives and hyp_clean) else "none",
    )

    rung = _parse_rung(manifest_dict, lab)
    add("exploit rung>=2", 15, rung >= 2, f"rung {rung} (crash=0, primitive=2, execution=3)")

    rel_ok, rel_detail = _reliability_passes(lab)
    add("reliability N>=20", 15, rel_ok, rel_detail)

    weapon_clean = not config.has_placeholder(weapon)
    add(
        "burn list",
        10,
        weapon_clean
        and _section_has_content(weapon, "Burn list", require_table=True, min_filled_cells=2),
        "weaponization.md",
    )
    add(
        "ATT&CK map",
        10,
        weapon_clean
        and _section_has_content(weapon, "ATT&CK map", require_table=True, min_filled_cells=2),
        "weaponization.md",
    )

    det_ok, det_count = _has_non_placeholder_files(d / "detection")
    add("detections", 10, det_ok, f"{det_count} non-placeholder file(s)")

    rows, sources = parse_novelty_log(novelty)
    nov_ok = (
        rows >= config.NOVELTY_ROWS_MIN
        and len(sources) >= config.NOVELTY_SOURCES_MIN
        and not config.has_placeholder(novelty)
    )
    add("novelty sweep", 10, nov_ok, f"{rows} rows / {len(sources)} sources")

    score = sum(int(c["weight"]) for c in criteria if c["ok"])
    total = sum(int(c["weight"]) for c in criteria)
    result = {
        "dossier": str(d.resolve()),
        "score": score,
        "total": total,
        "min_score": args.min_score,
        "pass": score >= args.min_score,
        "criteria": criteria,
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"audit {d.resolve()}")
        for c in criteria:
            pts = c["weight"] if c["ok"] else 0
            status = "PASS" if c["ok"] else "FAIL"
            print(f"  {c['check']:<18} {pts:2d}/{c['weight']:2d}  {status}  {c['detail']}")
        print(f"\nscore {score}/{total} (minimum {args.min_score})")
    return 0 if result["pass"] else 1


def cmd_score(args: Any) -> int:
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        config.die(f"not a dossier: {d}")
    ctx = io_utils.DossierContext(d)
    manifest = ctx.json("dossier.json")
    manifest_dict = manifest if isinstance(manifest, dict) else {}
    raw_stages = manifest_dict.get("stages")
    stages = raw_stages if isinstance(raw_stages, dict) else {}
    complete = sum(1 for key in config.STAGE_KEYS if stages.get(key) == "complete")
    total = len(config.STAGES)

    lab = ctx.text("lab-validation.md")
    parsed_rate = _parse_success_rate(lab)
    reliability: float | None = None
    if parsed_rate is not None and parsed_rate[1] > 0:
        successes, runs = parsed_rate
        reliability = max(0.0, min(1.0, successes / runs))

    nov = ctx.text("novelty-dossier.md")
    conf = _parse_confidence(nov)

    score = (complete / total) * 70.0
    if reliability is not None:
        score += reliability * 20.0
    score += {"high": 10.0, "medium": 6.0, "low": 2.0}[conf]
    print(
        json.dumps(
            {
                "dossier": str(d),
                "stages_complete": f"{complete}/{total}",
                "reliability": reliability,
                "novelty_confidence": conf,
                "score": round(min(score, 100.0), 1),
                "note": "heuristic: stage completeness 70, reliability 20, novelty confidence 10",
            },
            indent=2,
        )
    )
    return 0
