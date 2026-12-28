"""Dossier initialization, gates, chain validation, campaign state, audit, verify, score, render."""

from __future__ import annotations

import collections
import contextlib
import json
import math
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import config, cvss4, io_utils

if TYPE_CHECKING:
    from . import models

# Precompiled regexes shared across validate / audit / verify / score.
_SCOPE_AUTH_RE = re.compile(r"Authorization reference[^:\n]*:[ \t]*\S")
_STATEMENT_HEADING_RE = re.compile(r"^## Statement\b", re.MULTILINE)
_NOVELTY_RESULT_RE = re.compile(r"Result:\s*`?[^`\n\r]*\S", re.IGNORECASE)
_NOVELTY_SPLIT_RE = re.compile(r"[,/]| and ")
_SUCCESS_RATE_RE = re.compile(r"Success rate:\s*`?(\d+)\s*/\s*(\d+)`?")
_RUNG_RE = re.compile(r"Rung:\s*`?(\d+)`?", re.IGNORECASE)
_CONFIDENCE_RE = re.compile(r"Confidence:\s*`?(high|medium|low)`?", re.IGNORECASE)
_CVSS4_VECTOR_RE = re.compile(
    r"^CVSS:4\.0/"
    r"AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/"
    r"VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN]"
    r"(?:/(?:E:[XAPU]|CR:[XHML]|IR:[XHML]|AR:[XHML]|"
    r"MAV:[XNALP]|MAC:[XLH]|MAT:[XNP]|MPR:[XNLH]|MUI:[XNPA]|"
    r"MVC:[XHLN]|MVI:[XHLN]|MVA:[XHLN]|MSC:[XHLN]|MSI:[XSHLN]|MSA:[XSHLN]|"
    r"S:[XNP]|AU:[XNY]|R:[XAUI]|V:[XDC]|RE:[XLMH]|"
    r"U:(?:X|Clear|Green|Amber|Red)))*$"
)
_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")
_UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)\|")

_VALID_MITIGATION_STATUSES: frozenset[str] = frozenset({
    "bypassed",
    "accepted",
    "not-present",
    "not-present-in-build",
})
_VALID_CVSS4_SEVERITIES: frozenset[str] = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
_PLACEHOLDER_CELL_TOKENS: frozenset[str] = frozenset({
    "",
    "-",
    "--",
    "---",
    "tbd",
    "n/a",
    "na",
    "todo",
    "pending",
    "...",
})
_INIT_PROFILES: tuple[str, ...] = ("generic", "web", "binary", "kernel", "cloud", "api")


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


def _split_md_row(stripped_line: str) -> list[str]:
    """Split a markdown table row on unescaped `|` delimiters and unescape `\\|`."""
    inner = stripped_line
    if inner.startswith("|"):
        inner = inner[1:]
    if inner.endswith("|") and not inner.endswith("\\|"):
        inner = inner[:-1]
    return [c.replace("\\|", "|").strip() for c in _UNESCAPED_PIPE_RE.split(inner)]


def _is_filled_cell(cell: str) -> bool:
    cleaned = cell.strip()
    if not cleaned:
        return False
    if cleaned.lower() in _PLACEHOLDER_CELL_TOKENS:
        return False
    return not config.has_placeholder(cleaned)


def _table_has_filled_row(section_body: str, *, min_filled_cells: int = 2) -> bool:
    """Return True if a markdown table in `section_body` has >= 1 filled non-placeholder data row."""
    seen_header = False
    in_fence = False
    for line in section_body.splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            seen_header = False
            continue
        if in_fence:
            continue
        if not stripped.startswith("|"):
            seen_header = False
            continue
        cells = _split_md_row(stripped)
        if not cells:
            continue
        if all(set(c) <= set("-: ") for c in cells):
            seen_header = True
            continue
        if not seen_header:
            seen_header = True
            continue
        filled = [c for c in cells if _is_filled_cell(c)]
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


def _expected_cvss4_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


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
        if not isinstance(vec, str) or not vec.strip():
            return (
                False,
                "strict: CVSS 4.0 vectorString invalid (must specify all 11 base metrics: "
                "AV/AC/AT/PR/UI/VC/VI/VA/SC/SI/SA)",
            )
        try:
            computed = cvss4.calculate_cvss4(vec)
        except ValueError as exc:
            return False, f"strict: CVSS 4.0 vectorString invalid ({exc})"
        score = cvss.get("baseScore")
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return False, "strict: CVSS 4.0 baseScore missing or non-numeric"
        if not math.isfinite(score) or score <= 0.0 or score > 10.0:
            return False, f"strict: CVSS 4.0 baseScore must be in (0, 10] (found {score})"
        computed_score = float(computed["score"])
        computed_sev = str(computed["severity"])
        if computed_score <= 0.0 or computed_sev not in _VALID_CVSS4_SEVERITIES:
            return (
                False,
                f"strict: CVSS 4.0 vectorString computes to {computed_score:.1f} {computed_sev} "
                "(must be > 0.0)",
            )
        if abs(float(score) - computed_score) > 0.1 + 1e-9:
            return (
                False,
                f"strict: CVSS 4.0 baseScore {float(score):.1f} disagrees with computed "
                f"MacroVector score {computed_score:.1f} ({computed_sev}) for {computed['vector']}",
            )
        severity = cvss.get("baseSeverity")
        if not isinstance(severity, str) or severity not in _VALID_CVSS4_SEVERITIES:
            return (
                False,
                "strict: CVE 5.1 cvssV4_0 requires baseSeverity in "
                "LOW|MEDIUM|HIGH|CRITICAL",
            )
        expected_sev = _expected_cvss4_severity(float(score))
        if severity != expected_sev or severity != computed_sev:
            return (
                False,
                f"strict: CVSS 4.0 baseSeverity {severity} disagrees with computed "
                f"{computed_score:.1f} {computed_sev} (baseScore {float(score):.1f})",
            )
        return (
            True,
            f"CVSS 4.0 vector, baseScore {float(score):.1f}, and baseSeverity {severity} valid "
            f"(computed {computed_score:.1f} {computed_sev}, MV {computed['macro_vector']})",
        )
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


def _validate_chain_links(
    links: list[Any], errors: list[str]
) -> tuple[set[str], float, bool]:
    ids: set[str] = set()
    product = 1.0
    valid_product = True
    valid_statuses = ", ".join(sorted(_VALID_MITIGATION_STATUSES))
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
        errors.extend(
            f"{lid} missing {field}"
            for field in ("layer", "boundary", "primitive", "consumer", "detection")
            if not _str_field(link, field)
        )
        raw_rel = link.get("reliability")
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
                        f"{lid} mitigation {name or '?'} unhandled (status {status or 'missing'}; "
                        f"expected one of: {valid_statuses})"
                    )
    return ids, product, valid_product


def _validate_chain_edges(
    edges_raw: Any, ids: set[str], errors: list[str]
) -> dict[str, list[str]]:
    if not isinstance(edges_raw, list):
        errors.append("edges is not a list")
        edges: list[Any] = []
    else:
        edges = edges_raw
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
    return graph


def _detect_chain_cycles(graph: dict[str, list[str]], errors: list[str]) -> None:
    """Iterative 3-color DFS cycle detection (safe for 2,000+ node chains without RecursionError)."""
    # color: 0 = unvisited, 1 = visiting (on stack), 2 = visited
    color: dict[str, int] = dict.fromkeys(graph, 0)
    for start in sorted(graph):
        if color[start] != 0:
            continue
        color[start] = 1
        stack: list[tuple[str, int]] = [(start, 0)]
        while stack:
            node, idx = stack[-1]
            neighbors = graph[node]
            if idx < len(neighbors):
                stack[-1] = (node, idx + 1)
                nxt = neighbors[idx]
                nxt_color = color.get(nxt, 0)
                if nxt_color == 1:
                    errors.append(f"cycle in chain at {nxt}")
                elif nxt_color == 0:
                    color[nxt] = 1
                    stack.append((nxt, 0))
            else:
                color[node] = 2
                stack.pop()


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

    ids, product, valid_product = _validate_chain_links(links, errors)
    graph = _validate_chain_edges(chain.get("edges", []), ids, errors)
    _detect_chain_cycles(graph, errors)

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


def _apply_init_profile(
    dest: Path, profile: str, manifest: dict[str, Any], target_name: str
) -> None:
    """Tailor target-map.json, hypotheses.json, and weaponization.md for `--profile`."""
    if profile == "generic":
        return

    tmap_path = dest / "target-map.json"
    tmap = io_utils.load_json(tmap_path)
    if isinstance(tmap, dict):
        if target_name and isinstance(tmap.get("target"), dict):
            tmap["target"]["name"] = target_name
        if profile == "binary":
            tmap["surfaces"] = [
                {
                    "kind": "binary",
                    "endpoint": "REPLACE (stdin / file / IPC / socket parser)",
                    "auth": "none",
                    "inputs": ["REPLACE"],
                    "parser": "REPLACE",
                    "reachability": "local or network binary input",
                }
            ]
        elif profile == "kernel":
            tmap["surfaces"] = [
                {
                    "kind": "syscall",
                    "endpoint": "REPLACE (ioctl / netlink / bpf / filesystem entry)",
                    "auth": "unprivileged-local",
                    "inputs": ["REPLACE"],
                    "parser": "REPLACE",
                    "reachability": "local userland to kernel boundary",
                }
            ]
            tmap["mitigations"] = {
                "kaslr": None,
                "smep": None,
                "smap": None,
                "kcfi": None,
                "random_kmalloc_caches": None,
                "slab_buckets": None,
                "userfaultfd": None,
                "io_uring_disabled": None,
            }
        elif profile in ("web", "api"):
            tmap["surfaces"] = [
                {
                    "kind": "http" if profile == "web" else "api",
                    "base_url": "https://REPLACE",
                    "endpoint": "/api/REPLACE" if profile == "api" else "/REPLACE",
                    "auth": "none",
                    "inputs": ["REPLACE"],
                    "parser": "JSON/HTTP" if profile == "api" else "HTTP/HTML",
                    "reachability": "pre-auth network",
                }
            ]
            tmap["mitigations"] = {
                "csp": None,
                "csrf": None,
                "same_site_cookies": None,
                "cors": None,
                "waf": None,
                "rate_limit": None,
                "authz_enforcement": None,
                "schema_validation": None,
            }
        elif profile == "cloud":
            tmap["surfaces"] = [
                {
                    "kind": "cloud-iam",
                    "endpoint": "REPLACE (IAM / STS / K8s API / metadata boundary)",
                    "auth": "workload-identity",
                    "inputs": ["REPLACE"],
                    "parser": "REPLACE",
                    "reachability": "tenant or workload control plane",
                }
            ]
            tmap["mitigations"] = {
                "imdsv2": None,
                "least_privilege_iam": None,
                "workload_identity": None,
                "vpc_egress_filter": None,
                "audit_logging": None,
                "ca_token_protection": None,
            }
        io_utils.atomic_write_json(tmap_path, tmap, mode=0o600)

    hyp_path = dest / "hypotheses.json"
    hyp = io_utils.load_json(hyp_path)
    if isinstance(hyp, dict) and isinstance(hyp.get("hypotheses"), list) and hyp["hypotheses"]:
        first_h = hyp["hypotheses"][0]
        if isinstance(first_h, dict) and isinstance(tmap, dict) and isinstance(tmap.get("mitigations"), dict):
            first_h["mitigations"] = dict(tmap["mitigations"])
            if target_name:
                first_h["target"] = target_name
            io_utils.atomic_write_json(hyp_path, hyp, mode=0o600)

    weapon_path = dest / "weaponization.md"
    if weapon_path.is_file() and profile in ("web", "api", "kernel", "cloud"):
        wtext = io_utils.read_text(weapon_path)
        profile_controls: dict[str, str] = {
            "web": (
                "| WAF / Bot gate | REPLACE | REPLACE | REPLACE |\n"
                "| CSP / CORS / SameSite | REPLACE | REPLACE | REPLACE |\n"
                "| SIEM / HTTP access logs | REPLACE | REPLACE | REPLACE |"
            ),
            "api": (
                "| API gateway / rate limiter | REPLACE | REPLACE | REPLACE |\n"
                "| AuthZ / token binding | REPLACE | REPLACE | REPLACE |\n"
                "| SIEM / audit logs | REPLACE | REPLACE | REPLACE |"
            ),
            "kernel": (
                "| KASLR / SMEP / SMAP / kCFI | REPLACE | REPLACE | REPLACE |\n"
                "| SELinux / AppArmor / seccomp | REPLACE | REPLACE | REPLACE |\n"
                "| eBPF / auditd telemetry | REPLACE | REPLACE | REPLACE |"
            ),
            "cloud": (
                "| CloudTrail / Audit Logs | REPLACE | REPLACE | REPLACE |\n"
                "| GuardDuty / CNAPP / Defender | REPLACE | REPLACE | REPLACE |\n"
                "| Conditional Access / CAE / SCP | REPLACE | REPLACE | REPLACE |"
            ),
        }
        old_evasion_rows = (
            "| AV | REPLACE | REPLACE | REPLACE |\n"
            "| EDR (userland hooks) | REPLACE | REPLACE | REPLACE |\n"
            "| AMSI (if Windows) | REPLACE | REPLACE | REPLACE |\n"
            "| ETW (if Windows) | REPLACE | REPLACE | REPLACE |\n"
            "| NDR / egress filter | REPLACE | REPLACE | REPLACE |"
        )
        replacement_rows = profile_controls.get(profile)
        if replacement_rows and old_evasion_rows in wtext:
            io_utils.atomic_write_text(
                weapon_path, wtext.replace(old_evasion_rows, replacement_rows), mode=0o600
            )
    _ = manifest


def _render_known_init_vars(path: Path, values: dict[str, str]) -> None:
    """Substitute only populated manifest variables on `init` while preserving REPLACE markers."""
    text = io_utils.read_text(path)
    if "{{" not in text:
        return
    is_json = path.suffix.lower() == ".json"

    def sub(match: re.Match[str]) -> str:
        key = match.group(1).strip()
        val = values.get(key)
        if not val:
            return match.group(0)
        return json.dumps(val)[1:-1] if is_json else val

    updated = _TEMPLATE_VAR_RE.sub(sub, text)
    if updated != text:
        io_utils.atomic_write_text(path, updated, mode=0o600)


def cmd_init(args: Any) -> int:
    import shutil

    dest = Path(args.dir).resolve()
    if dest.exists() and not dest.is_dir():
        config.die(f"{dest} exists and is not a directory")
    if dest.exists() and any(dest.iterdir()) and not args.force:
        config.die(f"{dest} is not empty (use --force)")
    profile = str(getattr(args, "profile", None) or "generic").lower()
    if profile not in _INIT_PROFILES:
        config.die(
            f"unknown --profile: {profile} (choose {', '.join(_INIT_PROFILES)})", 2
        )
    target_name = str(getattr(args, "target", None) or "").strip()

    io_utils.ensure_private_dir(dest)
    for sub in ("quarantine", "disclosure", "detection", "90-regression", "lab", "evidence"):
        io_utils.ensure_private_dir(dest / sub)
    mem_file = dest / "memory.jsonl"
    mem_file.touch()
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(mem_file, 0o600)

    copied: list[str] = []
    copied_paths: list[Path] = []
    for name in config.TEMPLATE_FILES:
        src = config.TEMPLATES / name
        if not src.exists():
            continue
        subdir = config.TEMPLATE_SUBDIRS.get(name)
        dst = (dest / subdir / name) if subdir else (dest / name)
        if not dst.exists() or args.force:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            if os.name == "posix":
                with contextlib.suppress(OSError):
                    os.chmod(dst, 0o600)
            copied.append(name)
            copied_paths.append(dst)

    manifest_path = dest / "dossier.json"
    name_val = args.name or dest.name
    created_iso = config.now_iso()
    manifest: dict[str, Any] = {
        "schema": "metamorph/dossier@1",
        "name": name_val,
        "profile": profile,
        "created": created_iso,
        "tool_version": config.VERSION,
        "target": {"name": target_name, "build": ""},
        "stages": {key: "pending" for key, _ in config.STAGES},
        "artifacts": [],
        "verdict": {"result": "", "confidence": ""},
        "exploit": {"rung": 0, "reliability": "", "primitive": ""},
    }
    if not manifest_path.exists() or args.force:
        io_utils.atomic_write_json(manifest_path, manifest, mode=0o600)

    _apply_init_profile(dest, profile, manifest, target_name)
    if args.name or target_name:
        known_vars = {
            "name": name_val,
            "created": created_iso,
            "date": created_iso,
            "tool_version": config.VERSION,
        }
        if target_name:
            known_vars["target.name"] = target_name
        for dst in copied_paths:
            _render_known_init_vars(dst, known_vars)

    print(f"dossier: {dest}")
    print(f"profile: {profile}")
    print(f"templates: {len(copied)}")
    print("next: fill 00-scope.md and target-map.json, then run validate")
    return 0


# --------------------------------------------------------------------------- validate


def parse_novelty_log(text: str) -> tuple[int, set[str]]:
    """Return (rows, sources) from the '## Search log' table.

    Skips fenced code blocks, splits on unescaped pipes, and requires non-empty,
    non-placeholder Source and Query cells (plus Timestamp or Hits when >3 cols).
    """
    rows = 0
    sources: set[str] = set()
    in_section = False
    in_fence = False
    source_idx = 1
    query_idx = 2
    ts_idx: int | None = 3
    hits_idx: int | None = 4
    header_parsed = False

    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if stripped.lower().startswith("## search log"):
            in_section = True
            continue
        if in_section and stripped.startswith("## "):
            break
        if not in_section or not stripped.startswith("|"):
            continue
        cells = _split_md_row(stripped)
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
            or not _is_filled_cell(src_val)
            or not _is_filled_cell(qry_val)
        ):
            continue
        if len(cells) > 3:
            ts_val = cells[ts_idx] if (ts_idx is not None and ts_idx < len(cells)) else ""
            hits_val = cells[hits_idx] if (hits_idx is not None and hits_idx < len(cells)) else ""
            ts_ok = _is_filled_cell(ts_val)
            hits_ok = _is_filled_cell(hits_val)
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


def _gate_manifest(root: Path, c: io_utils.DossierContext) -> config.GateResult:
    manifest = c.json("dossier.json")
    if not isinstance(manifest, dict) or not (manifest.get("name") or manifest.get("schema")):
        return {"gate": "manifest", "ok": False, "detail": "missing/invalid dossier.json"}
    art_ok, art_detail = _verify_manifest_artifacts(root, manifest)
    return {"gate": "manifest", "ok": art_ok, "detail": art_detail}


def _gate_scope(c: io_utils.DossierContext) -> config.GateResult:
    scope_ok = _has_scope_auth(c.text("00-scope.md"))
    return {
        "gate": "scope",
        "ok": scope_ok,
        "detail": (
            "authorization reference recorded"
            if scope_ok
            else "00-scope.md missing authorization reference or still scaffolded"
        ),
    }


def _gate_map(c: io_utils.DossierContext) -> config.GateResult:
    tmap_raw = c.text("target-map.json")
    tmap = c.json("target-map.json")
    tmap_ok = (
        isinstance(tmap, dict)
        and bool(tmap.get("components"))
        and not config.has_placeholder(tmap_raw)
    )
    return {
        "gate": "map",
        "ok": tmap_ok,
        "detail": (
            "components inventoried"
            if tmap_ok
            else "target-map.json has no components or still scaffolded"
        ),
    }


def _gate_intel(c: io_utils.DossierContext) -> config.GateResult:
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
        detail = "cve-map.json invalid"
    elif not cmap_clean:
        detail = "cve-map.json still contains placeholders"
    elif not kev_ok:
        detail = "cve-map.json missing KEV sweep (kev_sweep.checked = true)"
    elif intel_ok:
        detail = "known-CVE pass and KEV sweep recorded"
    else:
        detail = "cve-map.json has neither matches nor no_match entries"
    return {"gate": "intel", "ok": intel_ok, "detail": detail}


def _gate_provenance(c: io_utils.DossierContext) -> config.GateResult:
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
    return {"gate": "provenance", "ok": prov_ok, "detail": detail}


def _gate_rootcause(c: io_utils.DossierContext) -> config.GateResult:
    rc = c.text("root-cause.md")
    rc_ok = bool(_STATEMENT_HEADING_RE.search(rc)) and not config.has_placeholder(rc)
    return {
        "gate": "rootcause",
        "ok": rc_ok,
        "detail": (
            "falsifiable statement present"
            if rc_ok
            else "root-cause.md missing statement or still scaffolded"
        ),
    }


def _gate_hypotheses(root: Path, c: io_utils.DossierContext) -> config.GateResult:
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
    return {
        "gate": "hypotheses",
        "ok": hyp_ok,
        "detail": (
            "at least one testable hypothesis"
            if hyp_ok
            else f"{hyp_src} missing a testable hypothesis or still scaffolded"
        ),
    }


def _gate_validation(c: io_utils.DossierContext) -> config.GateResult:
    lab = c.text("lab-validation.md")
    lab_ok = (
        all(k in lab for k in ("## Environment", "## Reproducer", "## Reliability"))
        and "Success rate:" in lab
        and not config.has_placeholder(lab)
    )
    return {
        "gate": "validation",
        "ok": lab_ok,
        "detail": (
            "environment + reproducer + reliability"
            if lab_ok
            else "lab-validation.md incomplete (needs environment, reproducer, reliability, no placeholders)"
        ),
    }


def _gate_novelty(c: io_utils.DossierContext) -> config.GateResult:
    nov = c.text("novelty-dossier.md")
    rows, sources = parse_novelty_log(nov)
    nov_ok = (
        rows >= config.NOVELTY_ROWS_MIN
        and len(sources) >= config.NOVELTY_SOURCES_MIN
        and _NOVELTY_RESULT_RE.search(nov) is not None
        and not config.has_placeholder(nov)
    )
    return {
        "gate": "novelty",
        "ok": nov_ok,
        "detail": (
            f"{rows} queries across {len(sources)} sources"
            if nov_ok
            else (
                f"novelty log has {rows} rows / {len(sources)} sources "
                f"(need {config.NOVELTY_ROWS_MIN}/{config.NOVELTY_SOURCES_MIN}) or still scaffolded"
            )
        ),
    }


def _gate_disclosure(root: Path, c: io_utils.DossierContext) -> config.GateResult:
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
    return {
        "gate": "disclosure",
        "ok": disclosure_ok,
        "detail": (
            "CVE 5.1 request populated"
            if disclosure_ok
            else "cve-request.json or advisory missing fields or still scaffolded"
        ),
    }


def _gate_harden(root: Path) -> config.GateResult:
    det_ok, det_count = _has_non_placeholder_files(root / "detection")
    reg_ok, reg_count = _has_non_placeholder_files(root / "90-regression")
    return {
        "gate": "harden",
        "ok": det_ok and reg_ok,
        "detail": (
            f"detections ({det_count}) + regression ({reg_count}) present"
            if det_ok and reg_ok
            else "strict: detection/ or 90-regression/ lacks non-placeholder files"
        ),
    }


def _gate_weapon(c: io_utils.DossierContext) -> config.GateResult:
    weapon = c.text("weaponization.md")
    weapon_ok = (
        _section_has_content(weapon, "Burn list", require_table=True, min_filled_cells=2)
        and _section_has_content(weapon, "ATT&CK map", require_table=True, min_filled_cells=2)
        and not config.has_placeholder(weapon)
    )
    return {
        "gate": "weapon",
        "ok": weapon_ok,
        "detail": (
            "burn list + ATT&CK map declared"
            if weapon_ok
            else "strict: weaponization.md missing burn list / ATT&CK map rows or still scaffolded"
        ),
    }


def _gate_traps(root: Path, c: io_utils.DossierContext) -> config.GateResult:
    from . import traps_gate

    trap_ok, trap_detail = traps_gate.trap_gate(root, ctx=c)
    return {"gate": "traps", "ok": trap_ok, "detail": trap_detail}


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
    results: list[config.GateResult] = [
        _gate_manifest(root, c),
        _gate_scope(c),
        _gate_map(c),
        _gate_intel(c),
        _gate_provenance(c),
        _gate_rootcause(c),
        _gate_hypotheses(root, c),
        _gate_validation(c),
        _gate_novelty(c),
        _gate_disclosure(root, c),
    ]
    if strict:
        rel_ok, rel_detail = _reliability_passes(c.text("lab-validation.md"))
        cvss_ok, cvss_detail = _has_valid_cvss4(c.json("cve-request.json"), c.text("cve-request.json"))
        chain_errors, chain_rel = validate_chain_file(
            root / "chain.json", min_reliability, ctx=c
        )
        results.extend(
            [
                _gate_harden(root),
                _gate_weapon(c),
                {"gate": "reliability", "ok": rel_ok, "detail": rel_detail},
                {"gate": "cvss", "ok": cvss_ok, "detail": cvss_detail},
                {
                    "gate": "chain",
                    "ok": not chain_errors,
                    "detail": (
                        f"typed chain valid, reliability {chain_rel:.2f}"
                        if not chain_errors
                        else "chain: " + "; ".join(chain_errors[:3])
                    ),
                },
                _gate_traps(root, c),
            ]
        )
    return results


GATE_EXPLANATIONS: dict[str, models.GateExplanation] = {
    "manifest": {
        "gate": "manifest",
        "stage": "M",
        "strict_only": False,
        "required_files": ["dossier.json"],
        "checks": [
            "Valid JSON object containing `name` or `schema`",
            "Every entry in `artifacts[]` (if present) has a valid 64-hex `sha256` matching the file inside the dossier",
        ],
        "schema_or_regex": "schema=metamorph/dossier@1, sha256=^[0-9a-f]{64}$",
        "minimal_snippet": '{"schema": "metamorph/dossier@1", "name": "demo", "artifacts": []}',
    },
    "scope": {
        "gate": "scope",
        "stage": "M",
        "strict_only": False,
        "required_files": ["00-scope.md"],
        "checks": [
            "Human-authored authorization file (write-protected from agent tools)",
            "No template placeholders (`REPLACE`, `{{...}}`, `<...>`) remain",
            "Contains `Authorization reference ...: <non-empty value>`",
        ],
        "schema_or_regex": r"Authorization reference[^:\n]*:[ \t]*\S",
        "minimal_snippet": "- Authorization reference (contract, SOW, bounty scope URL, email): SOW-2026-001",
    },
    "map": {
        "gate": "map",
        "stage": "M",
        "strict_only": False,
        "required_files": ["target-map.json"],
        "checks": [
            "Valid JSON object with non-empty `components` list",
            "Zero template placeholders anywhere in file",
        ],
        "schema_or_regex": "schema=metamorph/target-map@1",
        "minimal_snippet": '{"components": [{"name": "app", "version": "1.0.0"}]}',
    },
    "traps": {
        "gate": "traps",
        "stage": "M",
        "strict_only": True,
        "required_files": ["target-map.json", "trap-preflight.json (if HTTP URLs present)"],
        "checks": [
            "Passes automatically when `target-map.json` has no HTTP(S) target URLs",
            "Otherwise requires `trap-preflight.json` (`metamorph/trap-preflight@1`) covering all HTTP URLs with no unreachable hosts and `acknowledged: true` if suspicious/agent-trap-likely",
        ],
        "schema_or_regex": "schema=metamorph/trap-preflight@1",
        "minimal_snippet": "metamorph preflight <dossier-dir>",
    },
    "intel": {
        "gate": "intel",
        "stage": "E",
        "strict_only": False,
        "required_files": ["cve-map.json"],
        "checks": [
            "Valid JSON object with zero placeholders",
            "At least one entry in `matches` OR `no_match`",
            "`kev_sweep.checked` is boolean `true`",
        ],
        "schema_or_regex": "kev_sweep.checked === true",
        "minimal_snippet": '{"no_match": [{"component": "app", "reason": "none"}], "kev_sweep": {"checked": true}}',
    },
    "provenance": {
        "gate": "provenance",
        "stage": "T",
        "strict_only": False,
        "required_files": ["poc-provenance.json", "poc-digest.md"],
        "checks": [
            "If `artifacts` is non-empty: every entry has valid 64-hex `sha256` and `source_url`, zero placeholders",
            "If `artifacts` is empty: `poc-digest.md` is non-empty with zero placeholders",
        ],
        "schema_or_regex": "sha256=^[0-9a-f]{64}$",
        "minimal_snippet": '{"artifacts": []}  # plus completed poc-digest.md',
    },
    "rootcause": {
        "gate": "rootcause",
        "stage": "A",
        "strict_only": False,
        "required_files": ["root-cause.md"],
        "checks": [
            "Contains level-2 heading `## Statement`",
            "Zero template placeholders remain",
        ],
        "schema_or_regex": r"^## Statement\b",
        "minimal_snippet": "# Root cause\n\n## Statement\n\nParser trusts declared length without bounds check.",
    },
    "hypotheses": {
        "gate": "hypotheses",
        "stage": "M2",
        "strict_only": False,
        "required_files": ["hypotheses.json (or hypotheses.jsonl)"],
        "checks": [
            "At least one hypothesis object with a non-empty, non-placeholder `statement`",
            "Zero placeholders anywhere in the hypotheses file",
        ],
        "schema_or_regex": "schema=metamorph/hypotheses@1",
        "minimal_snippet": '{"hypotheses": [{"id": "H-001", "statement": "OOB write via len", "primitive": "oob_write"}]}',
    },
    "validation": {
        "gate": "validation",
        "stage": "O",
        "strict_only": False,
        "required_files": ["lab-validation.md"],
        "checks": [
            "Contains `## Environment`, `## Reproducer`, and `## Reliability`",
            "Contains `Success rate:` line and zero placeholders",
        ],
        "schema_or_regex": "Success rate: <S>/<N>",
        "minimal_snippet": "## Environment\n...\n## Reproducer\n...\n## Reliability\nSuccess rate: 20/20",
    },
    "reliability": {
        "gate": "reliability",
        "stage": "O",
        "strict_only": True,
        "required_files": ["lab-validation.md"],
        "checks": [
            "`Success rate: S/N` with `N >= 20` and `0 < S <= N`",
        ],
        "schema_or_regex": r"Success rate:\s*`?(\d+)\s*/\s*(\d+)`?",
        "minimal_snippet": "Success rate: 20/20",
    },
    "chain": {
        "gate": "chain",
        "stage": "O",
        "strict_only": True,
        "required_files": ["chain.json"],
        "checks": [
            "`schema == 'metamorph/chain@1'`, non-empty `links[]` with unique `id`, `layer`, `boundary`, `primitive`, `consumer`, `detection`, finite `reliability` in `[0,1]`",
            "Every mitigation status in `bypassed|accepted|not-present|not-present-in-build`",
            "Connected acyclic graph (`edges`) with reliability product >= `--min-reliability` (default 0.5)",
        ],
        "schema_or_regex": "schema=metamorph/chain@1",
        "minimal_snippet": '{"schema":"metamorph/chain@1","links":[{"id":"L1","layer":"L5","boundary":"b","primitive":"p","consumer":"c","detection":"d","reliability":1.0,"mitigations":[]}],"edges":[]}',
    },
    "novelty": {
        "gate": "novelty",
        "stage": "R",
        "strict_only": False,
        "required_files": ["novelty-dossier.md"],
        "checks": [
            "Contains `Result: <value>` and zero placeholders",
            "`## Search log` table has >= 6 filled rows across >= 3 distinct sources (outside fenced code blocks)",
        ],
        "schema_or_regex": "NOVELTY_ROWS_MIN=6, NOVELTY_SOURCES_MIN=3",
        "minimal_snippet": "- Result: novel candidate\n## Search log\n| # | Source | Query | Timestamp | Hits | Notes |\n|---|---|---|---|---|---|",
    },
    "disclosure": {
        "gate": "disclosure",
        "stage": "P",
        "strict_only": False,
        "required_files": ["cve-request.json", "disclosure/advisory.md"],
        "checks": [
            "`cve-request.json` has `dataType == 'CVE_RECORD'`, `dataVersion == '5.1'`, non-empty `cveMetadata.cveId` and `containers.cna.affected`, zero placeholders",
            "If `disclosure/advisory.md` (or legacy `advisory.md`) exists, it is non-empty with zero placeholders",
        ],
        "schema_or_regex": "dataType=CVE_RECORD, dataVersion=5.1",
        "minimal_snippet": '{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-0001"},"containers":{"cna":{"affected":[{"vendor":"V","product":"P"}]}}}',
    },
    "weapon": {
        "gate": "weapon",
        "stage": "P",
        "strict_only": True,
        "required_files": ["weaponization.md"],
        "checks": [
            "Zero placeholders anywhere in `weaponization.md`",
            "`## Burn list` and `## ATT&CK map` markdown tables each have >= 1 row with >= 2 real non-placeholder cells",
        ],
        "schema_or_regex": "sections: ## Burn list, ## ATT&CK map",
        "minimal_snippet": "## ATT&CK map\n| Tactic | Technique |\n|---|---|\n| Execution | T1059 |\n## Burn list\n| Artifact | Removed by |\n|---|---|\n| file | rm |",
    },
    "cvss": {
        "gate": "cvss",
        "stage": "P",
        "strict_only": True,
        "required_files": ["cve-request.json"],
        "checks": [
            "`containers.cna.metrics[].cvssV4_0` has canonical 11-metric CVSS 4.0 `vectorString` (AV/AC/AT/PR/UI/VC/VI/VA/SC/SI/SA)",
            "`baseScore` matches exact FIRST.org CVSS 4.0 MacroVector score (<= 0.1 delta, in `(0, 10]`) and `baseSeverity` matches computed qualitative rating",
        ],
        "schema_or_regex": "CVSS:4.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN]",
        "minimal_snippet": '{"cvssV4_0":{"version":"4.0","vectorString":"CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N","baseScore":8.6,"baseSeverity":"HIGH"}}',
    },
    "harden": {
        "gate": "harden",
        "stage": "H",
        "strict_only": True,
        "required_files": ["detection/*", "90-regression/*"],
        "checks": [
            "`detection/` contains at least one regular non-symlink, non-placeholder file",
            "`90-regression/` contains at least one regular non-symlink, non-placeholder file",
        ],
        "schema_or_regex": "non-empty files with !has_placeholder(text)",
        "minimal_snippet": "detection/rule.yml + 90-regression/test.sh (no REPLACE markers)",
    },
}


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
    explain_gate = getattr(args, "explain", None)
    as_json = bool(getattr(args, "json", False))
    if explain_gate:
        key = str(explain_gate).strip().lower()
        info = GATE_EXPLANATIONS.get(key)
        if info is None:
            choices = ", ".join(sorted(GATE_EXPLANATIONS))
            config.die(f"unknown gate: {explain_gate} (choose: {choices})", 2)
        if as_json:
            print(json.dumps(info, indent=2))
        else:
            print(f"gate:   {info['gate']} (stage {info['stage']}, strict_only={info['strict_only']})")
            print(f"files:  {', '.join(info['required_files'])}")
            print(f"rule:   {info['schema_or_regex']}")
            print("checks:")
            for chk in info["checks"]:
                print(f"  - {chk}")
            print("minimal passing snippet:")
            for ln in info["minimal_snippet"].splitlines():
                print(f"  {ln}")
        return 0

    if not getattr(args, "dir", None):
        config.die("validate requires a dossier directory (or --explain <gate>)", 2)
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        config.die(f"not a dossier: {d}")
    results = check_dossier(d, strict=args.strict)
    failed = sum(1 for r in results if not r["ok"])
    if as_json:
        print(
            json.dumps(
                {
                    "schema": "metamorph/validate-report@1",
                    "dossier": str(d.resolve()),
                    "strict": bool(args.strict),
                    "passed": len(results) - failed,
                    "total": len(results),
                    "pass": failed == 0,
                    "gates": results,
                },
                indent=2,
            )
        )
        return 1 if failed else 0
    print(f"validating {d.resolve()}")
    print_results(results)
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
    if args.output:
        out = Path(args.output)
    else:
        subdir = config.TEMPLATE_SUBDIRS.get(template.name)
        out = (d / subdir / template.name) if subdir else (d / template.name)
    io_utils.atomic_write_text(out, rendered)
    print(f"rendered: {out}")
    return 0


# --------------------------------------------------------------------------- chain & portfolio


def cmd_chain(args: Any) -> int:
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
    if not no_write:
        dest = Path(out_target) if out_target is not None else (d / "chain-report.json")
        io_utils.atomic_write_json(dest, report)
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
    raw_p = hypothesis.get("probability", 0.5)
    raw_imp = hypothesis.get("impact", 3)
    raw_rel = hypothesis.get("reliability", 0.5)
    raw_cost = hypothesis.get("cost_hours", 1.0)
    if any(isinstance(v, bool) for v in (raw_p, raw_imp, raw_rel, raw_cost)):
        return 0.0
    try:
        p = float(raw_p)
        impact = float(raw_imp)
        reliability = float(raw_rel)
        cost = float(raw_cost)
    except (TypeError, ValueError):
        return 0.0
    if not all(math.isfinite(x) for x in (p, impact, reliability, cost)):
        return 0.0
    if p < 0.0 or impact < 0.0 or reliability < 0.0 or cost < 0.0:
        return 0.0
    cost = max(cost, 0.1)
    ev = p * impact * reliability / cost
    return ev if math.isfinite(ev) else 0.0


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
        print(json.dumps(rows, indent=2, allow_nan=False))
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


def audit_dossier(d: Path | str, min_score: int = 90) -> dict[str, Any]:
    """Compute the strict weighted 100-point offensive-quality audit report for a dossier."""
    root = Path(d)
    if not (root / "dossier.json").exists():
        raise ValueError(f"not a dossier: {root}")
    ctx = io_utils.DossierContext(root)
    manifest = ctx.json("dossier.json")
    manifest_dict = manifest if isinstance(manifest, dict) else {}
    hypotheses, hyp_src = _load_hypotheses_with_source(root, ctx=ctx)
    hyp_raw = ctx.text(hyp_src)
    scope = ctx.text("00-scope.md")
    root_md = ctx.text("root-cause.md")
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
        bool(_STATEMENT_HEADING_RE.search(root_md)) and not config.has_placeholder(root_md),
        "falsifiable statement" if root_md else "root-cause.md missing",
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

    det_ok, det_count = _has_non_placeholder_files(root / "detection")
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
    return {
        "dossier": str(root.resolve()),
        "score": score,
        "total": total,
        "min_score": min_score,
        "pass": score >= min_score,
        "criteria": criteria,
    }


def cmd_audit(args: Any) -> int:
    """Strict offensive-quality audit of a dossier. Weighted, fail-closed."""
    try:
        result = audit_dossier(Path(args.dir), min_score=args.min_score)
    except ValueError as exc:
        config.die(str(exc))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"audit {result['dossier']}")
        for c in result["criteria"]:
            pts = c["weight"] if c["ok"] else 0
            status = "PASS" if c["ok"] else "FAIL"
            print(f"  {c['check']:<18} {pts:2d}/{c['weight']:2d}  {status}  {c['detail']}")
        print(f"\nscore {result['score']}/{result['total']} (minimum {args.min_score})")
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


# --------------------------------------------------------------------------- suite & companion export

_EXPORT_TARGETS: tuple[str, ...] = (
    "boresight",
    "caisson-pov",
    "ironforge-sarif",
    "bounty-report-studio",
    "shearwall",
)
_CWE_EXTRACT_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
_ATTACK_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_SINK_LOC_RE = re.compile(r"\b([A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,6}):(\d{1,7})\b")
_PURL_SLUG_RE = re.compile(r"[^a-z0-9._-]+")
_ISO_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})")


def _slugify_purl(text: str) -> str:
    cleaned = _PURL_SLUG_RE.sub("-", (text or "").strip().lower()).strip("-.")
    return cleaned[:80] or "unknown"


def _clean_section_text(body: str | None) -> str:
    if not body:
        return ""
    lines = [ln.lstrip("> ").strip() for ln in body.splitlines() if ln.strip()]
    return " ".join(lines).strip()


def _sanitize_no_nul(text: str) -> str:
    return text.replace("\x00", "")


def _sarif_fingerprint(*parts: str) -> str:
    joined = "\x1f".join(parts).encode("utf-8", errors="replace")
    return io_utils.sha256_bytes(joined)[:32]


def _resolve_cvss4_effective(
    cvss_info: dict[str, Any],
) -> tuple[float | None, str, str, dict[str, Any] | None]:
    """Return (score, severity, canonical_vector, computed_dict) preferring exact CVSS 4.0 calc."""
    vec = _str_field(cvss_info, "vectorString")
    if vec:
        try:
            computed = cvss4.calculate_cvss4(vec)
            return (
                float(computed["score"]),
                str(computed["severity"]),
                str(computed["vector"]),
                computed,
            )
        except ValueError:
            pass
    raw_score = cvss_info.get("baseScore")
    score: float | None = (
        float(raw_score)
        if isinstance(raw_score, (int, float))
        and not isinstance(raw_score, bool)
        and math.isfinite(float(raw_score))
        else None
    )
    sev = _str_field(cvss_info, "baseSeverity").upper()
    if sev not in _VALID_CVSS4_SEVERITIES:
        sev = _expected_cvss4_severity(score) if (score is not None and score > 0.0) else "MEDIUM"
    return score, sev, "", None


def _extract_dossier_export_context(root: Path) -> dict[str, Any]:
    ctx = io_utils.DossierContext(root)
    manifest = ctx.json("dossier.json")
    manifest_d = manifest if isinstance(manifest, dict) else {}
    tmap = ctx.json("target-map.json")
    tmap_d = tmap if isinstance(tmap, dict) else {}
    cmap = ctx.json("cve-map.json")
    cmap_d = cmap if isinstance(cmap, dict) else {}
    cve_req = ctx.json("cve-request.json")
    cve_d = cve_req if isinstance(cve_req, dict) else {}
    chain = ctx.json("chain.json")
    chain_d = chain if isinstance(chain, dict) else {}
    variants_doc = ctx.json("variant-candidates.json")
    variants_d = variants_doc if isinstance(variants_doc, dict) else {}
    root_md = ctx.text("root-cause.md")
    lab_md = ctx.text("lab-validation.md")
    weapon_md = ctx.text("weaponization.md")
    advisory_md = ctx.text("disclosure/advisory.md") or ctx.text("advisory.md")
    hyps = load_hypotheses(root, ctx=ctx)
    mem_rows = io_utils.read_jsonl_rows(root / "memory.jsonl")

    dossier_name = _str_field(manifest_d, "name") or root.name
    profile = _str_field(manifest_d, "profile") or "generic"
    target_obj = manifest_d.get("target")
    target_d = target_obj if isinstance(target_obj, dict) else {}
    target_name = _str_field(target_d, "name") or dossier_name
    target_build = _str_field(target_d, "build")

    meta = cve_d.get("cveMetadata")
    meta_d = meta if isinstance(meta, dict) else {}
    raw_cve_id = _str_field(meta_d, "cveId").upper()
    cve_id = (
        raw_cve_id
        if raw_cve_id and not config.has_placeholder(raw_cve_id) and config.CVE_ID_RE.match(raw_cve_id)
        else ""
    )

    disclosure_date = config.now_iso()[:10]
    for candidate_dt in (
        _str_field(meta_d, "datePublished"),
        _str_field(meta_d, "dateReserved"),
        _str_field(manifest_d, "created"),
    ):
        m_dt = _ISO_DATE_PREFIX_RE.match(candidate_dt)
        if m_dt:
            disclosure_date = m_dt.group(1)
            break

    containers = cve_d.get("containers")
    cna = containers.get("cna") if isinstance(containers, dict) else None
    cna_d = cna if isinstance(cna, dict) else {}
    raw_title = _str_field(cna_d, "title")
    title = (
        raw_title
        if raw_title and not config.has_placeholder(raw_title)
        else f"{target_name} ({dossier_name})"
    )

    root_stmt = _clean_section_text(_extract_section(root_md, "Statement"))
    if config.has_placeholder(root_stmt):
        root_stmt = ""

    description = ""
    raw_descs = cna_d.get("descriptions")
    if isinstance(raw_descs, list):
        for desc_item in raw_descs:
            if isinstance(desc_item, dict):
                val = _str_field(desc_item, "value")
                if val and not config.has_placeholder(val):
                    description = val
                    break
    if not description:
        description = root_stmt or title

    cwe_set: set[str] = set()
    raw_pt = cna_d.get("problemTypes")
    if isinstance(raw_pt, list):
        for pt in raw_pt:
            if isinstance(pt, dict) and isinstance(pt.get("descriptions"), list):
                for desc in pt["descriptions"]:
                    if isinstance(desc, dict):
                        for found in _CWE_EXTRACT_RE.findall(_str_field(desc, "cweId")):
                            cwe_set.add(found.upper())
    for found in _CWE_EXTRACT_RE.findall(root_md):
        cwe_set.add(found.upper())
    cwe_ids = sorted(cwe_set)

    cvss_info: dict[str, Any] = {}
    raw_metrics = cna_d.get("metrics")
    if isinstance(raw_metrics, list):
        for m_item in raw_metrics:
            if isinstance(m_item, dict) and isinstance(m_item.get("cvssV4_0"), dict):
                cvss_info = dict(m_item["cvssV4_0"])
                break
    eff_score, eff_sev, eff_vec, cvss_computed = _resolve_cvss4_effective(cvss_info)

    sink_file = "root-cause.md"
    sink_line = 1
    m_sink = _SINK_LOC_RE.search(root_md)
    if m_sink:
        sink_file = m_sink.group(1)
        sink_line = max(1, int(m_sink.group(2)))

    reproducer = _clean_section_text(_extract_section(lab_md, "Reproducer"))
    if config.has_placeholder(reproducer):
        reproducer = ""
    lab_env = _clean_section_text(_extract_section(lab_md, "Environment"))
    if config.has_placeholder(lab_env):
        lab_env = ""

    exploit_obj = manifest_d.get("exploit")
    exploit_d = exploit_obj if isinstance(exploit_obj, dict) else {}
    repro_rate = _str_field(exploit_d, "reliability")
    m_rate = _SUCCESS_RATE_RE.search(lab_md)
    if not repro_rate and m_rate:
        repro_rate = f"{m_rate.group(1)}/{m_rate.group(2)}"

    reg_dir = root / "90-regression"
    regression_drivers: list[str] = []
    regression_snippet = ""
    if reg_dir.is_dir():
        for p in sorted(reg_dir.glob("*")):
            if p.is_file() and not p.is_symlink():
                txt = io_utils.read_text(p)
                if txt.strip() and not config.has_placeholder(txt):
                    rel_p = p.relative_to(root).as_posix()
                    regression_drivers.append(rel_p)
                    if not regression_snippet:
                        regression_snippet = txt[:4096]

    det_dir = root / "detection"
    detection_artifacts: list[dict[str, str]] = []
    if det_dir.is_dir():
        for p in sorted(det_dir.glob("*")):
            if p.is_file() and not p.is_symlink():
                txt = io_utils.read_text(p)
                if txt.strip() and not config.has_placeholder(txt):
                    detection_artifacts.append(
                        {
                            "path": p.relative_to(root).as_posix(),
                            "excerpt": txt.strip()[:600],
                        }
                    )

    attack_techniques = sorted(set(_ATTACK_TECH_RE.findall(weapon_md)))

    target_purl = ""
    raw_comps = tmap_d.get("components")
    if isinstance(raw_comps, list):
        for comp in raw_comps:
            if isinstance(comp, dict):
                cand = _str_field(comp, "purl")
                if cand.startswith("pkg:") and not config.has_placeholder(cand):
                    target_purl = cand
                    break
    if not target_purl:
        ver_suffix = f"@{target_build}" if target_build else ""
        target_purl = f"pkg:generic/{_slugify_purl(target_name)}{ver_suffix}"

    primitive = _str_field(exploit_d, "primitive")
    if not primitive and hyps:
        primitive = _str_field(hyps[0], "primitive")
    vuln_class = cwe_ids[0] if cwe_ids else (primitive or "UNKNOWN")

    raw_matches = cmap_d.get("matches")
    cve_matches = [m for m in raw_matches if isinstance(m, dict)] if isinstance(raw_matches, list) else []
    kev_sweep = cmap_d.get("kev_sweep")
    kev_raw = kev_sweep.get("matches") if isinstance(kev_sweep, dict) else None
    kev_list: list[Any] = kev_raw if isinstance(kev_raw, list) else []
    kev_ids = {str(x).upper() for x in kev_list if isinstance(x, str)}
    kev_catalog_entry = bool(
        (cve_id and cve_id in kev_ids) or any(bool(m.get("kev")) for m in cve_matches)
    )

    _, chain_rel = validate_chain_file(root / "chain.json", ctx=ctx)
    links = chain_d.get("links")
    chain_links = [lk for lk in links if isinstance(lk, dict)] if isinstance(links, list) else []
    verdict_obj = manifest_d.get("verdict")
    verdict_d = verdict_obj if isinstance(verdict_obj, dict) else {}

    raw_vmatches = variants_d.get("matches")
    variant_candidates = (
        [vm for vm in raw_vmatches if isinstance(vm, dict)]
        if isinstance(raw_vmatches, list)
        else []
    )

    return {
        "dossier_name": dossier_name,
        "profile": profile,
        "target_name": target_name,
        "target_build": target_build,
        "cve_id": cve_id,
        "disclosure_date": disclosure_date,
        "title": title,
        "description": description,
        "root_cause": root_stmt or description,
        "advisory_text": advisory_md if not config.has_placeholder(advisory_md) else "",
        "cwe_ids": cwe_ids,
        "cvss": cvss_info,
        "cvss_score": eff_score,
        "cvss_severity": eff_sev,
        "cvss_vector": eff_vec,
        "cvss_computed": cvss_computed,
        "sink_file": sink_file,
        "sink_line": sink_line,
        "reproducer": reproducer,
        "lab_env": lab_env,
        "repro_rate": repro_rate,
        "regression_drivers": regression_drivers,
        "regression_snippet": regression_snippet,
        "detection_artifacts": detection_artifacts,
        "attack_techniques": attack_techniques,
        "target_purl": target_purl,
        "vuln_class": vuln_class,
        "primitive": primitive,
        "rung": _parse_rung(manifest_d, lab_md),
        "cve_matches": cve_matches,
        "kev_catalog_entry": kev_catalog_entry,
        "chain_links": chain_links,
        "chain_reliability": chain_rel,
        "variant_candidates": variant_candidates,
        "hypotheses": hyps,
        "memory": mem_rows,
        "verdict": verdict_d,
    }


def _export_boresight(info: dict[str, Any]) -> dict[str, Any]:
    variants: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    primary_sev = str(info["cvss_severity"] or "HIGH").lower()
    primary_score = info["cvss_score"]
    if info["cve_id"]:
        seen_ids.add(info["cve_id"])
        variants.append(
            {
                "technology": info["target_name"],
                "cve_id": info["cve_id"],
                "name": info["title"],
                "severity": primary_sev,
                "cvss": primary_score,
                "kev": bool(info["kev_catalog_entry"]),
                "epss_percent": None,
                "version_fit": info["target_build"] or None,
                "has_check": bool(info["regression_drivers"]),
            }
        )
    for m in info["cve_matches"]:
        cid = _str_field(m, "id").upper()
        if not cid or not config.CVE_ID_RE.match(cid) or cid in seen_ids:
            continue
        seen_ids.add(cid)
        variants.append(
            {
                "technology": _str_field(m, "component") or info["target_name"],
                "cve_id": cid,
                "name": _str_field(m, "notes") or cid,
                "severity": str(m.get("severity") or ("critical" if m.get("kev") else "high")).lower(),
                "cvss": m.get("cvss") if isinstance(m.get("cvss"), (int, float)) else None,
                "kev": bool(m.get("kev")),
                "epss_percent": m.get("epss"),
                "version_fit": _str_field(m, "affected_range") or None,
                "has_check": False,
            }
        )

    # Deduplicate findings against kev_and_cve_variants so boresight enrich never double-counts
    # the primary CVE. Include unassigned findings and distinct variant hits in `findings`.
    findings: list[dict[str, Any]] = []
    if not info["cve_id"]:
        findings.append(
            {
                "id": f"metamorph-{info['dossier_name']}",
                "title": info["title"],
                "severity": primary_sev,
                "target": info["target_name"],
                "technology": info["target_name"],
                "cve_id": None,
                "cwe_id": info["cwe_ids"][0] if info["cwe_ids"] else None,
                "detail": info["root_cause"][:400],
            }
        )
    seen_var_locs: set[tuple[str, int]] = set()
    for idx, vm in enumerate(info["variant_candidates"], 1):
        vfile = _str_field(vm, "file")
        vline = int(vm.get("line") or 1) if isinstance(vm.get("line"), int) else 1
        if not vfile or (vfile, vline) in seen_var_locs:
            continue
        seen_var_locs.add((vfile, vline))
        if len(findings) >= 25:
            break
        vpat = _str_field(vm, "pattern") or "variant"
        findings.append(
            {
                "id": f"metamorph-{info['dossier_name']}-var-{idx}",
                "title": f"Variant candidate ({vpat}) at {vfile}:{vline}",
                "severity": "medium",
                "target": f"{vfile}:{vline}",
                "technology": info["target_name"],
                "cve_id": None,
                "cwe_id": info["cwe_ids"][0] if info["cwe_ids"] else None,
                "detail": (_str_field(vm, "text") or vpat)[:400],
            }
        )

    prior_art: list[dict[str, Any]] = []
    bypasses: list[dict[str, Any]] = []
    for idx, row in enumerate(info["memory"], 1):
        kind = str(row.get("kind") or "").lower()
        text = str(row.get("text") or "").strip()
        if not text:
            continue
        if kind == "prior-art":
            prior_art.append({"report_id": idx, "title": text})
        elif kind == "bypass":
            bypasses.append({"report_id": idx, "got_past": [], "title": text})

    often_chained = [
        {
            "id": _str_field(lk, "id"),
            "layer": _str_field(lk, "layer"),
            "primitive": _str_field(lk, "primitive"),
            "reliability": lk.get("reliability"),
        }
        for lk in info["chain_links"]
    ]
    return {
        "schema": "xonoxitron.metamorph.prior-art.v1",
        "source_engine": f"metamorph/{config.VERSION}",
        "offline": True,
        "generated_at": config.now_iso(),
        "target": info["target_name"],
        "scenario": info["description"],
        "vuln_class": info["vuln_class"],
        "prior_art_reports": prior_art,
        "kev_and_cve_variants": variants,
        "defense_bypass_precedents": bypasses,
        "often_chained_with": often_chained,
        "lateral_references": {},
        "findings": findings,
    }


def _export_caisson_pov(info: dict[str, Any]) -> dict[str, Any]:
    bypass_mutations: list[str] = []
    for row in info["memory"]:
        if str(row.get("kind") or "").lower() == "bypass":
            txt = str(row.get("text") or "").strip()
            if txt:
                bypass_mutations.append(txt[:240])
    for lk in info["chain_links"]:
        mits = lk.get("mitigations")
        if isinstance(mits, list):
            for mit in mits:
                if isinstance(mit, dict) and _str_field(mit, "status").lower() == "bypassed":
                    mname = _str_field(mit, "name")
                    if mname:
                        bypass_mutations.append(f"mitigation-bypass:{mname}")

    return {
        "schema": "xonoxitron.caisson.pov-seed.v1",
        "source_engine": f"metamorph/{config.VERSION}",
        "offline": True,
        "generated_at": config.now_iso(),
        "untrusted_pov_input_only": True,
        "no_ai_authored_specs": True,
        "cve_id": info["cve_id"] or f"UNASSIGNED-{_slugify_purl(info['dossier_name']).upper()}",
        "disclosure_date": info["disclosure_date"],
        "kev_catalog_entry": bool(info["kev_catalog_entry"]),
        "target_purl": info["target_purl"],
        "vuln_class": info["vuln_class"],
        "cwe_ids": info["cwe_ids"],
        "root_cause": info["root_cause"],
        "reproducer": info["reproducer"],
        "regression_driver": info["regression_drivers"],
        "nuclei_request_templates": [],
        "h1_bypass_mutations": bypass_mutations,
        "suggested_max_input_bytes": 65536,
    }


def _sarif_level(sev: str) -> str:
    s = sev.upper()
    if s in ("CRITICAL", "HIGH"):
        return "error"
    if s == "MEDIUM":
        return "warning"
    return "note"


def _export_ironforge_sarif(info: dict[str, Any]) -> dict[str, Any]:
    primary_rule_id = info["cve_id"] or f"METAMORPH-{_slugify_purl(info['dossier_name']).upper()}"
    sev = str(info["cvss_severity"] or "MEDIUM").upper()
    level = _sarif_level(sev)
    eff_score = info["cvss_score"]
    sec_sev = f"{float(eff_score):.1f}" if eff_score is not None else "5.0"

    rules: list[dict[str, Any]] = []
    rule_index_by_id: dict[str, int] = {}

    def _register_rule(
        rid: str,
        name: str,
        short_desc: str,
        full_desc: str,
        r_level: str,
        r_props: dict[str, Any],
    ) -> int:
        existing = rule_index_by_id.get(rid)
        if existing is not None:
            return existing
        idx = len(rules)
        rule_index_by_id[rid] = idx
        rules.append(
            {
                "id": rid,
                "name": name,
                "shortDescription": {"text": short_desc},
                "fullDescription": {"text": full_desc},
                "defaultConfiguration": {"level": r_level},
                "properties": r_props,
            }
        )
        return idx

    tags = ["security", "metamorph", *info["cwe_ids"]]
    if info["cve_id"]:
        tags.append(info["cve_id"])
    if info["kev_catalog_entry"]:
        tags.append("cisa-kev")
    tags.extend(f"mitre-attack:{tech}" for tech in info["attack_techniques"])

    primary_rule_props: dict[str, Any] = {
        "tags": tags,
        "precision": "very-high",
        "security-severity": sec_sev,
        "baseSeverity": sev,
        "kevPriority": bool(info["kev_catalog_entry"]),
    }
    if info["cvss_vector"]:
        primary_rule_props["cvssV4_0"] = info["cvss_vector"]

    primary_idx = _register_rule(
        primary_rule_id,
        info["title"],
        info["title"],
        info["root_cause"],
        level,
        primary_rule_props,
    )

    cvss_result_obj = dict(info["cvss"])
    if info["cvss_computed"] is not None:
        cvss_result_obj["version"] = "4.0"
        cvss_result_obj["vectorString"] = info["cvss_computed"]["vector"]
        cvss_result_obj["baseScore"] = info["cvss_computed"]["score"]
        cvss_result_obj["baseSeverity"] = info["cvss_computed"]["severity"]
        cvss_result_obj["macroVector"] = info["cvss_computed"]["macro_vector"]

    primary_props: dict[str, Any] = {
        "dossier": info["dossier_name"],
        "target": info["target_name"],
        "cweIds": info["cwe_ids"],
        "exploitRung": info["rung"],
        "chainReliability": round(float(info["chain_reliability"]), 4),
        "severity": sev.lower(),
        "security-severity": sec_sev,
        "kevPriority": bool(info["kev_catalog_entry"]),
        "verdict": info["verdict"],
    }
    if info["cve_id"]:
        primary_props["cveId"] = info["cve_id"]
    if cvss_result_obj:
        primary_props["cvssV4_0"] = cvss_result_obj

    primary_fp = _sarif_fingerprint(
        info["dossier_name"], primary_rule_id, info["sink_file"], str(info["sink_line"])
    )
    results: list[dict[str, Any]] = [
        {
            "ruleId": primary_rule_id,
            "ruleIndex": primary_idx,
            "level": level,
            "message": {"text": info["root_cause"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": info["sink_file"],
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {"startLine": info["sink_line"]},
                    }
                }
            ],
            "partialFingerprints": {
                "metamorph/v1": primary_fp,
                "primaryLocationLineHash": _sarif_fingerprint(
                    info["sink_file"], str(info["sink_line"]), primary_rule_id
                ),
            },
            "properties": primary_props,
        }
    ]

    # Multi-link chain primitives (emit link findings when dossier proves a multi-step chain).
    if len(info["chain_links"]) > 1:
        for lk in info["chain_links"]:
            lid = _str_field(lk, "id")
            if not lid:
                continue
            layer = _str_field(lk, "layer") or "L5"
            boundary = _str_field(lk, "boundary") or "boundary"
            prim = _str_field(lk, "primitive") or info["primitive"] or "primitive"
            consumer = _str_field(lk, "consumer")
            lk_rule_id = f"{primary_rule_id}::CHAIN-{lid}"
            lk_score = max(4.0, (float(eff_score) - 0.5) if eff_score is not None else 6.5)
            lk_sev = _expected_cvss4_severity(lk_score)
            lk_level = _sarif_level(lk_sev)
            lk_idx = _register_rule(
                lk_rule_id,
                f"Chain link {lid}: {prim}",
                f"Exploit chain link {lid} ({layer} / {boundary}): {prim}",
                f"Chained primitive {prim} crossing {boundary} consumed by {consumer or 'next stage'}.",
                lk_level,
                {
                    "tags": ["security", "metamorph", "exploit-chain", *info["cwe_ids"]],
                    "precision": "high",
                    "security-severity": f"{lk_score:.1f}",
                    "baseSeverity": lk_sev,
                },
            )
            lk_fp = _sarif_fingerprint(info["dossier_name"], lk_rule_id, layer, boundary, prim)
            results.append(
                {
                    "ruleId": lk_rule_id,
                    "ruleIndex": lk_idx,
                    "level": lk_level,
                    "message": {
                        "text": (
                            f"Chain link {lid} ({layer} {boundary}): primitive={prim} "
                            f"-> consumer={consumer or 'n/a'} "
                            f"(reliability={lk.get('reliability')})"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": info["sink_file"],
                                    "uriBaseId": "%SRCROOT%",
                                },
                                "region": {"startLine": info["sink_line"]},
                            },
                            "logicalLocations": [
                                {
                                    "name": lid,
                                    "fullyQualifiedName": (
                                        f"metamorph/{info['dossier_name']}/{layer}/{prim}"
                                    ),
                                    "kind": "module",
                                }
                            ],
                        }
                    ],
                    "partialFingerprints": {
                        "metamorph/v1": lk_fp,
                        "primaryLocationLineHash": _sarif_fingerprint(
                            info["sink_file"], str(info["sink_line"]), lk_rule_id
                        ),
                    },
                    "properties": {
                        "dossier": info["dossier_name"],
                        "chainLinkId": lid,
                        "layer": layer,
                        "boundary": boundary,
                        "primitive": prim,
                        "consumer": consumer,
                        "reliability": lk.get("reliability"),
                        "severity": lk_sev.lower(),
                        "security-severity": f"{lk_score:.1f}",
                    },
                }
            )

    # Variant candidates from Stage A `variant-candidates.json`.
    seen_variants: set[tuple[str, int, str]] = set()
    variant_count = 0
    for vm in info["variant_candidates"]:
        vfile = _str_field(vm, "file")
        vline = int(vm.get("line") or 1) if isinstance(vm.get("line"), int) else 1
        vpat = _str_field(vm, "pattern") or "variant"
        if not vfile or (vfile == info["sink_file"] and vline == info["sink_line"]):
            continue
        vkey = (vfile, vline, vpat)
        if vkey in seen_variants:
            continue
        seen_variants.add(vkey)
        variant_count += 1
        if variant_count > 50:
            break
        vrule_id = f"{primary_rule_id}::VARIANT"
        vidx = _register_rule(
            vrule_id,
            f"Root-cause variant candidate ({info['dossier_name']})",
            f"Potential variant of {primary_rule_id}",
            f"Source pattern match sharing root-cause tokens with {primary_rule_id}.",
            "warning",
            {
                "tags": ["security", "metamorph", "variant", *info["cwe_ids"]],
                "precision": "medium",
                "security-severity": "6.5",
                "baseSeverity": "MEDIUM",
            },
        )
        vfp = _sarif_fingerprint(info["dossier_name"], vrule_id, vfile, str(vline), vpat)
        results.append(
            {
                "ruleId": vrule_id,
                "ruleIndex": vidx,
                "level": "warning",
                "message": {
                    "text": (
                        f"Variant candidate matching `{vpat}` at {vfile}:{vline}: "
                        f"{_str_field(vm, 'text')[:200]}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": vfile, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": max(1, vline)},
                        }
                    }
                ],
                "partialFingerprints": {
                    "metamorph/v1": vfp,
                    "primaryLocationLineHash": _sarif_fingerprint(vfile, str(vline), vpat),
                },
                "properties": {
                    "dossier": info["dossier_name"],
                    "pattern": vpat,
                    "severity": "medium",
                    "security-severity": "6.5",
                    "cweIds": info["cwe_ids"],
                },
            }
        )

    # Correlated in-range CVE/KEV matches from Stage E `cve-map.json`.
    seen_cves: set[str] = {info["cve_id"]} if info["cve_id"] else set()
    cve_added = 0
    for m in info["cve_matches"]:
        cid = _str_field(m, "id").upper()
        if (
            not cid
            or not config.CVE_ID_RE.match(cid)
            or cid in seen_cves
            or m.get("in_range") is False
        ):
            continue
        seen_cves.add(cid)
        cve_added += 1
        if cve_added > 25:
            break
        is_kev = bool(m.get("kev"))
        raw_c_score = m.get("cvss")
        if (
            isinstance(raw_c_score, (int, float))
            and not isinstance(raw_c_score, bool)
            and math.isfinite(float(raw_c_score))
            and 0.0 < float(raw_c_score) <= 10.0
        ):
            c_score = float(raw_c_score)
        else:
            c_score = 9.5 if is_kev else 7.5
        c_sev = str(m.get("severity") or _expected_cvss4_severity(c_score)).upper()
        if c_sev not in _VALID_CVSS4_SEVERITIES:
            c_sev = _expected_cvss4_severity(c_score)
        c_level = _sarif_level(c_sev)
        c_tags = ["security", "metamorph", cid]
        if is_kev:
            c_tags.append("cisa-kev")
        c_comp = _str_field(m, "component") or info["target_name"]
        c_notes = _str_field(m, "notes") or f"In-range correlated CVE {cid} on {c_comp}"
        c_idx = _register_rule(
            cid,
            f"Correlated CVE {cid}",
            f"Correlated CVE {cid} affecting {c_comp}",
            c_notes,
            c_level,
            {
                "tags": c_tags,
                "precision": "high",
                "security-severity": f"{c_score:.1f}",
                "baseSeverity": c_sev,
                "kevPriority": is_kev,
            },
        )
        c_fp = _sarif_fingerprint(info["dossier_name"], cid, c_comp)
        results.append(
            {
                "ruleId": cid,
                "ruleIndex": c_idx,
                "level": c_level,
                "message": {"text": c_notes},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": "cve-map.json",
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": c_comp,
                                "fullyQualifiedName": f"metamorph/{info['dossier_name']}/{c_comp}",
                                "kind": "module",
                            }
                        ],
                    }
                ],
                "partialFingerprints": {
                    "metamorph/v1": c_fp,
                    "primaryLocationLineHash": _sarif_fingerprint("cve-map.json", "1", cid),
                },
                "properties": {
                    "dossier": info["dossier_name"],
                    "target": c_comp,
                    "cveId": cid,
                    "kevPriority": is_kev,
                    "severity": c_sev.lower(),
                    "security-severity": f"{c_score:.1f}",
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "METAMORPH",
                        "version": config.VERSION,
                        "semanticVersion": config.VERSION,
                        "informationUri": "https://github.com/xonoxitron/metamorph",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": config.now_iso(),
                        "properties": {
                            "dossier": info["dossier_name"],
                            "target": info["target_name"],
                            "exploitRung": info["rung"],
                            "chainReliability": round(float(info["chain_reliability"]), 4),
                            "verdict": info["verdict"],
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def _export_bounty_report_studio(info: dict[str, Any]) -> dict[str, Any]:
    """Export a 100% `bounty-report-studio/schema/report.schema.json`-valid finding JSON."""
    raw_title = _sanitize_no_nul(info["title"]).strip()
    if len(raw_title) < 10:
        raw_title = f"Vulnerability in {info['target_name']}: {raw_title or info['dossier_name']}"

    prof = str(info["profile"]).lower()
    cwe_blob = " ".join(info["cwe_ids"])
    if prof in ("binary", "kernel"):
        brs_vector = "re_hw"
    elif any(c in cwe_blob for c in ("CWE-327", "CWE-347", "CWE-330", "CWE-295")):
        brs_vector = "crypto"
    elif "ai" in prof or "llm" in prof:
        brs_vector = "ai"
    else:
        brs_vector = "offsec"

    cvss4_vec = str(info["cvss_vector"] or "")
    if cvss4_vec:
        cvss31_metrics = cvss4.cvss4_to_cvss31_metrics(cvss4_vec)
    else:
        cvss31_metrics = {
            "AV": "L",
            "AC": "L",
            "PR": "N",
            "UI": "N",
            "S": "U",
            "C": "H",
            "I": "H",
            "A": "H",
        }

    # Normalize optional EPSS score to [0.0, 1.0].
    epss_val: float | None = None
    for m in info["cve_matches"]:
        raw_e = m.get("epss")
        if (
            isinstance(raw_e, (int, float))
            and not isinstance(raw_e, bool)
            and math.isfinite(float(raw_e))
            and float(raw_e) >= 0.0
        ):
            cand = float(raw_e) / 100.0 if float(raw_e) > 1.0 else float(raw_e)
            if 0.0 <= cand <= 1.0:
                epss_val = round(cand, 5) if epss_val is None else max(epss_val, round(cand, 5))

    chain_flow = " -> ".join(
        f"{_str_field(lk, 'id')}({_str_field(lk, 'layer')}/{_str_field(lk, 'boundary')}:{_str_field(lk, 'primitive')})"
        for lk in info["chain_links"]
        if _str_field(lk, "id")
    )
    boundary = chain_flow or f"Trust boundary crossed via {info['primitive'] or info['vuln_class']}"

    steps: list[str] = [
        f"Provision isolated lab target {info['target_name']} {info['target_build'] or '(pinned build)'}.",
    ]
    if info["reproducer"]:
        steps.append(f"Execute minimal reproducer: {info['reproducer']}")
    steps.append(
        f"Observe proven primitive ({info['primitive'] or info['vuln_class']}, rung {info['rung']}) "
        f"at {info['sink_file']}:{info['sink_line']}."
    )
    if info["regression_drivers"]:
        steps.append(
            f"Run post-patch verification driver: {', '.join(info['regression_drivers'][:3])}."
        )

    pocs: list[dict[str, str]] = []
    if info["reproducer"]:
        pocs.append(
            {
                "label": "Minimal Lab Reproducer",
                "lang": "bash",
                "code": _sanitize_no_nul(info["reproducer"]),
            }
        )
    if info["regression_snippet"]:
        reg_path = info["regression_drivers"][0] if info["regression_drivers"] else "regression"
        reg_lang = "python" if reg_path.endswith(".py") else (
            "c" if reg_path.endswith((".c", ".h")) else "bash"
        )
        pocs.append(
            {
                "label": f"Regression Driver ({reg_path})",
                "lang": reg_lang,
                "code": _sanitize_no_nul(info["regression_snippet"]),
            }
        )

    timeline: list[dict[str, str]] = [
        {
            "date": info["disclosure_date"],
            "event": f"METAMORPH dossier {info['dossier_name']} prepared for disclosure",
        }
    ]
    for row in info["memory"][-15:]:
        txt = _sanitize_no_nul(str(row.get("text") or "")).strip()
        if not txt:
            continue
        dt_raw = str(row.get("at") or info["disclosure_date"])
        timeline.append(
            {
                "date": dt_raw[:10] if _ISO_DATE_PREFIX_RE.match(dt_raw) else info["disclosure_date"],
                "event": f"[{row.get('kind', 'note')}] {txt[:200]}",
            }
        )

    primary_rule_id = info["cve_id"] or f"METAMORPH-{_slugify_purl(info['dossier_name']).upper()}"
    sev = str(info["cvss_severity"] or "HIGH").upper()
    primary_fp = _sarif_fingerprint(
        info["dossier_name"], primary_rule_id, info["sink_file"], str(info["sink_line"])
    )
    det_summary = (
        "; ".join(a["path"] for a in info["detection_artifacts"])
        if info["detection_artifacts"]
        else "Add regression and runtime detection rules for the vulnerable sink."
    )

    return {
        "reportId": f"MM-{info['disclosure_date'][:4]}-{_slugify_purl(info['dossier_name']).upper()[:16]}",
        "dateUtc": info["disclosure_date"],
        "programId": "zdi_ghsa" if info["cve_id"] else "hackerone",
        "program": _sanitize_no_nul(info["target_name"]),
        "vector": brs_vector,
        "asset": _sanitize_no_nul(f"{info['target_name']} ({info['sink_file']}:{info['sink_line']})"),
        "version": _sanitize_no_nul(info["target_build"] or "pinned-build"),
        "cwe": _sanitize_no_nul(", ".join(info["cwe_ids"])),
        "cve": _sanitize_no_nul(info["cve_id"]),
        "kev": bool(info["kev_catalog_entry"]),
        "epss": epss_val,
        "reproRate": _sanitize_no_nul(info["repro_rate"] or "verified"),
        "blastRadius": _sanitize_no_nul(
            f"{info['target_name']} {info['target_build'] or ''} "
            f"(CVSS 4.0 {info['cvss_score'] or 'n/a'} {sev})"
        ).strip(),
        "title": raw_title,
        "tldr": _sanitize_no_nul(info["description"]),
        "boundary": _sanitize_no_nul(boundary),
        "provenImpact": _sanitize_no_nul(
            f"Exploit rung {info['rung']} proven in isolated lab "
            f"(reliability {info['repro_rate'] or 'n/a'}, "
            f"chain reliability {float(info['chain_reliability']):.2f})."
        ),
        "businessImpact": _sanitize_no_nul(
            f"Severity {sev} (CVSS 4.0 {info['cvss_score'] if info['cvss_score'] is not None else 'n/a'})"
            + (
                f"; mapped ATT&CK techniques: {', '.join(info['attack_techniques'])}"
                if info["attack_techniques"]
                else ""
            )
            + (" [CISA KEV priority]" if info["kev_catalog_entry"] else "")
        ),
        "rootCause": _sanitize_no_nul(info["root_cause"]),
        "rootCauseCode": _sanitize_no_nul(f"{info['sink_file']}:{info['sink_line']}"),
        "prereqs": _sanitize_no_nul(
            info["lab_env"] or "Isolated lab environment running pinned vulnerable build."
        ),
        "steps": [_sanitize_no_nul(s) for s in steps],
        "pocs": pocs,
        "remediationImmediate": _sanitize_no_nul(
            f"Enforce missing invariant at {info['sink_file']}:{info['sink_line']} "
            f"and validate with post-patch regression suite."
        ),
        "remediationDiff": _sanitize_no_nul(info["regression_snippet"][:2048]),
        "remediationArch": _sanitize_no_nul(f"Stage H detections & regressions: {det_summary}"),
        "cvss": cvss31_metrics,
        "cvss4": cvss4_vec,
        "sarifSource": {
            "toolName": "METAMORPH",
            "toolVersion": config.VERSION,
            "ruleId": primary_rule_id,
            "level": _sarif_level(sev),
            "uri": _sanitize_no_nul(info["sink_file"]),
            "startLine": max(1, int(info["sink_line"])),
            "fingerprint": primary_fp,
        },
        "timeline": timeline,
        "attest": {
            "scope": True,
            "minimal": True,
            "noPii": True,
            "cleanup": True,
        },
    }


def _export_shearwall(info: dict[str, Any]) -> dict[str, Any]:
    """Export purple-team hardening and detection verification controls for SHEARWALL."""
    sev = str(info["cvss_severity"] or "HIGH").lower()
    controls: list[dict[str, Any]] = []
    mitigation_gaps: list[dict[str, Any]] = []
    slug_prefix = _slugify_purl(info["dossier_name"]).upper().replace("-", "_")[:24]

    for lk in info["chain_links"]:
        lid = _str_field(lk, "id") or "L1"
        layer = _str_field(lk, "layer") or "L5"
        prim = _str_field(lk, "primitive") or info["primitive"] or "primitive"
        mits = lk.get("mitigations")
        if not isinstance(mits, list):
            continue
        for mit in mits:
            if not isinstance(mit, dict):
                continue
            mname = _str_field(mit, "name")
            mstatus = _str_field(mit, "status").lower()
            if not mname or mstatus not in ("bypassed", "not-present", "not-present-in-build"):
                continue
            ctrl_id = f"MM-{slug_prefix}-{lid}-{_slugify_purl(mname).upper()}"
            action = (
                f"Harden/reinforce {mname} (bypassed on {layer} via {prim})"
                if mstatus == "bypassed"
                else f"Enable missing build/runtime mitigation {mname} for {layer} ({prim})"
            )
            gap = {
                "control_id": ctrl_id,
                "chain_link": lid,
                "layer": layer,
                "mitigation": mname,
                "status": mstatus,
                "recommended_action": action,
            }
            mitigation_gaps.append(gap)
            controls.append(
                {
                    "control_id": ctrl_id,
                    "title": f"Close {mname} gap on {info['target_name']} ({lid})",
                    "domain": info["profile"] if info["profile"] != "generic" else "runtime",
                    "severity": sev,
                    "kev_priority": bool(info["kev_catalog_entry"]),
                    "observed": f"{mname} status={mstatus} in chain link {lid} ({prim})",
                    "expected": action,
                    "verify_cmd": (
                        f"sh {info['regression_drivers'][0]}"
                        if info["regression_drivers"]
                        else "metamorph verify <dossier> --no-write"
                    ),
                    "attack_techniques": info["attack_techniques"],
                }
            )

    for idx, det in enumerate(info["detection_artifacts"], 1):
        controls.append(
            {
                "control_id": f"MM-{slug_prefix}-DET-{idx:02d}",
                "title": f"Deploy Stage H detection artifact {det['path']}",
                "domain": "detection",
                "severity": sev,
                "kev_priority": bool(info["kev_catalog_entry"]),
                "observed": f"Detection rule authored in {det['path']}",
                "expected": "Detection rule deployed and verified against reproducer telemetry",
                "verify_cmd": f"test -s {det['path']}",
                "attack_techniques": info["attack_techniques"],
                "artifact_path": det["path"],
                "artifact_excerpt": det["excerpt"],
            }
        )

    for idx, reg in enumerate(info["regression_drivers"], 1):
        controls.append(
            {
                "control_id": f"MM-{slug_prefix}-REG-{idx:02d}",
                "title": f"Gate CI with post-patch regression {reg}",
                "domain": "regression",
                "severity": sev,
                "kev_priority": bool(info["kev_catalog_entry"]),
                "observed": f"Regression driver available at {reg}",
                "expected": "Regression test fails pre-patch and passes post-patch in CI",
                "verify_cmd": f"sh {reg}" if reg.endswith(".sh") else f"python3 {reg}",
                "attack_techniques": info["attack_techniques"],
                "artifact_path": reg,
            }
        )

    return {
        "schema": "xonoxitron.shearwall.hardening-controls.v1",
        "source_engine": f"metamorph/{config.VERSION}",
        "offline": True,
        "generated_at": config.now_iso(),
        "dossier": info["dossier_name"],
        "target": {
            "name": info["target_name"],
            "build": info["target_build"],
            "purl": info["target_purl"],
            "profile": info["profile"],
        },
        "finding": {
            "cve_id": info["cve_id"] or None,
            "cwe_ids": info["cwe_ids"],
            "title": info["title"],
            "severity": sev,
            "cvss4_score": info["cvss_score"],
            "cvss4_vector": info["cvss_vector"] or None,
            "kev_priority": bool(info["kev_catalog_entry"]),
            "exploit_rung": info["rung"],
            "sink": f"{info['sink_file']}:{info['sink_line']}",
        },
        "attack_techniques": info["attack_techniques"],
        "mitigation_gaps": mitigation_gaps,
        "controls": controls,
        "hardening_summary": {
            "mitigation_gaps": len(mitigation_gaps),
            "detection_artifacts": len(info["detection_artifacts"]),
            "regression_drivers": len(info["regression_drivers"]),
            "attack_techniques": len(info["attack_techniques"]),
            "total_controls": len(controls),
        },
    }


def export_dossier(d: Path | str, target: str) -> dict[str, Any]:
    """Export a dossier for the 8-Pillar xonoxitron Suite or standalone Bounty Report Studio."""
    root = Path(d)
    if not (root / "dossier.json").exists():
        raise ValueError(f"not a dossier: {root}")
    norm_target = str(target or "").strip().lower()
    if norm_target not in _EXPORT_TARGETS:
        raise ValueError(
            f"unknown export target: {target} (choose {', '.join(_EXPORT_TARGETS)})"
        )
    info = _extract_dossier_export_context(root)
    if norm_target == "boresight":
        return _export_boresight(info)
    if norm_target == "caisson-pov":
        return _export_caisson_pov(info)
    if norm_target == "bounty-report-studio":
        return _export_bounty_report_studio(info)
    if norm_target == "shearwall":
        return _export_shearwall(info)
    return _export_ironforge_sarif(info)


def cmd_export(args: Any) -> int:
    out_target = getattr(args, "out", None)
    if out_target is not None and not str(out_target).strip():
        config.die("--out path cannot be empty", 2)
    try:
        payload = export_dossier(Path(args.dir), str(args.target))
    except ValueError as exc:
        config.die(str(exc), 2)
    if out_target:
        io_utils.atomic_write_json(out_target, payload)
    if getattr(args, "json", False) or not out_target:
        print(json.dumps(payload, indent=2))
    else:
        schema_label = payload.get("schema") or f"sarif-{payload.get('version', '2.1.0')}"
        print(f"exported {args.target} ({schema_label}): {out_target}")
    return 0
