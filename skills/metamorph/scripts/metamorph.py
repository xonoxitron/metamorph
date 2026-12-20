#!/usr/bin/env python3
"""metamorph: operator CLI for the zero-day metamorphosis loop.

Stdlib only. Python 3.9+.

Commands:
  init      scaffold a dossier from the templates
  validate  enforce stage gates (non-zero exit on failure)
  fetch     quarantined download with SHA-256, provenance and static lint
  lint      static triage of a PoC or archive
  query     OSV / CVE.org lookup with on-disk cache
  render    render a CVE 5.1 request or advisory from the dossier manifest
  score     exploitability / completeness summary

The CLI never executes fetched artifacts and never calls a target.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.7.0"
ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = ROOT.parent.parent
TEMPLATES = ROOT / "assets" / "templates"
CACHE = Path(os.environ.get("METAMORPH_CACHE", str(Path.home() / ".cache" / "metamorph")))
UA = "metamorph/%s (authorized vulnerability research)" % VERSION
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

STAGES = [
    ("M", "Map"),
    ("E", "Enumerate"),
    ("T", "Trace"),
    ("A", "Analyze"),
    ("M2", "Model"),
    ("O", "Observe"),
    ("R", "Rule out"),
    ("P", "Prepare"),
    ("H", "Harden"),
]
STAGE_GATES = {
    "M": ["manifest", "scope", "map"],
    "E": ["intel"],
    "T": ["provenance"],
    "A": ["rootcause"],
    "M2": ["hypotheses"],
    "O": ["validation", "reliability"],
    "R": ["novelty"],
    "P": ["disclosure", "weapon", "cvss"],
    "H": ["harden"],
}

TEMPLATE_FILES = [
    "00-scope.md",
    "target-map.json",
    "cve-map.json",
    "poc-digest.md",
    "poc-provenance.json",
    "root-cause.md",
    "hypotheses.json",
    "lateral-log.md",
    "lab-validation.md",
    "novelty-dossier.md",
    "weaponization.md",
    "cve-request.json",
    "advisory.md",
    "detection.md",
    "retro.md",
]

PLACEHOLDER_RE = re.compile(r"REPLACE|<REPLACE|<one paragraph|<Vendor>|<CVE-|<version>")

LINT_RULES = [
    # (name, regex, severity)
    ("curl_pipe_shell", r"curl[^\n|]{0,200}\|\s*(?:ba)?sh", "high"),
    ("wget_pipe_shell", r"wget[^\n|]{0,200}\|\s*(?:ba)?sh", "high"),
    ("reverse_shell", r"(?:bash\s+-i\s+>&\s*/dev/tcp|nc\s+-e\s+/bin/(?:ba)?sh|socat\s+exec)", "high"),
    ("eval_call", r"\beval\s*\(", "medium"),
    ("exec_call", r"\b(?:exec|system|popen|subprocess\.(?:call|run|Popen))\s*\(", "medium"),
    ("os_system", r"os\.system\s*\(", "medium"),
    ("npm_install_hook", r'"(?:pre|post)?install"\s*:\s*"', "high"),
    ("python_setup_hook", r"cmdclass\s*=|install_requires\s*=\s*\[.*os\.system", "medium"),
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

NOVELTY_SOURCES_MIN = 3
NOVELTY_ROWS_MIN = 6
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


# --------------------------------------------------------------------------- utils


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def load_json(path):
    try:
        return json.loads(read_text(path))
    except (ValueError, TypeError):
        return None


def has_placeholder(text):
    return bool(PLACEHOLDER_RE.search(text or ""))


def die(msg, code=1):
    print("error: %s" % msg, file=sys.stderr)
    raise SystemExit(code)


# --------------------------------------------------------------------------- init


def cmd_init(args):
    dest = Path(args.dir).resolve()
    if dest.exists() and any(dest.iterdir()) and not args.force:
        die("%s is not empty (use --force)" % dest)
    dest.mkdir(parents=True, exist_ok=True)
    for sub in ("quarantine", "disclosure", "detection", "90-regression", "lab", "evidence"):
        (dest / sub).mkdir(exist_ok=True)
    copied = []
    for name in TEMPLATE_FILES:
        src = TEMPLATES / name
        if not src.exists():
            continue
        dst = dest / name
        if not dst.exists() or args.force:
            shutil.copyfile(src, dst)
            copied.append(name)
    manifest_path = dest / "dossier.json"
    if not manifest_path.exists() or args.force:
        manifest = {
            "schema": "metamorph/dossier@1",
            "name": args.name,
            "created": now_iso(),
            "tool_version": VERSION,
            "target": {"name": "", "build": ""},
            "stages": {key: "pending" for key, _ in STAGES},
            "artifacts": [],
            "verdict": {"result": "", "confidence": ""},
            "exploit": {"rung": 0, "reliability": "", "primitive": ""},
        }
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("dossier: %s" % dest)
    print("templates: %d" % len(copied))
    print("next: fill 00-scope.md and target-map.json, then run validate")


# --------------------------------------------------------------------------- validate


def parse_novelty_log(text):
    """Return (rows, sources) from the '## Search log' table."""
    rows = 0
    sources = set()
    in_section = False
    for line in text.splitlines():
        if line.strip().lower().startswith("## search log"):
            in_section = True
            continue
        if in_section and line.startswith("## "):
            break
        if not in_section:
            continue
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 3:
            continue
        if set(cells[0]) <= set("-: "):  # separator row
            continue
        if cells[0].lower() in ("#", "source"):
            continue
        if not cells[1] or cells[1].lower() == "none":
            continue
        rows += 1
        for part in re.split(r"[,/]| and ", cells[1]):
            part = part.strip()
            if part:
                sources.add(part.lower())
    return rows, sources


def check_dossier(d, strict=False):
    results = []

    def add(gate, ok, detail):
        results.append({"gate": gate, "ok": bool(ok), "detail": detail})

    manifest = load_json(d / "dossier.json")
    add("manifest", manifest is not None, "dossier.json parses" if manifest else "missing/invalid dossier.json")

    scope = read_text(d / "00-scope.md")
    scope_ok = bool(scope) and not has_placeholder(scope) and re.search(
        r"Authorization reference[^:\n]*:[ \t]*\S", scope) is not None
    add("scope", scope_ok, "authorization reference recorded" if scope_ok else "00-scope.md missing authorization reference or still scaffolded")

    tmap = load_json(d / "target-map.json")
    tmap_ok = (isinstance(tmap, dict) and bool(tmap.get("components"))
               and not has_placeholder(json.dumps(tmap)))
    add("map", tmap_ok, "components inventoried" if tmap_ok else "target-map.json has no components or still scaffolded")

    cmap = load_json(d / "cve-map.json")
    kev = cmap.get("kev_sweep") if isinstance(cmap, dict) else None
    kev_ok = isinstance(kev, dict) and kev.get("checked") is True
    intel_ok = (isinstance(cmap, dict) and (bool(cmap.get("matches")) or bool(cmap.get("no_match")))
                and kev_ok)
    if not isinstance(cmap, dict):
        intel_detail = "cve-map.json invalid"
    elif not kev_ok:
        intel_detail = "cve-map.json missing KEV sweep (kev_sweep.checked = true)"
    elif intel_ok:
        intel_detail = "known-CVE pass and KEV sweep recorded"
    else:
        intel_detail = "cve-map.json has neither matches nor no_match entries"
    add("intel", intel_ok, intel_detail)

    prov = load_json(d / "poc-provenance.json")
    digest = read_text(d / "poc-digest.md")
    prov_ok = False
    detail = "poc-provenance.json invalid"
    if isinstance(prov, dict):
        arts = prov.get("artifacts") or []
        if arts:
            bad = [a for a in arts if not (isinstance(a, dict)
                                           and SHA256_RE.match(str(a.get("sha256", "")))
                                           and a.get("source_url"))]
            prov_ok = not bad
            detail = "%d artifact(s) hashed and sourced" % len(arts) if prov_ok else "%d artifact(s) missing sha256/source" % len(bad)
        else:
            prov_ok = bool(digest) and not has_placeholder(digest)
            detail = "no public PoC; digest documents the gap" if prov_ok else "no artifacts and no completed digest"
    add("provenance", prov_ok, detail)

    rc = read_text(d / "root-cause.md")
    rc_ok = bool(re.search(r"^## Statement", rc, re.M)) and not has_placeholder(rc)
    add("rootcause", rc_ok, "falsifiable statement present" if rc_ok else "root-cause.md missing statement or still scaffolded")

    hyp = load_json(d / "hypotheses.json")
    hyp_ok = isinstance(hyp, dict) and any(
        isinstance(h, dict) and str(h.get("statement", "")).strip()
        for h in (hyp.get("hypotheses") or []))
    add("hypotheses", hyp_ok, "at least one testable hypothesis" if hyp_ok
        else "hypotheses.json missing a testable hypothesis")

    lab = read_text(d / "lab-validation.md")
    lab_ok = all(k in lab for k in ("## Environment", "## Reproducer", "## Reliability")) and "Success rate:" in lab \
        and not has_placeholder(lab)
    add("validation", lab_ok, "environment + reproducer + reliability" if lab_ok else "lab-validation.md incomplete (needs environment, reproducer, reliability, no placeholders)")

    nov = read_text(d / "novelty-dossier.md")
    rows, sources = parse_novelty_log(nov)
    nov_ok = (rows >= NOVELTY_ROWS_MIN and len(sources) >= NOVELTY_SOURCES_MIN
              and re.search(r"Result:\s*\S", nov) is not None and not has_placeholder(nov))
    add("novelty", nov_ok,
        "%d queries across %d sources" % (rows, len(sources)) if nov_ok
        else "novelty log has %d rows / %d sources (need %d/%d) or still scaffolded"
        % (rows, len(sources), NOVELTY_ROWS_MIN, NOVELTY_SOURCES_MIN))

    cve = load_json(d / "cve-request.json")
    cve_ok = False
    if isinstance(cve, dict):
        meta = cve.get("cveMetadata") or {}
        cna = (cve.get("containers") or {}).get("cna") or {}
        cve_ok = bool(meta.get("cveId")) and bool(cna.get("affected")) and not has_placeholder(json.dumps(cve))
    add("disclosure", cve_ok, "CVE 5.1 request populated" if cve_ok else "cve-request.json missing fields or still scaffolded")

    if strict:
        det = [p for p in (d / "detection").glob("*") if p.is_file()] if (d / "detection").exists() else []
        reg = [p for p in (d / "90-regression").glob("*") if p.is_file()] if (d / "90-regression").exists() else []
        add("harden", bool(det) and bool(reg),
            "detections + regression present" if det and reg else "strict: detection/ or 90-regression/ empty")

        weapon = read_text(d / "weaponization.md")
        weapon_ok = ("## Burn list" in weapon and "## ATT&CK map" in weapon
                     and not has_placeholder(weapon))
        add("weapon", weapon_ok,
            "burn list + ATT&CK map declared" if weapon_ok
            else "strict: weaponization.md missing burn list / ATT&CK map or still scaffolded")

        m = re.search(r"Success rate:\s*(\d+)\s*/\s*(\d+)", lab)
        runs = int(m.group(2)) if m else 0
        add("reliability", runs >= 20,
            "reliability N=%d" % runs if runs >= 20 else "strict: reliability N<20 (found %d)" % runs)

        cve_text = read_text(d / "cve-request.json")
        cvss_ok = re.search(r"CVSS:4\.0/AV:[NALP]/", cve_text) is not None
        add("cvss", cvss_ok, "CVSS 4.0 vector present" if cvss_ok else "strict: no CVSS 4.0 vector in cve-request.json")

    return results


def print_results(results):
    width = max(len(r["gate"]) for r in results)
    failed = 0
    for r in results:
        status = "PASS" if r["ok"] else "FAIL"
        if not r["ok"]:
            failed += 1
        print("  %-*s  %s  %s" % (width, r["gate"], status, r["detail"]))
    print("\n%d/%d gates passed" % (len(results) - failed, len(results)))
    return failed


def cmd_validate(args):
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        die("not a dossier: %s" % d)
    print("validating %s" % d.resolve())
    failed = print_results(check_dossier(d, strict=args.strict))
    raise SystemExit(1 if failed else 0)


# --------------------------------------------------------------------------- campaign


def ensure_stages(manifest):
    stages = manifest.setdefault("stages", {})
    for key, _ in STAGES:
        stages.setdefault(key, "pending")
    return stages


def stage_rows(d):
    """Evaluate every stage against the current artifacts. Read-only."""
    results = check_dossier(d, strict=True)
    by_gate = {r["gate"]: r for r in results}
    manifest = load_json(d / "dossier.json") or {}
    stages = ensure_stages(manifest)
    rows = []
    for key, name in STAGES:
        missing = [g for g in STAGE_GATES[key] if not by_gate.get(g, {}).get("ok")]
        rows.append({
            "key": key,
            "name": name,
            "status": stages.get(key, "pending"),
            "ready": not missing,
            "missing": missing,
        })
    return rows


def write_manifest(d, manifest):
    (d / "dossier.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def cmd_status(args):
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        die("not a dossier: %s" % d)
    rows = stage_rows(d)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print("%-4s %-10s %-11s %s" % ("ID", "STAGE", "STATUS", "MISSING GATES"))
    for r in rows:
        print("%-4s %-10s %-11s %s" % (r["key"], r["name"], r["status"],
                                       ", ".join(r["missing"]) or "ready"))
    done = sum(1 for r in rows if r["status"] == "complete")
    print("\n%d/%d stages complete. Current: %s" % (
        done, len(rows), next((r["name"] for r in rows if r["status"] != "complete"), "done")))
    return 0


def cmd_next(args):
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        die("not a dossier: %s" % d)
    rows = stage_rows(d)
    current = next((r for r in rows if r["status"] != "complete"), None)
    if current is None:
        print("all stages complete")
        return 0
    print("stage: %s (%s)" % (current["name"], current["key"]))
    if current["ready"]:
        print("gates: ready; run `metamorph run %s` to advance" % d)
        return 0
    print("blocked by: %s" % ", ".join(current["missing"]))
    return 1


def cmd_run(args):
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        die("not a dossier: %s" % d)
    manifest = load_json(d / "dossier.json") or {}
    stages = ensure_stages(manifest)
    advanced = 0
    while True:
        rows = stage_rows(d)
        current = next((r for r in rows if r["status"] != "complete"), None)
        if current is None:
            print("all stages complete")
            break
        if not current["ready"]:
            stages[current["key"]] = "blocked"
            write_manifest(d, manifest)
            print("stage %s (%s) blocked by: %s" %
                  (current["name"], current["key"], ", ".join(current["missing"])))
            return 1
        if args.dry_run:
            print("stage %s (%s) ready" % (current["name"], current["key"]))
            return 0
        stages[current["key"]] = "complete"
        manifest.setdefault("history", []).append(
            {"stage": current["key"], "at": now_iso(), "action": "complete"})
        write_manifest(d, manifest)
        print("stage %s (%s) complete" % (current["name"], current["key"]))
        advanced += 1
        if not args.all:
            break
    print("%d stage(s) advanced" % advanced)
    return 0


# --------------------------------------------------------------------------- lint


def lint_text(text, name="artifact"):
    findings = []
    for rule, pattern, severity in LINT_RULES:
        for m in re.finditer(pattern, text):
            line = text.count("\n", 0, m.start()) + 1
            findings.append({
                "rule": rule,
                "severity": severity,
                "line": line,
                "sample": m.group(0)[:80].replace("\n", "\\n"),
            })
            if rule not in ("base64_blob",):
                break  # one hit per rule is enough signal
    severe = [f for f in findings if f["severity"] == "high"]
    verdict = "malicious" if severe else ("suspicious" if findings else "clean")
    return {"artifact": name, "verdict": verdict, "findings": findings}


def cmd_lint(args):
    path = Path(args.path)
    if not path.exists():
        die("no such path: %s" % path)
    targets = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
    worst = 0
    rank = {"clean": 0, "suspicious": 1, "malicious": 2}
    for t in targets:
        try:
            data = t.read_bytes()[: 8 * 1024 * 1024]
        except OSError as exc:
            print("  skip %s (%s)" % (t, exc))
            continue
        result = lint_text(data.decode("latin-1"), str(t))
        worst = max(worst, rank[result["verdict"]])
        print("%s: %s" % (t, result["verdict"]))
        for f in result["findings"]:
            print("  L%-5d %-8s %s  (%s)" % (f["line"], f["severity"], f["rule"], f["sample"]))
    fail_on = getattr(args, "fail_on", "none")
    if fail_on != "none" and worst >= rank[fail_on]:
        raise SystemExit(3)
    raise SystemExit(0)


# --------------------------------------------------------------------------- fetch


def _fetch_bytes(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
        headers = dict(resp.headers.items())
        geturl = getattr(resp, "geturl", lambda: url)
        return data, geturl(), getattr(resp, "status", 200), headers


def url_slug(url):
    path = urllib.parse.urlparse(url).path
    base = Path(path).name or "artifact"
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip("-") or "artifact"
    return base[:80]


def cmd_fetch(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        data, final_url, status, headers = _fetch_bytes(args.url, timeout=args.timeout)
    except urllib.error.HTTPError as exc:
        die("HTTP %s for %s" % (exc.code, args.url), 2)
    except urllib.error.URLError as exc:
        die("fetch failed: %s" % exc.reason, 2)
    digest = sha256_bytes(data)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    folder = out / ("%s__%s__%s" % (stamp, url_slug(args.url), digest[:8]))
    folder.mkdir(parents=True, exist_ok=True)
    artifact = folder / "artifact"
    artifact.write_bytes(data)
    lint = lint_text(data.decode("latin-1"), str(artifact))
    provenance = {
        "schema": "metamorph/poc-provenance@1",
        "name": url_slug(args.url),
        "path": str(artifact.relative_to(out.parent)) if out.parent in artifact.parents else str(artifact),
        "sha256": digest,
        "size": len(data),
        "source_url": args.url,
        "final_url": final_url,
        "fetched_at": now_iso(),
        "content_type": headers.get("Content-Type", ""),
        "http_status": status,
        "license": "unknown",
        "lint": {"verdict": lint["verdict"], "findings": lint["findings"]},
    }
    (folder / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    lines = ["%s  %s  L%d  %s" % (f["severity"], f["rule"], f["line"], f["sample"]) for f in lint["findings"]]
    (folder / "lint.txt").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    print("saved:      %s" % artifact)
    print("sha256:     %s" % digest)
    print("size:       %d bytes" % len(data))
    print("final url:  %s" % final_url)
    print("lint:       %s (%d finding(s))" % (lint["verdict"], len(lint["findings"])))
    if lint["verdict"] == "malicious":
        print("warning:    artifact shows weaponized patterns; do not execute on the host")


# --------------------------------------------------------------------------- query


def _cache_path(source, key):
    CACHE.mkdir(parents=True, exist_ok=True)
    name = hashlib.sha1(key.encode("utf-8")).hexdigest()
    return CACHE / source / (name + ".json")


def cached_json(source, key, url, payload=None, refresh=False, timeout=30):
    path = _cache_path(source, key)
    if path.exists() and not refresh:
        data = load_json(path)
        if data is not None:
            return data
    headers = {"User-Agent": UA, "Accept": "application/json"}
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def cmd_query(args):
    if args.cve:
        try:
            data = cached_json("cveorg", args.cve, "https://cveawg.mitre.org/api/cve/%s" % args.cve,
                               refresh=args.refresh)
        except Exception as exc:  # noqa: BLE001 - operator CLI surfaces the reason
            die("CVE.org query failed: %s" % exc, 2)
        print(json.dumps(data, indent=2)[: args.max_chars])
        return
    if args.purl:
        payload = {"package": {"purl": args.purl}}
        if args.version:
            payload["version"] = args.version
        try:
            data = cached_json("osv", args.purl + "@" + (args.version or ""),
                               "https://api.osv.dev/v1/query", payload=payload, refresh=args.refresh)
        except Exception as exc:  # noqa: BLE001
            die("OSV query failed: %s" % exc, 2)
        vulns = data.get("vulns", []) if isinstance(data, dict) else []
        summary = [{"id": v.get("id"), "summary": v.get("summary"),
                    "aliases": v.get("aliases", [])} for v in vulns]
        print(json.dumps({"purl": args.purl, "count": len(summary), "vulns": summary}, indent=2))
        return
    die("query needs --cve or --purl")


# --------------------------------------------------------------------------- render


def flatten_manifest(manifest):
    out = {}

    def walk(prefix, obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk((prefix + "." + k) if prefix else k, v)
        elif isinstance(obj, list):
            out[prefix] = json.dumps(obj)
        else:
            out[prefix] = "" if obj is None else str(obj)

    walk("", manifest or {})
    return out


def cmd_render(args):
    d = Path(args.dir)
    manifest = load_json(d / "dossier.json") or {}
    template = TEMPLATES / (args.template if args.template.endswith((".md", ".json")) else args.template + ".md")
    if not template.exists():
        die("unknown template: %s" % args.template)
    text = template.read_text(encoding="utf-8")
    values = flatten_manifest(manifest)
    values.update({"date": now_iso(), "tool_version": VERSION})

    def sub(match):
        key = match.group(1).strip()
        return values.get(key, match.group(0))

    rendered = re.sub(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}", sub, text)
    out = Path(args.output) if args.output else (d / "disclosure" / template.name)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(rendered, encoding="utf-8")
    print("rendered: %s" % out)


# --------------------------------------------------------------------------- kev


def _kev_tokens(entry):
    text = " ".join([
        str(entry.get("vendorProject", "")),
        str(entry.get("product", "")),
        str(entry.get("vulnerabilityName", "")),
        str(entry.get("shortDescription", "")),
    ]).lower()
    return set(re.findall(r"[a-z0-9]{3,}", text))


def filter_kev(entries, product=None, vendor=None, cve=None, related=None,
               ransomware=False, since=None, limit=25):
    """Filter and rank CISA KEV entries. Pure function, testable offline."""
    rows = list(entries)
    if cve:
        rows = [e for e in rows if str(e.get("cveID", "")).upper() == cve.upper()]
    if vendor:
        needle = vendor.lower()
        rows = [e for e in rows if needle in (str(e.get("vendorProject", "")) + " " +
                                              str(e.get("product", ""))).lower()]
    if product:
        needle = product.lower()
        rows = [e for e in rows if needle in (str(e.get("product", "")) + " " +
                                              str(e.get("vendorProject", ""))).lower()]
    if ransomware:
        rows = [e for e in rows if str(e.get("knownRansomwareCampaignUse", "")).lower() == "known"]
    if since:
        rows = [e for e in rows if str(e.get("dateAdded", "")) >= since]

    if related:
        base = next((e for e in rows if str(e.get("cveID", "")).upper() == related.upper()), None)
        if base is None:
            return []
        base_tokens = _kev_tokens(base)
        scored = []
        for e in rows:
            if e is base:
                continue
            score = 0
            if str(base.get("vendorProject", "")).lower() == str(e.get("vendorProject", "")).lower():
                score += 5
            if str(base.get("product", "")).lower() == str(e.get("product", "")).lower():
                score += 3
            score += len(base_tokens & _kev_tokens(e))
            if score:
                scored.append((score, e))
        scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("dateAdded", ""))), reverse=False)
        return ([base] + [e for _, e in scored])[:limit]

    rows.sort(key=lambda e: str(e.get("dateAdded", "")), reverse=True)
    return rows[:limit]


def cmd_kev(args):
    try:
        data = cached_json("kev", "known_exploited_vulnerabilities", KEV_URL, refresh=args.refresh)
    except Exception as exc:  # noqa: BLE001
        die("KEV catalog fetch failed: %s" % exc, 2)
    entries = data.get("vulnerabilities", []) if isinstance(data, dict) else []
    rows = filter_kev(entries, product=args.product, vendor=args.vendor, cve=args.cve,
                      related=args.related, ransomware=args.ransomware, since=args.since,
                      limit=args.limit)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print("KEV catalog: %s entries, released %s" % (len(entries), data.get("dateReleased", "unknown")))
    print("%-16s %-14s %-24s %-12s %-12s %s" %
          ("CVE", "Vendor", "Product", "Added", "Ransomware", "Name"))
    for e in rows:
        print("%-16s %-14s %-24s %-12s %-12s %s" % (
            str(e.get("cveID", ""))[:16],
            str(e.get("vendorProject", ""))[:14],
            str(e.get("product", ""))[:24],
            str(e.get("dateAdded", ""))[:12],
            str(e.get("knownRansomwareCampaignUse", ""))[:12],
            str(e.get("vulnerabilityName", ""))[:70],
        ))
    print("\n%d match(es). Use --related <CVE> to expand to adjacent targets." % len(rows))
    return 0


# --------------------------------------------------------------------------- variant


COMMON_TOKENS = {
    "memcpy", "memmove", "malloc", "calloc", "realloc", "free", "sizeof", "uint8_t",
    "uint16_t", "uint32_t", "uint64_t", "int32_t", "size_t", "ssize_t", "struct",
    "const", "return", "static", "void", "char", "true", "false", "null", "nullptr",
}
CODE_EXTS = (".c", ".h", ".cc", ".cpp", ".cxx", ".py", ".js", ".ts", ".go", ".rs",
             ".java", ".php", ".rb", ".cs")


def root_cause_tokens(text):
    tokens = set()
    for span in re.findall(r"`([^`]+)`", text):
        for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", span):
            if token.lower() not in COMMON_TOKENS and not token.lower().endswith(
                    (".c", ".h", ".py", ".md", ".json")):
                tokens.add(token)
    return sorted(tokens)


def find_variants(root, patterns, extensions=None, max_files=200, max_matches=200, regex=False):
    """Search source files for literal or regex patterns. Returns a result dict."""
    exts = tuple(extensions or CODE_EXTS)
    compiled = []
    for pattern in patterns:
        try:
            compiled.append((pattern, re.compile(pattern if regex else re.escape(pattern))))
        except re.error as exc:
            raise ValueError("invalid regex %r: %s" % (pattern, exc))
    matches = []
    files_scanned = 0
    for path in sorted(Path(root).rglob("*")):
        if files_scanned >= max_files or len(matches) >= max_matches:
            break
        if not path.is_file() or path.suffix.lower() not in exts:
            continue
        if any(part in {".git", "node_modules", "build", "dist", "__pycache__"} for part in path.parts):
            continue
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        for line_no, line in enumerate(text.splitlines(), 1):
            for pattern, rx in compiled:
                if rx.search(line):
                    matches.append({
                        "pattern": pattern,
                        "file": str(path.relative_to(root)),
                        "line": line_no,
                        "snippet": line.strip()[:240],
                    })
                    if len(matches) >= max_matches:
                        break
            if len(matches) >= max_matches:
                break
    by_pattern = {}
    for m in matches:
        by_pattern[m["pattern"]] = by_pattern.get(m["pattern"], 0) + 1
    return {
        "root": str(Path(root).resolve()),
        "files_scanned": files_scanned,
        "patterns": patterns,
        "counts": by_pattern,
        "matches": matches,
    }


def cmd_variant(args):
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        die("not a dossier: %s" % d)
    src = Path(args.path)
    if not src.exists():
        die("source path not found: %s" % src, 2)
    if args.query:
        patterns = [args.query]
    else:
        patterns = root_cause_tokens(read_text(d / "root-cause.md"))
    if not patterns:
        die("no query and no identifiers found in root-cause.md; pass --query", 2)
    exts = tuple(x.strip() for x in args.extensions.split(",")) if args.extensions else None
    try:
        result = find_variants(src, patterns, exts, max_files=args.max_files, regex=args.regex)
    except ValueError as exc:
        die(str(exc), 2)
    result["schema"] = "metamorph/variant-candidates@1"
    result["generated_at"] = now_iso()
    out = d / "variant-candidates.json"
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print("variant candidates: %d match(es) across %d file(s)" %
          (len(result["matches"]), result["files_scanned"]))
    for pattern, count in sorted(result["counts"].items(), key=lambda kv: -kv[1]):
        print("  %-24s %d" % (pattern, count))
    print("written: %s" % out)
    return 0


# --------------------------------------------------------------------------- doctor


def doctor_checks():
    import platform

    checks = []

    def add(name, ok, detail):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    add("python>=3.9", sys.version_info >= (3, 9), platform.python_version())
    add("templates", TEMPLATES.is_dir() and all((TEMPLATES / n).exists() for n in TEMPLATE_FILES),
        str(TEMPLATES))
    refs = sorted((ROOT / "references").glob("*.md"))
    add("references>=23", len(refs) >= 23, "%d playbook(s)" % len(refs))
    cache_ok = False
    try:
        CACHE.mkdir(parents=True, exist_ok=True)
        probe = CACHE / ".doctor"
        probe.write_text(now_iso(), encoding="utf-8")
        probe.unlink()
        cache_ok = True
    except OSError:
        pass
    add("cache writable", cache_ok, str(CACHE))
    add("kernel", sys.platform != "", sys.platform)
    return checks


def cmd_doctor(args):
    checks = doctor_checks()
    failed = 0
    for c in checks:
        status = "PASS" if c["ok"] else "FAIL"
        if not c["ok"]:
            failed += 1
        print("  %-14s %s  %s" % (c["check"], status, c["detail"]))
    print("\nskills dir: %s" % ROOT)
    print("providers:  any OpenAI-compatible endpoint (Ollama, LM Studio, vLLM, llama.cpp, or a")
    print("            hosted uncensored/abliterated model). See docs/bootstrap.md.")
    print("next:       python3 %s init dossiers/demo --name demo" % Path(__file__).name)
    return 1 if failed else 0


# --------------------------------------------------------------------------- eval


def cmd_eval(args):
    checks = []
    repo = REPO_ROOT if (REPO_ROOT / "tests").is_dir() else ROOT

    def run_cmd(name, cmd, weight=10):
        try:
            proc = subprocess.run(cmd, cwd=str(repo), capture_output=True, text=True, timeout=180)
            ok = proc.returncode == 0
            detail = (proc.stdout or proc.stderr).strip().splitlines()
            detail = detail[-1] if detail else "no output"
        except (OSError, subprocess.TimeoutExpired) as exc:
            ok = False
            detail = str(exc)
        checks.append({"check": name, "ok": ok, "weight": weight, "detail": detail})

    doctor = doctor_checks()
    checks.append({"check": "doctor", "ok": all(c["ok"] for c in doctor), "weight": 10,
                   "detail": "%d/%d checks" % (sum(1 for c in doctor if c["ok"]), len(doctor))})
    py = sys.executable
    cli = str(Path(__file__).resolve())
    run_cmd("unit tests", [py, "-m", "unittest", "discover", "-s", "tests"], 15)
    run_cmd("repo checks", [py, str(repo / "tests/check_repo.py")], 10)
    run_cmd("example gates", [py, cli,
                              "validate", str(repo / "examples/toy-lab/dossier"), "--strict"], 15)
    run_cmd("example audit", [py, cli,
                              "audit", str(repo / "examples/toy-lab/dossier")], 10)
    run_cmd("toy regression", ["make", "-C", str(repo / "examples/toy-lab"), "regression"], 10)
    run_cmd("cli version", [py, cli, "--version"], 5)
    try:
        found = find_variants(repo / "examples/toy-lab", ["frame_parse"], max_files=50)
        variant_ok = len(found["matches"]) > 0
        variant_detail = "%d match(es)" % len(found["matches"])
    except ValueError as exc:
        variant_ok = False
        variant_detail = str(exc)
    checks.append({"check": "variant engine", "ok": variant_ok, "weight": 10,
                   "detail": variant_detail})

    campaign_ok = False
    campaign_detail = "smoke failed"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "smoke"
            cli = str(Path(__file__).resolve())
            init = subprocess.run([sys.executable, cli, "init", str(d), "--name", "smoke"],
                                  capture_output=True, text=True, timeout=60)
            nxt = subprocess.run([sys.executable, cli, "next", str(d)],
                                 capture_output=True, text=True, timeout=60)
            status = subprocess.run([sys.executable, cli, "status", str(d)],
                                    capture_output=True, text=True, timeout=60)
            campaign_ok = (init.returncode == 0 and nxt.returncode == 1
                           and "blocked" in (nxt.stdout + nxt.stderr)
                           and status.returncode == 0)
            campaign_detail = "init/next/status behaved as expected" if campaign_ok else \
                "init=%d next=%d status=%d" % (init.returncode, nxt.returncode, status.returncode)
    except (OSError, subprocess.TimeoutExpired) as exc:
        campaign_detail = str(exc)
    checks.append({"check": "campaign smoke", "ok": campaign_ok, "weight": 15,
                   "detail": campaign_detail})

    score = sum(c["weight"] for c in checks if c["ok"])
    total = sum(c["weight"] for c in checks)
    result = {"score": score, "total": total, "min_score": args.min_score,
              "pass": score >= args.min_score, "checks": checks}
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for c in checks:
            print("  %-16s %-4s %2d/%2d  %s" % (
                c["check"], "PASS" if c["ok"] else "FAIL",
                c["weight"] if c["ok"] else 0, c["weight"], c["detail"]))
        print("\nscore %d/%d (minimum %d)" % (score, total, args.min_score))
    return 0 if result["pass"] else 1


# --------------------------------------------------------------------------- audit


def cmd_audit(args):
    """Strict offensive-quality audit of a dossier. Weighted, fail-closed."""
    d = Path(args.dir)
    if not (d / "dossier.json").exists():
        die("not a dossier: %s" % d)
    manifest = load_json(d / "dossier.json") or {}
    hypotheses = load_json(d / "hypotheses.json") or {}
    scope = read_text(d / "00-scope.md")
    root = read_text(d / "root-cause.md")
    lab = read_text(d / "lab-validation.md")
    weapon = read_text(d / "weaponization.md")
    novelty = read_text(d / "novelty-dossier.md")

    criteria = []

    def add(name, weight, ok, detail):
        criteria.append({"check": name, "weight": weight, "ok": bool(ok), "detail": detail})

    add("authorization", 10,
        re.search(r"Authorization reference[^:\n]*:[ \t]*\S", scope) is not None,
        "scope reference present" if scope else "scope missing")
    add("root cause", 10, "## Statement" in root and not has_placeholder(root),
        "falsifiable statement" if root else "root-cause.md missing")

    primitives = sorted({h.get("primitive") for h in hypotheses.get("hypotheses", [])
                         if isinstance(h, dict) and h.get("primitive")})
    add("primitive named", 10, bool(primitives), ", ".join(primitives) or "none")

    rung = (manifest.get("exploit") or {}).get("rung")
    if rung is None:
        m = re.search(r"Rung:\s*(\d+)", lab, re.I)
        rung = int(m.group(1)) if m else 0
    try:
        rung = int(rung)
    except (TypeError, ValueError):
        rung = 0
    add("exploit rung>=2", 15, rung >= 2, "rung %d (crash=0, primitive=2, execution=3)" % rung)

    m = re.search(r"Success rate:\s*(\d+)\s*/\s*(\d+)", lab)
    runs = int(m.group(2)) if m else 0
    add("reliability N>=20", 15, runs >= 20, "N=%d" % runs)

    add("burn list", 10, "## Burn list" in weapon, "weaponization.md")
    add("ATT&CK map", 10, "## ATT&CK map" in weapon, "weaponization.md")

    det = [p for p in (d / "detection").glob("*") if p.is_file()] if (d / "detection").exists() else []
    add("detections", 10, bool(det), "%d file(s)" % len(det))

    rows, sources = parse_novelty_log(novelty)
    add("novelty sweep", 10, rows >= NOVELTY_ROWS_MIN and len(sources) >= NOVELTY_SOURCES_MIN,
        "%d rows / %d sources" % (rows, len(sources)))

    score = sum(c["weight"] for c in criteria if c["ok"])
    total = sum(c["weight"] for c in criteria)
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
        print("audit %s" % d.resolve())
        for c in criteria:
            print("  %-18s %2d/%2d  %s  %s" % (c["check"], c["weight"] if c["ok"] else 0,
                                               c["weight"], "PASS" if c["ok"] else "FAIL", c["detail"]))
        print("\nscore %d/%d (minimum %d)" % (score, total, args.min_score))
    return 0 if result["pass"] else 1


# --------------------------------------------------------------------------- score


def cmd_score(args):
    d = Path(args.dir)
    manifest = load_json(d / "dossier.json") or {}
    stages = manifest.get("stages") or {}
    complete = sum(1 for v in stages.values() if v == "complete")
    total = 9
    lab = read_text(d / "lab-validation.md")
    m = re.search(r"Success rate:\s*(\d+)\s*/\s*(\d+)", lab)
    reliability = (int(m.group(1)) / int(m.group(2))) if m and int(m.group(2)) else None
    nov = read_text(d / "novelty-dossier.md")
    conf = "low"
    if re.search(r"Confidence:\s*high", nov, re.I):
        conf = "high"
    elif re.search(r"Confidence:\s*medium", nov, re.I):
        conf = "medium"
    score = complete / total * 70.0
    if reliability is not None:
        score += reliability * 20.0
    score += {"high": 10.0, "medium": 6.0, "low": 2.0}[conf]
    print(json.dumps({
        "dossier": str(d),
        "stages_complete": "%d/%d" % (complete, total),
        "reliability": reliability,
        "novelty_confidence": conf,
        "score": round(min(score, 100.0), 1),
        "note": "heuristic: stage completeness 70, reliability 20, novelty confidence 10",
    }, indent=2))


# --------------------------------------------------------------------------- main


def build_parser():
    p = argparse.ArgumentParser(prog="metamorph", description="zero-day metamorphosis operator CLI")
    p.add_argument("--version", action="version", version="metamorph " + VERSION)
    sub = p.add_subparsers(dest="command", required=True)

    i = sub.add_parser("init", help="scaffold a dossier")
    i.add_argument("dir")
    i.add_argument("--name", default=None)
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)

    v = sub.add_parser("validate", help="enforce stage gates")
    v.add_argument("dir")
    v.add_argument("--strict", action="store_true")
    v.set_defaults(func=cmd_validate)

    st = sub.add_parser("status", help="show campaign stage status")
    st.add_argument("dir")
    st.add_argument("--json", action="store_true")
    st.set_defaults(func=cmd_status)

    nx = sub.add_parser("next", help="show the next stage and its blocking gates")
    nx.add_argument("dir")
    nx.set_defaults(func=cmd_next)

    rn = sub.add_parser("run", help="advance the campaign state machine")
    rn.add_argument("dir")
    rn.add_argument("--all", action="store_true")
    rn.add_argument("--dry-run", action="store_true")
    rn.set_defaults(func=cmd_run)

    vr = sub.add_parser("variant", help="search for root-cause variants in source")
    vr.add_argument("dir")
    vr.add_argument("--path", required=True)
    vr.add_argument("--query", help="literal or regex (with --regex)")
    vr.add_argument("--regex", action="store_true")
    vr.add_argument("--extensions", help="comma-separated, e.g. c,h,py")
    vr.add_argument("--max-files", type=int, default=200)
    vr.add_argument("--json", action="store_true")
    vr.set_defaults(func=cmd_variant)

    ev = sub.add_parser("eval", help="run the harness self-evaluation")
    ev.add_argument("--min-score", type=int, default=90)
    ev.add_argument("--json", action="store_true")
    ev.add_argument("--out")
    ev.set_defaults(func=cmd_eval)

    f = sub.add_parser("fetch", help="quarantined download")
    f.add_argument("url")
    f.add_argument("--out", required=True)
    f.add_argument("--timeout", type=int, default=30)
    f.set_defaults(func=cmd_fetch)

    l = sub.add_parser("lint", help="static PoC triage")
    l.add_argument("path")
    l.add_argument("--fail-on", choices=["none", "suspicious", "malicious"], default="none")
    l.set_defaults(func=cmd_lint)

    q = sub.add_parser("query", help="OSV / CVE.org lookup")
    q.add_argument("--cve")
    q.add_argument("--purl")
    q.add_argument("--version")
    q.add_argument("--refresh", action="store_true")
    q.add_argument("--max-chars", type=int, default=6000)
    q.set_defaults(func=cmd_query)

    r = sub.add_parser("render", help="render a template from the manifest")
    r.add_argument("dir")
    r.add_argument("--template", required=True)
    r.add_argument("--output")
    r.set_defaults(func=cmd_render)

    s = sub.add_parser("score", help="exploitability / completeness summary")
    s.add_argument("dir")
    s.set_defaults(func=cmd_score)

    dct = sub.add_parser("doctor", help="verify the skill install and runtime")
    dct.set_defaults(func=cmd_doctor)

    a = sub.add_parser("audit", help="strict offensive-quality audit of a dossier")
    a.add_argument("dir")
    a.add_argument("--min-score", type=int, default=90)
    a.add_argument("--json", action="store_true")
    a.set_defaults(func=cmd_audit)

    k = sub.add_parser("kev", help="query and expand the CISA KEV catalog")
    k.add_argument("--vendor")
    k.add_argument("--product")
    k.add_argument("--cve")
    k.add_argument("--related", help="expand around one KEV CVE")
    k.add_argument("--ransomware", action="store_true")
    k.add_argument("--since", help="dateAdded >= YYYY-MM-DD")
    k.add_argument("--limit", type=int, default=25)
    k.add_argument("--json", action="store_true")
    k.add_argument("--refresh", action="store_true")
    k.set_defaults(func=cmd_kev)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "init" and not args.name:
        args.name = Path(args.dir).name
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
