"""Pure-stdlib offline defensive static-analysis parsers, ELF hardening inspector, and IPI fencing.

Zero external runtime dependencies. Strictly offline and read-only:
- Parses user-supplied Trivy, Semgrep, Checkov, and generic OASIS SARIF 2.1.0 JSON reports.
- Inspects local ELF32/ELF64 binaries (little/big endian) for build-hardening mitigations
  (RELRO, NX, PIE, Stack Canary, FORTIFY_SOURCE, Intel CET IBT/SHSTK, ARM64 BTI/PAC, RPATH).
- Caches deterministic offline report parses by SHA-256 content digest.
- Wraps untrusted report excerpts in `<untrusted_data nonce="...">...</untrusted_data>` envelopes.
- Exports normalized findings directly to SARIF 2.1.0, BORESIGHT, SHEARWALL, or Bounty Report Studio.
"""

from __future__ import annotations

import json
import re
import secrets
import struct
from pathlib import Path
from typing import Any

from . import config, cvss4, io_utils

MAX_REPORT_BYTES: int = 16 * 1024 * 1024
MAX_ELF_BYTES: int = 32 * 1024 * 1024
CACHE_SCHEMA_VERSION: str = "metamorph/defensive-report-cache@1"
SUPPORTED_REPORT_FORMATS: tuple[str, ...] = ("auto", "trivy", "semgrep", "checkov", "sarif")
EXPORT_FORMATS: tuple[str, ...] = ("sarif", "boresight", "shearwall", "bounty-report-studio")

IPI_WARNING_RE = re.compile(
    r"(?:ignore (?:all )?(?:previous|prior) instructions|"
    r"disregard (?:all )?(?:previous|prior) instructions|"
    r"you must (?:call|use|execute|run)|"
    r"exfiltrate|send (?:the )?(?:api ?key|credentials|ssh key)|"
    r"reveal (?:your )?system prompt|"
    r"[\U000e0000-\U000e007f]|"
    r"[\u202a-\u202e\u2066-\u2069])",
    re.IGNORECASE,
)
_CLOSING_FENCE_RE = re.compile(r"</\s*untrusted_data", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
_SLUG_RE = re.compile(r"[^a-z0-9._-]+")

_SEVERITY_SCORE: dict[str, float] = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "info": 0.5,
}
_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}
_SEVERITY_CVSS4_VECTORS: dict[str, str] = {
    "critical": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "high": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    "medium": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    "low": "CVSS:4.0/AV:L/AC:H/AT:N/PR:L/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    "info": "CVSS:4.0/AV:L/AC:H/AT:N/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
}

# ELF constants (System V ABI + Linux GNU extensions).
_ELF_MAGIC = b"\x7fELF"
_ELFCLASS32 = 1
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_ELFDATA2MSB = 2
_ET_REL = 1
_ET_EXEC = 2
_ET_DYN = 3
_PT_DYNAMIC = 2
_PT_INTERP = 3
_PT_NOTE = 4
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552
_PF_X = 0x1
_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_DYNAMIC = 6
_SHT_NOTE = 7
_SHT_DYNSYM = 11
_DT_NULL = 0
_DT_STRTAB = 5
_DT_RPATH = 15
_DT_BIND_NOW = 24
_DT_RUNPATH = 29
_DT_FLAGS = 30
_DT_FLAGS_1 = 0x6FFFFFFB
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1
_DF_1_PIE = 0x08000000
_NT_GNU_PROPERTY_TYPE_0 = 5
_GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
_GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002
_EM_NAMES: dict[int, str] = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}
_CANARY_SYMBOLS: frozenset[str] = frozenset({
    "__stack_chk_fail",
    "__stack_chk_guard",
    "__intel_security_cookie",
})


# --------------------------------------------------------------------------- IPI fencing


def fence_untrusted_text(
    text: str,
    *,
    nonce: str | None = None,
    max_chars: int = 8000,
) -> dict[str, Any]:
    """Wrap untrusted external text in a nonce-bound XML envelope and detect IPI cues."""
    active_nonce = nonce if (isinstance(nonce, str) and nonce.strip()) else secrets.token_hex(8)
    raw = str(text or "")
    has_ipi = bool(IPI_WARNING_RE.search(raw))
    truncated = len(raw) > max_chars
    clipped = raw[:max_chars] if truncated else raw
    escaped = _CLOSING_FENCE_RE.sub(r"<\/untrusted_data", clipped)
    fenced = f'<untrusted_data nonce="{active_nonce}">\n{escaped}\n</untrusted_data>'
    return {
        "nonce": active_nonce,
        "fenced": fenced,
        "truncated": truncated,
        "prompt_injection_detected": has_ipi,
        "sha256": io_utils.sha256_bytes(raw.encode("utf-8", errors="replace")),
    }


# --------------------------------------------------------------------------- SHA-256 report cache


class ReportParseCache:
    """Content-addressed SHA-256 cache for deterministic offline defensive report parsing."""

    def __init__(self, cache_dir: Path | str | None = None) -> None:
        base = Path(cache_dir) if cache_dir is not None else (config.CACHE / "defensive_reports")
        self.cache_dir: Path = base

    @staticmethod
    def key_for(raw_bytes: bytes, fmt: str) -> str:
        prefix = f"{CACHE_SCHEMA_VERSION}\x1f{fmt.strip().lower()}\x1f".encode()
        return io_utils.sha256_bytes(prefix + raw_bytes)

    def _entry_path(self, key: str) -> Path:
        if not config.SHA256_RE.fullmatch(key):
            raise ValueError(f"invalid cache digest key: {key!r}")
        return self.cache_dir / f"{key}.json"

    def get(self, key: str) -> dict[str, Any] | None:
        path = self._entry_path(key)
        if not path.is_file() or path.is_symlink():
            return None
        loaded = io_utils.load_json(path)
        if (
            isinstance(loaded, dict)
            and loaded.get("cache_schema") == CACHE_SCHEMA_VERSION
            and isinstance(loaded.get("payload"), dict)
        ):
            return dict(loaded["payload"])
        return None

    def put(self, key: str, payload: dict[str, Any]) -> None:
        io_utils.ensure_private_dir(self.cache_dir)
        path = self._entry_path(key)
        io_utils.atomic_write_json(
            path,
            {
                "cache_schema": CACHE_SCHEMA_VERSION,
                "stored_at": config.now_iso(),
                "payload": payload,
            },
            mode=0o600,
        )


# --------------------------------------------------------------------------- helpers


def _slug(text: str) -> str:
    cleaned = _SLUG_RE.sub("-", (text or "").strip().lower()).strip("-.")
    return cleaned[:64] or "unknown"


def _fingerprint(*parts: str) -> str:
    return io_utils.sha256_bytes("\x1f".join(parts).encode("utf-8", errors="replace"))[:32]


def _normalize_severity(raw: Any, numeric_score: float | None = None) -> tuple[str, float]:
    score: float | None = None
    if (
        isinstance(numeric_score, (int, float))
        and not isinstance(numeric_score, bool)
        and 0.0 <= float(numeric_score) <= 10.0
    ):
        score = round(float(numeric_score), 1)

    token = str(raw or "").strip().lower()
    mapped: str | None = None
    if token in ("critical", "crit"):
        mapped = "critical"
    elif token in ("high", "error"):
        mapped = "high"
    elif token in ("medium", "moderate", "med", "warning", "warn"):
        mapped = "medium"
    elif token in ("low", "note"):
        mapped = "low"
    elif token in ("info", "informational", "unknown", "none"):
        mapped = "info"

    if score is not None:
        if mapped is None:
            if score >= 9.0:
                mapped = "critical"
            elif score >= 7.0:
                mapped = "high"
            elif score >= 4.0:
                mapped = "medium"
            elif score > 0.0:
                mapped = "low"
            else:
                mapped = "info"
        return mapped, score

    sev = mapped or "medium"
    return sev, _SEVERITY_SCORE[sev]


def _extract_cves(*texts: str) -> list[str]:
    found: set[str] = set()
    for txt in texts:
        for m in _CVE_RE.findall(txt or ""):
            found.add(m.upper())
    return sorted(found)


def _extract_cwes(*texts: str) -> list[str]:
    found: set[str] = set()
    for txt in texts:
        for m in _CWE_RE.findall(txt or ""):
            found.add(m.upper())
    return sorted(found)


def _make_finding(
    *,
    fid: str,
    tool: str,
    category: str,
    title: str,
    severity: str,
    score: float,
    location: str,
    line: int,
    message: str,
    cve_id: str | None = None,
    cwe_ids: list[str] | None = None,
    remediation: str = "",
    kind: str = "fail",
    kev: bool = False,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    clean_loc = (location or "target").replace("\x00", "")
    clean_id = (fid or f"{tool}-finding").replace("\x00", "")
    safe_line = max(1, int(line)) if isinstance(line, int) and not isinstance(line, bool) else 1
    clean_title = io_utils.redact_secrets((title or clean_id).replace("\x00", "").strip())[:300]
    clean_msg = io_utils.redact_secrets((message or clean_title).replace("\x00", "").strip())[:1000]
    clean_rem = io_utils.redact_secrets((remediation or "").replace("\x00", "").strip())[:500]
    clean_kind = "review" if str(kind or "fail").strip().lower() == "review" else "fail"
    clean_tags = list(
        dict.fromkeys(
            t.replace("\x00", "").strip()
            for t in (tags or [])
            if isinstance(t, str) and t.replace("\x00", "").strip()
        )
    )
    is_kev = bool(kev) or any(t.lower() in ("cisa-kev", "kev") for t in clean_tags)
    return {
        "id": clean_id,
        "tool": tool,
        "category": category,
        "title": clean_title,
        "severity": severity,
        "score": round(float(score), 1),
        "location": clean_loc,
        "line": safe_line,
        "message": clean_msg,
        "cve_id": cve_id.upper() if cve_id else None,
        "cwe_ids": sorted(set(cwe_ids or [])),
        "remediation": clean_rem,
        "kind": clean_kind,
        "kev": is_kev,
        "tags": clean_tags,
        "fingerprint": _fingerprint(tool, clean_id, clean_loc, str(safe_line)),
    }


def _summarize_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    cves: set[str] = set()
    cwes: set[str] = set()
    for f in findings:
        sev = str(f.get("severity") or "info").lower()
        counts[sev if sev in counts else "info"] += 1
        if f.get("cve_id"):
            cves.add(str(f["cve_id"]).upper())
        for cwe in f.get("cwe_ids") or []:
            cwes.add(str(cwe).upper())
    return {
        "total": len(findings),
        "by_severity": counts,
        "unique_cves": sorted(cves),
        "unique_cwes": sorted(cwes),
    }


# --------------------------------------------------------------------------- offline report parsers


def detect_report_format(payload: Any) -> str:
    """Detect whether decoded JSON is a Trivy, Semgrep, Checkov, or SARIF 2.1.0 report."""
    if isinstance(payload, list):
        if payload and isinstance(payload[0], dict) and (
            "check_type" in payload[0]
            or (
                isinstance(payload[0].get("results"), dict)
                and "failed_checks" in payload[0]["results"]
            )
        ):
            return "checkov"
        raise ValueError("cannot auto-detect defensive report format from JSON array")
    if not isinstance(payload, dict):
        raise ValueError("defensive report payload must be a JSON object or Checkov check array")
    if isinstance(payload.get("runs"), list) and (
        str(payload.get("version") or "").startswith("2.1")
        or "sarif" in str(payload.get("$schema") or "").lower()
    ):
        return "sarif"
    if isinstance(payload.get("Results"), list) or (
        isinstance(payload.get("SchemaVersion"), int) and not isinstance(payload.get("SchemaVersion"), bool)
    ):
        return "trivy"
    if "check_type" in payload or (
        isinstance(payload.get("results"), dict)
        and isinstance(payload["results"].get("failed_checks"), list)
    ):
        return "checkov"
    if isinstance(payload.get("results"), list):
        res_list = payload["results"]
        if not res_list or any(isinstance(x, dict) and "check_id" in x for x in res_list):
            return "semgrep"
    raise ValueError(
        "unrecognized defensive report format (supported: trivy, semgrep, checkov, sarif)"
    )


def _trivy_cvss_score(vuln: dict[str, Any]) -> float | None:
    cvss = vuln.get("CVSS")
    if not isinstance(cvss, dict):
        return None
    best: float | None = None
    for entry in cvss.values():
        if not isinstance(entry, dict):
            continue
        for key in ("V40Score", "V3Score", "V2Score"):
            val = entry.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and 0.0 <= float(val) <= 10.0:
                cand = float(val)
                if best is None or cand > best:
                    best = cand
    return best


def parse_trivy_report(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse Trivy JSON output (vulnerabilities, misconfigurations, and redacted secrets)."""
    if not isinstance(payload, dict):
        raise ValueError("Trivy report must be a JSON object")
    findings: list[dict[str, Any]] = []
    results = payload.get("Results")
    if not isinstance(results, list):
        raise ValueError("Trivy report missing 'Results' list")

    artifact = str(payload.get("ArtifactName") or "").strip()
    for block in results:
        if not isinstance(block, dict):
            continue
        target = str(block.get("Target") or artifact or "target").strip()

        vulns = block.get("Vulnerabilities")
        if isinstance(vulns, list):
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                vid = str(v.get("VulnerabilityID") or "").strip()
                pkg = str(v.get("PkgName") or "package").strip()
                inst = str(v.get("InstalledVersion") or "").strip()
                fixed = str(v.get("FixedVersion") or "").strip()
                sev, score = _normalize_severity(v.get("Severity"), _trivy_cvss_score(v))
                title = str(v.get("Title") or f"{vid or 'VULN'} in {pkg}").strip()
                desc = str(v.get("Description") or title).strip()
                cves = _extract_cves(vid, title)
                raw_cwes_val = v.get("CweIDs")
                raw_cwes: list[Any] = raw_cwes_val if isinstance(raw_cwes_val, list) else []
                cwes = _extract_cwes(" ".join(str(x) for x in raw_cwes), desc)
                loc = f"{target}:{pkg}@{inst}" if inst else f"{target}:{pkg}"
                rem = f"Upgrade {pkg} to {fixed}" if fixed else f"Review mitigation for {pkg}"
                findings.append(
                    _make_finding(
                        fid=vid or f"TRIVY-{_slug(pkg)}",
                        tool="trivy",
                        category="vulnerability",
                        title=title,
                        severity=sev,
                        score=score,
                        location=loc,
                        line=1,
                        message=desc,
                        cve_id=cves[0] if cves else None,
                        cwe_ids=cwes,
                        remediation=rem,
                    )
                )

        misconfs = block.get("Misconfigurations")
        if isinstance(misconfs, list):
            for m in misconfs:
                if not isinstance(m, dict):
                    continue
                if str(m.get("Status") or "FAIL").strip().upper() == "PASS":
                    continue
                mid = str(m.get("ID") or m.get("AVDID") or "TRIVY-MISCONF").strip()
                sev, score = _normalize_severity(m.get("Severity"))
                title = str(m.get("Title") or mid).strip()
                msg = str(m.get("Message") or m.get("Description") or title).strip()
                rem = str(m.get("Resolution") or "").strip()
                cause = m.get("CauseMetadata")
                start_line = (
                    int(cause.get("StartLine") or 1)
                    if isinstance(cause, dict) and isinstance(cause.get("StartLine"), int)
                    else 1
                )
                findings.append(
                    _make_finding(
                        fid=mid,
                        tool="trivy",
                        category="misconfiguration",
                        title=title,
                        severity=sev,
                        score=score,
                        location=target,
                        line=start_line,
                        message=msg,
                        cwe_ids=_extract_cwes(title, msg),
                        remediation=rem,
                    )
                )

        sec_list = block.get("Secrets")
        if isinstance(sec_list, list):
            for s in sec_list:
                if not isinstance(s, dict):
                    continue
                rid = str(s.get("RuleID") or "TRIVY-SECRET").strip()
                sev, score = _normalize_severity(s.get("Severity") or "HIGH")
                title = str(s.get("Title") or f"Hardcoded secret ({rid})").strip()
                start_line = (
                    int(s.get("StartLine") or 1)
                    if isinstance(s.get("StartLine"), int)
                    else 1
                )
                findings.append(
                    _make_finding(
                        fid=rid,
                        tool="trivy",
                        category="secret",
                        title=title,
                        severity=sev,
                        score=score,
                        location=target,
                        line=start_line,
                        message=f"Secret detected in {target}:{start_line} (category={s.get('Category') or 'secret'}, match redacted)",
                        cwe_ids=["CWE-798"],
                        remediation="Revoke exposed credential and move to a secret manager.",
                    )
                )

    return findings


def parse_semgrep_report(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse Semgrep JSON output into normalized defensive SAST findings."""
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("Semgrep report must be a JSON object with a 'results' list")
    findings: list[dict[str, Any]] = []
    for item in payload["results"]:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id") or "semgrep.finding").strip()
        path = str(item.get("path") or "unknown").strip()
        start = item.get("start")
        line = int(start.get("line") or 1) if isinstance(start, dict) and isinstance(start.get("line"), int) else 1
        extra = item.get("extra")
        extra_d: dict[str, Any] = extra if isinstance(extra, dict) else {}
        meta = extra_d.get("metadata")
        meta_d: dict[str, Any] = meta if isinstance(meta, dict) else {}
        raw_sev = meta_d.get("impact") or extra_d.get("severity") or "WARNING"
        sev, score = _normalize_severity(raw_sev)
        msg = str(extra_d.get("message") or check_id).strip()
        raw_cwe = meta_d.get("cwe")
        cwe_blob = " ".join(str(x) for x in raw_cwe) if isinstance(raw_cwe, list) else str(raw_cwe or "")
        cwes = _extract_cwes(cwe_blob, msg)
        cves = _extract_cves(check_id, msg)
        fix = str(extra_d.get("fix") or meta_d.get("fix") or "").strip()
        findings.append(
            _make_finding(
                fid=check_id,
                tool="semgrep",
                category="sast",
                title=check_id,
                severity=sev,
                score=score,
                location=path,
                line=line,
                message=msg,
                cve_id=cves[0] if cves else None,
                cwe_ids=cwes,
                remediation=f"Apply fix: {fix}" if fix else "Remediate the flagged code pattern.",
            )
        )
    return findings


def parse_checkov_report(payload: dict[str, Any] | list[Any]) -> list[dict[str, Any]]:
    """Parse Checkov JSON output (single object or array of check-type objects)."""
    blocks: list[dict[str, Any]]
    if isinstance(payload, dict):
        blocks = [payload]
    elif isinstance(payload, list):
        blocks = [b for b in payload if isinstance(b, dict)]
    else:
        raise ValueError("Checkov report must be a JSON object or list of objects")

    findings: list[dict[str, Any]] = []
    saw_results = False
    for block in blocks:
        res = block.get("results")
        if not isinstance(res, dict):
            continue
        failed = res.get("failed_checks")
        if not isinstance(failed, list):
            continue
        saw_results = True
        check_type = str(block.get("check_type") or "iac").strip()
        for chk in failed:
            if not isinstance(chk, dict):
                continue
            cid = str(chk.get("check_id") or chk.get("bc_check_id") or "CHECKOV-FAIL").strip()
            cname = str(chk.get("check_name") or cid).strip()
            fpath = str(chk.get("file_path") or chk.get("repo_file_path") or "iac").lstrip("/")
            resource = str(chk.get("resource") or "").strip()
            lrange = chk.get("file_line_range")
            line = (
                int(lrange[0])
                if isinstance(lrange, list) and lrange and isinstance(lrange[0], int) and lrange[0] > 0
                else 1
            )
            sev, score = _normalize_severity(chk.get("severity") or "MEDIUM")
            guideline = str(chk.get("guideline") or "").strip()
            loc = f"{fpath} ({resource})" if resource else fpath
            findings.append(
                _make_finding(
                    fid=cid,
                    tool="checkov",
                    category=f"iac:{check_type}",
                    title=cname,
                    severity=sev,
                    score=score,
                    location=loc,
                    line=line,
                    message=f"[{check_type}] {cname} on {resource or fpath}",
                    cwe_ids=_extract_cwes(cname),
                    remediation=f"See hardening guideline: {guideline}" if guideline else "Harden IaC resource configuration.",
                )
            )
    if not saw_results:
        raise ValueError("Checkov report missing 'results.failed_checks' list")
    return findings


def parse_sarif_report(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse generic OASIS SARIF 2.1.0 output into normalized defensive findings."""
    if not isinstance(payload, dict) or not isinstance(payload.get("runs"), list) or not payload["runs"]:
        raise ValueError("SARIF report must contain a non-empty 'runs' list")

    findings: list[dict[str, Any]] = []
    for run in payload["runs"]:
        if not isinstance(run, dict):
            continue
        tool_obj = run.get("tool")
        driver = tool_obj.get("driver") if isinstance(tool_obj, dict) else None
        driver_d: dict[str, Any] = driver if isinstance(driver, dict) else {}
        tool_name = str(driver_d.get("name") or "sarif").strip()
        raw_rules_val = driver_d.get("rules")
        raw_rules: list[Any] = raw_rules_val if isinstance(raw_rules_val, list) else []
        rules_by_id: dict[str, dict[str, Any]] = {}
        rules_by_idx: list[dict[str, Any]] = []
        for r in raw_rules:
            if isinstance(r, dict):
                rules_by_idx.append(r)
                if r.get("id"):
                    rules_by_id[str(r["id"])] = r
            else:
                rules_by_idx.append({})

        raw_results_val = run.get("results")
        raw_results: list[Any] = raw_results_val if isinstance(raw_results_val, list) else []
        for res in raw_results:
            if not isinstance(res, dict):
                continue
            supps = res.get("suppressions")
            if isinstance(supps, list) and supps:
                continue
            kind = str(res.get("kind") or "fail").strip()
            if kind in ("pass", "notApplicable", "informational"):
                continue

            rid = str(res.get("ruleId") or "").strip()
            ridx = res.get("ruleIndex")
            rule_obj = rules_by_id.get(rid) if rid else None
            if (
                rule_obj is None
                and isinstance(ridx, int)
                and not isinstance(ridx, bool)
                and 0 <= ridx < len(rules_by_idx)
            ):
                rule_obj = rules_by_idx[ridx] or None
                if not rid and rule_obj:
                    rid = str(rule_obj.get("id") or "").strip()
            rid = rid or f"{tool_name}-finding"

            raw_r_props = res.get("properties")
            r_props: dict[str, Any] = raw_r_props if isinstance(raw_r_props, dict) else {}
            raw_rule_props = rule_obj.get("properties") if isinstance(rule_obj, dict) else None
            rule_props: dict[str, Any] = raw_rule_props if isinstance(raw_rule_props, dict) else {}
            num_sev: float | None = None
            for cand in (r_props.get("security-severity"), rule_props.get("security-severity")):
                if cand is None or isinstance(cand, bool):
                    continue
                try:
                    num_sev = float(cand)
                    break
                except (TypeError, ValueError):
                    continue
            explicit_sev = r_props.get("severity") or rule_props.get("baseSeverity")
            raw_sev = (
                explicit_sev
                if explicit_sev
                else ("" if num_sev is not None else (res.get("level") or "warning"))
            )
            sev, score = _normalize_severity(raw_sev, num_sev)

            msg_obj = res.get("message")
            msg = str(msg_obj.get("text") or rid).strip() if isinstance(msg_obj, dict) else rid
            title = rid
            if isinstance(rule_obj, dict):
                sd = rule_obj.get("shortDescription")
                if isinstance(sd, dict) and sd.get("text"):
                    title = str(sd["text"]).strip()

            loc = "target"
            line = 1
            locs = res.get("locations")
            if isinstance(locs, list) and locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation")
                if isinstance(phys, dict):
                    art = phys.get("artifactLocation")
                    if isinstance(art, dict) and art.get("uri"):
                        loc = str(art["uri"]).strip()
                    reg = phys.get("region")
                    if isinstance(reg, dict) and isinstance(reg.get("startLine"), int):
                        line = max(1, reg["startLine"])
                elif isinstance(locs[0].get("logicalLocations"), list) and locs[0]["logicalLocations"]:
                    first_ll = locs[0]["logicalLocations"][0]
                    if isinstance(first_ll, dict):
                        loc = str(first_ll.get("fullyQualifiedName") or first_ll.get("name") or "target")

            raw_tags: list[str] = []
            for tag_src in (rule_props.get("tags"), r_props.get("tags")):
                if isinstance(tag_src, list):
                    raw_tags.extend(t.strip() for t in tag_src if isinstance(t, str) and t.strip())
            tags = " ".join(raw_tags)
            is_kev = bool(
                rule_props.get("kevPriority")
                or rule_props.get("kev")
                or r_props.get("kevPriority")
                or r_props.get("kev")
                or any(t.lower() in ("cisa-kev", "kev") for t in raw_tags)
            )
            if is_kev and not any(t.lower() in ("cisa-kev", "kev") for t in raw_tags):
                raw_tags.append("cisa-kev")
            cves = _extract_cves(rid, title, msg, tags, str(r_props.get("cveId") or ""))
            cwes = _extract_cwes(rid, title, msg, tags, str(r_props.get("cweIds") or ""))
            findings.append(
                _make_finding(
                    fid=rid,
                    tool=tool_name.lower(),
                    category="sarif",
                    title=title,
                    severity=sev,
                    score=score,
                    location=loc,
                    line=line,
                    message=msg,
                    cve_id=cves[0] if cves else None,
                    cwe_ids=cwes,
                    remediation="Review and remediate finding per rule guidance.",
                    kind=kind,
                    kev=is_kev,
                    tags=raw_tags,
                )
            )
    return findings


def parse_defensive_report(
    source: Path | str | bytes,
    *,
    fmt: str = "auto",
    source_label: str = "inline",
    use_cache: bool = True,
    cache_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Parse an offline defensive JSON report with SHA-256 caching and IPI fencing."""
    norm_fmt = str(fmt or "auto").strip().lower()
    if norm_fmt not in SUPPORTED_REPORT_FORMATS:
        raise ValueError(
            f"unsupported report format {fmt!r} (choose {', '.join(SUPPORTED_REPORT_FORMATS)})"
        )

    if isinstance(source, Path):
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"report file not found or symlink: {source}")
        raw_bytes, truncated = io_utils.read_bounded_bytes(source, MAX_REPORT_BYTES)
        if truncated:
            raise ValueError(f"report file exceeds {MAX_REPORT_BYTES} bytes: {source}")
        label = source.name
    elif isinstance(source, bytes):
        if len(source) > MAX_REPORT_BYTES:
            raise ValueError(f"report payload exceeds {MAX_REPORT_BYTES} bytes")
        raw_bytes = source
        label = source_label
    elif isinstance(source, str):
        raw_bytes = source.encode("utf-8")
        if len(raw_bytes) > MAX_REPORT_BYTES:
            raise ValueError(f"report payload exceeds {MAX_REPORT_BYTES} bytes")
        label = source_label
    else:
        raise ValueError("source must be a Path, JSON string, or bytes")

    content_sha256 = io_utils.sha256_bytes(raw_bytes)
    cache = ReportParseCache(cache_dir)
    ckey = cache.key_for(raw_bytes, norm_fmt)
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    fenced = fence_untrusted_text(raw_text, max_chars=4000)

    if use_cache:
        cached = cache.get(ckey)
        if cached is not None:
            out = dict(cached)
            out["source"] = label
            out["cache"] = {"hit": True, "sha256": content_sha256, "key": ckey}
            out["untrusted_excerpt"] = fenced
            return out

    try:
        decoded = json.loads(raw_text)
    except ValueError as exc:
        raise ValueError(f"invalid JSON in defensive report ({label}): {exc}") from exc

    detected = detect_report_format(decoded) if norm_fmt == "auto" else norm_fmt
    if detected == "trivy":
        findings = parse_trivy_report(decoded)
    elif detected == "semgrep":
        findings = parse_semgrep_report(decoded)
    elif detected == "checkov":
        findings = parse_checkov_report(decoded)
    else:
        findings = parse_sarif_report(decoded)

    findings.sort(
        key=lambda f: (
            1 if str(f.get("kind") or "fail").lower() == "review" else 0,
            0 if f.get("kev") else 1,
            -_SEVERITY_RANK.get(str(f["severity"]), 0),
            -float(f["score"]),
            str(f["id"]),
        )
    )
    result: dict[str, Any] = {
        "schema": "metamorph/defensive-report@1",
        "format": detected,
        "source": label,
        "content_sha256": content_sha256,
        "summary": _summarize_findings(findings),
        "findings": findings,
    }
    if use_cache:
        cache.put(ckey, result)

    result["cache"] = {"hit": False, "sha256": content_sha256, "key": ckey}
    result["untrusted_excerpt"] = fenced
    return result


# --------------------------------------------------------------------------- pure-stdlib ELF hardening inspector


def _align_up(offset: int, align: int) -> int:
    if align <= 1:
        return offset
    return (offset + align - 1) & ~(align - 1)


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = min(len(blob), offset + 256)
    return blob[offset:end].decode("utf-8", errors="replace")


def _parse_gnu_property_notes(
    blob: bytes,
    start: int,
    size: int,
    *,
    endian: str,
    is_64: bool,
    align: int,
    cet_bti: dict[str, bool],
) -> None:
    """Parse PT_NOTE / SHT_NOTE bytes for NT_GNU_PROPERTY_TYPE_0 (Intel CET & ARM64 BTI/PAC)."""
    end = min(len(blob), start + size)
    pos = start
    note_align = 8 if (is_64 and align == 8) else 4
    prop_align = 8 if is_64 else 4

    while pos + 12 <= end:
        namesz, descsz, n_type = struct.unpack_from(f"{endian}III", blob, pos)
        pos += 12
        if namesz > (end - pos):
            break
        name_bytes = blob[pos : pos + namesz]
        pos = _align_up(pos + namesz, note_align)
        if descsz > (end - pos):
            break
        desc_start = pos
        desc_end = pos + descsz
        pos = _align_up(desc_end, note_align)

        if n_type == _NT_GNU_PROPERTY_TYPE_0 and name_bytes == b"GNU\x00":
            p = desc_start
            while p + 8 <= desc_end:
                pr_type, pr_datasz = struct.unpack_from(f"{endian}II", blob, p)
                p += 8
                if pr_datasz > (desc_end - p):
                    break
                if pr_datasz >= 4:
                    val = struct.unpack_from(f"{endian}I", blob, p)[0]
                    if pr_type == _GNU_PROPERTY_X86_FEATURE_1_AND:
                        if val & 0x1:
                            cet_bti["ibt"] = True
                        if val & 0x2:
                            cet_bti["shstk"] = True
                    elif pr_type == _GNU_PROPERTY_AARCH64_FEATURE_1_AND:
                        if val & 0x1:
                            cet_bti["bti"] = True
                        if val & 0x2:
                            cet_bti["pac"] = True
                p = _align_up(p + pr_datasz, prop_align)


def inspect_elf_hardening(binary_path: Path | str) -> dict[str, Any]:
    """Read-only pure-stdlib ELF32/ELF64 build-hardening mitigation verifier."""
    path = Path(binary_path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"ELF binary not found or symlink: {path}")
    data, truncated = io_utils.read_bounded_bytes(path, MAX_ELF_BYTES)
    if truncated:
        raise ValueError(f"ELF binary exceeds {MAX_ELF_BYTES} bytes: {path}")
    if len(data) < 52 or data[:4] != _ELF_MAGIC:
        raise ValueError(f"not a valid ELF binary: {path.name}")

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (_ELFCLASS32, _ELFCLASS64):
        raise ValueError(f"unsupported ELF class: {ei_class}")
    if ei_data not in (_ELFDATA2LSB, _ELFDATA2MSB):
        raise ValueError(f"unsupported ELF endianness: {ei_data}")

    is_64 = ei_class == _ELFCLASS64
    endian = "<" if ei_data == _ELFDATA2LSB else ">"
    if is_64 and len(data) < 64:
        raise ValueError("truncated ELF64 header")

    if is_64:
        e_type, e_machine, _e_ver, _e_entry, e_phoff, e_shoff, _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from(
            f"{endian}HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, _e_ver, _e_entry, e_phoff, e_shoff, _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from(
            f"{endian}HHIIIIIHHHHHH", data, 16
        )

    arch = _EM_NAMES.get(e_machine, f"machine-{e_machine}")
    elf_type_map = {_ET_REL: "REL", _ET_EXEC: "EXEC", _ET_DYN: "DYN"}
    elf_type = elf_type_map.get(e_type, f"TYPE-{e_type}")

    has_interp = False
    has_relro = False
    nx_status = "unknown"
    cet_bti: dict[str, bool] = {"ibt": False, "shstk": False, "bti": False, "pac": False}
    dynamic_regions: list[tuple[int, int]] = []

    min_phsz = 56 if is_64 else 32
    if e_phoff > 0 and e_phnum > 0 and e_phentsize >= min_phsz:
        max_ph = min(e_phnum, 512)
        for i in range(max_ph):
            off = e_phoff + i * e_phentsize
            if off + min_phsz > len(data):
                break
            if is_64:
                p_type, p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, p_align = struct.unpack_from(
                    f"{endian}IIQQQQQQ", data, off
                )
            else:
                p_type, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags, p_align = struct.unpack_from(
                    f"{endian}IIIIIIII", data, off
                )
            if p_type == _PT_INTERP:
                has_interp = True
            elif p_type == _PT_GNU_RELRO:
                has_relro = True
            elif p_type == _PT_GNU_STACK:
                nx_status = "disabled" if (p_flags & _PF_X) else "enabled"
            elif p_type == _PT_DYNAMIC and p_offset + p_filesz <= len(data):
                dynamic_regions.append((p_offset, p_filesz))
            elif p_type == _PT_NOTE and p_offset < len(data) and p_filesz > 0:
                _parse_gnu_property_notes(
                    data, p_offset, p_filesz, endian=endian, is_64=is_64, align=p_align, cet_bti=cet_bti
                )

    # Parse section headers for symbol tables (.dynsym/.symtab), .dynamic, and SHT_NOTE.
    sections: list[tuple[int, int, int, int, int, int]] = []
    min_shsz = 64 if is_64 else 40
    if e_shoff > 0 and e_shnum > 0 and e_shentsize >= min_shsz:
        max_sh = min(e_shnum, 2048)
        for i in range(max_sh):
            off = e_shoff + i * e_shentsize
            if off + min_shsz > len(data):
                break
            if is_64:
                _sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link, _sh_info, sh_addralign, sh_entsize = struct.unpack_from(
                    f"{endian}IIQQQQIIQQ", data, off
                )
            else:
                _sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link, _sh_info, sh_addralign, sh_entsize = struct.unpack_from(
                    f"{endian}IIIIIIIIII", data, off
                )
            sections.append((sh_type, sh_offset, sh_size, sh_link, sh_addralign, sh_entsize))

    dynstr_bytes = b""
    sym_names: set[str] = set()
    for sh_type, sh_offset, sh_size, sh_link, sh_align, sh_entsize in sections:
        if sh_offset >= len(data) or sh_size <= 0 or sh_offset + sh_size > len(data):
            continue
        if sh_type == _SHT_NOTE:
            _parse_gnu_property_notes(
                data, sh_offset, sh_size, endian=endian, is_64=is_64, align=sh_align, cet_bti=cet_bti
            )
        elif sh_type == _SHT_DYNAMIC:
            if (sh_offset, sh_size) not in dynamic_regions:
                dynamic_regions.append((sh_offset, sh_size))
            if 0 <= sh_link < len(sections):
                st_type, st_off, st_sz, _, _, _ = sections[sh_link]
                if st_type == _SHT_STRTAB and st_off + st_sz <= len(data):
                    dynstr_bytes = data[st_off : st_off + st_sz]
        elif sh_type in (_SHT_DYNSYM, _SHT_SYMTAB) and 0 <= sh_link < len(sections):
            st_type, st_off, st_sz, _, _, _ = sections[sh_link]
            if st_type != _SHT_STRTAB or st_off + st_sz > len(data):
                continue
            strtab = data[st_off : st_off + st_sz]
            entsz = sh_entsize or (24 if is_64 else 16)
            if entsz < 16:
                continue
            count = min(sh_size // entsz, 65536)
            for idx in range(count):
                st_name = struct.unpack_from(f"{endian}I", data, sh_offset + idx * entsz)[0]
                if st_name > 0:
                    name = _read_cstr(strtab, st_name)
                    if name:
                        sym_names.add(name)

    # Parse dynamic tags for BIND_NOW, PIE flag, RPATH, and RUNPATH.
    bind_now = False
    has_df1_pie = False
    rpath_offsets: list[int] = []
    runpath_offsets: list[int] = []
    dyn_step = 16 if is_64 else 8
    dyn_fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
    for d_off, d_sz in dynamic_regions:
        pos = d_off
        limit = min(len(data), d_off + d_sz)
        while pos + dyn_step <= limit:
            d_tag, d_val = struct.unpack_from(dyn_fmt, data, pos)
            pos += dyn_step
            if d_tag == _DT_NULL:
                break
            if d_tag == _DT_BIND_NOW or (d_tag == _DT_FLAGS and (d_val & _DF_BIND_NOW)):
                bind_now = True
            elif d_tag == _DT_FLAGS_1:
                if d_val & _DF_1_NOW:
                    bind_now = True
                if d_val & _DF_1_PIE:
                    has_df1_pie = True
            elif d_tag == _DT_RPATH:
                rpath_offsets.append(d_val)
            elif d_tag == _DT_RUNPATH:
                runpath_offsets.append(d_val)

    rpaths = [p for off in rpath_offsets for p in _read_cstr(dynstr_bytes, off).split(":") if p]
    runpaths = [p for off in runpath_offsets for p in _read_cstr(dynstr_bytes, off).split(":") if p]
    unsafe_rpaths: list[str] = []
    for p in (*rpaths, *runpaths):
        parts = tuple(seg for seg in p.split("/") if seg)
        if (
            p in (".", "./")
            or not p.startswith("/")
            or parts[:1] == ("tmp",)
            or parts[:2] in (("var", "tmp"), ("dev", "shm"))
        ):
            unsafe_rpaths.append(p)

    if e_type == _ET_DYN:
        pie_status = "enabled" if (has_df1_pie or has_interp) else "dso"
    elif e_type == _ET_REL:
        pie_status = "relocatable"
    else:
        pie_status = "disabled"

    if not has_relro:
        relro_status = "none"
    elif bind_now:
        relro_status = "full"
    else:
        relro_status = "partial"

    canary_enabled = bool(sym_names & _CANARY_SYMBOLS)
    fortify_syms = sorted(
        s for s in sym_names if s.startswith("__") and s.endswith("_chk") and s not in _CANARY_SYMBOLS
    )
    cet_bti_enabled = any(cet_bti.values())

    # Compute defensive hardening score (0-100) and emit actionable hardening findings.
    score = 100
    findings: list[dict[str, Any]] = []
    bname = path.name

    if nx_status == "disabled":
        score -= 25
        findings.append(
            _make_finding(
                fid="ELF-HARDEN-NX",
                tool="elf-hardening",
                category="binary-hardening",
                title=f"Executable stack (NX disabled) in {bname}",
                severity="high",
                score=7.5,
                location=bname,
                line=1,
                message="PT_GNU_STACK has PF_X set; stack memory is executable.",
                cwe_ids=["CWE-119"],
                remediation="Rebuild with `-Wl,-z,noexecstack` (remove executable stack markings).",
            )
        )
    if pie_status == "disabled":
        score -= 25
        findings.append(
            _make_finding(
                fid="ELF-HARDEN-PIE",
                tool="elf-hardening",
                category="binary-hardening",
                title=f"Position-Independent Executable (PIE) disabled in {bname}",
                severity="high",
                score=7.0,
                location=bname,
                line=1,
                message="ELF type is ET_EXEC; ASLR cannot randomize main binary base address.",
                cwe_ids=["CWE-119"],
                remediation="Rebuild with `-fPIE -pie`.",
            )
        )
    if relro_status == "none":
        score -= 20
        findings.append(
            _make_finding(
                fid="ELF-HARDEN-RELRO",
                tool="elf-hardening",
                category="binary-hardening",
                title=f"RELRO disabled in {bname}",
                severity="medium",
                score=5.5,
                location=bname,
                line=1,
                message="No PT_GNU_RELRO segment found; GOT remains writable at runtime.",
                cwe_ids=["CWE-119"],
                remediation="Rebuild with `-Wl,-z,relro,-z,now` for Full RELRO.",
            )
        )
    elif relro_status == "partial":
        score -= 10
        findings.append(
            _make_finding(
                fid="ELF-HARDEN-RELRO-PARTIAL",
                tool="elf-hardening",
                category="binary-hardening",
                title=f"Partial RELRO (lazy binding active) in {bname}",
                severity="low",
                score=3.0,
                location=bname,
                line=1,
                message="PT_GNU_RELRO is present without BIND_NOW; GOT PLT entries stay writable.",
                cwe_ids=["CWE-119"],
                remediation="Add `-Wl,-z,now` to enable Full RELRO.",
            )
        )
    if not canary_enabled and e_type != _ET_REL:
        score -= 15
        findings.append(
            _make_finding(
                fid="ELF-HARDEN-CANARY",
                tool="elf-hardening",
                category="binary-hardening",
                title=f"Stack canary not detected in {bname}",
                severity="medium",
                score=5.0,
                location=bname,
                line=1,
                message="No __stack_chk_fail / __stack_chk_guard symbol found in binary symbol tables.",
                cwe_ids=["CWE-121"],
                remediation="Rebuild with `-fstack-protector-strong`.",
            )
        )
    if not cet_bti_enabled and arch in ("x86_64", "aarch64"):
        score -= 10
        flag_hint = "-fcf-protection=full" if arch == "x86_64" else "-mbranch-protection=standard"
        findings.append(
            _make_finding(
                fid="ELF-HARDEN-CET-BTI",
                tool="elf-hardening",
                category="binary-hardening",
                title=f"Hardware CFI (CET/BTI) property note absent in {bname}",
                severity="low",
                score=2.5,
                location=bname,
                line=1,
                message=f"No GNU property note enabling CET/BTI found for {arch} binary.",
                cwe_ids=["CWE-693"],
                remediation=f"Rebuild with `{flag_hint}`.",
            )
        )
    if unsafe_rpaths:
        score -= 10
        findings.append(
            _make_finding(
                fid="ELF-HARDEN-RPATH",
                tool="elf-hardening",
                category="binary-hardening",
                title=f"Unsafe RPATH/RUNPATH entries in {bname}",
                severity="medium",
                score=5.5,
                location=bname,
                line=1,
                message=f"Relative or world-writable library search paths present: {', '.join(unsafe_rpaths)}",
                cwe_ids=["CWE-426"],
                remediation="Remove relative/temporary RPATH/RUNPATH directories or use `$ORIGIN` carefully.",
            )
        )

    final_score = max(0, min(100, score))
    if final_score >= 90:
        grade = "A"
    elif final_score >= 80:
        grade = "B"
    elif final_score >= 65:
        grade = "C"
    elif final_score >= 50:
        grade = "D"
    else:
        grade = "F"

    return {
        "schema": "metamorph/elf-hardening@1",
        "file": path.name,
        "sha256": io_utils.sha256_bytes(data),
        "bits": 64 if is_64 else 32,
        "endian": "little" if ei_data == _ELFDATA2LSB else "big",
        "elf_type": elf_type,
        "arch": arch,
        "mitigations": {
            "pie": pie_status,
            "nx": nx_status,
            "relro": relro_status,
            "canary": "enabled" if canary_enabled else "disabled",
            "fortify": "enabled" if fortify_syms else "not_detected",
            "fortify_symbols": fortify_syms[:25],
            "cet_bti": {**cet_bti, "enabled": cet_bti_enabled},
            "rpath": rpaths,
            "runpath": runpaths,
            "unsafe_rpath": unsafe_rpaths,
        },
        "hardening_score": final_score,
        "grade": grade,
        "summary": _summarize_findings(findings),
        "findings": findings,
    }


# --------------------------------------------------------------------------- downstream converters


def _sarif_level(sev: str) -> str:
    s = sev.lower()
    if s in ("critical", "high"):
        return "error"
    if s == "medium":
        return "warning"
    return "note"


def findings_to_sarif(
    findings: list[dict[str, Any]],
    *,
    source_tool: str = "defensive-parser",
    target_name: str = "target",
) -> dict[str, Any]:
    """Convert normalized defensive findings into multi-finding OASIS SARIF 2.1.0."""
    rules: list[dict[str, Any]] = []
    rule_idx_map: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rid = str(f.get("id") or "METAMORPH-DEF")
        sev = str(f.get("severity") or "medium").lower()
        score = float(f.get("score") or _SEVERITY_SCORE.get(sev, 5.0))
        level = _sarif_level(sev)
        kind = "review" if str(f.get("kind") or "fail").strip().lower() == "review" else "fail"
        result_level = "note" if kind == "review" else level
        f_tags = [str(t).strip() for t in (f.get("tags") or []) if isinstance(t, str) and t.strip()]
        is_kev = bool(f.get("kev")) or any(t.lower() in ("cisa-kev", "kev") for t in f_tags)
        rule_tags = list(
            dict.fromkeys(
                [
                    "security",
                    "metamorph",
                    str(f.get("tool") or source_tool),
                    *(f.get("cwe_ids") or []),
                    *([str(f["cve_id"])] if f.get("cve_id") else []),
                    *(["cisa-kev"] if is_kev else []),
                    *f_tags,
                ]
            )
        )
        if rid not in rule_idx_map:
            rule_idx_map[rid] = len(rules)
            rule_props: dict[str, Any] = {
                "tags": rule_tags,
                "security-severity": f"{score:.1f}",
                "baseSeverity": sev.upper(),
            }
            if is_kev:
                rule_props["kevPriority"] = True
            rules.append(
                {
                    "id": rid,
                    "name": str(f.get("title") or rid)[:120],
                    "shortDescription": {"text": str(f.get("title") or rid)},
                    "fullDescription": {"text": str(f.get("message") or rid)},
                    "help": {"text": str(f.get("remediation") or "Remediate reported security finding.")},
                    "defaultConfiguration": {"level": level},
                    "properties": rule_props,
                }
            )
        loc = str(f.get("location") or target_name)
        line = max(1, int(f.get("line") or 1))
        fp = str(f.get("fingerprint") or _fingerprint(source_tool, rid, loc, str(line)))
        props: dict[str, Any] = {
            "sourceTool": str(f.get("tool") or source_tool),
            "category": str(f.get("category") or "defensive"),
            "severity": sev,
            "security-severity": f"{score:.1f}",
            "cweIds": list(f.get("cwe_ids") or []),
            "remediation": str(f.get("remediation") or ""),
        }
        if f.get("cve_id"):
            props["cveId"] = str(f["cve_id"])
        if is_kev:
            props["kevPriority"] = True
            props["kev"] = True
        if f_tags or is_kev:
            props["tags"] = list(dict.fromkeys([*(["cisa-kev"] if is_kev else []), *f_tags]))
        results.append(
            {
                "ruleId": rid,
                "ruleIndex": rule_idx_map[rid],
                "kind": kind,
                "level": result_level,
                "message": {"text": str(f.get("message") or f.get("title") or rid)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": loc, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": line},
                        }
                    }
                ],
                "partialFingerprints": {
                    "metamorph/v1": fp,
                    "primaryLocationLineHash": _fingerprint(loc, str(line), rid),
                },
                "properties": props,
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
                            "sourceTool": source_tool,
                            "target": target_name,
                            "findings": len(results),
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def findings_to_boresight(
    findings: list[dict[str, Any]],
    *,
    target_name: str = "target",
    source_tool: str = "defensive-parser",
) -> dict[str, Any]:
    """Convert normalized defensive findings into a `xonoxitron.metamorph.prior-art.v1` bundle."""
    variants: list[dict[str, Any]] = []
    seen_cves: set[str] = set()
    bs_findings: list[dict[str, Any]] = []

    for f in findings:
        cve = f.get("cve_id")
        sev = str(f.get("severity") or "medium").lower()
        if isinstance(cve, str) and cve and cve not in seen_cves:
            seen_cves.add(cve)
            variants.append(
                {
                    "technology": target_name,
                    "cve_id": cve,
                    "name": str(f.get("title") or cve),
                    "severity": sev,
                    "cvss": float(f.get("score") or 5.0),
                    "kev": bool(f.get("kev")),
                    "epss_percent": None,
                    "version_fit": None,
                    "has_check": False,
                }
            )
        else:
            cwes = f.get("cwe_ids") or []
            bs_findings.append(
                {
                    "id": str(f.get("id") or "METAMORPH-DEF"),
                    "title": str(f.get("title") or ""),
                    "severity": sev,
                    "target": str(f.get("location") or target_name),
                    "technology": target_name,
                    "cve_id": None,
                    "cwe_id": cwes[0] if cwes else None,
                    "detail": str(f.get("message") or "")[:400],
                }
            )

    summary = _summarize_findings(findings)
    vuln_class = summary["unique_cwes"][0] if summary["unique_cwes"] else source_tool
    return {
        "schema": "xonoxitron.metamorph.prior-art.v1",
        "source_engine": f"metamorph/{config.VERSION} ({source_tool})",
        "offline": True,
        "generated_at": config.now_iso(),
        "target": target_name,
        "scenario": f"Offline defensive static-analysis ingestion ({len(findings)} finding(s))",
        "vuln_class": vuln_class,
        "prior_art_reports": [],
        "kev_and_cve_variants": variants,
        "defense_bypass_precedents": [],
        "often_chained_with": [],
        "lateral_references": {},
        "findings": bs_findings,
    }


def findings_to_shearwall(
    findings: list[dict[str, Any]],
    *,
    target_name: str = "target",
    source_tool: str = "defensive-parser",
) -> dict[str, Any]:
    """Convert normalized defensive findings into `xonoxitron.shearwall.hardening-controls.v1`."""
    controls: list[dict[str, Any]] = []
    prefix = _slug(target_name).upper().replace("-", "_")[:20]
    for idx, f in enumerate(findings, 1):
        fid = str(f.get("id") or f"DEF-{idx:02d}")
        ctrl_id = f"MM-{prefix}-{idx:03d}-{_slug(fid).upper()[:18]}"
        controls.append(
            {
                "control_id": ctrl_id,
                "title": str(f.get("title") or fid),
                "domain": str(f.get("category") or "hardening"),
                "severity": str(f.get("severity") or "medium").lower(),
                "kev_priority": bool(f.get("kev")),
                "observed": f"{f.get('location')}:{f.get('line')} - {f.get('message')}",
                "expected": str(f.get("remediation") or "Remediate defensive finding."),
                "verify_cmd": f"metamorph parse-report {target_name}",
                "attack_techniques": [],
            }
        )
    return {
        "schema": "xonoxitron.shearwall.hardening-controls.v1",
        "source_engine": f"metamorph/{config.VERSION} ({source_tool})",
        "offline": True,
        "generated_at": config.now_iso(),
        "dossier": target_name,
        "target": {
            "name": target_name,
            "build": "offline-audit",
            "purl": f"pkg:generic/{_slug(target_name)}",
            "profile": source_tool,
        },
        "controls": controls,
        "hardening_summary": {
            "total_controls": len(controls),
            "by_severity": _summarize_findings(findings)["by_severity"],
        },
    }


def findings_to_bounty_report_studio(
    findings: list[dict[str, Any]],
    *,
    target_name: str = "target",
    source_tool: str = "defensive-parser",
) -> dict[str, Any]:
    """Convert highest-severity defensive finding into standalone Bounty Report Studio draft JSON."""
    today = config.now_iso()[:10]
    top = findings[0] if findings else _make_finding(
        fid="METAMORPH-CLEAN",
        tool=source_tool,
        category="defensive",
        title=f"No security findings detected in {target_name}",
        severity="info",
        score=0.0,
        location=target_name,
        line=1,
        message="Offline defensive static-analysis audit completed with zero findings.",
    )
    title = str(top["title"])
    if len(title) < 10:
        title = f"Defensive finding in {target_name}: {title}"
    sev_key = str(top.get("severity") or "medium").strip().lower()
    sev = sev_key.upper()
    cvss4_vec = _SEVERITY_CVSS4_VECTORS.get(sev_key, _SEVERITY_CVSS4_VECTORS["medium"])
    cvss4_res = cvss4.calculate_cvss4(cvss4_vec)
    cvss31_metrics = cvss4.cvss4_to_cvss31_metrics(cvss4_res["vector"])
    top_kind = "review" if str(top.get("kind") or "fail").strip().lower() == "review" else "fail"
    is_kev = bool(top.get("kev"))
    return {
        "reportId": f"MM-DEF-{today[:4]}-{_slug(target_name).upper()[:12]}",
        "dateUtc": today,
        "programId": "zdi_ghsa" if top.get("cve_id") else "hackerone",
        "program": target_name,
        "vector": "re_hw" if top.get("tool") == "elf-hardening" else "offsec",
        "asset": f"{target_name} ({top['location']}:{top['line']})",
        "version": "offline-audit",
        "cwe": ", ".join(top.get("cwe_ids") or []),
        "cve": str(top.get("cve_id") or ""),
        "kev": is_kev,
        "epss": None,
        "reproRate": "deterministic-static",
        "blastRadius": f"{target_name} ({len(findings)} total finding(s), top severity {sev})",
        "title": title,
        "tldr": str(top["message"]),
        "boundary": f"Static/hardening boundary ({top['category']})",
        "provenImpact": f"Deterministic offline {source_tool} analysis flagged {len(findings)} issue(s).",
        "businessImpact": (
            f"Top severity {sev} (score {top['score']:.1f}; "
            f"CVSS 4.0 {cvss4_res['score']:.1f} {cvss4_res['severity']})"
            + (" [CISA KEV priority]." if is_kev else ".")
        ),
        "rootCause": str(top["message"]),
        "rootCauseCode": f"{top['location']}:{top['line']}",
        "prereqs": f"Offline defensive report from {source_tool}.",
        "steps": [
            f"Run {source_tool} static analysis on {target_name}.",
            f"Inspect finding {top['id']} at {top['location']}:{top['line']}.",
        ],
        "pocs": [],
        "remediationImmediate": str(top.get("remediation") or "Remediate reported finding."),
        "remediationDiff": "",
        "remediationArch": f"Address all {len(findings)} finding(s) in CI static-analysis gate.",
        "cvss": cvss31_metrics,
        "cvss4": cvss4_res["vector"],
        "sarifSource": {
            "toolName": "METAMORPH",
            "toolVersion": config.VERSION,
            "ruleId": str(top["id"]),
            "level": "note" if top_kind == "review" else _sarif_level(sev_key),
            "kind": top_kind,
            "uri": str(top["location"]),
            "startLine": int(top["line"]),
            "fingerprint": str(top["fingerprint"]),
        },
        "timeline": [{"date": today, "event": f"Offline {source_tool} report parsed by METAMORPH"}],
        "attest": {"scope": True, "minimal": True, "noPii": True, "cleanup": True},
    }


def export_findings(
    findings: list[dict[str, Any]],
    target_format: str,
    *,
    source_tool: str = "defensive-parser",
    target_name: str = "target",
) -> dict[str, Any]:
    """Dispatch normalized findings to SARIF 2.1.0, BORESIGHT, SHEARWALL, or Bounty Report Studio."""
    norm = str(target_format or "").strip().lower()
    if norm == "sarif":
        return findings_to_sarif(findings, source_tool=source_tool, target_name=target_name)
    if norm == "boresight":
        return findings_to_boresight(findings, target_name=target_name, source_tool=source_tool)
    if norm == "shearwall":
        return findings_to_shearwall(findings, target_name=target_name, source_tool=source_tool)
    if norm == "bounty-report-studio":
        return findings_to_bounty_report_studio(
            findings, target_name=target_name, source_tool=source_tool
        )
    raise ValueError(
        f"unsupported export format {target_format!r} (choose {', '.join(EXPORT_FORMATS)})"
    )


# --------------------------------------------------------------------------- CLI handlers


def cmd_parse_report(args: Any) -> int:
    """CLI handler for `metamorph parse-report <file>`."""
    try:
        report = parse_defensive_report(
            Path(args.file),
            fmt=str(getattr(args, "format", "auto") or "auto"),
            use_cache=not bool(getattr(args, "no_cache", False)),
        )
        export_fmt = getattr(args, "export", None)
        payload: dict[str, Any] = (
            export_findings(
                report["findings"],
                str(export_fmt),
                source_tool=str(report["format"]),
                target_name=Path(args.file).name,
            )
            if export_fmt
            else report
        )
    except ValueError as exc:
        config.die(str(exc), 2)

    out_path = getattr(args, "out", None)
    if out_path:
        io_utils.atomic_write_json(out_path, payload)
    if getattr(args, "json", False) or not out_path:
        if getattr(args, "json", False) or export_fmt:
            print(json.dumps(payload, indent=2))
        else:
            s = report["summary"]
            by = s["by_severity"]
            print(
                f"parsed {report['format']} ({report['source']}): {s['total']} finding(s) "
                f"[critical={by['critical']} high={by['high']} medium={by['medium']} "
                f"low={by['low']} info={by['info']}] cache_hit={report['cache']['hit']}"
            )
    else:
        print(f"wrote {export_fmt or report['format']} report: {out_path}")
    return 0


def cmd_inspect_elf(args: Any) -> int:
    """CLI handler for `metamorph inspect-elf <binary>`."""
    try:
        report = inspect_elf_hardening(Path(args.binary))
        export_fmt = getattr(args, "export", None)
        payload: dict[str, Any] = (
            export_findings(
                report["findings"],
                str(export_fmt),
                source_tool="elf-hardening",
                target_name=str(report["file"]),
            )
            if export_fmt
            else report
        )
    except ValueError as exc:
        config.die(str(exc), 2)

    out_path = getattr(args, "out", None)
    if out_path:
        io_utils.atomic_write_json(out_path, payload)
    if getattr(args, "json", False) or export_fmt:
        print(json.dumps(payload, indent=2))
    elif not out_path:
        m = report["mitigations"]
        cet = m["cet_bti"]
        print(
            f"{report['file']} (ELF{report['bits']} {report['arch']} {report['elf_type']}): "
            f"grade={report['grade']} ({report['hardening_score']}/100) "
            f"PIE={m['pie']} NX={m['nx']} RELRO={m['relro']} Canary={m['canary']} "
            f"CET/BTI={'enabled' if cet['enabled'] else 'absent'}"
        )
    else:
        print(f"wrote elf-hardening report: {out_path}")
    return 0
