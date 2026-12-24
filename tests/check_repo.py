#!/usr/bin/env python3
"""Repository checks: skill structure, templates, JSON, links, versions, assets, artifacts, tables, secrets."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT: Path = Path(__file__).resolve().parent.parent
MIN_REFERENCES: int = 33

_SKIP_DIRS: frozenset[str] = frozenset({
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "build",
    "dist",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "htmlcov",
    "dossiers",
    "quarantine",
})

_BINARY_EXTS: frozenset[str] = frozenset({
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".webp",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".bz2",
    ".xz",
    ".pyc",
    ".pyo",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".bin",
    ".elf",
    ".o",
    ".a",
})

_SAFE_PII_USERS: frozenset[str] = frozenset({
    "user",
    "username",
    "operator",
    "alice",
    "bob",
    "runner",
    "ubuntu",
    "root",
    "dev",
    "example",
    "you",
    "youruser",
    "your-user",
    "me",
    "name",
    "sandbox",
    "agent",
    "ci",
    "vscode",
    "codespace",
})

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
_HTML_REF_RE = re.compile(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_HTML_ANCHOR_RE = re.compile(r"""<a\b[^>]*\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*#*$")

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "aws_temp_key": re.compile(r"ASIA[0-9A-Z]{16}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    "github_pat": re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),
    "anthropic_api_key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}"),
    "openai_api_key": re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,}"),
    "slack_token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "private_key": re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"
    ),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
}

PII_HOME_PATH_RE = re.compile(r"(?:/home/|/Users/|C:\\Users\\)([A-Za-z0-9._-]+)[/\\]")


def tracked_files(root: Path = ROOT) -> list[Path]:
    """Return tracked regular non-symlink files via `git ls-files`, with safe walk fallback."""
    if (root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), "ls-files", "-z"],
                capture_output=True,
                check=True,
            )
            out: list[Path] = []
            for raw in proc.stdout.decode("utf-8", errors="surrogateescape").split("\0"):
                if not raw:
                    continue
                candidate = root / raw
                if candidate.is_file() and not candidate.is_symlink():
                    out.append(candidate)
            return sorted(out)
        except (OSError, subprocess.CalledProcessError):
            pass

    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))
        )
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if not full.is_symlink() and full.is_file():
                files.append(full)
    return files


def _is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in _BINARY_EXTS:
        return True
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        return True
    return b"\x00" in head or head.startswith(b"\x7fELF")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _slugify_heading(heading: str) -> str:
    s = _INLINE_CODE_RE.sub(lambda m: m.group(0).strip("`"), heading).strip().lower()
    s = re.sub(r"[^a-z0-9 _-]", "", s)
    return s.replace(" ", "-")


def _heading_slugs(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    in_fence = False
    fence_char = ""
    counts: dict[str, int] = {}
    slugs: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            ch = stripped[0]
            if not in_fence:
                in_fence = True
                fence_char = ch
            elif ch == fence_char:
                in_fence = False
            continue
        if in_fence:
            continue
        for anchor in _HTML_ANCHOR_RE.findall(line):
            slugs.add(anchor.strip().lower())
        m = _HEADING_RE.match(line)
        if m:
            base = _slugify_heading(m.group(1))
            if not base:
                continue
            n = counts.get(base, 0)
            counts[base] = n + 1
            slugs.add(base if n == 0 else f"{base}-{n}")
    return slugs


def _strip_markdown_code(text: str) -> str:
    out: list[str] = []
    in_fence = False
    fence_char = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            ch = stripped[0]
            if not in_fence:
                in_fence = True
                fence_char = ch
            elif ch == fence_char:
                in_fence = False
            continue
        if not in_fence:
            out.append(_INLINE_CODE_RE.sub("", line))
    return "\n".join(out)


def check_skill(root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    skill = root / "skills" / "metamorph" / "SKILL.md"
    if not skill.exists():
        return ["SKILL.md missing"]
    text = skill.read_text(encoding="utf-8")
    lines = text.splitlines()
    if len(lines) > 500:
        errs.append(f"SKILL.md is {len(lines)} lines (max 500)")
    if not text.startswith("---\n"):
        errs.append("SKILL.md missing YAML frontmatter")
        return errs
    end = text.find("\n---", 4)
    if end == -1:
        errs.append("SKILL.md frontmatter not closed")
        return errs
    front = text[4:end]
    fields = dict(re.findall(r"^([a-z_]+):\s*(.*)$", front, re.M))
    if not fields.get("name"):
        errs.append("SKILL.md frontmatter missing name")
    desc = fields.get("description", "")
    if not desc:
        errs.append("SKILL.md frontmatter missing description")
    elif len(desc) > 1024:
        errs.append(f"SKILL.md description too long ({len(desc)} chars)")

    refs_dir = root / "skills" / "metamorph" / "references"
    referenced = set(re.findall(r"references/([a-z0-9-]+\.md)", text))
    for ref in sorted(referenced):
        if not (refs_dir / ref).is_file():
            errs.append(f"SKILL.md references missing file: references/{ref}")
    if refs_dir.is_dir():
        actual = {p.name for p in refs_dir.glob("*.md") if p.is_file() and not p.is_symlink()}
        for orphan in sorted(actual - referenced):
            errs.append(f"orphaned reference playbook not cited in SKILL.md: references/{orphan}")
    return errs


def _extract_template_files(text: str) -> list[str] | None:
    m = re.search(r"TEMPLATE_FILES(?:\s*:\s*[^=]+)?\s*=\s*\[(.*?)\]", text, re.S)
    if not m:
        return None
    return re.findall(r'"([^"]+)"', m.group(1))


def check_templates(root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    cli_path = root / "skills" / "metamorph" / "scripts" / "metamorph.py"
    if not cli_path.is_file():
        return ["CLI script missing: skills/metamorph/scripts/metamorph.py"]
    names = _extract_template_files(cli_path.read_text(encoding="utf-8"))
    if names is None:
        return ["TEMPLATE_FILES not found in CLI"]

    config_path = root / "skills" / "metamorph" / "scripts" / "metamorph_lib" / "config.py"
    if config_path.is_file():
        cfg_names = _extract_template_files(config_path.read_text(encoding="utf-8"))
        if cfg_names is None:
            errs.append("TEMPLATE_FILES not found in metamorph_lib/config.py")
        elif cfg_names != names:
            errs.append("TEMPLATE_FILES mismatch between metamorph.py and metamorph_lib/config.py")

    tmpl_dir = root / "skills" / "metamorph" / "assets" / "templates"
    listed = set(names)
    for name in names:
        if not (tmpl_dir / name).is_file():
            errs.append(f"template listed in CLI but missing: {name}")
    if tmpl_dir.is_dir():
        actual = {p.name for p in tmpl_dir.iterdir() if p.is_file() and not p.is_symlink()}
        for orphan in sorted(actual - listed):
            errs.append(f"orphaned template not listed in TEMPLATE_FILES: {orphan}")
    return errs


def check_json(root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    for path in tracked_files(root):
        if path.suffix.lower() != ".json":
            continue
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            errs.append(f"invalid JSON: {path.relative_to(root)} ({exc})")
    return errs


def check_links(root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    slug_cache: dict[Path, set[str]] = {}
    for md in tracked_files(root):
        if md.suffix.lower() != ".md":
            continue
        cleaned = _strip_markdown_code(md.read_text(encoding="utf-8", errors="replace"))
        raw_targets = _LINK_RE.findall(cleaned) + _HTML_REF_RE.findall(cleaned)
        for raw in raw_targets:
            token = raw.strip()
            if token.startswith("<") and ">" in token:
                token = token[1 : token.find(">")].strip()
            elif token:
                token = token.split()[0]
            if not token or token.startswith(
                ("http://", "https://", "mailto:", "data:", "javascript:")
            ):
                continue
            if "#" in token:
                path_part, anchor = token.split("#", 1)
            else:
                path_part, anchor = token, ""
            target = md if not path_part else (md.parent / path_part)
            if not target.exists():
                errs.append(f"broken relative link in {md.relative_to(root)}: {token}")
                continue
            if anchor and target.is_file() and target.suffix.lower() == ".md":
                resolved = target.resolve()
                if resolved not in slug_cache:
                    slug_cache[resolved] = _heading_slugs(resolved)
                if anchor.lower() not in slug_cache[resolved]:
                    errs.append(f"broken anchor link in {md.relative_to(root)}: {token}")
    return errs


def check_versions(root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    sources: list[tuple[str, Path, str, int]] = [
        (
            "cli",
            root / "skills" / "metamorph" / "scripts" / "metamorph.py",
            r'^VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"',
            re.M,
        ),
        (
            "skill",
            root / "skills" / "metamorph" / "SKILL.md",
            r'^\s+version: "([0-9]+\.[0-9]+\.[0-9]+)"',
            re.M,
        ),
        (
            "changelog",
            root / "CHANGELOG.md",
            r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\]",
            re.M,
        ),
        (
            "readme",
            root / "README.md",
            r"version-([0-9]+\.[0-9]+\.[0-9]+)-black\.svg",
            0,
        ),
    ]
    cfg_path = root / "skills" / "metamorph" / "scripts" / "metamorph_lib" / "config.py"
    if cfg_path.is_file():
        sources.append(("config", cfg_path, r'^VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"', re.M))
    pyproject_path = root / "pyproject.toml"
    if pyproject_path.is_file():
        sources.append(("pyproject", pyproject_path, r'^version = "([0-9]+\.[0-9]+\.[0-9]+)"', re.M))

    versions: dict[str, str | None] = {}
    for label, path, pattern, flags in sources:
        if not path.is_file():
            versions[label] = None
            continue
        m = re.search(pattern, path.read_text(encoding="utf-8"), flags)
        versions[label] = m.group(1) if m else None

    if None in versions.values():
        missing = ", ".join(k for k, v in versions.items() if v is None)
        errs.append(f"version not found in: {missing}")
    elif len(set(versions.values())) != 1:
        errs.append(f"version mismatch: {versions}")
    return errs


def check_assets(root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    required = [
        "DISCLAIMER.md",
        "bootstrap.sh",
        "assets/banner.svg",
        "assets/logo.png",
        "docs/agent-defense.md",
        "docs/agent-defense-benchmarks.md",
        "docs/bootstrap.md",
        "docs/bootstrap-prompt.md",
        "docs/dossier-format.md",
        "docs/runtime.md",
        "docs/sentinel-watch.md",
    ]
    for rel in required:
        if not (root / rel).exists():
            errs.append(f"required asset missing: {rel}")

    refs_dir = root / "skills" / "metamorph" / "references"
    refs = sorted(refs_dir.glob("*.md")) if refs_dir.is_dir() else []
    if len(refs) < MIN_REFERENCES:
        errs.append(f"expected at least {MIN_REFERENCES} reference playbooks, found {len(refs)}")

    sh_files = [p for p in tracked_files(root) if p.suffix.lower() == ".sh"]
    if not sh_files and (root / "bootstrap.sh").is_file():
        sh_files = [root / "bootstrap.sh"]
    for sh_path in sh_files:
        try:
            subprocess.run(["sh", "-n", str(sh_path)], check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError):
            errs.append(f"{sh_path.relative_to(root)} fails shell syntax check (sh -n)")

    banner = root / "assets" / "banner.svg"
    if banner.is_file():
        try:
            ET.parse(banner)
        except (OSError, ET.ParseError) as exc:
            errs.append(f"banner.svg is not valid XML ({exc})")

    readme_path = root / "README.md"
    if readme_path.is_file():
        readme = readme_path.read_text(encoding="utf-8").lower()
        for keyword in ("zero-day", "abliterated", "exploit-archetypes", "bootstrap"):
            if keyword not in readme:
                errs.append(f"README missing expected keyword: {keyword}")
    return errs


def check_dossier_artifacts(root: Path = ROOT) -> list[str]:
    """Verify artifact SHA-256 hashes declared in examples/toy-lab/dossier/dossier.json."""
    errs: list[str] = []
    dossier_dir = root / "examples" / "toy-lab" / "dossier"
    manifest_path = dossier_dir / "dossier.json"
    if not manifest_path.is_file():
        return ["toy-lab dossier manifest missing: examples/toy-lab/dossier/dossier.json"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [f"toy-lab dossier.json invalid JSON: {exc}"]
    if not isinstance(manifest, dict):
        return ["toy-lab dossier.json must be a JSON object"]
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        return ["toy-lab dossier.json has no artifacts to verify"]

    dossier_resolved = dossier_dir.resolve()
    for idx, entry in enumerate(artifacts, 1):
        if not isinstance(entry, dict):
            errs.append(f"toy-lab dossier artifact #{idx} is not an object")
            continue
        raw_path = entry.get("path")
        expected = entry.get("sha256")
        if not isinstance(raw_path, str) or not raw_path.strip():
            errs.append(f"toy-lab dossier artifact #{idx} missing path")
            continue
        if not isinstance(expected, str) or not _SHA256_RE.match(expected.lower()):
            errs.append(f"toy-lab dossier artifact {raw_path} has invalid sha256")
            continue
        candidate = dossier_dir / raw_path
        if candidate.is_symlink():
            errs.append(f"toy-lab dossier artifact is a symlink: {raw_path}")
            continue
        try:
            candidate.resolve().relative_to(dossier_resolved)
        except (ValueError, OSError):
            errs.append(f"toy-lab dossier artifact escapes dossier dir: {raw_path}")
            continue
        if not candidate.is_file():
            errs.append(f"toy-lab dossier artifact missing on disk: {raw_path}")
            continue
        actual = _sha256_file(candidate)
        if actual != expected.lower():
            errs.append(
                f"toy-lab dossier artifact SHA-256 mismatch for {raw_path}: "
                f"expected {expected[:12]}, got {actual[:12]}"
            )
    return errs


def _split_table_cells(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return re.split(r"(?<!\\)\|", s)


def _flush_table(
    md: Path, root: Path, table: list[str], start: int, errs: list[str]
) -> None:
    if not table:
        return
    counts = [len(_split_table_cells(line)) for line in table]
    if len(set(counts)) != 1:
        errs.append(f"broken table at {md.relative_to(root)}:{start} (column counts {counts})")
    if len(table) > 1:
        sep = table[1].strip().strip("|").strip()
        if not re.fullmatch(r"[ :|-]+", sep) or "-" not in sep:
            errs.append(f"table at {md.relative_to(root)}:{start + 1} has no separator row")
    for offset, line in enumerate(table):
        for cell in _INLINE_CODE_RE.finditer(line):
            inner = cell.group(0)[1:-1]
            if "|" in inner and "\\|" not in inner:
                errs.append(
                    f"unescaped pipe in table code span at {md.relative_to(root)}:{start + offset} "
                    "(breaks columns)"
                )


def check_tables(root: Path = ROOT) -> list[str]:
    """Detect broken Markdown tables: column drift and unescaped pipes in cells."""
    errs: list[str] = []
    for md in tracked_files(root):
        if md.suffix.lower() != ".md":
            continue
        lines = md.read_text(encoding="utf-8", errors="replace").splitlines()
        in_fence = False
        table: list[str] = []
        start = 0
        for i, line in enumerate(lines, 1):
            if line.strip().startswith("```"):
                _flush_table(md, root, table, start, errs)
                table = []
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            if line.lstrip().startswith("|"):
                if not table:
                    start = i
                table.append(line)
            else:
                _flush_table(md, root, table, start, errs)
                table = []
        _flush_table(md, root, table, start, errs)
    return errs


def check_secrets(root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    for path in tracked_files(root):
        if _is_binary_file(path):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(root)
        for name, pattern in SECRET_PATTERNS.items():
            if pattern.search(text):
                errs.append(f"possible {name} in {rel}")
        for match in PII_HOME_PATH_RE.finditer(text):
            user = match.group(1).lower()
            if user not in _SAFE_PII_USERS:
                errs.append(f"possible developer home path PII ({match.group(0)}) in {rel}")
                break
    return errs


def run_all(root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    errs.extend(check_skill(root))
    errs.extend(check_templates(root))
    errs.extend(check_json(root))
    errs.extend(check_links(root))
    errs.extend(check_versions(root))
    errs.extend(check_assets(root))
    errs.extend(check_dossier_artifacts(root))
    errs.extend(check_tables(root))
    errs.extend(check_secrets(root))
    return errs


def main(root: Path = ROOT) -> int:
    errs = run_all(root)
    if errs:
        for e in errs:
            print(f"FAIL {e}")
        return 1
    print(
        "OK: skill structure, templates, JSON, links, versions, assets, "
        "dossier artifacts, tables, secrets"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
