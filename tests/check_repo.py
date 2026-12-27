#!/usr/bin/env python3
"""Repository checks: skill structure, reference index, templates, JSON, links, versions, assets, artifacts, tables, secrets."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT: Path = Path(__file__).resolve().parent.parent
MIN_REFERENCES: int = 33
REFERENCE_INDEX_SCHEMA: str = "metamorph/reference-index@1"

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

_SECRET_ANCHORS: dict[str, tuple[str, ...]] = {
    "aws_access_key": ("AKIA",),
    "aws_temp_key": ("ASIA",),
    "github_token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    "github_pat": ("github_pat_",),
    "anthropic_api_key": ("sk-ant-",),
    "openai_api_key": ("sk-",),
    "slack_token": ("xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"),
    "private_key": ("-----BEGIN ",),
    "google_api_key": ("AIza",),
}
_FAST_SECRET_TOKENS: tuple[str, ...] = (
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
    "-----BEGIN ",
    "AIza",
)
_TABLE_SPLIT_RE = re.compile(r"(?<!\\)\|")
_TABLE_SEP_RE = re.compile(r"[ :|-]+")

PII_HOME_PATH_RE = re.compile(r"(?:/home/|/Users/|C:\\Users\\)([A-Za-z0-9._-]+)[/\\]")


def _rel(path: Path, root: Path) -> str:
    """Format path relative to root with POSIX forward slashes on all platforms."""
    return path.relative_to(root).as_posix()


class _RepoCache:
    """Per-run cache eliminating redundant `git ls-files` spawns and repeated file reads."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._files: list[Path] | None = None
        self._text: dict[Path, str] = {}
        self._binary: dict[Path, bool] = {}
        self._slugs: dict[Path, set[str]] = {}

    def files(self) -> list[Path]:
        if self._files is None:
            self._files = tracked_files(self.root)
        return self._files

    def is_binary(self, path: Path) -> bool:
        cached = self._binary.get(path)
        if cached is not None:
            return cached
        if path.suffix.lower() in _BINARY_EXTS:
            self._binary[path] = True
            return True
        try:
            raw = path.read_bytes()
        except OSError:
            self._binary[path] = True
            return True
        head = raw[:4096]
        is_bin = b"\x00" in head or head.startswith(b"\x7fELF")
        self._binary[path] = is_bin
        if not is_bin:
            self._text[path] = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
        return is_bin

    def read_text(self, path: Path) -> str | None:
        cached = self._text.get(path)
        if cached is not None:
            return cached
        try:
            raw = path.read_bytes()
        except OSError:
            return None
        head = raw[:4096]
        self._binary[path] = (
            path.suffix.lower() in _BINARY_EXTS
            or b"\x00" in head
            or head.startswith(b"\x7fELF")
        )
        cached = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
        self._text[path] = cached
        return cached

    def heading_slugs(self, path: Path) -> set[str]:
        resolved = path.resolve()
        cached = self._slugs.get(resolved)
        if cached is None:
            text = self.read_text(resolved)
            cached = _heading_slugs_from_text(text or "")
            self._slugs[resolved] = cached
        return cached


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
                candidate = root.joinpath(*raw.split("/"))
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


def _heading_slugs_from_text(text: str) -> set[str]:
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


def _heading_slugs(path: Path) -> set[str]:
    return _heading_slugs_from_text(path.read_text(encoding="utf-8", errors="replace"))


def _strip_markdown_code(text: str) -> str:
    if "`" not in text and "~~~" not in text:
        return text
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
            out.append(_INLINE_CODE_RE.sub("", line) if "`" in line else line)
    return "\n".join(out)


def _extract_h1_title(text: str) -> str | None:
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
        if in_fence:
            continue
        if line.startswith("# "):
            return line[2:].strip()
    return None


def _read_cached_text(path: Path, cache: _RepoCache | None) -> str | None:
    if cache is not None:
        return cache.read_text(path)
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _get_files(root: Path, cache: _RepoCache | None) -> list[Path]:
    return cache.files() if cache is not None else tracked_files(root)


def check_skill(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    errs: list[str] = []
    skill = root / "skills" / "metamorph" / "SKILL.md"
    if not skill.exists():
        return ["SKILL.md missing"]
    text = _read_cached_text(skill, cache)
    if text is None:
        return ["SKILL.md unreadable"]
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
    errs.extend(
        f"SKILL.md references missing file: references/{ref}"
        for ref in sorted(referenced)
        if not (refs_dir / ref).is_file()
    )
    if refs_dir.is_dir():
        actual = {p.name for p in refs_dir.glob("*.md") if p.is_file() and not p.is_symlink()}
        errs.extend(
            f"orphaned reference playbook not cited in SKILL.md: references/{orphan}"
            for orphan in sorted(actual - referenced)
        )
    return errs


def check_reference_index(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    """Verify `skills/metamorph/references/index.json` schema, 33/33 file parity, and H1 titles."""
    errs: list[str] = []
    refs_dir = root / "skills" / "metamorph" / "references"
    index_path = refs_dir / "index.json"
    if not index_path.is_file():
        return ["reference index missing: skills/metamorph/references/index.json"]

    raw_text = _read_cached_text(index_path, cache)
    if raw_text is None:
        return ["reference index unreadable: skills/metamorph/references/index.json"]
    try:
        data = json.loads(raw_text)
    except ValueError as exc:
        return [f"reference index invalid JSON: {exc}"]
    if not isinstance(data, dict):
        return ["reference index must be a JSON object"]
    if data.get("schema") != REFERENCE_INDEX_SCHEMA:
        errs.append(
            f"reference index schema must be {REFERENCE_INDEX_SCHEMA!r} "
            f"(got {data.get('schema')!r})"
        )

    entries = data.get("references")
    if not isinstance(entries, list) or not entries:
        return [*errs, "reference index missing non-empty references list"]

    declared_count = data.get("count")
    if declared_count != len(entries):
        errs.append(
            f"reference index count ({declared_count}) does not match entries ({len(entries)})"
        )

    actual_files = {
        p.name for p in refs_dir.glob("*.md") if p.is_file() and not p.is_symlink()
    }
    if len(actual_files) < MIN_REFERENCES:
        errs.append(
            f"expected at least {MIN_REFERENCES} reference playbooks, found {len(actual_files)}"
        )

    seen_files: set[str] = set()
    for idx, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            errs.append(f"reference index entry #{idx} is not an object")
            continue
        fname = entry.get("file")
        if not isinstance(fname, str) or not fname.endswith(".md"):
            errs.append(f"reference index entry #{idx} has invalid file: {fname!r}")
            continue
        if fname in seen_files:
            errs.append(f"reference index duplicate file entry: {fname}")
            continue
        seen_files.add(fname)

        ref_path = refs_dir / fname
        if not ref_path.is_file() or ref_path.is_symlink():
            errs.append(f"reference index lists missing file: references/{fname}")
            continue

        md_text = _read_cached_text(ref_path, cache)
        h1 = _extract_h1_title(md_text or "")
        title = entry.get("title")
        if not isinstance(title, str) or not title.strip():
            errs.append(f"reference index entry {fname} missing title")
        elif h1 is None:
            errs.append(f"reference playbook missing H1 title: references/{fname}")
        elif title != h1:
            errs.append(
                f"reference index H1 mismatch for {fname}: index={title!r} vs file={h1!r}"
            )

        for field in ("group", "summary", "load_when"):
            val = entry.get(field)
            if not isinstance(val, str) or not val.strip():
                errs.append(f"reference index entry {fname} missing {field}")
        for list_field in ("stages", "domains", "cli_commands"):
            lval = entry.get(list_field)
            if not isinstance(lval, list) or not all(isinstance(x, str) for x in lval):
                errs.append(f"reference index entry {fname} has invalid {list_field}")
        words = entry.get("words")
        if isinstance(words, bool) or not isinstance(words, int) or words <= 0:
            errs.append(f"reference index entry {fname} has invalid word count: {words!r}")

    errs.extend(
        f"reference playbook missing from index.json: references/{missing}"
        for missing in sorted(actual_files - seen_files)
    )
    return errs


def _extract_template_files(text: str) -> list[str] | None:
    m = re.search(r"TEMPLATE_FILES(?:\s*:\s*[^=]+)?\s*=\s*\[(.*?)\]", text, re.S)
    if not m:
        return None
    return re.findall(r'"([^"]+)"', m.group(1))


def check_templates(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    errs: list[str] = []
    cli_path = root / "skills" / "metamorph" / "scripts" / "metamorph.py"
    if not cli_path.is_file():
        return ["CLI script missing: skills/metamorph/scripts/metamorph.py"]
    cli_text = _read_cached_text(cli_path, cache) or ""
    names = _extract_template_files(cli_text)
    if names is None:
        return ["TEMPLATE_FILES not found in CLI"]

    config_path = root / "skills" / "metamorph" / "scripts" / "metamorph_lib" / "config.py"
    if config_path.is_file():
        cfg_text = _read_cached_text(config_path, cache) or ""
        cfg_names = _extract_template_files(cfg_text)
        if cfg_names is None:
            errs.append("TEMPLATE_FILES not found in metamorph_lib/config.py")
        elif cfg_names != names:
            errs.append("TEMPLATE_FILES mismatch between metamorph.py and metamorph_lib/config.py")

    tmpl_dir = root / "skills" / "metamorph" / "assets" / "templates"
    listed = set(names)
    errs.extend(
        f"template listed in CLI but missing: {name}"
        for name in names
        if not (tmpl_dir / name).is_file()
    )
    if tmpl_dir.is_dir():
        actual = {p.name for p in tmpl_dir.iterdir() if p.is_file() and not p.is_symlink()}
        errs.extend(
            f"orphaned template not listed in TEMPLATE_FILES: {orphan}"
            for orphan in sorted(actual - listed)
        )
    return errs


def _validate_json_file(path: Path, root: Path, cache: _RepoCache | None) -> str | None:
    text = _read_cached_text(path, cache)
    if text is None:
        return f"unreadable JSON: {_rel(path, root)}"
    try:
        json.loads(text)
    except ValueError as exc:
        return f"invalid JSON: {_rel(path, root)} ({exc})"
    return None


def check_json(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    errs: list[str] = []
    for path in _get_files(root, cache):
        if path.suffix.lower() != ".json":
            continue
        err = _validate_json_file(path, root, cache)
        if err is not None:
            errs.append(err)
    return errs


def check_links(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    errs: list[str] = []
    slug_cache: dict[Path, set[str]] = {}
    for md in _get_files(root, cache):
        if md.suffix.lower() != ".md":
            continue
        raw_md = _read_cached_text(md, cache)
        if raw_md is None or ("](" not in raw_md and "<" not in raw_md):
            continue
        cleaned = _strip_markdown_code(raw_md)
        raw_targets: list[str] = []
        if "](" in cleaned:
            raw_targets.extend(_LINK_RE.findall(cleaned))
        if "<" in cleaned:
            raw_targets.extend(_HTML_REF_RE.findall(cleaned))
        if not raw_targets:
            continue
        md_rel = _rel(md, root)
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
                errs.append(f"broken relative link in {md_rel}: {token}")
                continue
            if anchor and target.is_file() and target.suffix.lower() == ".md":
                if cache is not None:
                    slugs = cache.heading_slugs(target)
                else:
                    resolved = target.resolve()
                    if resolved not in slug_cache:
                        slug_cache[resolved] = _heading_slugs(resolved)
                    slugs = slug_cache[resolved]
                if anchor.lower() not in slugs:
                    errs.append(f"broken anchor link in {md_rel}: {token}")
    return errs


def check_versions(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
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
            r"version-v?([0-9]+\.[0-9]+\.[0-9]+)-black\.svg",
            0,
        ),
    ]
    cfg_path = root / "skills" / "metamorph" / "scripts" / "metamorph_lib" / "config.py"
    if cfg_path.is_file():
        sources.append(
            ("config", cfg_path, r'^VERSION(?:\s*:\s*str)?\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', re.M)
        )
    lib_cli_path = root / "skills" / "metamorph" / "scripts" / "metamorph_lib" / "cli.py"
    if lib_cli_path.is_file():
        sources.append(
            (
                "lib_cli",
                lib_cli_path,
                r'^VERSION(?:\s*:\s*str)?\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"',
                re.M,
            )
        )
    pyproject_path = root / "pyproject.toml"
    if pyproject_path.is_file():
        sources.append(("pyproject", pyproject_path, r'^version = "([0-9]+\.[0-9]+\.[0-9]+)"', re.M))
    llms_path = root / "llms.txt"
    if llms_path.is_file():
        sources.append(("llms", llms_path, r"^Version:\s*([0-9]+\.[0-9]+\.[0-9]+)", re.M))
    toy_dossier_path = root / "examples" / "toy-lab" / "dossier" / "dossier.json"
    if toy_dossier_path.is_file():
        sources.append(
            ("toy_dossier", toy_dossier_path, r'"tool_version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"', 0)
        )
    toy_adv_path = root / "examples" / "toy-lab" / "dossier" / "disclosure" / "advisory.md"
    if toy_adv_path.is_file():
        sources.append(
            ("toy_advisory", toy_adv_path, r"metamorph `([0-9]+\.[0-9]+\.[0-9]+)`", 0)
        )
    dossier_doc_path = root / "docs" / "dossier-format.md"
    if dossier_doc_path.is_file():
        sources.append(
            ("dossier_doc", dossier_doc_path, r'"tool_version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"', 0)
        )

    versions: dict[str, str | None] = {}
    for label, path, pattern, flags in sources:
        if not path.is_file():
            versions[label] = None
            continue
        text = _read_cached_text(path, cache) or ""
        m = re.search(pattern, text, flags)
        versions[label] = m.group(1) if m else None

    if None in versions.values():
        missing = ", ".join(k for k, v in versions.items() if v is None)
        errs.append(f"version not found in: {missing}")
    elif len(set(versions.values())) != 1:
        errs.append(f"version mismatch: {versions}")
    return errs


def _check_sh_syntax(sh_bin: str, sh_path: Path, root: Path) -> str | None:
    try:
        subprocess.run([sh_bin, "-n", str(sh_path)], check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        return f"{_rel(sh_path, root)} fails shell syntax check (sh -n)"
    return None


def check_assets(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    required = [
        "DISCLAIMER.md",
        "llms.txt",
        ".github/CODEOWNERS",
        "skills/metamorph/scripts/metamorph_lib/py.typed",
        "bootstrap.sh",
        "assets/banner.svg",
        "assets/logo.png",
        "docs/agent-defense.md",
        "docs/agent-defense-benchmarks.md",
        "docs/bootstrap.md",
        "docs/bootstrap-prompt.md",
        "docs/dossier-format.md",
        "docs/migration-v3.md",
        "docs/runtime.md",
        "docs/sentinel-watch.md",
    ]
    errs = [f"required asset missing: {rel}" for rel in required if not (root / rel).exists()]

    refs_dir = root / "skills" / "metamorph" / "references"
    refs = sorted(refs_dir.glob("*.md")) if refs_dir.is_dir() else []
    if len(refs) < MIN_REFERENCES:
        errs.append(f"expected at least {MIN_REFERENCES} reference playbooks, found {len(refs)}")

    sh_files = [p for p in _get_files(root, cache) if p.suffix.lower() == ".sh"]
    if not sh_files and (root / "bootstrap.sh").is_file():
        sh_files = [root / "bootstrap.sh"]
    sh_bin = shutil.which("sh")
    if sh_bin is not None or sys.platform != "win32":
        effective_sh = sh_bin or "sh"
        for sh_path in sh_files:
            err = _check_sh_syntax(effective_sh, sh_path, root)
            if err is not None:
                errs.append(err)

    banner = root / "assets" / "banner.svg"
    if banner.is_file():
        try:
            ET.parse(banner)
        except (OSError, ET.ParseError) as exc:
            errs.append(f"banner.svg is not valid XML ({exc})")

    readme_path = root / "README.md"
    if readme_path.is_file():
        readme = (_read_cached_text(readme_path, cache) or "").lower()
        errs.extend(
            f"README missing expected keyword: {keyword}"
            for keyword in ("zero-day", "abliterated", "exploit-archetypes", "bootstrap")
            if keyword not in readme
        )
    return errs


def _check_single_artifact(
    entry: object, idx: int, dossier_dir: Path, dossier_resolved: Path
) -> str | None:
    if not isinstance(entry, dict):
        return f"toy-lab dossier artifact #{idx} is not an object"
    raw_path = entry.get("path")
    expected = entry.get("sha256")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return f"toy-lab dossier artifact #{idx} missing path"
    if not isinstance(expected, str) or not _SHA256_RE.match(expected.lower()):
        return f"toy-lab dossier artifact {raw_path} has invalid sha256"
    candidate = dossier_dir / raw_path
    if candidate.is_symlink():
        return f"toy-lab dossier artifact is a symlink: {raw_path}"
    try:
        candidate.resolve().relative_to(dossier_resolved)
    except (ValueError, OSError):
        return f"toy-lab dossier artifact escapes dossier dir: {raw_path}"
    if not candidate.is_file():
        return f"toy-lab dossier artifact missing on disk: {raw_path}"
    actual = _sha256_file(candidate)
    if actual != expected.lower():
        return (
            f"toy-lab dossier artifact SHA-256 mismatch for {raw_path}: "
            f"expected {expected[:12]}, got {actual[:12]}"
        )
    return None


def check_dossier_artifacts(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    """Verify artifact SHA-256 hashes declared in examples/toy-lab/dossier/dossier.json."""
    errs: list[str] = []
    dossier_dir = root / "examples" / "toy-lab" / "dossier"
    manifest_path = dossier_dir / "dossier.json"
    if not manifest_path.is_file():
        return ["toy-lab dossier manifest missing: examples/toy-lab/dossier/dossier.json"]
    raw_manifest = _read_cached_text(manifest_path, cache)
    if raw_manifest is None:
        return ["toy-lab dossier.json unreadable"]
    try:
        manifest = json.loads(raw_manifest)
    except ValueError as exc:
        return [f"toy-lab dossier.json invalid JSON: {exc}"]
    if not isinstance(manifest, dict):
        return ["toy-lab dossier.json must be a JSON object"]
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        return ["toy-lab dossier.json has no artifacts to verify"]

    dossier_resolved = dossier_dir.resolve()
    for idx, entry in enumerate(artifacts, 1):
        err = _check_single_artifact(entry, idx, dossier_dir, dossier_resolved)
        if err is not None:
            errs.append(err)
    return errs


def _split_table_cells(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return _TABLE_SPLIT_RE.split(s) if "\\" in s else s.split("|")


def _flush_table(
    md: Path, root: Path, table: list[str], start: int, errs: list[str]
) -> None:
    if not table:
        return
    md_rel = _rel(md, root)
    counts = [len(_split_table_cells(line)) for line in table]
    if len(set(counts)) != 1:
        errs.append(f"broken table at {md_rel}:{start} (column counts {counts})")
    if len(table) > 1:
        sep = table[1].strip().strip("|").strip()
        if not _TABLE_SEP_RE.fullmatch(sep) or "-" not in sep:
            errs.append(f"table at {md_rel}:{start + 1} has no separator row")
    for offset, line in enumerate(table):
        if "`" not in line:
            continue
        for cell in _INLINE_CODE_RE.finditer(line):
            inner = cell.group(0)[1:-1]
            if "|" in inner and "\\|" not in inner:
                errs.append(
                    f"unescaped pipe in table code span at {md_rel}:{start + offset} "
                    "(breaks columns)"
                )


def check_tables(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    """Detect broken Markdown tables: column drift and unescaped pipes in cells."""
    errs: list[str] = []
    for md in _get_files(root, cache):
        if md.suffix.lower() != ".md":
            continue
        raw_md = _read_cached_text(md, cache)
        if raw_md is None or "|" not in raw_md:
            continue
        lines = raw_md.splitlines()
        in_fence = False
        table: list[str] = []
        start = 0
        for i, line in enumerate(lines, 1):
            if not line:
                if table:
                    _flush_table(md, root, table, start, errs)
                    table = []
                continue
            ch0 = line[0]
            if (ch0 == "`" or (ch0 in " \t" and "`" in line)) and line.strip().startswith("```"):
                if table:
                    _flush_table(md, root, table, start, errs)
                    table = []
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            if ch0 == "|" or (ch0 in " \t" and line.lstrip().startswith("|")):
                if not table:
                    start = i
                table.append(line)
            elif table:
                _flush_table(md, root, table, start, errs)
                table = []
        if table:
            _flush_table(md, root, table, start, errs)
    return errs


def check_secrets(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    errs: list[str] = []
    for path in _get_files(root, cache):
        is_bin = cache.is_binary(path) if cache is not None else _is_binary_file(path)
        if is_bin:
            continue
        text = _read_cached_text(path, cache)
        if text is None:
            continue
        if any(tok in text for tok in _FAST_SECRET_TOKENS):
            rel = _rel(path, root)
            errs.extend(
                f"possible {name} in {rel}"
                for name, pattern in SECRET_PATTERNS.items()
                if any(a in text for a in _SECRET_ANCHORS[name]) and pattern.search(text)
            )
        if "/home/" in text or "/Users/" in text or "C:\\Users\\" in text:
            rel = _rel(path, root)
            for match in PII_HOME_PATH_RE.finditer(text):
                user = match.group(1).lower()
                if user not in _SAFE_PII_USERS:
                    errs.append(f"possible developer home path PII ({match.group(0)}) in {rel}")
                    break
    return errs


_WORKFLOW_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
_SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")


def check_no_dashes(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    """Enforce zero U+2014 em-dashes and zero U+2013 en-dashes across tracked text files."""
    errs: list[str] = []
    em_dash = "\u2014"
    en_dash = "\u2013"
    for path in _get_files(root, cache):
        is_bin = cache.is_binary(path) if cache is not None else _is_binary_file(path)
        if is_bin:
            continue
        text = _read_cached_text(path, cache)
        if text is None:
            continue
        em_cnt = text.count(em_dash)
        en_cnt = text.count(en_dash)
        if em_cnt or en_cnt:
            rel = _rel(path, root)
            errs.append(f"disallowed typographic dashes in {rel} (em={em_cnt}, en={en_cnt})")
    return errs


def check_workflow_sha_pins(root: Path = ROOT, cache: _RepoCache | None = None) -> list[str]:
    """Ensure every external `uses:` action in .github/workflows/*.yml is pinned to a 40-char SHA."""
    errs: list[str] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return errs
    for path in sorted(wf_dir.glob("*.y*ml")):
        if not path.is_file() or path.is_symlink():
            continue
        text = _read_cached_text(path, cache)
        if text is None:
            continue
        rel = _rel(path, root)
        for line_no, line in enumerate(text.splitlines(), 1):
            m = _WORKFLOW_USES_RE.match(line)
            if not m:
                continue
            ref = m.group(1).strip("'\"")
            if ref.startswith(("./", "docker://")):
                continue
            if not _SHA_PIN_RE.match(ref):
                errs.append(f"unpinned GitHub Action in {rel}:{line_no}: {ref}")
    return errs


def run_all(root: Path = ROOT) -> list[str]:
    cache = _RepoCache(root)
    errs: list[str] = []
    errs.extend(check_skill(root, cache))
    errs.extend(check_reference_index(root, cache))
    errs.extend(check_templates(root, cache))
    errs.extend(check_json(root, cache))
    errs.extend(check_links(root, cache))
    errs.extend(check_versions(root, cache))
    errs.extend(check_assets(root, cache))
    errs.extend(check_dossier_artifacts(root, cache))
    errs.extend(check_tables(root, cache))
    errs.extend(check_secrets(root, cache))
    errs.extend(check_no_dashes(root, cache))
    errs.extend(check_workflow_sha_pins(root, cache))
    return errs


def main(root: Path = ROOT) -> int:
    errs = run_all(root)
    if errs:
        for e in errs:
            print(f"FAIL {e}")
        return 1
    print(
        "OK: skill structure, reference index, templates, JSON, links, versions, "
        "assets, dossier artifacts, tables, secrets, dashes, workflow SHA pins"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
