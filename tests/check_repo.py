#!/usr/bin/env python3
"""Repository checks: skill structure, links, JSON, versions, assets, secrets."""

import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors = []


def err(msg):
    errors.append(msg)


def check_skill():
    skill = ROOT / "skills" / "metamorph" / "SKILL.md"
    if not skill.exists():
        return err("SKILL.md missing")
    text = skill.read_text(encoding="utf-8")
    lines = text.splitlines()
    if len(lines) > 500:
        err("SKILL.md is %d lines (max 500)" % len(lines))
    if not text.startswith("---\n"):
        return err("SKILL.md missing YAML frontmatter")
    end = text.find("\n---", 4)
    if end == -1:
        return err("SKILL.md frontmatter not closed")
    front = text[4:end]
    fields = dict(re.findall(r"^([a-z_]+):\s*(.*)$", front, re.M))
    if not fields.get("name"):
        err("SKILL.md frontmatter missing name")
    desc = fields.get("description", "")
    if not desc:
        err("SKILL.md frontmatter missing description")
    elif len(desc) > 1024:
        err("SKILL.md description too long (%d chars)" % len(desc))
    for ref in re.findall(r"references/([a-z0-9-]+\.md)", text):
        if not (ROOT / "skills" / "metamorph" / "references" / ref).exists():
            err("SKILL.md references missing file: references/%s" % ref)


def check_templates():
    cli = (ROOT / "skills" / "metamorph" / "scripts" / "metamorph.py").read_text(encoding="utf-8")
    m = re.search(r"TEMPLATE_FILES = \[(.*?)\]", cli, re.S)
    if not m:
        return err("TEMPLATE_FILES not found in CLI")
    names = re.findall(r'"([^"]+)"', m.group(1))
    for name in names:
        if not (ROOT / "skills" / "metamorph" / "assets" / "templates" / name).exists():
            err("template listed in CLI but missing: %s" % name)


def check_json():
    for path in ROOT.rglob("*.json"):
        if ".git" in path.parts:
            continue
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            err("invalid JSON: %s (%s)" % (path.relative_to(ROOT), exc))


def check_links():
    link_re = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    for md in ROOT.rglob("*.md"):
        if ".git" in md.parts:
            continue
        for target in link_re.findall(md.read_text(encoding="utf-8")):
            target = target.split("#", 1)[0].strip()
            if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            if not (md.parent / target).exists():
                err("broken relative link in %s: %s" % (md.relative_to(ROOT), target))


def check_versions():
    cli_text = (ROOT / "skills" / "metamorph" / "scripts" / "metamorph.py").read_text(encoding="utf-8")
    skill_text = (ROOT / "skills" / "metamorph" / "SKILL.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    cli_v = re.search(r'^VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"', cli_text, re.M)
    skill_v = re.search(r'^\s+version: "([0-9]+\.[0-9]+\.[0-9]+)"', skill_text, re.M)
    log_v = re.search(r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\]", changelog, re.M)
    badge_v = re.search(r"version-([0-9]+\.[0-9]+\.[0-9]+)-black\.svg", readme)
    versions = {
        "cli": cli_v.group(1) if cli_v else None,
        "skill": skill_v.group(1) if skill_v else None,
        "changelog": log_v.group(1) if log_v else None,
        "readme": badge_v.group(1) if badge_v else None,
    }
    if None in versions.values():
        err("version not found in one of: CLI, SKILL.md, CHANGELOG.md, README badge")
    elif len(set(versions.values())) != 1:
        err("version mismatch: %s" % versions)


def check_assets():
    required = [
        "DISCLAIMER.md", "bootstrap.sh", "assets/banner.svg", "assets/logo.png",
        "docs/bootstrap.md", "docs/bootstrap-prompt.md", "docs/dossier-format.md",
        "docs/runtime.md", "docs/sentinel-watch.md",
    ]
    for rel in required:
        if not (ROOT / rel).exists():
            err("required asset missing: %s" % rel)

    refs = sorted((ROOT / "skills" / "metamorph" / "references").glob("*.md"))
    if len(refs) < 26:
        err("expected 26 reference playbooks, found %d" % len(refs))

    try:
        subprocess.run(["sh", "-n", str(ROOT / "bootstrap.sh")], check=True,
                       capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        err("bootstrap.sh fails shell syntax check (sh -n)")

    try:
        ET.parse(ROOT / "assets" / "banner.svg")
    except (OSError, ET.ParseError) as exc:
        err("banner.svg is not valid XML (%s)" % exc)

    readme = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    for keyword in ("zero-day", "abliterated", "exploit-archetypes", "bootstrap"):
        if keyword not in readme:
            err("README missing expected keyword: %s" % keyword)


def check_tables():
    """Detect broken Markdown tables: column drift and unescaped pipes in cells."""
    for md in ROOT.rglob("*.md"):
        if ".git" in md.parts:
            continue
        lines = md.read_text(encoding="utf-8").splitlines()
        in_fence = False
        table = []
        start = 0

        def split_cells(line):
            s = line.strip()
            if s.startswith("|"):
                s = s[1:]
            if s.endswith("|"):
                s = s[:-1]
            return re.split(r"(?<!\\)\|", s)

        def flush():
            nonlocal table, start
            if not table:
                return
            counts = [len(split_cells(line)) for line in table]
            if len(set(counts)) != 1:
                err("broken table at %s:%d (column counts %s)" % (md.relative_to(ROOT), start, counts))
            if len(table) > 1:
                sep = table[1].strip().strip("|").strip()
                if not re.fullmatch(r"[ :|-]+", sep) or "-" not in sep:
                    err("table at %s:%d has no separator row" % (md.relative_to(ROOT), start + 1))
            for offset, line in enumerate(table):
                for cell in re.finditer(r"`([^`]*)`", line):
                    if "|" in cell.group(1) and "\\|" not in cell.group(1):
                        err("unescaped pipe in table code span at %s:%d (breaks columns)"
                            % (md.relative_to(ROOT), start + offset))
            table = []

        for i, line in enumerate(lines, 1):
            if line.strip().startswith("```"):
                flush()
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            if line.lstrip().startswith("|"):
                if not table:
                    start = i
                table.append(line)
            else:
                flush()
        flush()


def check_secrets():
    patterns = {
        "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
        "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
        "slack_token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
        "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "google_api_key": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    }
    for path in ROOT.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix in {".png", ".jpg", ".zip", ".gz"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for name, pattern in patterns.items():
            if pattern.search(text):
                err("possible %s in %s" % (name, path.relative_to(ROOT)))


def main():
    check_skill()
    check_templates()
    check_json()
    check_links()
    check_versions()
    check_assets()
    check_tables()
    check_secrets()
    if errors:
        for e in errors:
            print("FAIL %s" % e)
        return 1
    print("OK: skill structure, templates, JSON, links, versions, assets, tables, secrets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
