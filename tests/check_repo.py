#!/usr/bin/env python3
"""Repository checks: skill structure, links, JSON, and a light secret scan."""

import json
import re
import sys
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
    check_secrets()
    if errors:
        for e in errors:
            print("FAIL %s" % e)
        return 1
    print("OK: skill structure, templates, JSON, links, secrets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
