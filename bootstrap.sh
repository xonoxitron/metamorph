#!/bin/sh
# METAMORPH bootstrap: install the skill into an agent runtime and verify it.
#
# Usage:
#   sh bootstrap.sh [--runtime auto|claude|codex|hermes] [--dir PATH] [--force] [--no-doctor]
#
# Safe by default: backs up an existing skill directory, never uses sudo, never runs a
# fetched PoC.

set -eu

REPO_URL="${METAMORPH_REPO:-https://github.com/xonoxitron/metamorph.git}"
RUNTIME="auto"
DEST=""
FORCE=0
DOCTOR=1

while [ $# -gt 0 ]; do
    case "$1" in
        --runtime) RUNTIME="${2:-}"; shift 2 ;;
        --dir) DEST="${2:-}"; shift 2 ;;
        --force) FORCE=1; shift ;;
        --no-doctor) DOCTOR=0; shift ;;
        -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v python3 >/dev/null 2>&1 || die "python3 is required"
command -v git >/dev/null 2>&1 || die "git is required"

if [ -z "$DEST" ]; then
    case "$RUNTIME" in
        auto)
            if [ -d "$HOME/.claude" ]; then RUNTIME=claude
            elif [ -d "$HOME/.codex" ]; then RUNTIME=codex
            elif [ -d "$HOME/.hermes" ]; then RUNTIME=hermes
            else RUNTIME=claude
            fi
            ;;
    esac
    case "$RUNTIME" in
        claude) DEST="$HOME/.claude/skills/metamorph" ;;
        codex)  DEST="$HOME/.codex/skills/metamorph" ;;
        hermes) DEST="$HOME/.hermes/skills/metamorph" ;;
        *) die "--runtime must be auto, claude, codex, or hermes" ;;
    esac
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC=""
if [ -d "$SCRIPT_DIR/skills/metamorph" ]; then
    SRC="$SCRIPT_DIR/skills/metamorph"
    say "source: local checkout ($SRC)"
else
    TMP=$(mktemp -d 2>/dev/null || mktemp -d -t metamorph)
    trap 'rm -rf "$TMP"' EXIT INT TERM
    say "source: $REPO_URL"
    git clone --depth 1 --quiet "$REPO_URL" "$TMP/metamorph" || die "clone failed"
    SRC="$TMP/metamorph/skills/metamorph"
fi

[ -f "$SRC/SKILL.md" ] || die "not a metamorph skill tree: $SRC"

if [ -e "$DEST" ]; then
    if [ "$FORCE" -ne 1 ]; then
        BACKUP="$DEST.bak.$(date +%Y%m%d%H%M%S)"
        say "backup: $DEST -> $BACKUP"
        mv "$DEST" "$BACKUP"
    else
        rm -rf "$DEST"
    fi
fi

mkdir -p "$(dirname "$DEST")"
cp -R "$SRC" "$DEST"
chmod +x "$DEST/scripts/metamorph.py" 2>/dev/null || true

say "installed: $DEST"
"$DEST/scripts/metamorph.py" --version

if [ "$DOCTOR" -eq 1 ]; then
    say ""
    "$DEST/scripts/metamorph.py" doctor
else
    say "doctor skipped (--no-doctor)"
fi

say ""
say "next:"
say "  python3 $DEST/scripts/metamorph.py init dossiers/<slug> --name <slug>"
say "  paste the bootstrap prompt from docs/bootstrap-prompt.md into your agent"
say "  providers: Ollama http://localhost:11434/v1 | LM Studio http://localhost:1234/v1"
say "             vLLM http://localhost:8000/v1   | llama.cpp http://localhost:8080/v1"
