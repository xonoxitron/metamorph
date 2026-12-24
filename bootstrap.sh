#!/bin/sh
# METAMORPH bootstrap: install the skill into an agent runtime and verify it.
# Safe by default: backs up an existing skill directory, never uses sudo,
# never executes a fetched PoC.

set -eu

REPO_URL="${METAMORPH_REPO:-https://github.com/xonoxitron/metamorph.git}"
RUNTIME="auto"
DEST=""
REF=""
FORCE=0
DOCTOR=1
TMP=""

usage() {
    cat <<'EOF'
METAMORPH bootstrap: install the skill into an agent runtime and verify it.

Usage:
  sh bootstrap.sh [OPTIONS]

Options:
  --runtime auto|claude|codex|hermes   Target agent runtime (default: auto)
  --dir PATH                           Install directory (overrides --runtime)
  --ref TAG|SHA                        Git tag, branch, or commit SHA (remote clone)
  --force                              Overwrite existing install without backup
  --no-doctor                          Skip running `metamorph doctor` after install
  -h, --help                           Show this help and exit

Environment:
  METAMORPH_REPO                       Remote git URL (must start with https:// or git@)
                                       Default: https://github.com/xonoxitron/metamorph.git

Safe by default: backs up an existing skill directory, never uses sudo,
never executes a fetched PoC.
EOF
}

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

cleanup() {
    if [ -n "$TMP" ] && [ -d "$TMP" ]; then
        rm -rf -- "$TMP"
    fi
}

trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

while [ $# -gt 0 ]; do
    case "$1" in
        --runtime=*)
            RUNTIME="${1#--runtime=}"
            if [ -z "$RUNTIME" ]; then
                printf 'error: --runtime requires a non-empty value\n\n' >&2
                usage >&2
                exit 2
            fi
            shift
            ;;
        --runtime)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                printf 'error: --runtime requires an argument\n\n' >&2
                usage >&2
                exit 2
            fi
            RUNTIME="$2"
            shift 2
            ;;
        --dir=*)
            DEST="${1#--dir=}"
            if [ -z "$DEST" ]; then
                printf 'error: --dir requires a non-empty value\n\n' >&2
                usage >&2
                exit 2
            fi
            shift
            ;;
        --dir)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                printf 'error: --dir requires an argument\n\n' >&2
                usage >&2
                exit 2
            fi
            DEST="$2"
            shift 2
            ;;
        --ref=*)
            REF="${1#--ref=}"
            if [ -z "$REF" ]; then
                printf 'error: --ref requires a non-empty value\n\n' >&2
                usage >&2
                exit 2
            fi
            shift
            ;;
        --ref)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                printf 'error: --ref requires an argument\n\n' >&2
                usage >&2
                exit 2
            fi
            REF="$2"
            shift 2
            ;;
        --force)
            FORCE=1
            shift
            ;;
        --no-doctor)
            DOCTOR=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'error: unknown option: %s\n\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$RUNTIME" in
    auto|claude|codex|hermes) ;;
    *) die "--runtime must be auto, claude, codex, or hermes" ;;
esac

case "$REPO_URL" in
    https://*|git@*) ;;
    *) die "METAMORPH_REPO must start with https:// or git@ (got: $REPO_URL)" ;;
esac

if [ -n "$REF" ]; then
    case "$REF" in
        -*|*" "*|*"	"*)
            die "invalid --ref value: $REF"
            ;;
    esac
fi

command -v python3 >/dev/null 2>&1 || die "python3 (>= 3.9) is required"
PYTHONDONTWRITEBYTECODE=1 python3 -B -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
    || die "python3 >= 3.9 is required (found: $(python3 --version 2>&1))"

HOME_DIR="${HOME:-}"
if [ -z "$DEST" ]; then
    [ -n "$HOME_DIR" ] || die "HOME is not set; pass --dir PATH explicitly"
    if [ "$RUNTIME" = "auto" ]; then
        if [ -d "$HOME_DIR/.claude" ]; then RUNTIME=claude
        elif [ -d "$HOME_DIR/.codex" ]; then RUNTIME=codex
        elif [ -d "$HOME_DIR/.hermes" ]; then RUNTIME=hermes
        else RUNTIME=claude
        fi
    fi
    case "$RUNTIME" in
        claude) DEST="$HOME_DIR/.claude/skills/metamorph" ;;
        codex)  DEST="$HOME_DIR/.codex/skills/metamorph" ;;
        hermes) DEST="$HOME_DIR/.hermes/skills/metamorph" ;;
        *) die "--runtime must be auto, claude, codex, or hermes" ;;
    esac
fi

# Strip trailing slashes while preserving "/" so dangerous-target checks trigger.
while [ "$DEST" != "/" ] && [ "${DEST%/}" != "$DEST" ]; do
    DEST="${DEST%/}"
done

case "$DEST" in
    ""|"/"|"."|"..")
        die "refusing dangerous target directory: ${DEST:-<empty>}"
        ;;
esac

resolve_path() {
    _rp_cur="$1"
    _rp_tail=""
    while [ ! -d "$_rp_cur" ]; do
        _rp_base=$(basename -- "$_rp_cur")
        _rp_parent=$(dirname -- "$_rp_cur")
        if [ "$_rp_parent" = "$_rp_cur" ]; then
            break
        fi
        if [ -z "$_rp_tail" ]; then
            _rp_tail="$_rp_base"
        else
            _rp_tail="${_rp_base}/${_rp_tail}"
        fi
        _rp_cur="$_rp_parent"
    done
    if [ -d "$_rp_cur" ]; then
        _rp_base_dir=$(CDPATH='' cd -- "$_rp_cur" 2>/dev/null && pwd -P) || _rp_base_dir="$_rp_cur"
    else
        _rp_base_dir="$_rp_cur"
    fi
    if [ -z "$_rp_tail" ]; then
        printf '%s\n' "$_rp_base_dir"
    else
        case "$_rp_base_dir" in
            /) printf '/%s\n' "$_rp_tail" ;;
            *) printf '%s/%s\n' "$_rp_base_dir" "$_rp_tail" ;;
        esac
    fi
}

DEST_REAL=$(resolve_path "$DEST")
HOME_REAL=""
if [ -n "$HOME_DIR" ]; then
    HOME_REAL=$(resolve_path "$HOME_DIR")
fi

if [ -z "$DEST_REAL" ] || [ "$DEST_REAL" = "/" ] || { [ -n "$HOME_REAL" ] && [ "$DEST_REAL" = "$HOME_REAL" ]; }; then
    die "refusing dangerous target directory: $DEST"
fi

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
SRC=""
if [ -z "$REF" ] && [ -d "$SCRIPT_DIR/skills/metamorph" ]; then
    SRC="$SCRIPT_DIR/skills/metamorph"
    say "source: local checkout ($SRC)"
else
    command -v git >/dev/null 2>&1 || die "git is required for remote install"
    TMP=$(mktemp -d 2>/dev/null || mktemp -d -t metamorph)
    CLONE_DIR="$TMP/metamorph"
    if [ -n "$REF" ]; then
        say "source: $REPO_URL (ref: $REF)"
        if git clone --depth 1 --filter=blob:none --sparse --no-checkout --quiet -- "$REPO_URL" "$CLONE_DIR" 2>/dev/null; then
            git -C "$CLONE_DIR" sparse-checkout set skills/metamorph >/dev/null 2>&1 || true
        else
            rm -rf -- "$CLONE_DIR"
            git clone --depth 1 --no-checkout --quiet -- "$REPO_URL" "$CLONE_DIR" || die "clone failed"
        fi
        if ! git -C "$CLONE_DIR" fetch --depth 1 --quiet origin -- "$REF" 2>/dev/null; then
            git -C "$CLONE_DIR" fetch --quiet origin -- "$REF" || die "failed to fetch ref: $REF"
        fi
        git -C "$CLONE_DIR" checkout --quiet FETCH_HEAD || die "failed to checkout ref: $REF"
    else
        say "source: $REPO_URL"
        if git clone --depth 1 --filter=blob:none --sparse --quiet -- "$REPO_URL" "$CLONE_DIR" 2>/dev/null \
            && git -C "$CLONE_DIR" sparse-checkout set skills/metamorph >/dev/null 2>&1; then
            :
        else
            rm -rf -- "$CLONE_DIR"
            git clone --depth 1 --quiet -- "$REPO_URL" "$CLONE_DIR" || die "clone failed"
        fi
    fi
    SRC="$CLONE_DIR/skills/metamorph"
fi

[ -f "$SRC/SKILL.md" ] || die "not a metamorph skill tree: $SRC"

SRC_REAL=$(resolve_path "$SRC")
case "$SRC_REAL" in
    "$DEST_REAL"|"$DEST_REAL"/*)
        die "refusing self-install into source directory or ancestor: $DEST"
        ;;
esac
case "$DEST_REAL" in
    "$SRC_REAL"/*)
        die "refusing self-install into descendant of source directory: $DEST"
        ;;
esac

prune_backups() {
    _pb_dest="$1"
    _pb_keep=3
    _pb_count=0
    for _pb_entry in "${_pb_dest}.bak."*; do
        [ -e "$_pb_entry" ] || [ -L "$_pb_entry" ] || continue
        _pb_count=$((_pb_count + 1))
    done
    if [ "$_pb_count" -le "$_pb_keep" ]; then
        return 0
    fi
    _pb_drop=$((_pb_count - _pb_keep))
    for _pb_entry in "${_pb_dest}.bak."*; do
        [ -e "$_pb_entry" ] || [ -L "$_pb_entry" ] || continue
        if [ "$_pb_drop" -le 0 ]; then
            break
        fi
        rm -rf -- "$_pb_entry"
        _pb_drop=$((_pb_drop - 1))
    done
}

if [ -e "$DEST" ] || [ -L "$DEST" ]; then
    if [ "$FORCE" -ne 1 ]; then
        BACKUP="${DEST}.bak.$(date +%Y%m%d%H%M%S).$$"
        _bak_n=1
        while [ -e "$BACKUP" ] || [ -L "$BACKUP" ]; do
            BACKUP="${DEST}.bak.$(date +%Y%m%d%H%M%S).$$.${_bak_n}"
            _bak_n=$((_bak_n + 1))
        done
        say "backup: $DEST -> $BACKUP"
        mv -- "$DEST" "$BACKUP"
        prune_backups "$DEST"
    else
        rm -rf -- "$DEST"
    fi
fi

mkdir -p -- "$(dirname -- "$DEST")"
cp -R -- "$SRC" "$DEST"
find "$DEST" -depth -type d -name "__pycache__" -exec rm -rf -- {} + 2>/dev/null || true
find "$DEST" -type f \( -name "*.pyc" -o -name "*.pyo" \) -exec rm -f -- {} + 2>/dev/null || true
chmod +x "$DEST/scripts/metamorph.py" 2>/dev/null || true

say "installed: $DEST"

if [ "$DOCTOR" -eq 1 ]; then
    say ""
    PYTHONDONTWRITEBYTECODE=1 python3 -B "$DEST/scripts/metamorph.py" doctor
else
    PYTHONDONTWRITEBYTECODE=1 python3 -B "$DEST/scripts/metamorph.py" --version
    say "doctor skipped (--no-doctor)"
fi

say ""
say "next:"
say "  python3 $DEST/scripts/metamorph.py init dossiers/<slug> --name <slug>"
say "  paste the bootstrap prompt from docs/bootstrap-prompt.md into your agent"
say "  providers: Ollama http://localhost:11434/v1 | LM Studio http://localhost:1234/v1"
say "             vLLM http://localhost:8000/v1   | llama.cpp http://localhost:8080/v1"
