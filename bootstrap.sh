#!/bin/sh
# METAMORPH bootstrap: install the skill into an agent runtime and verify it.
# Safe by default: stages atomically, backs up an existing skill directory,
# rolls back on swap failure, never uses sudo, never executes a fetched PoC.

set -eu

REPO_URL="${METAMORPH_REPO:-https://github.com/xonoxitron/metamorph.git}"
RUNTIME="auto"
DEST=""
REF=""
TARBALL=""
SHA256=""
VERIFY_SIG=0
FORCE=0
DOCTOR=1
TMP=""
STAGE=""
MOVED_OLD=""
SWAPPED=0

usage() {
    cat <<'EOF'
METAMORPH bootstrap: install the skill into an agent runtime and verify it.

Usage:
  sh bootstrap.sh [OPTIONS]

Options:
  --runtime auto|claude|codex|hermes   Target agent runtime (default: auto)
  --dir PATH                           Install directory (overrides --runtime)
  --ref TAG|SHA                        Git tag, branch, or commit SHA (remote clone)
  --from-tarball PATH                  Install offline from a release/source tarball
  --sha256 HEX                         Expected 64-hex SHA-256 of --from-tarball
  --verify-sig                         Verify git tag/commit signature on remote --ref
  --force                              Overwrite existing install without keeping backup
  --no-doctor                          Skip running `metamorph doctor` after install
  -h, --help                           Show this help and exit

Environment:
  METAMORPH_REPO                       Remote git URL (must start with https:// or git@)
                                       Default: https://github.com/xonoxitron/metamorph.git

Safe by default: stages into a sibling directory and swaps atomically, rolls back
on failure, backs up existing installs, never uses sudo, never executes a fetched PoC.
EOF
}

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

cleanup() {
    if [ "$SWAPPED" -eq 0 ] && [ -n "$MOVED_OLD" ] && { [ -e "$MOVED_OLD" ] || [ -L "$MOVED_OLD" ]; }; then
        if [ -n "$DEST" ] && [ ! -e "$DEST" ] && [ ! -L "$DEST" ]; then
            mv -- "$MOVED_OLD" "$DEST" 2>/dev/null || true
            MOVED_OLD=""
        fi
    fi
    if [ -n "$STAGE" ] && { [ -e "$STAGE" ] || [ -L "$STAGE" ]; }; then
        rm -rf -- "$STAGE"
        STAGE=""
    fi
    if [ -n "$TMP" ] && [ -d "$TMP" ]; then
        rm -rf -- "$TMP"
        TMP=""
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
        --from-tarball=*)
            TARBALL="${1#--from-tarball=}"
            if [ -z "$TARBALL" ]; then
                printf 'error: --from-tarball requires a non-empty value\n\n' >&2
                usage >&2
                exit 2
            fi
            shift
            ;;
        --from-tarball)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                printf 'error: --from-tarball requires an argument\n\n' >&2
                usage >&2
                exit 2
            fi
            TARBALL="$2"
            shift 2
            ;;
        --sha256=*)
            SHA256="${1#--sha256=}"
            if [ -z "$SHA256" ]; then
                printf 'error: --sha256 requires a non-empty value\n\n' >&2
                usage >&2
                exit 2
            fi
            shift
            ;;
        --sha256)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                printf 'error: --sha256 requires an argument\n\n' >&2
                usage >&2
                exit 2
            fi
            SHA256="$2"
            shift 2
            ;;
        --verify-sig)
            VERIFY_SIG=1
            shift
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

if [ -n "$TARBALL" ] && [ -n "$REF" ]; then
    die "--from-tarball cannot be combined with --ref"
fi

if [ -n "$TARBALL" ] && [ "$VERIFY_SIG" -eq 1 ]; then
    die "--verify-sig applies to remote git --ref installs; use --sha256 with --from-tarball"
fi

if [ "$VERIFY_SIG" -eq 1 ] && [ -z "$REF" ]; then
    die "--verify-sig requires --ref TAG|SHA"
fi

if [ -n "$SHA256" ]; then
    if [ -z "$TARBALL" ]; then
        die "--sha256 requires --from-tarball PATH"
    fi
    SHA256=$(printf '%s' "$SHA256" | tr 'A-F' 'a-f')
    case "$SHA256" in
        *[!0-9a-f]*)
            die "--sha256 must be a 64-character hexadecimal SHA-256 digest"
            ;;
    esac
    if [ "${#SHA256}" -ne 64 ]; then
        die "--sha256 must be a 64-character hexadecimal SHA-256 digest"
    fi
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

compute_sha256() {
    _cs_file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -- "$_cs_file" | awk '{print $1}' | tr 'A-F' 'a-f'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -- "$_cs_file" | awk '{print $1}' | tr 'A-F' 'a-f'
    else
        die "sha256sum or shasum is required to verify --sha256"
    fi
}

extract_tarball_safe() {
    _et_tarball="$1"
    _et_out="$2"
    PYTHONDONTWRITEBYTECODE=1 python3 -B - "$_et_tarball" "$_et_out" <<'PYEOF'
import os
import posixpath
import stat
import sys
import tarfile
from pathlib import Path

tar_path = Path(sys.argv[1])
out_root = Path(sys.argv[2]).resolve()
target_root = (out_root / "skills" / "metamorph").resolve()

MAX_FILES = 2000
MAX_BYTES = 50 * 1024 * 1024
extracted_files = 0
extracted_bytes = 0
matched_any = False

try:
    tf = tarfile.open(tar_path, mode="r:*")
except (OSError, tarfile.TarError) as exc:
    print(f"error: failed to open tarball {tar_path}: {exc}", file=sys.stderr)
    raise SystemExit(1)

with tf:
    for member in tf.getmembers():
        raw = member.name.replace("\\", "/")
        if raw.startswith("/") or "\x00" in raw:
            print(f"error: unsafe absolute or NUL path in tarball: {member.name}", file=sys.stderr)
            raise SystemExit(1)
        parts = [p for p in raw.split("/") if p not in ("", ".")]
        if any(p == ".." for p in parts):
            print(f"error: unsafe path traversal in tarball: {member.name}", file=sys.stderr)
            raise SystemExit(1)
        if not parts:
            continue

        # Accept either skills/metamorph/... or <top-dir>/skills/metamorph/...,
        # plus root DISCLAIMER.md (or <top-dir>/DISCLAIMER.md) bundled into the skill root.
        rel_parts = None
        is_root_disclaimer = False
        if len(parts) >= 2 and parts[0] == "skills" and parts[1] == "metamorph":
            rel_parts = parts[2:]
        elif len(parts) >= 3 and parts[1] == "skills" and parts[2] == "metamorph":
            rel_parts = parts[3:]
        elif parts == ["DISCLAIMER.md"] or (
            len(parts) == 2 and parts[0] != "skills" and parts[1] == "DISCLAIMER.md"
        ):
            rel_parts = ["DISCLAIMER.md"]
            is_root_disclaimer = True
        else:
            continue

        if member.issym() or member.islnk() or member.isdev() or member.ischr() or member.isblk() or member.isfifo():
            print(f"error: refusing special/link entry in tarball: {member.name}", file=sys.stderr)
            raise SystemExit(1)
        if not (member.isdir() or member.isfile()):
            print(f"error: refusing unsupported tar member type: {member.name}", file=sys.stderr)
            raise SystemExit(1)
        if is_root_disclaimer:
            if not member.isfile():
                continue
        else:
            matched_any = True

        if not rel_parts:
            target_root.mkdir(parents=True, exist_ok=True)
            continue

        rel_posix = posixpath.join(*rel_parts)
        dest = (target_root / rel_posix).resolve()
        try:
            dest.relative_to(target_root)
        except ValueError:
            print(f"error: tarball entry escapes target root: {member.name}", file=sys.stderr)
            raise SystemExit(1)

        if member.isdir():
            dest.mkdir(parents=True, exist_ok=True)
            continue

        extracted_files += 1
        if extracted_files > MAX_FILES:
            print("error: tarball exceeds maximum file count limit", file=sys.stderr)
            raise SystemExit(1)
        if member.size < 0 or extracted_bytes + member.size > MAX_BYTES:
            print("error: tarball exceeds maximum extracted size limit", file=sys.stderr)
            raise SystemExit(1)

        dest.parent.mkdir(parents=True, exist_ok=True)
        src_fp = tf.extractfile(member)
        if src_fp is None:
            continue
        with src_fp, dest.open("wb") as dst_fp:
            while True:
                chunk = src_fp.read(65536)
                if not chunk:
                    break
                extracted_bytes += len(chunk)
                if extracted_bytes > MAX_BYTES:
                    print("error: tarball exceeds maximum extracted size limit", file=sys.stderr)
                    raise SystemExit(1)
                dst_fp.write(chunk)
        mode = 0o755 if (member.mode & stat.S_IXUSR) else 0o644
        os.chmod(dest, mode)

if not matched_any or not (target_root / "SKILL.md").is_file():
    print("error: tarball does not contain skills/metamorph/SKILL.md", file=sys.stderr)
    raise SystemExit(1)
PYEOF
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
DISCLAIMER_SRC=""
INSTALL_SOURCE="remote"

if [ -n "$TARBALL" ]; then
    [ -f "$TARBALL" ] || die "tarball not found: $TARBALL"
    INSTALL_SOURCE="tarball"
    say "source: tarball ($TARBALL)"
    if [ -n "$SHA256" ]; then
        ACTUAL_SHA256=$(compute_sha256 "$TARBALL")
        if [ "$ACTUAL_SHA256" != "$SHA256" ]; then
            die "SHA-256 mismatch for $TARBALL: expected $SHA256, got $ACTUAL_SHA256"
        fi
        say "sha256: verified ($ACTUAL_SHA256)"
    fi
    TMP=$(mktemp -d 2>/dev/null || mktemp -d -t metamorph)
    EXTRACT_DIR="$TMP/extract"
    mkdir -p -- "$EXTRACT_DIR"
    extract_tarball_safe "$TARBALL" "$EXTRACT_DIR" || die "failed to extract tarball: $TARBALL"
    SRC="$EXTRACT_DIR/skills/metamorph"
elif [ -z "$REF" ] && [ -d "$SCRIPT_DIR/skills/metamorph" ]; then
    INSTALL_SOURCE="local"
    SRC="$SCRIPT_DIR/skills/metamorph"
    if [ -f "$SCRIPT_DIR/DISCLAIMER.md" ] && [ ! -L "$SCRIPT_DIR/DISCLAIMER.md" ]; then
        DISCLAIMER_SRC="$SCRIPT_DIR/DISCLAIMER.md"
    fi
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
        CHECKOUT_TARGET="FETCH_HEAD"
        if [ "$VERIFY_SIG" -eq 1 ]; then
            if git -C "$CLONE_DIR" fetch --depth 1 --quiet origin "refs/tags/${REF}:refs/tags/${REF}" 2>/dev/null; then
                _ref_type=$(git -C "$CLONE_DIR" cat-file -t "refs/tags/${REF}" 2>/dev/null || true)
                if [ "$_ref_type" = "tag" ]; then
                    git -C "$CLONE_DIR" verify-tag "$REF" \
                        || die "signature verification failed for tag: $REF"
                    say "signature: verified tag ($REF)"
                else
                    git -C "$CLONE_DIR" verify-commit "refs/tags/${REF}^{commit}" \
                        || die "signature verification failed for commit at tag: $REF"
                    say "signature: verified commit at tag ($REF)"
                fi
                CHECKOUT_TARGET="refs/tags/${REF}^{commit}"
            else
                if ! git -C "$CLONE_DIR" fetch --depth 1 --quiet origin -- "$REF" 2>/dev/null; then
                    git -C "$CLONE_DIR" fetch --quiet origin -- "$REF" || die "failed to fetch ref: $REF"
                fi
                git -C "$CLONE_DIR" verify-commit FETCH_HEAD \
                    || die "signature verification failed for commit: $REF"
                say "signature: verified commit ($REF)"
            fi
        else
            if ! git -C "$CLONE_DIR" fetch --depth 1 --quiet origin -- "$REF" 2>/dev/null; then
                git -C "$CLONE_DIR" fetch --quiet origin -- "$REF" || die "failed to fetch ref: $REF"
            fi
        fi
        git -C "$CLONE_DIR" checkout --quiet "$CHECKOUT_TARGET" || die "failed to checkout ref: $REF"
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
    if [ -f "$CLONE_DIR/DISCLAIMER.md" ] && [ ! -L "$CLONE_DIR/DISCLAIMER.md" ]; then
        DISCLAIMER_SRC="$CLONE_DIR/DISCLAIMER.md"
    fi
fi

SRC="${SRC%/}"
[ -f "$SRC/SKILL.md" ] || die "not a metamorph skill tree: $SRC"
[ -f "$SRC/scripts/metamorph.py" ] || die "missing scripts/metamorph.py in skill tree: $SRC"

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

# Stage atomically into a sibling directory on the same filesystem before touching $DEST.
mkdir -p -- "$(dirname -- "$DEST")"
STAGE="${DEST}.new.$$"
_stage_n=1
while [ -e "$STAGE" ] || [ -L "$STAGE" ]; do
    STAGE="${DEST}.new.$$.${_stage_n}"
    _stage_n=$((_stage_n + 1))
done

cp -R -- "$SRC" "$STAGE"
if [ -n "$DISCLAIMER_SRC" ] && [ ! -e "$STAGE/DISCLAIMER.md" ] && [ ! -L "$STAGE/DISCLAIMER.md" ]; then
    cp -- "$DISCLAIMER_SRC" "$STAGE/DISCLAIMER.md"
fi
find "$STAGE" -depth -type d -name "__pycache__" -exec rm -rf -- {} + 2>/dev/null || true
find "$STAGE" -type f \( -name "*.pyc" -o -name "*.pyo" \) -exec rm -f -- {} + 2>/dev/null || true
chmod +x "$STAGE/scripts/metamorph.py" 2>/dev/null || true

# Verify staged tree executes cleanly before replacing any existing installation.
PYTHONDONTWRITEBYTECODE=1 python3 -B "$STAGE/scripts/metamorph.py" --version >/dev/null \
    || die "staged install failed self-check (--version); existing install untouched"

BACKUP=""
OLD_STAGE=""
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
        MOVED_OLD="$BACKUP"
    else
        OLD_STAGE="${DEST}.old.$$"
        _old_n=1
        while [ -e "$OLD_STAGE" ] || [ -L "$OLD_STAGE" ]; do
            OLD_STAGE="${DEST}.old.$$.${_old_n}"
            _old_n=$((_old_n + 1))
        done
        mv -- "$DEST" "$OLD_STAGE"
        MOVED_OLD="$OLD_STAGE"
    fi
fi

if mv -- "$STAGE" "$DEST"; then
    STAGE=""
    SWAPPED=1
else
    if [ -n "$MOVED_OLD" ] && [ ! -e "$DEST" ] && [ ! -L "$DEST" ]; then
        mv -- "$MOVED_OLD" "$DEST" 2>/dev/null || true
        MOVED_OLD=""
    fi
    die "failed to promote staged install to $DEST"
fi

if [ -n "$OLD_STAGE" ] && { [ -e "$OLD_STAGE" ] || [ -L "$OLD_STAGE" ]; }; then
    rm -rf -- "$OLD_STAGE"
fi
if [ -n "$BACKUP" ]; then
    prune_backups "$DEST"
fi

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
if [ "$INSTALL_SOURCE" = "local" ] && [ -f "$SCRIPT_DIR/docs/bootstrap-prompt.md" ]; then
    say "  paste the bootstrap prompt from docs/bootstrap-prompt.md (or load $DEST/SKILL.md)"
else
    say "  load the installed skill entrypoint into your agent: $DEST/SKILL.md"
fi
say "  providers: Ollama http://localhost:11434/v1 | LM Studio http://localhost:1234/v1"
say "             vLLM http://localhost:8000/v1   | llama.cpp http://localhost:8080/v1"
