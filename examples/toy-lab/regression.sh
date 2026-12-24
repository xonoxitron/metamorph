#!/bin/sh
# Regression: vulnerable build must trip ASan stack-buffer-overflow in frame_parse;
# fixed build must accept valid boundary frames (len=2, 256) and reject oversized
# frames (len=257, 480) with "parse error" (exit 2).
set -eu

LAB_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
TMP=$(mktemp -d 2>/dev/null || mktemp -d -t morphd-reg)

cleanup() {
    if [ -n "${TMP:-}" ] && [ -d "$TMP" ]; then
        rm -rf -- "$TMP"
    fi
}

trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

if [ ! -x "$LAB_DIR/morphd-asan" ]; then
    echo "FAIL: missing executable $LAB_DIR/morphd-asan (run 'make asan' first)" >&2
    exit 1
fi
if [ ! -x "$LAB_DIR/morphd-fixed-asan" ]; then
    echo "FAIL: missing executable $LAB_DIR/morphd-fixed-asan (run 'make fixed' first)" >&2
    exit 1
fi

# 1. Vulnerable build must crash with ASan stack-buffer-overflow in frame_parse.
python3 "$LAB_DIR/trigger.py" --len 480 --fill A > "$TMP/oversized-480.bin"

rc=0
"$LAB_DIR/morphd-asan" < "$TMP/oversized-480.bin" > "$TMP/vuln.out" 2> "$TMP/vuln.err" || rc=$?
if [ "$rc" -eq 0 ]; then
    echo "FAIL: vulnerable build survived the oversized frame" >&2
    exit 1
fi
if ! grep -q "AddressSanitizer: stack-buffer-overflow" "$TMP/vuln.err"; then
    echo "FAIL: vulnerable build exited $rc without ASan stack-buffer-overflow" >&2
    cat "$TMP/vuln.err" >&2
    exit 1
fi
if ! grep -q "frame_parse" "$TMP/vuln.err"; then
    echo "FAIL: ASan report did not implicate frame_parse" >&2
    cat "$TMP/vuln.err" >&2
    exit 1
fi

# 2. Fixed build must accept valid boundary frames (len=2 and len=256).
check_valid_frame() {
    _len="$1"
    _fill="$2"
    _hex="$3"
    python3 "$LAB_DIR/trigger.py" --len "$_len" --fill "$_fill" > "$TMP/valid-${_len}.bin"
    _rc=0
    "$LAB_DIR/morphd-fixed-asan" < "$TMP/valid-${_len}.bin" > "$TMP/valid-${_len}.out" 2> "$TMP/valid-${_len}.err" || _rc=$?
    if [ "$_rc" -ne 0 ]; then
        echo "FAIL: fixed build rejected valid frame len=$_len (rc=$_rc)" >&2
        cat "$TMP/valid-${_len}.err" >&2
        exit 1
    fi
    _expected="frame ok: len=${_len} first=${_hex}"
    if ! grep -Fq "$_expected" "$TMP/valid-${_len}.out"; then
        echo "FAIL: unexpected stdout for len=$_len (expected '$_expected')" >&2
        cat "$TMP/valid-${_len}.out" >&2
        exit 1
    fi
}

check_valid_frame 2 A 4141
check_valid_frame 256 B 4242

# 3. Fixed build must reject oversized frames (len=257 and len=480) with rc=2 and "parse error".
for bad_len in 257 480; do
    python3 "$LAB_DIR/trigger.py" --len "$bad_len" --fill A > "$TMP/bad-${bad_len}.bin"
    rc=0
    "$LAB_DIR/morphd-fixed-asan" < "$TMP/bad-${bad_len}.bin" > "$TMP/fixed-${bad_len}.out" 2> "$TMP/fixed-${bad_len}.err" || rc=$?
    if [ "$rc" -ne 2 ]; then
        echo "FAIL: fixed build exit code $rc on len=$bad_len (expected 2)" >&2
        cat "$TMP/fixed-${bad_len}.err" >&2
        exit 1
    fi
    if ! grep -q "parse error" "$TMP/fixed-${bad_len}.err"; then
        echo "FAIL: fixed build did not report parse error on len=$bad_len" >&2
        cat "$TMP/fixed-${bad_len}.err" >&2
        exit 1
    fi
done

echo "PASS: vulnerable build trips ASan in frame_parse; fixed build accepts len=2,256 and rejects len=257,480 (rc=2)"
