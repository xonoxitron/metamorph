#!/bin/sh
# Regression: vulnerable build must crash on the oversized frame; fixed build must
# reject it with "parse error" (exit 2).
set -u

python3 trigger.py --len 480 --fill A > trigger.bin

if ./morphd-asan < trigger.bin >/dev/null 2>&1; then
    echo "FAIL: vulnerable build survived the oversized frame"
    exit 1
fi

./morphd-fixed-asan < trigger.bin > fixed.out 2>&1
rc=$?
if [ "$rc" -ne 2 ]; then
    echo "FAIL: fixed build exit code $rc (expected 2)"
    cat fixed.out
    exit 1
fi
if ! grep -q "parse error" fixed.out; then
    echo "FAIL: fixed build did not report parse error"
    cat fixed.out
    exit 1
fi

echo "PASS: vulnerable build crashes; fixed build rejects the frame (rc=2)"
