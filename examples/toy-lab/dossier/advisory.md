# Advisory — SYNTHETIC example

- Dossier: `toy-morphd`
- Target: `morphd` build `v0.0.1`
- Rendered: `2026-12-20` (metamorph `0.1.0`)

> **SYNTHETIC.** morphd is a demonstration target. This advisory shows the shape of a real
> disclosure; it is not a public security advisory.

## Title

`morphd 0.0.1 — stack buffer overflow in frame parser (CWE-121)`

## Impact

- Affected: morphd 0.0.1 (all builds without a destination bound)
- Fixed in: morphd 0.0.2 / `morphd-fixed.c`
- Severity: 8.6 — `CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Authentication required: none
- Exploited in the wild: no (synthetic)

## Summary

morphd reads a length-prefixed frame from stdin and copies the declared payload into a
256-byte stack member. The parser checks that the input contains the declared number of
bytes, but never that the declared length fits the destination. A frame declaring more than
256 bytes overflows `struct frame` and, on builds without a stack canary or PIE, reaches the
saved return address.

## Root cause

`morphd.c:37` validates `n - 2 < out->len` (input length) but not
`out->len <= sizeof(out->data)` (destination length). `memcpy` at `morphd.c:40` therefore
uses an unchecked attacker-controlled length.

```diff
+    if (out->len > MAX_FRAME)
+        return -1;
     memcpy(out->data, in + 2, out->len);
```

## Reproduction

- Environment: Ubuntu x86_64, gcc 13.2.0; build `make asan` or `make nopt`
- Steps: `python3 trigger.py --len 480 --fill A > trigger.bin && ./morphd-asan < trigger.bin`
- Expected result: ASan `stack-buffer-overflow` in `frame_parse`

## Mitigation

- Upgrade to morphd 0.0.2.
- Interim workaround: reject frames with `declared_len > 256` at the transport layer.
- Detection guidance: `detection/sigma.yml` and `detection/yara.yar`.

## Timeline

| Date | Event |
|---|---|
| 2026-12-20 | Synthetic target created |
| 2026-12-20 | Root cause and primitive validated |
| 2026-12-20 | Fix applied to `morphd-fixed.c`, regression green |

## Credit

metamorph example (synthetic).

## References

- Repository: https://github.com/xonoxitron/metamorph
- Dossier: `examples/toy-lab/dossier/`
- Regression: `90-regression/run.sh`
