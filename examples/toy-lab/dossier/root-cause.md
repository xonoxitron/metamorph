# Root cause

## Statement

> `morphd v0.0.1` trusts the 16-bit `frame.len` field without enforcing `frame.len <=
> sizeof(frame.data)`. At `morphd.c:40`, `memcpy` copies `frame.len` bytes into the
> 256-byte member `struct frame.data`, producing a stack buffer overflow (CWE-121) when
> `frame.len > 256`.

## Evidence

- Vulnerable build: source `morphd.c` v0.0.1; ASan BuildId
  `6cfa16eb0d59a37846f52700f5ccc31f5e238c86`
- Fixed build: source `morphd-fixed.c` (same tree, one check added)
- Fix commit: n/a (synthetic; the patch is shown below and applied in `morphd-fixed.c`)
- Diff reference: `morphd.c:37-40` vs `morphd-fixed.c:41-44`

## Annotated diff

```diff
     out->len = (uint16_t)((in[0] << 8) | in[1]);
 
     /* Only checks that the payload is present, not that it fits. */
     if (n - 2 < out->len)
         return -1;
 
+    /* FIX: reject frames that cannot fit the destination buffer. */
+    if (out->len > MAX_FRAME)
+        return -1;
+
     memcpy(out->data, in + 2, out->len);
```

Why it matters: `n - 2 < out->len` proves the *input* is long enough; it says nothing about
the *destination*. The missing invariant is `out->len <= sizeof(out->data)`, and the sink
uses `out->len` directly as a write length.

## Sink trace

| Step | Location | Transformation | Attacker control |
|---|---|---|---|
| 1 | `morphd.c:34` | `len = (in[0] << 8) | in[1]` | full (both bytes) |
| 2 | `morphd.c:37` | reject if `n - 2 < len` | attacker can satisfy by sending `len` bytes |
| 3 | `morphd.c:40` | `memcpy(out->data, in + 2, len)` into 256-byte member | full (length and contents) |

## Incomplete-fix analysis

- Sibling call sites: none — `frame_parse` is the only caller of this `memcpy`.
- Other entry points into the same parser: none; `main` calls it once on stdin.
- Other widths / directions: the length is 16-bit; no signed/truncation path.
- Forks and downstream copies: none (synthetic).
- Verdict: `class-complete` for this parser — the fix checks the destination bound at the
  sink, which is the correct place.

## Variant candidates

| Location | Same invariant? | Reason to believe | Status |
|---|---|---|---|
| `morphd.c:40` (fixed build) | checked | `out->len > MAX_FRAME` rejects | closed |
| none other | — | single parser | n/a |

## Confidence

`high` — reproduced under ASan from a clean build, root cause visible at the sink, and the
fix verified by regression (`90-regression/run.sh`). What would change it: a build where
`MAX_FRAME` differs from `sizeof(frame.data)`.
