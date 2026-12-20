# Root cause — the falsifiable sentence

## Statement

> `<component> <version>` trusts `<attacker-controlled field>` without enforcing `<invariant>`.
> At `<file>:<line>` (or `<function>+0x<offset>`), `<operation>` uses it as `<length|index|tag|state>`,
> producing `<primitive>` when `<condition>`.

## Evidence

- Vulnerable build: `<hash>`, source: `<tag/commit/url>`
- Fixed build: `<hash>`, source: `<tag/commit/url>`
- Fix commit: `<hash>` — `<message>`
- Diff reference: `<file(s), hunk range(s)>`

## Annotated diff

```diff
-  memcpy(frame->data, in + 2, frame->len);
+  if (frame->len > sizeof(frame->data)) return -1;
+  memcpy(frame->data, in + 2, frame->len);
```

Why it matters: `<one paragraph — the invariant, the check that was missing, why the check is
sufficient or not>`

## Sink trace

| Step | Location | Transformation | Attacker control |
|---|---|---|---|
| 1 | `parser.c:104` | length = `in[0]<<8 \| in[1]` | full |
| 2 | `parser.c:108` | bounds check on `n - 2` only | — |
| 3 | `parser.c:112` | `memcpy(dst, src, len)` into 256-byte buffer | full |

## Incomplete-fix analysis

- Sibling call sites:
- Other entry points into the same parser:
- Other widths / directions:
- Forks and downstream copies:
- Verdict: `<instance-only | class-complete | unknown>`

## Variant candidates

| Location | Same invariant? | Reason to believe | Status |
|---|---|---|---|
|  |  |  |  |

## Confidence

`high | medium | low` — `<reason>`. What would change it: `<test>`.
