# Lateral log

> **SYNTHETIC.** Ideation record for the morphd toy lab. Demonstrates the ledger, not a real
> engagement.

## Session

- Date: 2026-12-20
- Stage: M (Map, Model)
- Target build: morphd v0.0.1, ASan BuildId 6cfa16eb0d59a37846f52700f5ccc31f5e238c86
- Lenses applied: trust inversion, prevention inversion, error path
- Timebox: 30 minutes

## Ideas

| # | Lens | Prompt or provocation | Idea | Oracle | EV inputs (P, impact, reliability, cost) | Verdict |
|---|---|---|---|---|---|---|
| 1 | Trust inversion | The parser trusts the length field more than the destination | Oversized frame overflows the stack buffer | ASan report at `memcpy` | 5, 4, 5, 1 | promoted |
| 2 | Prevention inversion | The perfect fix checks the destination bound | What if only the sibling call site is fixed? | Patch both builds, rerun trigger | 3, 2, 5, 1 | open |
| 3 | Error path | What happens when the frame is longer than the buffer? | Return address overwrite on a weak build | ret2win banner | 4, 5, 5, 1 | promoted |
| 4 | Random entry | Pick the length field and the first payload byte | Off-by-one at exactly 256 bytes | ASan boundary run | 4, 3, 5, 1 | killed: 256 fits exactly |

## Variant ladder

- Original issue: unchecked declared length into a 256-byte stack member.
- Exact-match query and result: `memcpy(out->data, in + 2, out->len)` matches only
  `frame_parse`.
- Generalization steps (one element at a time): other fixed-size members, other callers,
  other parsers.
- Stop point and noise ratio: stopped at `frame_parse`; no other parser in the target.
- Candidates triaged: none outside the synthetic target.

## Inversions

- Perfect fix: reject `out->len > MAX_FRAME` before the copy.
- Three ways it is incomplete: a second copy path, a different width, a sibling parser.
- Defender's best detection: ASan crash loop or a core dump on oversized frames.
- Why the exploit would fail: stack canary, PIE, or a build with `MAX_FRAME` enforced earlier.

## Promoted hypotheses

| Hypothesis ID | Idea | Score | Next test |
|---|---|---|---|
| H-001 | oversized frame overflows the stack member | 100 | ASan run |
| H-002 | weak build reaches the saved return address | 100 | ret2win run |

## Killed ideas and why

| Idea | Kill reason | Reusable lesson |
|---|---|---|
| off-by-one at 256 bytes | a 256-byte frame fits exactly | check the boundary before modeling the overflow |
