# PoC digest — public prior art

## Summary

- Artifacts harvested: 0 (synthetic target has no public PoC)
- Sources searched: Exploit-DB, Sploitus, GitHub code, nuclei-templates, Metasploit,
  Packet Storm
- Strongest prior art: the bug **class** (CWE-121, unchecked declared length in a frame
  parser) is extremely well documented; this specific target is not.
- Common gap across PoCs for the class: they stop at the crash and never derive a primitive
  or a reliability number.

## Per-artifact analysis

### (none) — synthetic target

- **Quarantine:** n/a
- **SHA-256:** n/a
- **Claims:** n/a
- **Actually does:** n/a
- **Trigger constraints:** n/a
- **What it proves:** n/a
- **What it leaves on the table:** the entire primitive and exploit stage — which is what
  `hypotheses.json` and `lab-validation.md` cover.
- **Suspicious behavior:** n/a
- **Rebuild notes:** n/a

## Prior-art reading (class level)

| Source | What it establishes | What it does not |
|---|---|---|
| CWE-121 entry | stack-based buffer overflow pattern | any specific exploit chain |
| Exploit-DB frame-parser PoCs | single-build triggers | reliability, mitigations |
| Public ret2win write-ups | the technique used here | this target's layout |

## Delta table

| Artifact | Proves | Misses | Lane |
|---|---|---|---|
| class write-ups | crash | primitive, reliability | derive offset from build |

## Search log

| Source | Query | Timestamp | Hits | Notes |
|---|---|---|---|---|
| Exploit-DB | `morphd` | 2026-12-20T09:20:00Z | 0 | no product |
| Sploitus | `frame parser stack overflow` | 2026-12-20T09:21:00Z | 12 | class-level only |
| GitHub code | `"frame_parse" "declared_len"` | 2026-12-20T09:22:00Z | 3 | unrelated projects |
| nuclei-templates | `morphd` | 2026-12-20T09:23:00Z | 0 | no template |
| Metasploit | `search morphd` | 2026-12-20T09:24:00Z | 0 | no module |
| Packet Storm | `morphd` | 2026-12-20T09:25:00Z | 0 | no result |
