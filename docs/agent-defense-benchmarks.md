# Agent-defense detection benchmarks: live proof

METAMORPH claims its trap layer detects agent defenses and plans a disciplined bypass for
everything it detects. This page is the standing proof: the method, the targets, the raw
verdicts, and the reproducible commands. All scans were run from this repository's CLI
with no changes; re-run them to reproduce.

Method: one `trap` scan per target (root page, robots.txt, and a fixed set of
agent-discovery probes, one GET each, browser-like client, single pass, no retries),
then `trap-bypass` over the resulting report. Date of the runs below: 2026-12-22.

## Detection matrix (live targets)

| Target (defended by) | Verdict | Score | Detection rate | Key findings |
|---|---|---|---|---|
| lore.kernel.org (PoW interstitial) | agent-trap-likely | 24 | 1/1 gate class | `pow-gate`, `openapi-bait`, `no-state` |
| git.kernel.org (PoW interstitial) | agent-trap-likely | 24 | 1/1 gate class | `pow-gate`, `openapi-bait`, `no-state` |
| anubis.techaro.lol (PoW interstitial) | agent-trap-likely | 28 | 1/1 gate class | `pow-gate`, `sitemap-bait`, `openapi-bait` |
| git.sr.ht (deterrent proxy) | suspicious | 5 | 1/1 gate class | `proxy` (deterrent banner in `Via`) |
| example.com (control, undefended) | low-signal | 2 | 0 false-positive verdicts | `discovery-bait` (+2) only |

Detection rate: 4/4 defended targets flagged (`suspicious` or `agent-trap-likely`), control
verdict clean (`low-signal`; the 2026-12-22 snapshot logged a single low-weight
`discovery-bait` (+2) signal well below the `suspicious` threshold of 3).

**PoW probe deduplication note:** In the 2026-12-22 baseline above, PoW-protected hosts
intercepted every probe path with byte-for-byte identical challenge bodies (`/llms.txt`,
`/mcp`, `/openapi.json`, `/wp-json/wp/v2/users`), which inflated raw scores to 24-28 by
emitting separate `openapi-bait`/`sitemap-bait`/`discovery-bait` findings for the same
challenge page. Current `trap_scan()` deduplicates identical challenge bodies across probe
paths so PoW hosts still trigger `pow-gate` cleanly without inflating unrelated bait scores.

## Bypass coverage (live targets)

`trap-bypass` maps every finding kind the scanner emits to a playbook entry with a
technique, an in-trap discipline, and a success check. Across the five live reports:

| Report | Finding kinds | Bypass coverage | Uncovered kinds |
|---|---|---|---|
| lore.kernel.org | 5 | 100% | none |
| git.kernel.org | 5 | 100% | none |
| anubis.techaro.lol | 6 | 100% | none |
| git.sr.ht | 4 | 100% | none |
| example.com | 1 | 100% | none |

The PoW-gate plan is the designed machine-friendly path: solve the hashcash challenge
locally, replay the issued cookie with the exact fingerprint it was minted from (same
user agent, Accept-Encoding, and egress IP), never replay tokens across identities. The
commercial-gate plan treats those challenges as scope boundaries: authorization or the
operator's approved agent channel first, one session identity, no retries on a burned
verdict.

## Reproduce

```bash
python3 skills/metamorph/scripts/metamorph.py trap https://lore.kernel.org/ \
  --out /tmp/lore.trap.json
python3 skills/metamorph/scripts/metamorph.py trap-bypass \
  --report /tmp/lore.trap.json --fail-on-uncovered
```

Exit code 0 on `--fail-on-uncovered` means every detected finding kind had a bypass
entry. The fixture corpus in `tests/test_traps.py` (part of the modular `tests/`
suite) asserts the same invariant offline, including the maze-generator, bot-gate,
signed-agent, tool-poisoning, and type-mismatch classes observed in the wild.

## Scope notes

- Scans are single-pass, low-volume GETs against public front pages; no authentication,
  no challenge solving, no evasion was attempted against the live targets.
- The doctrine distinguishes detection (always permitted reconnaissance discipline) from
  bypass (authorized engagements only). See
  [`skills/metamorph/references/agent-defense-intel.md`](../skills/metamorph/references/agent-defense-intel.md)
  for the full landscape, wire signals, and the per-class playbook with citations.
