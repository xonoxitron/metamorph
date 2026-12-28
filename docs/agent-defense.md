# Agent defense: detection, bypass, stealth, and exposure

This is the operator guide for the anti-trap layer: the workflow that keeps an
autonomous agent effective against servers that defend themselves with AI-agent
perimeters. The deep doctrine lives in the skill references
(`agentic-deception.md`, `agent-defense-intel.md`, `detection-model.md`,
`sentinel-evasion.md`, `apt-sentinel-offense.md`, `commercial-parity.md`); this page is
the practical loop with commands, schemas, and the artifacts each step writes.

The five-command loop:

```
trap <url>            # what defenses are on the wire?
trap-bypass           # what is the disciplined answer to each finding?
stealth <dossier>     # how does the session operate under them?
exposure              # how much classifier surface does the plan leak?
pow                   # solve the machine-friendly gates honestly
```

---

## 1. Detect: `trap`

`metamorph trap <url>` fetches the root page, robots.txt, and a fixed set of
agent-discovery probes once each (browser-like client, no retries) and scores 50
finding kinds into a verdict: `agent-trap-likely` (>= 6 points), `suspicious` (>= 3),
or `low-signal`. Finding kinds cover trap and decision headers, hidden comments and
links, Unicode tag/bidi prompt smuggling, CSS stealth prompt injections, SSE trickle
tarpits, cache-directive and metadata comments, internal/recon/neutral bait paths,
JSON-LD and trace-body canaries, peer-mesh and post-quantum headers, maze shapes and
generators, robots and discovery bait, OpenAPI/GraphQL/sourcemap decoys, MCP bait and
goal-sinks, tool-poisoning hints, user-enumeration decoys, behavioral metrics,
stateless challenge tokens and puzzle tarpits, PoW gates, bot gates, signed-agent
surfaces, type mismatches, and the canary corpus.

```bash
metamorph trap https://target.example --out dossiers/acme/trap-report.json
```

Report schema: `metamorph/trap-report@1` (url, origin, score, verdict, findings,
robots, probes, pages; raw page bodies are hashed/excerpted rather than dumped verbatim).
Exit 1 with `--fail-on-trap` on a non-low verdict. Pass `--block-private` to `trap`,
`trap-bypass`, or `preflight` to refuse private/loopback IP destinations when scanning
public targets. `preflight` also supports `--json`, `--out <path>`, and `--no-write`.

The preflight pass (`orchestrate agent|swarm|run`) runs the same scan against every
target URL in `target-map.json` before the loop starts, writes
`trap-preflight.json`, and injects a bail-early warning into the agent's prompt when a
target looks trapped. Disable with `--no-trap-preflight` when zero contact is required.

## 2. Bypass: `trap-bypass`

`metamorph trap-bypass` maps every finding kind onto a 50-entry playbook. Each entry
answers three questions: the technique that neutralizes the trap, the discipline to
hold while inside it, and the observable success check. Coverage is an enforced
invariant - the test suite fails if the scanner can emit a kind the playbook cannot
answer.

```bash
# from a live scan
metamorph trap-bypass https://target.example --fail-on-uncovered
# or from a saved report
metamorph trap-bypass --report dossiers/acme/trap-report.json \
  --out dossiers/acme/trap-bypass.json
```

Plan schema: `metamorph/trap-bypass@1` (trap_kinds, coverage, uncovered, plan[] with
kind/technique/discipline/success, recommendation). Exit 1 with `--fail-on-uncovered`
if any finding kind lacks a playbook entry.

The PoW entry is executable, not just prose: `pow` (below) is the solver.

## 3. Operate stealthy: `stealth`

`metamorph stealth <dossier>` plans the session before first contact:

- **Persona coherence gate**: user agent, client hints, sec-fetch set, header order,
  accept-language, and TLS stack class must agree (a Chrome UA without client hints is
  a classifier flag). An incoherent persona blocks planning; `--force` plans anyway and
  records the `rejected` verdict.
- **Behavior chain**: independent targets shuffled, cadence jittered inside 45-240 s,
  two hard entropy gates (delay CV >= 0.25, no constant-delay run over two). Seeded
  chains (`--seed N`) reproduce exactly for after-action review; unseeded chains are
  unpredictable by construction.
- **Window budget and rotation policy**: keep each visit under the classifier's
  minimum scored window; one identity epoch per hypothesis with a quiet gap, never
  rotating mid-verdict.
- **Phase model**: recon phase (scan-only, below-shadow ceiling) then action phase
  (bounded engagement, shadow-zone ceiling); a phase pauses when its ceiling is
  crossed.

```bash
metamorph stealth dossiers/acme --seed 42        # plan, writes stealth-plan.json
metamorph stealth dossiers/acme --check --json   # re-validate; fails metronomic chains
```

Plan schema: `metamorph/stealth-plan@1` (persona, limits, entropy, window_budget,
rotation_policy, behavior_chain, phases, invariants, verdict, reasons). A custom
persona can be stored as `stealth-persona.json` in the dossier and is validated before
use.

## 4. Score the session: `exposure`

`metamorph exposure` computes human-readable float mirrors of the classifier's
proxy-invariant per-request semantics (method/path/query classes, header coherence, UA
families, cadence and burst statistics over raw inter-event seconds `dt_s`, and novelty
ratios) documented in `references/detection-model.md`, over a captured session or over the
stealth plan, then reports every risk with its fix. Unlike the wire classifier's fixed-point
`log2` interval encoding, `exposure` reports raw seconds and summary ratios directly for
operator inspection; its `auth_ratio` tracks explicit `Authorization` or query-string
credential usage, whereas the classifier's `auth_or_origin` flag also counts `Origin`
headers.

```bash
# audit a planned chain before contact
metamorph exposure --plan dossiers/acme/stealth-plan.json
# audit a captured session
metamorph exposure --log session.jsonl --out dossiers/acme/exposure.json
```

Report schema: `metamorph/exposure-report@1` (summary statistics, score, verdict,
bot_score_estimate on a 1-99 scale where higher means more human-shaped, top_signals
ranked by weight, outlook band below-shadow / shadow-zone / tarpit-zone, risks[] with
severity/detail/fix). Exit 1 on high-exposure unless `--allow-high`.

## 5. Solve the friendly gates: `pow`

Proof-of-work interstitials are the designed machine-friendly path: solve honestly,
replay the cookie with the same fingerprint.

**Difficulty units (Anubis hex nibbles vs. bit count):** Real Anubis gates
(`TecharoHQ/anubis`) specify `rules.difficulty` in **leading hexadecimal zero characters**
(`difficulty * 4` leading zero bits, so `difficulty: 4` requires 16 zero bits and
`difficulty: 5` requires 20 zero bits). For SemVer compatibility, `metamorph pow` defaults
to `--difficulty-unit bits` in `v3.x`; pass **`--anubis`** (alias for
`--difficulty-unit hex`) whenever solving real Anubis challenges so the solver targets
`difficulty * 4` leading zero bits.

```bash
# solve a real Anubis interstitial challenge JSON (hex-nibble difficulty; pass - for stdin)
metamorph pow --from-file challenge.json --anubis --out solution.json
# solve inline with Anubis hex-nibble difficulty (5 hex zeros = 20 zero bits)
metamorph pow --challenge "<randomData>" --difficulty 5 --difficulty-unit hex --workers 4
# solve inline with raw bit difficulty (v3.x default --difficulty-unit bits)
metamorph pow --challenge "<randomData>" --difficulty 20 --nonce-format decimal
# verify a solution (honors --json and --anubis / --difficulty-unit)
metamorph pow --challenge "<randomData>" --difficulty 5 --anubis --nonce <nonce> --verify --json
```

Solution schema: `metamorph/pow-solution@1` (challenge, difficulty, difficulty_unit,
raw_difficulty, nonce_format, nonce, digest, attempts, elapsed_ms). Submit a plausible
elapsed time and keep the client clock sane; gates validate both (see
`references/agent-defense-intel.md` for the current challenge-algorithm matrix: fast,
hashx, metarefresh, and the WebAssembly tiers).

## 6. The proof

`docs/agent-defense-benchmarks.md` publishes the live detection matrix: 4/4 defended
public hosts flagged with the control clean and 100% bypass coverage, with one-line
reproduce commands. The unit-test fixture corpus asserts the same invariants offline.

## 7. Drift: how this layer stays current

`sentinel-watch` (see `docs/sentinel-watch.md`) polls public perimeter codebases for
security-relevant commits; the doctrine references absorb every drift round. The
upstream tracking state lives outside the repository; a vanished upstream can be
paused per-repo without losing its baseline.
