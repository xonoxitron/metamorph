# Runtime: state machine, variants, and eval

This document covers the executable layer added in v0.7 and v0.8: a campaign state machine, a
variant search engine, a typed chain, a hypothesis portfolio, an adversarial verifier, and a
harness self-evaluation. The references explain the method; this page explains what the CLI
actually does with it.

---

## 1. Campaign state machine

A dossier is a nine-stage campaign, not a folder of documents. The manifest tracks a stage
key for each step:

| Key | Stage | Gates that must pass |
|---|---|---|
| M | Map | manifest, scope, map, traps |
| E | Enumerate | intel |
| T | Trace | provenance |
| A | Analyze | rootcause |
| M2 | Model | hypotheses |
| O | Observe | validation, reliability, chain |
| R | Rule out | novelty |
| P | Prepare | disclosure, weapon, cvss |
| H | Harden | harden |

`metamorph status <dir>` evaluates every stage against the current artifacts and prints the
blocking gates. `metamorph next <dir>` shows the current stage and exits non-zero when it is
blocked, which makes it usable in scripts and agent loops.

`metamorph run <dir>` advances one stage when its gates pass, writes the new state and a
history entry, and stops on the first blocked stage. `--all` keeps advancing. `--dry-run`
reports the next ready stage without writing.

Rules:

- A stage is only marked complete when every gate for that stage passes under strict
  checks. A blocked stage is marked `blocked`, never `complete`.
- Stage order is enforced. `run` always picks the first stage that is not complete.
- Manifests created before v0.7 are migrated on read: the Model stage gets the key `M2` and
  starts `pending`.
- History is append-only in spirit: every transition records `stage`, `at`, and `action`.
  Editing history by hand defeats the audit trail.

This is the layer that lets an agent, a human, or a multi-agent conductor share the same
progress model.

---

## 2. Variant engine (candidate search)

`metamorph variant <dir> --path <source>` searches source for root-cause variants. It is the
automation of the first rungs of the Trail of Bits ladder, not the whole ladder.

Inputs:

- `--path`: source tree to search.
- `--query`: literal by default, regex with `--regex`.
- Without `--query`, identifiers are extracted from backticked spans in `root-cause.md` and
  common library names are filtered out.
- `--extensions c,h,py`: restrict file types. Defaults cover common source extensions.
- `--max-files`: bound the scan.

Output: `variant-candidates.json` in the dossier (or `--out <path>`, or `--no-write` for a
read-only scan), with the pattern, every match (file, line, snippet), per-pattern counts,
the scanned file count, and a timestamp.

Discipline:

1. Start with an exact identifier or literal from the root cause.
2. Read every match. A candidate is not a variant until the sink and invariant match.
3. Generalize one element at a time, rerun, and stop when most matches are noise.
4. Record the query, the noise ratio, and the triage verdict in `lateral-log.md` and
   `root-cause.md`.

The engine finds candidates. The operator decides whether they are bugs.

---

## 3. Harness self-evaluation

`metamorph eval` runs a deterministic scorecard over the repository:

| Check | Weight | What it proves |
|---|---|---|
| doctor | 10 | Python, templates, references, cache are present |
| unit tests | 15 | the CLI and gates still behave |
| repo checks | 10 | structure, JSON, links, tables, versions, secrets |
| example gates | 15 | the worked dossier passes strict validation |
| example audit | 10 | the offensive-quality score still meets threshold |
| toy regression | 10 | vulnerable build crashes, fixed build rejects |
| cli version | 5 | the entry point runs |
| variant engine | 10 | candidate search returns matches |
| campaign smoke | 15 | `init` / `next` / `status` state-machine smoke succeeds |

The score is weighted, the default minimum is 90/100, and `--json` emits a machine-readable
report. In wheel or standalone skill installs where `tests/` and `examples/toy-lab/` are
absent, pass `metamorph eval --standalone` (also auto-detected) to score the standalone
checks (`doctor`, `cli version`, `init`/`validate`/`audit` smoke, and standalone `distill`
reference hygiene).

`eval` is not a substitute for `validate`. It evaluates the harness, not a target.

---

## 4. Typical operator loop

Run via `metamorph <cmd>` when installed (`pip install .` / `uv tool install .`), or
equivalently `python3 skills/metamorph/scripts/metamorph.py <cmd>` / `python3 -m metamorph_lib <cmd>`:

```bash
metamorph init dossiers/acme --name acme --profile web
metamorph guide --stage M --domain web
metamorph status dossiers/acme
# fill 00-scope.md and target-map.json
metamorph next dossiers/acme
metamorph run dossiers/acme
# repeat stage by stage, or use --all once the artifacts are complete
metamorph variant dossiers/acme --path ./src
metamorph validate dossiers/acme --strict
metamorph validate dossiers/acme --explain cvss   # inspect any gate's contract & snippet
metamorph audit dossiers/acme
metamorph eval
```

---

## 5. Chain, portfolio, verifier, memory (v0.8)

### Typed chain

`chain.json` turns the chain of thought into a checkable graph. Each link records layer,
boundary, primitive, consumer, mitigations and their status, detection, reliability, and an
optional fallback. Edges must reference real links, form a connected graph when multiple
links exist, and cannot cycle. `metamorph chain` writes `chain-report.json` (pass
`--out <path>` or `--no-write` for a read-only check) and exits non-zero on an unhandled
mitigation, a missing consumer, a cycle, a disconnected link, or a reliability product
below the threshold. Strict validation includes this gate.

### Hypothesis portfolio

`hypotheses.json` (or an optional `hypotheses.jsonl`) carries probability, impact,
reliability, and cost per hypothesis. `metamorph hypotheses` computes
`EV = P * impact * reliability / cost` and ranks the portfolio. This is the sampling policy
from Naptime: several independent trajectories, each with a verification oracle.

### Adversarial verifier

`metamorph verify` is stricter than `validate`: it runs the strict gates, then vetoes
confirmed hypotheses without evidence and novelty dossiers without a prior-art section. It
defaults to REJECT, writes `verifier-report.json` in the dossier (use `--out <path>` to write
elsewhere or `--no-write` for a strictly read-only check), and exits non-zero on any veto.
The reviewer is now a gate, not a document.

### Memory

`memory.jsonl` is append-only and machine-readable. `metamorph memory <dir> --add kind text`
records a dead end or lesson; `--query` and `--kind` read it back. Variant searches append
their query and match count automatically, so the next lane does not repeat the same search.

## 6. Self-evolution cycle

Both `distill` and `evolve` are **read-only by default** (writing `distill-report.json` or
`evolution-report.json` only when `--apply` or `--out <path>` is passed).
`metamorph distill <dossier> --apply` deduplicates memory, archives removed entries, reports
stale lessons, and flags duplicate hypotheses. `metamorph evolve <dossier> --apply` runs that
distillation, `verify`, and strict gates, then records the cycle. On a repository checkout
or standalone skill directory, `metamorph distill <repo-or-skill-dir> --check` is strictly
read-only and enforces reference line count (`<= 400`), word count (`<= 2,500`), and zero
cross-file duplicate headings; `metamorph evolve <path>` adds the weighted `eval` check
(standalone-aware when outside a repo checkout). CI runs the drift check, so a growing
reference set must justify itself. The full policy is `references/self-evolution.md`.

## 7. Failure modes

| Symptom | Cause | Fix |
|---|---|---|
| `next` exits 1 | current stage gates missing | read the printed gate names |
| `run` marks `blocked` | artifact still scaffolded or missing | fill the artifact, rerun |
| variant finds nothing | query too exact or wrong tree | broaden one element, check extensions |
| variant finds too much | query too broad | narrow, read matches, use exact root identifier |
| eval below 90 | a harness check failed | read the failing check and fix it |
| old dossier misses Model | pre-v0.7 manifest | rerun `status`, the key is added as pending |

---

## 8. Multi-agent orchestration

`orchestrate init <dossier>` creates `orchestration.json` with seven roles and explicit stage
ownership. `claim` takes a time-boxed lease; `release` clears it; `handoff` records the
from/to, stage, summary, evidence path, and optional `--open-questions` in `handoffs.jsonl`.
`prompt` prints the role brief, and `run` claims, feeds the brief on stdin to an
operator-supplied command, logs prompt/stdout/stderr/exit/time, releases the lease, and
advances only when the stage gates pass (auto-advance is enabled by default; pass
`--no-advance` to leave stage state unchanged). A failed command or a stage whose artifacts
do not pass leaves the campaign blocked. `run --provider <name>` calls a real endpoint instead
of a command; supported providers are openai, anthropic, ollama, lmstudio, asmie, boresight,
openrouter, and venice (`ollama`, `lmstudio`, `asmie`, and `boresight` default to `$0.0`
local cost under `--max-cost-usd`; prefer environment variables or `--api-key-file <path>`
over the deprecated `--api-key` CLI flag so keys stay out of process listings). The reply is saved under
`agents/<role>-<stage>-<stamp>-response.md` and recorded in `agents.jsonl`. Provider mode is
one-shot: it reasons and returns text, but does not edit the dossier. Use `--cmd` or
`orchestrate agent` for a tool-using loop.
`orchestrate providers` lists resolved endpoints and key presence; `orchestrate ping` verifies
one endpoint and model. `orchestrate agent` runs a goal-driven tool loop for one role: read, write, search, memory,
gates, `trap_scan` (scope-locked to `target-map.json` origins), optional `shell=False`
argv `run` tool with `--allow-run` (rejecting shell metacharacters, NUL bytes, and legacy
shell strings), and `finish`. Every step is recorded under `agents/`. `orchestrate swarm`
runs those loops concurrently across roles with leases and `--rounds`, then applies a strict
gate check. Both `agent` and `swarm` enforce per-role `budget_minutes` and optional
`--max-cost-usd <amount>` spending caps (shared atomically across concurrent swarm workers
via `_SharedCostBudget`), and treat `00-scope.md` as human-authored
(protected from agent overwrites). `orchestrate prompt` and `orchestrate handoff` also
accept `--stage verify` for veto roles (`verifier`). The full protocol, including fan-out,
verifier veto, and anti-patterns, is `references/multi-agent.md`.

- **8-pillar suite & standalone interoperability:** `import-intel <dir>` supports
  `--from-boresight <FILE>` (`xonoxitron.metamorph.prior-art.v1`), `--from-sarif <FILE>`
  (OASIS SARIF 2.1.0 from `IRONFORGE`, `SHEARWALL`, or `BORESIGHT`), and
  `--from-shearwall <FILE>` (`shearwall.agent-report/v1`) into `cve-map.json` and
  `memory.jsonl`. `export <dir> --target boresight|caisson-pov|ironforge-sarif|bounty-report-studio|shearwall [--out PATH]`
  emits round-trip `BORESIGHT` JSON, untrusted `xonoxitron.caisson.pov-seed.v1` PoV seeds
  for `CAISSON` (`NO_AI_AUTHORED_SPECS`), multi-finding OASIS SARIF 2.1.0 (`partialFingerprints`,
  `ruleIndex`, `security-severity`, exact CVSS 4.0) for `IRONFORGE`, schema-valid JSON for
  standalone companion `bounty-report-studio`, and `xonoxitron.shearwall.hardening-controls.v1`
  defensive control mappings for `SHEARWALL`. See the [8-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md).
- **Zero-dependency MCP server, defensive static analysis & FIRST.org CVSS v4.0 calculator:**
  `metamorph mcp [--root DIR] [--profile core|full] [--allow-private]` serves 21 sandboxed
  tools (12 in `core` profile), `<untrusted_data nonce="...">` indirect prompt-injection
  fencing, `metamorph://` resources & templates, and 3 prompts over stdio JSON-RPC 2.0
  (`2025-11-25` / `2025-06-18`). `metamorph parse-report <file>` parses offline Trivy,
  Semgrep, Checkov, and SARIF 2.1.0 reports with SHA-256 content-addressed caching and direct
  downstream export; `metamorph inspect-elf <binary>` performs pure-stdlib read-only ELF
  build-hardening checks (PIE, NX, RELRO, Canary, FORTIFY, CET/BTI, RPATH); `metamorph cvss <vector> [--json]`
  computes exact FIRST.org CVSS v4.0 MacroVector scores (`EQ1`-`EQ6`), enforced directly in
  `validate --strict` (`cvss` gate).

Additional CLI capabilities and hardening flags:

- **Playbook routing & ergonomics:** `guide [--stage STAGE] [--domain DOMAIN] [--query TEXT] [--json]`
  queries `references/index.json` to load only the 1-2 playbooks relevant to the active stage
  and domain; `init --profile generic|web|binary|kernel|cloud|api` tailors dossier scaffolds
  and renders supplied `--name`/`--target` manifest variables; `validate <dir> --explain <gate>`
  prints the exact file, schema/regex checks, and minimal passing snippet for any gate;
  `completion bash|zsh|fish` emits shell completion scripts.
- **Output & stream discipline:** Errors always route to `stderr`; `--json` is honored across
  `validate`, `doctor`, `lint`, `guide`, `stealth --check`, `pow --verify`, `preflight`,
  `audit`, `verify`, `chain`, `exposure`, and `eval`; `--out <path>` / `--no-write` control
  report output on `verify`, `chain`, `variant`, and `preflight` (`render` accepts `--out` as
  an alias for `--output`); global `-q`/`--quiet` and `-v`/`--verbose` control verbosity.
- **Network & PoW flags:** `fetch --max-bytes <N>` bounds streamed artifact downloads;
  `--block-private` blocks private/loopback IP destinations on `fetch`, `trap`, `trap-bypass`,
  and `preflight`; `pow --nonce-format decimal|hex` selects nonce encoding (default `decimal`
  starting at `0`), `--difficulty-unit bits|hex` (`bits` default in v3.x for SemVer) and
  `--anubis` (alias for `--difficulty-unit hex`, targeting `difficulty * 4` leading zero bits
  to match real Anubis gates) control PoW difficulty units, and `--workers <N>` sets solver
  parallelism.

The CLI can be invoked as `metamorph` when installed via `pyproject.toml`, as a module via
`python3 -m metamorph_lib` (or `python3 -m metamorph_lib.cli`), or directly via
`python3 skills/metamorph/scripts/metamorph.py`.

## 9. Trap scan and counter-deception

`metamorph trap <url>` fetches a target with a browser-like client and scores the surface for
agent-trap indicators: hidden comments, off-screen and `aria-hidden` links, `robots.txt` bait,
`/.well-known/agent.json`, `/llms.txt`, `/mcp`, canary strings, trap decision headers, missing
state, and maze shape. It writes `metamorph/trap-report@1` with findings, probes, and a
verdict of `low-signal`, `suspicious`, or `agent-trap-likely`. `--fail-on-trap` makes a scan
non-zero for automation. `preflight <dossier>` scans target URLs and writes
`trap-preflight.json`; strict validation includes the `traps` gate, so an unacknowledged
`suspicious` or `agent-trap-likely` verdict blocks Stage M.

The orchestration loop runs this automatically: `agent`, `swarm`, and `run` read target URLs
from `target-map.json`, write `trap-preflight.json`, put the verdict in the agent prompt, and
record it in memory. `trap_scan` is also a model tool, so the agent can probe a new URL
mid-loop. `--no-trap-preflight` disables the automatic pass. The evasion and counterattack
doctrine is `references/agentic-deception.md`: render before parsing, quarantine instructions,
budget the crawl, register canaries, and leave a detected trap early.

## 10. Sentinel watch

`metamorph sentinel-watch <config>` polls repos for new commits, filters security-relevant
changes by keyword, and fetches changed files and diff excerpts; pass `--out <path>` (for
example `--out sentinel-watch-report.json`) to write the JSON report to disk. `--init`
records initial baselines (`--init --force` resets existing baselines), `--check` returns
non-zero on code hits, `--apply` advances the baseline, and `--loop N --interval` keeps the
watch running. A GitHub Action or cron entry can run it weekly. The config and CI recipes are
in `docs/sentinel-watch.md`.

## 11. What remains operator judgment

The runtime automates state tracking, gate enforcement, provider calls, tool loops, and
multi-agent leases (Section 8). It deliberately leaves judgment and authorization decisions
to the operator:

- Establishing written scope and rules of engagement (`00-scope.md`).
- Choosing the target, prioritizing hypotheses, and validating exploit strategy in a lab.
- Authoring falsifiable root-cause statements and verifying whether a patch closes a class.
- Reviewing novelty evidence, declaring a candidate novel, and submitting a CVE or advisory.

The runtime makes progress visible and gates unchallengeable; it does not sign off on scope
or risk on your behalf.

---

## Related: the agent-defense loop

The state machine above gates the campaign's offense. The defensive-counter layer that
runs alongside it - `trap`, `trap-bypass`, `stealth`, `exposure`, `pow`, and the
sentinel drift watch - is documented in [`docs/agent-defense.md`](agent-defense.md).
