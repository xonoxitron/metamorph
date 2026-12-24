# Multi-agent orchestration

A single agent has one context window, one attention budget, and one bias. A campaign has
nine stages, several artifact classes, and a verifier that must not share the author's
optimism. Orchestration splits the work without splitting the truth: one dossier, one
state machine, explicit leases, and gates that no role can talk past.

The CLI surface is `metamorph orchestrate`. The blackboard is the dossier. The protocol is
below.

---

## 1. Roles

| Role | Stages | Contract |
|---|---|---|
| planner | M, R | scope, target map, novelty sweep; owns the campaign question |
| intel | E | CPE/purl resolution, CVE/OSV/KEV matching, query log |
| tracer | T | PoC harvest, quarantine, hash, static triage |
| analyst | A, M2 | root cause, diff, hypotheses, typed chain |
| exploiter | O | lab, primitive, reliability N≥20, captured evidence |
| scribe | P, H | disclosure package, weapon track, detections, regression |
| verifier | veto | hostile review; may reject any claim, cannot write findings |

A role owns stages, not files. Overlapping writes are handled by the lease, not by hope.

---

## 2. Lease protocol

1. `orchestrate init <dossier>` creates `orchestration.json` with roles and stage ownership.
2. `orchestrate next <dossier>` names the next incomplete stage and its owner.
3. `orchestrate claim <dossier> --role analyst --stage A --lease 90` takes a time-boxed
   lease. A second claim on an active lease fails.
4. The agent works only inside the lease, writes the stage artifacts, records dead ends in
   `memory.jsonl`, and hands off.
5. `orchestrate release <dossier> --role analyst --status done` clears the lease.
6. `orchestrate run <dossier> --role analyst --stage A --cmd "claude -p"` does claim,
   prompt, execute, log, release, and gate evaluation in one step.

Leases are advisory for humans and enforceable for scripts. A crashed agent leaves a lease;
the next operator releases it or waits for expiry. That is better than two agents editing the
same root cause.

---

## 3. Handoff contract

Every handoff has five fields:

| Field | Content |
|---|---|
| from, to | roles, not names |
| stage | the stage key being handed over |
| summary | what is proven, what is assumed, what is missing |
| evidence | path to the artifact or log that proves it |
| open questions | the one thing the next role must resolve |

`orchestrate handoff` accepts `--from`, `--to`, `--stage`, `--summary`, `--evidence`, and
`--open-questions`, appending the record to `handoffs.jsonl` and the orchestration manifest.
A handoff without an evidence path is a rumor.

---

## 4. Execution modes

| Mode | Shape | Use |
|---|---|---|
| serial | one role at a time, stage order | default; safest for a single model |
| fan-out | several analysts on different hypotheses | divergent search |
| fan-in | verifier merges and vetoes | before Prepare |
| red/blue | author and verifier on separate samples | exploit claims |
| specialist | intel or tracer alone for a bounded query | CVE and PoC sweeps |

Fan-out is only useful when each branch has its own oracle. Three agents reading the same
advisory is one agent with a higher bill.

---

## 5. Verifier veto

The verifier does not write findings. It runs `metamorph verify`, reads the chain, checks
the evidence, and returns PASS or REJECT with reasons. The scribe cannot ship a REJECT. The
verifier can be a second model, a second sample, or a human; the protocol is the same.

---

## 6. Command patterns

```bash
metamorph orchestrate init dossiers/acme
metamorph orchestrate status dossiers/acme
metamorph orchestrate next dossiers/acme
metamorph orchestrate prompt dossiers/acme --role analyst --stage A
metamorph orchestrate run dossiers/acme --role analyst --stage A --cmd "python3 agent.py"
metamorph orchestrate handoff dossiers/acme --from analyst --to verifier \
  --stage A --summary "root cause proven, chain unproven" --evidence dossier/root-cause.md \
  --open-questions "confirm whether sibling parser shares bounds check"
metamorph orchestrate release dossiers/acme --role analyst --status done
```

`run` captures the prompt, stdout, stderr, exit code, elapsed time, and log path in
`agents.jsonl`. The stage is marked complete only when the stage gates pass after the agent
exits. A successful command that leaves bad artifacts still fails.

---

## 7. Goal-driven tool loop

`orchestrate agent` gives one role a goal and a bounded tool loop:

```bash
orchestrate agent <dossier> --role analyst --stage A \
  --goal "prove the primitive and write root-cause.md" \
  --provider openai --model gpt-4.1-mini --max-steps 12
```

Tools: `read_file`, `write_file`, `list_dir`, `search_files`, `memory_add`, `gate_status`,
`trap_scan`, `finish`, and optionally `run` with `--allow-run`. The loop sends the tool
schemas, executes the calls inside the dossier, appends results, and stops on `finish`, on
plain text, on the step cap, or on a provider error. Every step is written to
`agents/<role>-<stage>-<stamp>.jsonl`; the summary is appended to `agents.jsonl`.

The stage advances only when its gates pass after the loop. A model that writes prose but no
artifacts leaves the stage blocked, which is the point.

`orchestrate swarm` runs the same loop for several roles concurrently:

```bash
orchestrate swarm <dossier> --goal "advance the campaign" \
  --roles planner,intel,analyst --workers 3 \
  --provider openai --model gpt-4.1-mini --max-steps 12
```

Each role takes its first incomplete stage, claims a lease, runs its own context, and releases.
The swarm runs a strict gate check at the end and reports PASS or INCOMPLETE. `--dry-run`
shows the plan. `--workers` bounds concurrency; leases bound write collisions. `--rounds`
continues the plan until the requested roles have no incomplete stage or a round fails.

`--allow-run` enables the shell tool. Without it, an agent can inspect and write artifacts but
cannot compile, test, or detonate. Enable it only inside a disposable lab.

## 8. Real model providers

`orchestrate run` can call a provider directly:

```bash
orchestrate providers
orchestrate ping --provider openai --model gpt-4.1-mini
orchestrate run <dossier> --role analyst --stage A --provider openai --model gpt-4.1-mini
```

Supported values: `openai`, `anthropic`, `ollama`, `lmstudio`, `openrouter`, `venice`.
The OpenAI family speaks `/chat/completions`; Anthropic speaks `/v1/messages`. Base URL,
model, and key resolve from flags (`--api-key-file` preferred over deprecated `--api-key`),
then `METAMORPH_*`, then the provider's own environment variable. Keys are never written to
the dossier or the log.

Provider mode is one-shot reasoning: the reply is saved to
`agents/<role>-<stage>-<stamp>-response.md` and recorded in `agents.jsonl`, but the model
cannot edit files by itself. The stage advances automatically if gates pass (pass
`--no-advance` to leave stage state unchanged). For a tool-using agent, use `--cmd` or
`orchestrate agent`.

## 9. Security boundaries

1. The agent command is operator-supplied. It runs with the operator's privileges. Do not
   feed it untrusted input.
2. Fetched PoCs stay quarantined. Orchestration does not change the rule that public exploit
   code is hostile.
3. One dossier, one campaign. Do not point two campaigns at one orchestration file.
4. Logs may contain target data. Treat `agents/` as engagement evidence, not public output.
5. The verifier reads artifacts, not the author's chat history. Independence is the point.

---

## 10. Failure modes

| Symptom | Cause | Fix |
|---|---|---|
| claim fails | lease active | release or wait |
| run exits 0, stage not advanced | gates failed | read blockers, fix artifacts |
| handoff has no evidence | summary only | attach the artifact path |
| two roles edit one file | lease ignored | enforce claim before write |
| verifier always passes | same model, same sample | independent sample or human |
| fan-out yields duplicates | same oracle | give each branch a distinct oracle |
| orchestration drifts | roles changed mid-campaign | re-init with `--force`, log why |

---

## 11. Anti-patterns

| Anti-pattern | Symptom | Correction |
|---|---|---|
| agent swarm | many agents, no owner | one stage, one lease |
| shared optimism | verifier is the author | independent verifier |
| stage theater | artifacts filled, gates gamed | gates test content, not presence |
| handoff prose | long narrative, no path | five-field contract |
| role sprawl | a role per artifact | roles per stage cluster |
| silent failure | command fails, nobody reads log | `agents.jsonl` is mandatory |
| parallel writes | merge conflict in root cause | lease or serialize |

---

## 12. When not to orchestrate

A one-hour authenticated parameter bug does not need seven roles. Orchestration pays when the
campaign is long, the surface is broad, the verifier must be independent, or several
hypotheses deserve separate contexts. Otherwise, one competent operator with the state
machine is faster.
