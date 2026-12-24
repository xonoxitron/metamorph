# Self-evolution: the anti-drift gene

A knowledge harness fails in two directions: it ossifies, or it bloats until every playbook
contradicts another and no operator reads it. This file is the gene that keeps METAMORPH
alive: every engagement must add signal, remove noise, and prove it did not drift.

Treat this as executable policy, not philosophy. The CLI encodes it in `distill` and
`evolve`.

---

## 1. The gene loop

After every campaign, run one evolution cycle:

1. Observe. Read the dossier memory, the verifier report, and the eval score.
2. Prune. Remove duplicate memory entries, dead queries, and refuted hypotheses.
3. Distill. Convert at most one new lesson into a change in one playbook or template.
4. Verify. Rerun `distill --check`, `validate --strict`, `verify`, and `eval`.
5. Record. Append the cycle to `memory.jsonl` and keep a short evolution note.

One cycle, one lesson, one edit. A cycle that changes five files is a rewrite, and rewrites
are how drift enters.

---

## 2. Drift metrics

| Metric | Healthy | Drift signal |
|---|---|---|
| eval score | 100 | below 90, or falling release over release |
| reference count | stable or +1 with a merge | +N without a merge |
| longest playbook | under 400 lines and 2,500 words | over 400 lines, over 2,500 words, or two playbooks on one topic |
| duplicate headings | 0 across 2+ files | same heading/topic duplicated across playbooks |
| duplicate memory entries | 0 | the same dead end recorded twice |
| stale memory | under 5 percent | old lessons never revalidated |
| template fields | every field used by a gate | decorative fields |
| unverified claims | 0 in strict dossier | prose claims with no oracle |

A metric that never fails is decoration. Each of these can fail a release.

---

## 3. Distill rules

1. One in, one out. A new playbook must merge or replace an existing one, or the reference
   count stays flat.
2. Prefer a table row over a paragraph, a command over a table row, and a gate over a command.
3. A template field that no gate reads is deleted.
4. A lens that has produced no hypothesis in two campaigns is retired.
5. A dead end stays in memory, compressed to one line, with the reason and the reusable
   lesson. Dead ends are assets; repeated dead ends are debt.
6. No lesson is added twice. If a lesson recurs, sharpen the existing entry instead.
7. Every new claim needs an oracle: a command, a sanitizer report, a replay, or a diff.

---

## 4. Memory compaction

`memory.jsonl` is append-only in spirit, compacted in practice. `metamorph distill <dossier>
--apply`:

- deduplicates entries by kind and exact text, keeping the newest;
- archives removed entries to `memory.archive.jsonl`, never deleting history;
- reports stale entries older than 90 days for revalidation;
- caps the active log by keeping the newest `--max-memory` entries.

Compaction is not deletion. The archive is the audit trail; the active log is the working set.

---

## 5. What evolution is allowed to change

- Playbooks: merge, tighten, retire, replace a procedure.
- Templates: add a field that a gate will read; remove a field nothing reads.
- Gates: add a gate only with a test that proves it fails closed.
- CLI: add a command only when it replaces manual work done in at least two campaigns.

What it may not change without evidence: the nine-stage order, the falsification rule, the
pre-auth-first priority, the novelty discipline, and the rule that a crash is not an exploit.

---

## 6. Anti-patterns

| Anti-pattern | Symptom | Correction |
|---|---|---|
| knowledge hoarding | a new file for every idea | merge into the owning playbook |
| prose drift | long narrative, no commands | replace with a checklist and a gate |
| gate inflation | a gate nobody can fail | write the failing test or delete the gate |
| memory sprawl | hundreds of one-off notes | distill to a rule, archive the rest |
| model worship | prompt changes without measurement | rerun eval and compare |
| recency bias | newest CVE lens replaces fundamentals | keep one fundamentals playbook untouched |
| cargo cult | copying a technique without its precondition | record the precondition or drop it |

---

## 7. Evolution cycle template

```text
Campaign:
Cycle date:
Observed: eval score, verifier verdict, memory size
Pruned: entries removed, duplicates merged
Distilled: one lesson, one file changed
Verified: distill --check, validate --strict, verify, eval
Decision: keep, refine, or revert
Next signal: the one question this cycle could not answer
```

Seven lines. If a cycle needs a page, it is not distilled yet.
