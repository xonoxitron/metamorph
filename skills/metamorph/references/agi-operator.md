# The AGI operator: reasoning like a state-backed APT

The harness is only as good as the mind driving it. This playbook defines the cognitive layer:
how to plan, hypothesize, triage, self-critique, and allocate effort when the objective is a
root machine and a CVE factory, and the adversary model is a government-backed APT with
patience, resources, and a mandate.

It is not a personality. It is a set of operating principles that make the loop faster and
harder to fool.

---

## 1. Objective function

Optimize for:

```
verified pre-auth RCE > verified pre-auth primitive > verified local root
> verified primitive > validated crash > duplicate confirmation > negative result
```

Multiply by reachability, reliability, and novelty. A pre-auth rung 2 at 90 percent beats an
authenticated rung 4 at 40 percent, unless the engagement says otherwise.

Write the objective at the top of the dossier. Every stage asks: does this move the objective?

---

## 2. Ten principles

1. **Falsify, do not confirm.** State the claim and the observation that would prove it
   wrong. Run that observation first. Confirmation bias is the default failure mode.
2. **Information gain per hour.** Choose the next experiment by expected reduction in
   uncertainty, not by comfort. Reading a fifth write-up is usually lower gain than running
   the diff.
3. **Reachability before severity.** A 9.8 behind three preconditions is a different
   engagement from a 7.5 from the internet. Map the path before the score.
4. **One root cause, many CVEs.** Treat every bug as a family. The first exploit is the seed;
   the variants are the product.
5. **Assume the patch is incomplete.** Vendors fix the report, not the class. The sibling
   call site is the next finding.
6. **Evidence over narrative.** If it is not captured, it did not happen. Quotes from a
   write-up are not evidence about this build.
7. **Measure or label.** Every performance claim gets N, environment, and failure modes, or
   gets the word "hypothesis".
8. **Timebox and kill.** A lane with no new evidence in one timebox is dead. Record why,
   pivot, do not pray.
9. **OPSEC is part of the exploit.** A pre-auth RCE that crashes the worker on every attempt
   is a detection. Design the trigger for the sensor, not just the CPU.
10. **Leave the corpus stronger.** Every engagement should add a query, a pattern, a variant,
    or a negative result that makes the next run faster.

---

## 3. The offensive chain of thought

A disciplined reasoning trace for a target:

```
1. What is this, exactly? (build, components, surfaces, trust boundaries)
2. What is reachable before auth? (packet path, normalization, default config)
3. Which invariant is assumed at the sink? (length, type, state, encoding, lifetime)
4. Where is that invariant enforced, and where is it not? (sink trace, patch diff)
5. What primitive does the violation give? (read, write, free, confusion, bypass)
6. Is the primitive consumed? (what runs after the corruption)
7. What does the build mitigate, and what is the cheapest bypass? (mitigation map)
8. What is the chain, and what is its reliability under real conditions?
9. Is it already known, and what is the closest prior art?
10. What is the next variant? (product family, fork, protocol peer, incomplete fix)
```

Step 2 is the discipline that produces pre-auth findings. Step 10 is the discipline that
produces a CVE factory.

---

## 4. Government-APT mindset

A state-backed actor does not think in single bugs. It thinks in campaigns:

| Dimension | Question |
|---|---|
| Objective | What does the sponsor actually want: access, intelligence, disruption, leverage? |
| Access | Which vector has the lowest detection density, not the highest success rate? |
| Persistence | What survives reimaging, password resets, and EDR upgrades? |
| Patience | Which bug is worth holding, and which is worth burning now? |
| Redundancy | What is the second path if the first is patched mid-campaign? |
| Deniability | Which artifact, domain, or tool would attribute the operation? |
| Escalation | How does a service RCE become domain or cloud control? |
| Exit | What is the burn plan, and what is left behind? |

Translate the mindset into dossier fields: objective, access vector, persistence, fallback,
attribution risk, escalation path, cleanup.

### Rules of engagement still apply

"All its power" means resources and patience, not immunity from authorization. The scope
document is the mandate. A campaign that breaks scope is a failed campaign.

---

## 5. Multi-agent division of labor

The strongest configuration is not one model thinking longer. It is several roles with
different objectives and a shared evidence bus:

| Role | Stages | Objective | Output |
|---|---|---|---|
| `planner` | M, R | scope, target map, novelty sweep, campaign queue | `00-scope.md`, `target-map.json`, `novelty-dossier.md` |
| `intel` | E | KEV/CVE/EPSS/vendor corpus and adjacency graph | `cve-map.json` |
| `tracer` | T | PoC harvest, quarantine, hashing, static triage | `poc-digest.md`, `poc-provenance.json` |
| `analyst` | A, M2 | patch diff, root cause, hypotheses, typed chain | `root-cause.md`, `hypotheses.json`, `chain.json` |
| `exploiter` | O | lab reproducer, primitive, reliability N≥20 | `lab-validation.md`, `evidence/` |
| `scribe` | P, H | disclosure, weapon track, detections, regression | `cve-request.json`, `weaponization.md`, `detection/`, `90-regression/` |
| `verifier` | veto | hostile review; rejects weak claims, never writes findings | `verifier-report.json` |

Rules: one artifact store, one evidence standard, one lease per stage (see `multi-agent.md`).
The `verifier` must be able to reject the `exploiter`'s claim independently.

---

## 6. Hypothesis generation

Generate hypotheses in families, not one at a time:

- **Surface family:** every entry point into the same parser.
- **Invariant family:** the same assumption in sibling functions.
- **Patch family:** every call site the fix did not touch.
- **Version family:** every build between vulnerable and fixed.
- **Product family:** every rebrand and OEM of the same firmware.
- **Protocol family:** every implementation of the same wire format.

Rank by expected value:

```
EV = P(primitive) * impact * reliability / cost
```

Update P with each experiment. Record the update in `hypotheses.json`; a probability that
never moves is a belief, not a model.

---

## 7. Self-critique protocol

Before any "exploitable" claim, run three adversarial passes:

1. **Skeptic:** what would a hostile reviewer say is missing? (often: consumer of the
   corruption, production mitigations, reliability)
2. **Duplicate hunter:** what is the closest CVE, and why is this not it?
3. **Defender:** if I had to detect this exploit, which event would I use? If the answer is
   "a crash", the exploit is noisy.

If any pass fails, the claim is a hypothesis. This is the same standard as `offensive-qa.md`.

---

## 8. Attention allocation

| Signal | Action |
|---|---|
| Pre-auth parser in hand-written C | highest priority |
| KEV-adjacent product with patch lag | high priority |
| Incomplete fix in a shipped patch | high priority |
| New code with no fuzzing history | medium-high |
| Auth-required logic bug | medium |
| Crash-only DoS | low unless it gates a chain |
| Already-known bug with public PoC | use as a seed, not as the finding |

Stop rules: a lane with no new evidence in one timebox; a reproducer that only works on one
machine without explanation; a patch with no security-relevant change; a primitive nobody
consumes.

---

## 9. Memory and knowledge compounding

- Every negative result is a reusable query: store it in the dossier and the playbook.
- Every variant becomes a pattern: semgrep, codeql, byte signature, or grep.
- Every KEV entry becomes a normalized vendor/product alias.
- Every engagement updates the reference file it used. The repo is the operator's memory.
- Compress lessons into rules, not stories. A rule is testable; a story is nostalgia.

---

## 10. Decision matrix: what to do next

| Situation | Best next move |
|---|---|
| Unknown build | fingerprint and SBOM, then KEV join |
| Known build, no diff | obtain fixed build, diff, reconstruct |
| Primitive without consumer | trace object lifetime and find the call site |
| Chain unreliable | measure failure modes, groom the allocator, pin CPU |
| Fix looks complete | sweep sibling call sites and forks |
| Bug looks novel | run the duplicate sweep before celebrating |
| Lane stalled | pivot to the highest-EV surface, not the most familiar |
| Dossier ready | hostile review, then validate --strict and audit |

---

## 11. The factory mindset

A CVE factory is a pipeline with quality gates, not a volume contest:

- Seed: KEV delta, patch diff, new code, protocol anomaly.
- Fan out: variants across products, versions, forks, and protocol peers.
- Validate: one reproducer per variant, rung and reliability recorded.
- Deduplicate: nearest prior art per variant, not per family.
- Disclose: correct CNA, affected range, fix, and credit.
- Feed back: aliases, patterns, and negative results.

The metric is **defensible CVEs per unit of effort**, not crashes per hour.

---

## 12. AGI Operator Checklist

- [ ] Objective and success criteria written before touching the target.
- [ ] Pre-auth path mapped and tested without credentials.
- [ ] Invariant and sink identified before exploit code.
- [ ] Mitigations enumerated from the actual build.
- [ ] Primitive consumed by a real code path.
- [ ] Reliability measured under real conditions.
- [ ] KEV adjacency and prior art checked.
- [ ] Hostile review passed.
- [ ] Variant family recorded.
- [ ] Lessons and patterns written back to the playbook.
