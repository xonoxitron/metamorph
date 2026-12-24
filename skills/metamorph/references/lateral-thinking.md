# Lateral thinking: the ideation layer

Exploitation is not a search problem alone. The highest-value bugs come from reframing the
target until a trusted assumption looks absurd. This playbook distills field-tested thinking
from Project Zero, Trail of Bits, de Bono, TRIZ, and modern LLM vulnerability research into a
repeatable ideation layer for METAMORPH.

Use it in Stage **M** to generate hypotheses, in Stage **A** to widen a variant sweep, and in
Stage **R** to break out of a duplicate verdict.

Rule: generate widely, record every idea, kill most of them on evidence, and keep the ledger.

---

## 1. What the sources actually teach

| Source | Distilled lesson | Harness use |
|---|---|---|
| Project Zero root cause analyses | Study real 0-days structurally, not anecdotally | root-cause template, bug-class fields |
| Mind the Gap (Ian Beer, 2022) | About half of observed 0-days were variants of patched bugs; patch gaps are vendor-side too | variant-first hunting, patch-gap checks |
| Déjà vu-lnerability (Maddie Stone, 2021) | Memory corruption dominates; variants recur across components | class-first prioritization |
| Trail of Bits variant analysis | Match the exact instance first, generalize one element at a time, stop when most matches are noise | variant ladder, query discipline |
| Project Naptime (Google, 2024) | Space for reasoning, interactive tools, perfect verification, multiple trajectories | agent loop, tool grounding |
| Big Sleep (Google, 2024) | An agent found a real SQLite stack underflow; verification and iteration mattered | automated hypothesis testing |
| de Bono lateral thinking | Random entry, provocation, challenge, alternatives, harvesting | lens library |
| TRIZ for software | Dissolve contradictions and aim at the ideal final result | constraint reframing |
| The hacker mindset | Trust is the attack surface; map the trust graph first | trust inversion lens |

The common thread: **variants and reframes beat brute force**, and every idea must end in a
test that can fail.

---

## 2. The lens library

Each lens is a prompt, not a technique. Apply it to the target graph and write down what it
produces, even when the answer is "nothing".

### Reframe

| Lens | Prompt | Offensive use |
|---|---|---|
| Trust inversion | Who trusts whom, and what happens if the trusted party is the attacker? | find parser and auth boundaries |
| Constraint removal | What if auth, the WAF, the sandbox, or the limit did not exist? | identify the real sink and the real control |
| Spec versus implementation | Where do the RFC, docs, and code disagree? | parser differentials, desync |
| Error path | What happens when the check fails, the allocation fails, or the connection drops? | UAF, double free, state confusion |
| Initialization | What is used before it is set, or after it is freed? | uninitialized read, UAF |
| Default state | What is true on first boot, default config, or factory reset? | pre-auth reachability |
| Ownership | Who owns this object, buffer, or credential, and when does ownership change? | lifetime bugs, confused deputy |
| Observability | What does the target log, and what does it never log? | stealth and detection gaps |

### Transfer

| Lens | Prompt | Offensive use |
|---|---|---|
| Layer hop | What does the layer below assume about this layer? | hardware to firmware, kernel to user |
| Product family | Who else ships this parser, firmware, or SDK? | variant fan-out |
| Protocol peer | Who else implements this wire format? | cross-vendor bugs |
| Analogy | Which bug class in another domain has the same shape? | kernel heap to browser heap |
| Historical | Which old CVE was fixed here, and was the fix complete? | patch-gap hunting |
| Dependency | Who bundles this library, and who forgot the patch? | downstream variants |
| Supply chain | Who builds, signs, and distributes this artifact? | build-time compromise |
| Data flow | Where else does this input go after the sink? | second-order bugs |

### Invert

| Lens | Prompt | Offensive use |
|---|---|---|
| Prevention inversion | How would I fix this perfectly? Where does that fix fail? | incomplete-fix prediction |
| Failure inversion | Assume the exploit failed. Why? | reliability and preconditions |
| Attacker inversion | If I were defending, what would I monitor? | evasion design |
| Patch inversion | What did the vendor change, and what did they miss? | variant sweep |
| Privilege inversion | What can the least-privileged actor do that the most-privileged assumes impossible? | authz and sandbox escapes |
| Time inversion | What was true before the patch, after the patch, and during rollout? | patch-gap windows |
| Direction inversion | What if the client is the server, or the parser is the parsed? | protocol confusion |

### Expand and compress

| Lens | Prompt | Offensive use |
|---|---|---|
| Scale shift | What changes from one request to a million, or one device to a fleet? | fleet-wide pre-auth bugs |
| Minimum viable bug | What is the smallest primitive that still crosses the boundary? | rung 2 over rung 4 |
| Maximum impact | What is the worst consumer of this primitive? | chain selection |
| Abstraction ladder | Exact match, then one generalized element, then stop at noise | variant queries |
| Boundary compression | Can two bugs be replaced by one data-only write? | chain simplification |
| State compression | Can the required state be reached in one request? | exploit reliability |
| Cost compression | What is the cheapest path to the objective, not the coolest? | prioritization |

### Provoke

| Lens | Prompt | Offensive use |
|---|---|---|
| Random entry | Pick a random field, syscall, struct, or RFC section and connect it to the target | surface discovery |
| Provocation | State something false: "the check is downstream of the sink" | new hypotheses |
| Challenge | Why does this check exist at all? | missing or redundant validation |
| Absurd input | What is the weirdest valid input the parser accepts? | edge cases, integer bugs |
| Adversarial input | What input would the developer never test? | fuzzing seeds |
| Composition | What two low-severity bugs make one critical chain? | chain building |
| Deception | What if the target is a honeypot or canary? | OPSEC and validation |

### Economics and campaign

| Lens | Prompt | Offensive use |
|---|---|---|
| Least resistance | Where would a rational attacker go first? | KEV adjacency |
| Patch lag | Who is still unpatched? | target selection |
| Detection density | Which path produces the fewest alerts? | tradecraft choice |
| Blast radius | What breaks if this works, and who notices? | impact and OPSEC |
| Optionality | Which finding preserves the most future options? | portfolio thinking |

---

## 3. The 30-minute lateral pass

Run this at the start of Stage M and whenever a lane stalls:

1. **Dump the graph.** Layers, components, boundaries, invariants, trust relationships.
2. **Pick three lenses at random.** Apply each for five minutes; write every idea, no
   filtering.
3. **Force one provocation.** Write a false sentence about the target and follow it.
4. **Invert the fix.** Describe the perfect patch, then list three ways it would be
   incomplete.
5. **Transfer one domain.** Take the closest bug class from another layer and map it.
6. **Score and kill.** Rank by expected value, kill all but the top three, write the kill
   reason.
7. **Log it.** Every idea and verdict goes in the lateral log.

The pass is cheap. The expensive mistake is skipping it and auditing the same function for a
week.

---

## 4. Variant ladder, distilled from Trail of Bits

1. **Understand the original issue.** Extract why the code is wrong, not what it does.
2. **Write an exact match.** A pattern that matches only the known instance. If it matches
   nothing, you misunderstood the bug.
3. **Generalize one element at a time.** Identifier, type, API, data flow, sink. Run and read
   every match after each change.
4. **Stop when most matches are noise.** More than half false positives means the query is too
   broad.
5. **Triage with severity.** Candidate, real, exploitable, duplicate.
6. **Write it up, including failed patterns, and add a CI rule.**

This is the same ladder as `patch-diffing.md`; the difference is that here you climb it from
a known instance outward, not from a diff inward.

---

## 5. Agentic reasoning, distilled from Naptime

| Principle | Harness implementation |
|---|---|
| Space for reasoning | write the hypothesis and the falsification before the tool call |
| Interactive environment | run the build, the debugger, the harness; do not reason about code alone |
| Specialized tools | code browser, Python, debugger, reporter; one tool per job |
| Perfect verification | every claim ends in a runnable oracle |
| Sampling strategy | explore hypotheses in independent trajectories, not one long chain |
| Reporter | explicit success and abort states to prevent stagnation |

The agent loop is: **plan, tool, observe, update probability, decide continue or pivot.** A
trajectory that cannot be verified is a story.

---

## 6. TRIZ moves for exploit research

| TRIZ idea | Offensive translation |
|---|---|
| Contradiction | The fix adds a check but adds a bypass; find the new contradiction |
| Ideal final result | The exploit that needs no bug, only the design assumption |
| Resource analysis | Use what the target already provides: signed binaries, update channels, parsers |
| Segmentation | Split the chain into independent, testable links |
| Inversion | Do the opposite of the intended data flow |
| Dynamism | Make the target change state in your favor |
| Cheap short-living objects | Use ephemeral processes, containers, or connections |
| Feedback | Turn the target's own telemetry into an oracle |

The ideal final result is not a fantasy. It is a direction: fewer moving parts, fewer
preconditions, more of the target's own machinery doing the work.

---

## 7. Scoring ideas

CLI formula (`metamorph hypotheses` over `hypotheses.json`):

```
EV = probability * impact * reliability / cost_hours
```

where `probability` and `reliability` are in `[0, 1]`, `impact` is `1-5`, and `cost_hours > 0`
(lower cost yields higher EV). For rapid whiteboard triage on a `1 / 3 / 5` ordinal scale:

| Factor | 1 | 3 | 5 |
|---|---|---|---|
| P(primitive) | speculative | plausible on this build | proven on a sibling |
| Impact | DoS | local root or data | pre-auth RCE or fleet |
| Reliability | race, unknown | measured medium | measured high |
| Cost (divisor) | hours | days | weeks |

Record the inputs (`probability`, `impact`, `reliability`, `cost_hours`), not just the score.
A score without inputs is a mood.

---

## 8. Anti-patterns

- **Auditing the familiar.** The function you know is comfortable, not necessarily vulnerable.
- **Confirming the first hypothesis.** Run the falsification first.
- **Generalizing too early.** A broad query returns noise and hides the real variant.
- **Confusing novelty with obscurity.** An unknown product is not a new bug class.
- **Skipping the ledger.** Ideas that are not written down are re-derived at full cost.
- **Falling in love with the chain.** A simpler data-only path often wins.
- **Ignoring the patch.** The fix is the highest-signal artifact in the corpus.
- **Stopping at the crash.** The primitive and its consumer are the finding.

---

## 9. Sources distilled

- Project Zero, Root Cause Analyses: https://googleprojectzero.github.io/0days-in-the-wild/rca.html
- Project Zero, Mind the Gap: https://projectzero.google/2022/11/mind-the-gap.html
- Project Zero, Déjà vu-lnerability: https://projectzero.google/2021/02/deja-vu-lnerability.html
- Project Zero, Project Naptime: https://projectzero.google/2024/06/project-naptime.html
- Project Zero, From Naptime to Big Sleep: https://projectzero.google/2024/10/from-naptime-to-big-sleep.html
- Trail of Bits, Variant Analysis: https://trailofbits.com/skills/variant-analysis/
- Trail of Bits variant-analysis skill: https://github.com/trailofbits/skills
- Edward de Bono, lateral thinking techniques: https://www.debonogroup.com/services/core-programs/lateral-thinking/
- TRIZ for Software Engineering: https://github.com/AlexKay28/triz/blob/main/textbook/12-software-engineering.md
- The hacker mindset skill: https://github.com/daedalus/skills

Distilled for METAMORPH; the sources remain the authority.

---

## 10. Checklist

- [ ] Target graph dumped before ideation.
- [ ] Three lenses applied at random, ideas logged without filtering.
- [ ] One provocation and one prevention inversion recorded.
- [ ] Variant ladder run from an exact match, not a broad guess.
- [ ] Each idea has an oracle and an EV score with inputs.
- [ ] Kill reasons recorded for rejected ideas.
- [ ] Top three ideas entered in `hypotheses.json`.
- [ ] Lateral log attached to the dossier.
