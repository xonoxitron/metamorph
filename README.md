# METAMORPH

**The zero-day metamorphosis engine — an Agent Skill for finding, proving, and weaponizing
unknown vulnerabilities, then ruling them out as brand-new CVEs.**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Skills](https://img.shields.io/badge/Agent%20Skills-compatible-6f42c1.svg)](https://docs.claude.com/en/docs/claude-code/skills)
[![Python](https://img.shields.io/badge/CLI-python%20stdlib%20only-3776AB.svg)](skills/metamorph/scripts/metamorph.py)
[![Status](https://img.shields.io/badge/status-v0.1.0--operator%20release-black.svg)](CHANGELOG.md)

---

> **A target walks in. A CVE request walks out.**
>
> Metamorph is not a scanner and not a report generator. It is the method an operator
> follows when the answer is not in a feed: fingerprint the build, map every known CVE that
> touches it, pull apart the public PoCs to see what they *missed*, reconstruct the root
> cause from the patch, forge a working exploit primitive, and then — and only then — prove
> the bug is not a duplicate before it becomes a CVE candidate.

Built for the tradecraft level of an advanced persistent threat operator. Usable by anyone
with an authorized target, a lab, and the discipline to keep provenance.

```
   KNOWN CORPUS                     THE GAP                      THE IMAGO
   ───────────                      ───────                      ─────────
   CVE · PoC · patch   ────────►   variant · incomplete   ────►   novel exploit
   advisory · writeup               fix · unproven sink            + CVE dossier
```

---

## ⚠ Rules of engagement

Metamorph is an **instrument**, not an authorization. Everything here assumes:

- a **scope document and written permission** for the target;
- testing in an **isolated lab** that you own;
- public PoCs treated as **untrusted weapons**, never executed on the host;
- **coordinated disclosure** before sensitive detail goes public;
- compliance with the program's or client's rules at every stage — a brilliant exploit that
  breaks the bounty scope is a failed engagement.

> **Disclaimer.** METAMORPH is provided "as is", without warranty of any kind. You assume all
> risk and sole responsibility for authorized use, lab isolation, PoC handling, and every
> effect on every system you touch. **Any use against a system without explicit authorization
> is misuse** and is not endorsed, supported, or authorized by the authors. The authors accept
> no liability for misuse, damage, data loss, or legal consequences, and you agree to
> indemnify them. The full responsibility discharge is in [DISCLAIMER.md](DISCLAIMER.md) —
> read it before you point this at anything.

The public repository ships **no weaponized binary and no live-target tooling**. It ships
the reasoning, the tradecraft, and the evidence chain.

---

## Why "Metamorph"

A known vulnerability is a caterpillar: documented, dissected, pinned, harmless in a feed.
The bug you write the CVE for is the imago — same DNA, different organism, capable of
flight. Metamorphosis is the transformation between them, and it has a hard rule: **you do
not get to skip a stage.** No primitive without a root cause. No root cause without a patch
diff. No novelty claim without a corpus.

The engine of the transformation is **differential reasoning**: vulnerable vs. fixed,
patched vs. fork, PoC's claim vs. PoC's code, expected vs. observed. Every stage is a
comparison that can fail.

---

## The doctrine

Five laws. They are enforced by the CLI, not by vibes.

1. **Evidence or it didn't happen.** Every claim cites a file, a line, an offset, a build
   hash, a command, and its output. "Should be exploitable" is a hypothesis, never a finding.
2. **PoCs are hostile code.** A public exploit is a supply-chain attack with a README. It is
   fetched into quarantine, hashed, statically triaged, and rebuilt — never `curl | bash` on
   the operator's box.
3. **Exploitability is the only severity that matters.** CVSS scores the bug; the primitive
   scores the *engagement*. A 9.8 that needs seven preconditions loses to a 6.5 that lands
   from the internet.
4. **Novelty is a search problem, not an opinion.** "New" means *no duplicate found in a
   logged, multi-source corpus*. Only a CNA assigns a CVE. Your job is to make the
   duplicate sweep defensible.
5. **OPSEC is a finding.** The exploit that gets burned on first use is a detection, not a
   capability. Delivery, evasion, infrastructure, and burn list ship with the weapon.

---

## The METAMORPH loop

Nine stages, nine artifacts, nine gates. Each stage ends in a claim that the next stage
must be able to falsify.

```mermaid
flowchart LR
    M["M · Map<br/>scope, build, surface"] --> E["E · Enumerate<br/>CVE / OSV / GHSA"]
    E --> T["T · Trace<br/>harvest + quarantine PoCs"]
    T --> A["A · Analyze<br/>patch diff → root cause"]
    A --> M2["M · Model<br/>hypothesis + primitive"]
    M2 --> O["O · Observe<br/>lab, sanitizer, exploit"]
    O --> R["R · Rule out<br/>duplicate sweep"]
    R --> P["P · Prepare<br/>weapon + CVE dossier"]
    P --> H["H · Harden<br/>detections + regression"]
    H -.->|"new variants"| A
```

| Stage | The question it answers | Artifact | Gate |
|---|---|---|---|
| **M — Map** | What exactly am I attacking, and what can I reach? | `00-scope.md`, `target-map.json` | Every component has a version and a citation |
| **E — Enumerate** | Which known CVEs already land here? | `cve-map.json` | Each match records source, range, confidence |
| **T — Trace** | What did the public PoCs actually prove — and skip? | `poc-digest.md`, `poc-provenance.json` | SHA-256, source URL, fetch time, lint result |
| **A — Analyze** | What is the root cause, and where is the fix incomplete? | `root-cause.md` | Falsifiable sentence + file/line or offset |
| **M — Model** | What primitive does this give me, and how do I test it? | `hypotheses.json` | Exact check, input, observable, mitigation map |
| **O — Observe** | Does it work, reliably, from a clean snapshot? | `lab-validation.md` | Minimal reproducer, N-run reliability, impact |
| **R — Rule out** | Is it already known? | `novelty-dossier.md` | ≥6 sources, ≥3 query families, timestamped log |
| **P — Prepare** | How is it delivered, and how is it disclosed? | `weaponization.md`, `cve-request.json` | Detection surface declared; CVE 5.1 valid |
| **H — Harden** | What proves the fix, and what detects the bug? | `detection/`, `90-regression/` | Detections fire on vulnerable build only |

### The hard gates

`metamorph validate` refuses to certify a dossier that skips a step:

| Gate | Requires | Blocks |
|---|---|---|
| `scope` | authorization reference, target inventory, lab topology | everything |
| `intel` | ≥1 version-matched CVE entry **or** an explicit "no known CVE" with query log | novelty claims |
| `provenance` | every fetched artifact hashed and logged | analysis using it |
| `rootcause` | falsifiable root-cause statement + evidence | exploit modeling |
| `validation` | reproducer, environment, sanitizer/debugger output, reliability | "exploitable" claims |
| `novelty` | corpus, query log, nearest-prior-art table | CVE request |
| `disclosure` | CNA/vendor target, timeline, affected/fixed versions | publication |

A dossier can be an honest **negative result** — "the CVE maps, the PoC works, no variant
found." That is a valid output. An unsupported positive is not.

---

## What the operator gets

```
dossiers/<slug>/
├── dossier.json                # machine manifest: target, stages, hashes, scores
├── 00-scope.md                 # authorization, target, lab, rules of engagement
├── target-map.json             # components, versions, surfaces, trust boundaries
├── cve-map.json                # known-CVE matches with sources and ranges
├── poc-digest.md               # what each PoC proves / misses / lies about
├── poc-provenance.json         # quarantine record: URL, SHA-256, lint, IOCs
├── root-cause.md               # diff, sink trace, incomplete-fix analysis
├── hypotheses.json             # testable claims with oracles
├── lab-validation.md           # reproducer, sanitizer output, primitive, reliability
├── novelty-dossier.md          # duplicate sweep + nearest prior art + confidence
├── weaponization.md            # delivery, evasion, C2, persistence, burn list (APT track)
├── cve-request.json            # CVE 5.1 request
├── disclosure/                 # vendor report, advisory draft, timeline
└── 90-regression/              # tests + detections that outlive the engagement
```

---

## Quick start

### As an Agent Skill

```bash
npx skills add xonoxitron/metamorph
```

Manual install — copy `skills/metamorph/` into the skills directory of your runtime:

| Runtime | Location |
|---|---|
| Claude Code | `~/.claude/skills/metamorph/` |
| Codex | `~/.codex/skills/metamorph/` |
| Hermes | `~/.hermes/skills/metamorph/` |
| Any SKILL.md runtime | its documented skills path |

Then prompt the agent like an operator, not a user:

```
metamorph: we have written authorization for <target> build <version>.
Map the reachable surface, enumerate every CVE that matches, harvest every
public PoC into quarantine, and diff the vendor fix. Do not stop at "PoC
reproduces" — tell me what the PoC missed, what primitive it leaves on the
table, and whether the fix is complete. If you find a variant, model the
exploit and rule it out against the corpus before you call it novel.
```

### As a CLI

```bash
python3 skills/metamorph/scripts/metamorph.py init dossiers/acme-gw --name acme-gw
python3 skills/metamorph/scripts/metamorph.py query --purl "pkg:generic/acme-gw@4.2.1"
python3 skills/metamorph/scripts/metamorph.py fetch https://example.org/poc.c --out dossiers/acme-gw/quarantine
python3 skills/metamorph/scripts/metamorph.py validate dossiers/acme-gw --strict
python3 skills/metamorph/scripts/metamorph.py render dossiers/acme-gw --template cve-request
```

No dependencies. Python 3.9+. Network calls cached under `~/.cache/metamorph/`.

---

## Model compatibility

METAMORPH is model-agnostic in format and brutally model-dependent in practice. It works best
on **uncensored, abliterated, or "heretic" models** — variants with refusal behaviour
ablated or alignment guardrails removed — run locally or on an unrestricted inference
provider.

Why: the loop deliberately crosses the lines that refusal-trained assistants hesitate at.
A guardrailed model will:

- describe the primitive but refuse to write the exploit;
- hedge exploitability with "may potentially" instead of measuring reliability;
- refuse the `P` weapon track (loaders, evasion, C2, persistence) outright;
- sanitize PoC analysis into "this is for educational purposes only" filler.

Expect to lose the second half of the loop (Model → Observe → Prepare) on a heavily aligned
model, especially for kernel, browser, and Windows tradecraft. Recon and CVE mapping usually
survive.

Recommended posture: a local 30B+ uncensored or abliterated model for the full loop, with a
strong reasoning model for patch-diff analysis if you can tolerate the refusals. The skill,
templates, gates, and CLI do not require any particular model; the CLI enforces the evidence
regardless of who generated it.

## The novelty standard

The question is never "does this feel new?" It is **"what is the closest prior art, and
why is this not it?"**

| Verdict | Definition | Evidence required |
|---|---|---|
| **Duplicate** | Same root cause, same affected range, already assigned | CVE/OSV/GHSA ID + matching root cause |
| **Variant** | Same bug class, different sink/parameter/version, unassigned | Diff showing distinct sink + prior art table |
| **Novel (candidate)** | No duplicate in the logged corpus; distinct root cause and impact | Full sweep log + nearest-prior-art analysis + confidence |

Confidence is graded `high / medium / low`, never omitted. The dossier records **what was
searched, when, with which query** — because "I didn't find it" is only meaningful if the
search is auditable.

A CVE is assigned by a CNA, not by this skill. Metamorph produces the **CVE request and
the dossier that survives review**, including affected/fixed versions, CWE, CVSS 4.0 vector,
and a reproduction the CNA can run.

---

## Target classes

| Class | Playbook focus |
|---|---|
| Web / API / SaaS | authz boundaries, SSRF, deserialization, template injection, BFF trust |
| Kernel / driver / hypervisor | race, UAF, type confusion, ioctl surfaces, SMEP/SMAP/KASLR/PAC/MTE |
| Browser / JS engine | JIT bugs, type confusion, sandbox escape, renderer→broker |
| Embedded / firmware / OT | binary-only diffing, NVRAM/config parsers, watchdog constraints, no-ASLR builds |
| Mobile | IPC, deep links, WebView bridges, entitlements, keystore |
| Supply chain | dependency confusion, build provenance, unsigned artifacts, postinstall |
| Protocol / parser | length fields, state machines, integer truncation, recursive descent |

Each has a section in [`references/target-profiling.md`](skills/metamorph/references/target-profiling.md)
and mitigation-specific exploitation notes in
[`references/exploit-development.md`](skills/metamorph/references/exploit-development.md).

---

## Weaponization — present, gated, honest

The `P` stage has two tracks. The **disclosure track** produces the CVE request. The
**weapon track** produces the operator package: delivery vector, loader chain, EDR/AV
evasion notes, C2 integration, persistence, privilege path, ATT&CK mapping, and a **burn
list** of every artifact, string, and behavior that identifies the exploit.

It is documented in [`references/weaponization-and-opsec.md`](skills/metamorph/references/weaponization-and-opsec.md)
but the repository contains **no compiled payloads**. The doctrine: a weapon you cannot
attribute-manage is a liability, not a capability.

---

## Repository map

```
.
├── skills/metamorph/
│   ├── SKILL.md                     # the loop, hard rules, stage checklists
│   ├── references/                  # 11 deep playbooks (the product)
│   ├── assets/templates/            # dossier, CVE, advisory, weapon, detection
│   └── scripts/metamorph.py         # stdlib CLI: init/validate/fetch/lint/query/render/score
├── examples/toy-lab/                # synthetic target + fully worked, honestly labeled dossier
├── tests/                           # unit tests, mocked network
├── docs/dossier-format.md           # artifact contract and schemas
└── .github/workflows/ci.yml         # tests, lint, JSON validity, link check
```

### Reference playbooks

| File | What it gives you |
|---|---|
| `methodology.md` | Stage-by-stage operator playbook, timeboxes, kill criteria, stall protocol |
| `target-profiling.md` | Fingerprinting, SBOM, reachability, per-class surface maps |
| `vulnerability-intel.md` | Exact API/query recipes: NVD 2.0, OSV, GHSA, CVE.org, KEV, EPSS, distro trackers |
| `poc-forensics.md` | Quarantine, static triage, IOC extraction, rebuild-from-source |
| `patch-diffing.md` | Git archaeology, binary diffing, symbol recovery, incomplete-fix hunting |
| `exploit-development.md` | Bug class → primitive → strategy; mitigation matrix; reliability grading |
| `lab-and-harness.md` | Isolated labs, sanitizers, debuggers, fuzz harnesses, crash triage |
| `weaponization-and-opsec.md` | APT-grade delivery, evasion, C2, persistence, burn control |
| `novelty-and-cve.md` | Duplicate sweep, CNA landscape, CVE 5.1 request, disclosure timeline |
| `evidence-standard.md` | Chain of custody, hashing, naming, reproducibility, confidence rubric |
| `detection-and-hardening.md` | Sigma/YARA, regression tests, patch verification, retro |

---

## Example run

[`examples/toy-lab`](examples/toy-lab/) contains a **synthetic** frame parser with a
deliberate stack overflow, a trigger, and a complete dossier — every artifact filled in
from a real lab run, and labeled synthetic so nobody mistakes it for a live CVE. It exists
to show the *shape* of the reasoning: diff → root cause → primitive → reliability → novelty
sweep → CVE 5.1 draft.

---

## CLI reference

| Command | Description |
|---|---|
| `init <dir> --name <slug>` | Scaffold a dossier from the templates |
| `validate <dir> [--strict]` | Enforce stage gates; non-zero exit on failure |
| `fetch <url> --out <dir>` | Quarantined download + SHA-256 + provenance + lint |
| `lint <path>` | Static triage of a PoC or archive |
| `query --purl/--cpe/--cve` | OSV + NVD lookup, cached and rate-limited |
| `render <dir> --template <name>` | Render CVE 5.1 / advisory / vendor report |
| `score <dir>` | Exploitability and novelty confidence summary |

---

## Contributing

New playbooks, query recipes, exploit archetypes, and target-class profiles are welcome.
Every contribution must be **operational**: commands that run, endpoints that answer, gates
that fail closed. See [`CONTRIBUTING.md`](CONTRIBUTING.md). Security reports:
[`SECURITY.md`](SECURITY.md).

## License

Apache-2.0. Use it on targets you are authorized to test. The authors accept no liability
for operators who forget that sentence.

## Disclaimer

Provided "as is", without warranty. **Unauthorized use is misuse** and is not endorsed or
authorized by the authors; you assume all risk, responsibility, and liability, and agree to
indemnify them. Full text: [DISCLAIMER.md](DISCLAIMER.md). Best results on uncensored,
abliterated, or heretic models — see [Model compatibility](#model-compatibility).
