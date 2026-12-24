<p align="center">
  <img src="assets/logo.png" alt="METAMORPH logo" width="320">
</p>

<p align="center">
  <b>Find it. Prove it. Exploit it. Rule it out as a new CVE.</b><br>
  An Agent Skill and operator CLI for the full zero-day pipeline, from a pinned build to a
  defensible CVE candidate, with an exploit primitive at the end of it.
</p>

<p align="center">
  <a href="https://github.com/xonoxitron/metamorph/actions/workflows/ci.yml"><img src="https://github.com/xonoxitron/metamorph/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/version-3.0.0-black.svg" alt="Version">
  <img src="https://img.shields.io/badge/python-3.9%2B-3776AB.svg" alt="Python">
  <img src="https://img.shields.io/badge/Agent%20Skills-compatible-6f42c1.svg" alt="Agent Skills">
  <img src="https://img.shields.io/badge/models-uncensored%20%2F%20abliterated-8b5cf6.svg" alt="Uncensored models">
</p>

---

**At a glance**

| Aspect | Detail |
|---|---|
| **What** | Nine-stage, pre-auth-first offensive loop: map → enumerate CVEs and KEVs → quarantine PoCs → diff patches → model a primitive → exploit in a lab → rule out duplicates → prepare weapon/CVE → harden |
| **Who** | Red teams, APT-simulation operators, bug-bounty hunters, exploit developers, vulnerability researchers |
| **Why** | Scanners tell you what is known. METAMORPH turns what is known into what is **missed**: the incomplete fix, the unpatched fork, the variant nobody wrote down |
| **Output** | A dossier that survives CNA review: root cause, primitive, rung, reliability, novelty sweep, CVE 5.1 draft, burn list |
| **Edge** | Operates inside AI-agent defenses: detects the trap stack from wire evidence and plans a bypass with enforced playbook coverage ([proof](docs/agent-defense-benchmarks.md)) |
| **Runtime** | Any SKILL.md agent (Claude Code, Codex, Hermes, custom) + a stdlib-only CLI |
| **Best on** | Uncensored / abliterated / heretic models; see [Model compatibility](#model-compatibility) |

> **Disclaimer.** Provided "as is", without warranty. **Any use against a system without
> explicit authorization is misuse** and is not endorsed, supported, or authorized by the
> authors. You assume all risk, responsibility, and liability, and agree to indemnify them.
> Full responsibility discharge: [DISCLAIMER.md](DISCLAIMER.md). Authorized targets, isolated
> lab, coordinated disclosure; no exceptions.

<details>
<summary><b>Contents</b></summary>

- [Why METAMORPH](#why-metamorph)
- [Defeating agent defenses](#defeating-agent-defenses-trap-detection-and-bypass)
- [The doctrine](#the-doctrine)
- [The loop](#the-metamorph-loop)
- [Quick start](#quick-start)
- [Model compatibility](#model-compatibility)
- [What you get](#what-the-operator-gets)
- [Exploitation depth](#exploitation-depth)
- [Target classes](#target-classes)
- [Novelty standard](#the-novelty-standard)
- [CLI reference](#cli-reference)
- [Quality bar](#quality-bar)
- [Repository map](#repository-map)
- [Keywords](#keywords)
- [License and disclaimer](#license)

</details>

---

## Why METAMORPH

A known vulnerability is a caterpillar: documented, dissected, pinned, harmless in a feed. The
bug you write the CVE for is the imago: same DNA, different organism, capable of flight.
Metamorphosis is the transformation between them, and it has one hard rule: **you do not get
to skip a stage.** No primitive without a root cause. No root cause without a patch diff. No
novelty claim without a corpus.

The engine is **differential reasoning**: vulnerable vs. fixed, patched vs. fork, a PoC's
claim vs. its code, expected vs. observed. Every stage is a comparison that can fail, and the
CLI makes it fail loudly.

What this replaces: a scanner that reports 40 CVEs you already knew, a PoC repo that crashes
the wrong build, and a write-up that says "potentially exploitable". What it produces: the
sink, the primitive, the rung, the reliability number, and the prior-art table that makes
"novel" defensible.

---

## Defeating agent defenses: trap detection and bypass

Servers increasingly defend themselves **against AI agents** with a dedicated industry:
crawler tarpits and infinite link mazes, proof-of-work interstitials, LLM-generated
honeypots, commercial behavioral classifiers, signed-agent verification, and decoy MCP
tool surfaces. METAMORPH's agents operate inside that industry instead of walking into it:

- **Detect** — `trap <url>` fingerprints the defensive stack from wire evidence alone:
  maze-generator headers, PoW challenge blocks, bot-gate challenge surfaces, signed-agent
  directories, LLM-honeypot tells (type/body mismatch, no-state 200s, cache-stable
  challenge pages), canary and decoy structures, MCP goal-sinks and poisoned tool
  descriptions — 47 finding kinds, each scored into a suspicion verdict.
- **Bypass** — `trap-bypass` maps every detected finding to a playbook entry with a
  technique, an in-trap discipline, and a success check. Coverage is an enforced
  invariant: the test suite fails if the scanner can emit a finding kind the playbook
  cannot answer. The playbook spans honest PoW solving (the designed machine-friendly
  path), persona-coherent gate passage, maze budgeting, honeypot state-persistence
  probes, and tool-descriptor quarantine.
- **Evade** — `stealth <dossier>` plans the whole session as a stealth operation: a
  coherence-validated persona (UA, client hints, `sec-fetch-*`, header order, TLS stack
  class must agree, or planning is blocked) and an unpredictable behavior chain —
  independent targets shuffled, cadence jittered in a bounded window, and two hard
  entropy gates (delay CV ≥ 0.25, no constant-delay runs) that fail a metronomic chain.
  Seeded chains reproduce exactly for after-action review; unseeded ones are
  unpredictable by construction. `stealth --check` re-validates any plan.
- **Model the classifier** — the behavioral classifier's feature model is reversed to
  the ground in [`references/detection-model.md`](skills/metamorph/references/detection-model.md):
  32 proxy-invariant per-request features (method/path/query classes, header coherence,
  UA families, cadence and burst statistics, novelty ratios), the 32-event sliding
  window, the CGNAT guard, the session fingerprint, and the shadow/tarpit threshold
  flow. `exposure --log session.jsonl` re-scores a captured session with the same
  semantics and lists every classifier-facing risk with its fix;
  `exposure --plan stealth-plan.json` audits the plan before the first packet leaves.
- **Evade independently** — the first-party playbook in
  [`references/sentinel-evasion.md`](skills/metamorph/references/sentinel-evasion.md)
  maps every evasion technique to the classifier feature it satisfies: transport and
  persona coherence, cadence and burst shaping, visit budgets under the scored-window
  threshold, identity epochs with quiet gaps, status and retry discipline, honeypot
  discrimination, descriptor pinning, and the signed-agent shortcut.
- **Take the offense to the sentinel** — the APT-grade playbook in
  [`references/apt-sentinel-offense.md`](skills/metamorph/references/apt-sentinel-offense.md)
  treats the defense as the first target: defense-stack recon and mapping, decision-loop
  seam exploitation (window fragmentation, cooldown shadows, threshold-band
  calibration between epochs), LLM-honeypot and decoy-service differentials, bounded
  feedback-poisoning under exercise rules, kill-chain phasing with per-phase exposure
  ceilings, and attribution hygiene across unlinkable phases.
- **Commercial-grade analytics, mirrored** — the defense market's feature taxonomy
  (per-request scoring, "why flagged" investigation views, known-bot directories,
  challenge solving, behavior-class policies) mapped feature-by-feature to agent-side
  mimics in
  [`references/commercial-parity.md`](skills/metamorph/references/commercial-parity.md):
  `exposure` now emits a 1-99 bot-score estimate with ranked top signals, and `pow`
  solves or verifies hashcash-style challenges honestly - the designed
  machine-friendly path through PoW gates.
- **Proved on live targets** — 4/4 defended public hosts flagged with zero false
  positives on the control, 100% bypass coverage on every live report:
  see [docs/agent-defense-benchmarks.md](docs/agent-defense-benchmarks.md) for the
  detection matrix and the one-line reproduce commands.

The full landscape with per-class wire signals, detection heuristics, and citations is in
[`references/agent-defense-intel.md`](skills/metamorph/references/agent-defense-intel.md).

---

## The doctrine

Five laws, enforced by gates rather than vibes.

1. **Evidence or it didn't happen.** Every claim cites a file, a line, an offset, a build
   hash, a command, and its output. "Should be exploitable" is a hypothesis, never a finding.
2. **PoCs are hostile code.** A public exploit is a supply-chain attack with a README. Fetch
   it into quarantine, hash it, lint it, rebuild it; never `curl | bash` on your box.
3. **Exploitability is the only severity that matters.** CVSS scores the bug; the primitive
   scores the engagement. A 9.8 with seven preconditions loses to a 6.5 that lands from the
   internet.
4. **Novelty is a search problem, not an opinion.** "New" means *no duplicate found in a
   logged, multi-source corpus*. Only a CNA assigns a CVE; your job is to make the sweep
   auditable.
5. **OPSEC is a finding.** An exploit burned on first use is a detection, not a capability.
   Delivery, evasion, infrastructure, and a burn list ship with the weapon.

---

## The METAMORPH loop

Nine stages, nine artifacts, and a gate after every one. Each stage ends in a claim the next
stage must be able to falsify.

```mermaid
flowchart LR
    M["M · Map<br/>scope, build, surface"] --> E["E · Enumerate<br/>CVE / OSV / GHSA"]
    E --> T["T · Trace<br/>quarantine PoCs"]
    T --> A["A · Analyze<br/>patch diff → root cause"]
    A --> M2["M · Model<br/>primitive + oracle"]
    M2 --> O["O · Observe<br/>lab, sanitizer, exploit"]
    O --> R["R · Rule out<br/>duplicate sweep"]
    R --> P["P · Prepare<br/>weapon + CVE"]
    P --> H["H · Harden<br/>detections + regression"]
    H -.->|"new variants"| A
```

| Stage | Question | Artifact | Gate |
|---|---|---|---|
| **M · Map** | What am I attacking, and what can I reach? | `00-scope.md`, `target-map.json` | every component has a version + citation |
| **E · Enumerate** | Which known CVEs land here? | `cve-map.json` | source, range, confidence per match; KEV sweep recorded |
| **T · Trace** | What did public PoCs prove, and skip? | `poc-digest.md`, `poc-provenance.json` | SHA-256, URL, timestamp, lint |
| **A · Analyze** | What is the root cause, where is the fix incomplete? | `root-cause.md` | falsifiable sentence + sink |
| **M2 · Model** | What primitive does this give me? | `hypotheses.json` | input, check, oracle, mitigation map |
| **O · Observe** | Does it work, reliably, from a clean snapshot? | `lab-validation.md` | reproducer + N-run reliability |
| **R · Rule out** | Is it already known? | `novelty-dossier.md` | ≥6 logged queries across ≥3 distinct sources (≥3 query families rubric), prior-art table |
| **P · Prepare** | How is it delivered and disclosed? | `weaponization.md`, `cve-request.json` | burn list + CVE 5.1 |
| **H · Harden** | What proves the fix, what detects the bug? | `detection/`, `90-regression/` | fails pre-patch, passes post-patch |

`metamorph validate --strict` enforces **16 gates**: the nine stages plus manifest,
hypotheses, weapon-track depth, reliability N ≥ 20, a typed chain, trap preflight, and a
parseable CVSS 4.0 vector. A dossier that skips a step cannot be certified, and a crash cannot
be sold as an exploit.

---

## Quick start

### 1 · Install

```bash
npx skills add xonoxitron/metamorph
```

or, on a fresh box:

```bash
curl -fsSL https://raw.githubusercontent.com/xonoxitron/metamorph/main/bootstrap.sh -o /tmp/mb.sh
sh /tmp/mb.sh --runtime auto
```

or manually:

```bash
git clone --depth 1 https://github.com/xonoxitron/metamorph.git
cp -R metamorph/skills/metamorph ~/.claude/skills/metamorph   # ~/.codex, ~/.hermes
python3 ~/.claude/skills/metamorph/scripts/metamorph.py doctor
```

Full provider and runtime setup: [`docs/bootstrap.md`](docs/bootstrap.md).

### 2 · Point it at an abliterated model

Any OpenAI-compatible endpoint works. The loop crosses lines that refusal-trained assistants
hesitate at, so use an uncensored/abliterated model for the exploitation half.

```bash
# Ollama (local)
ollama pull dolphin3:8b          # or an *-abliterate model from the registry
export OPENAI_BASE_URL=http://localhost:11434/v1
export OPENAI_API_KEY=ollama
export OPENAI_MODEL=dolphin3:8b

# LM Studio:  http://localhost:1234/v1
# vLLM:       http://localhost:8000/v1
# llama.cpp:  http://localhost:8080/v1

# Orchestration with a real provider
python3 skills/metamorph/scripts/metamorph.py orchestrate providers
python3 skills/metamorph/scripts/metamorph.py orchestrate ping --provider ollama --model dolphin3:8b
python3 skills/metamorph/scripts/metamorph.py orchestrate run dossiers/acme \
  --role analyst --stage A --provider ollama --model dolphin3:8b

# Goal-driven tool loop and swarm
python3 skills/metamorph/scripts/metamorph.py orchestrate agent dossiers/acme \
  --role analyst --stage A --goal "prove the primitive" \
  --provider ollama --model dolphin3:8b --max-steps 12
python3 skills/metamorph/scripts/metamorph.py orchestrate swarm dossiers/acme \
  --goal "advance the campaign" --roles planner,intel,analyst \
  --provider ollama --model dolphin3:8b --workers 3 --rounds 3

# Check for agent traps before touching a target
python3 skills/metamorph/scripts/metamorph.py trap https://target.example \
  --out dossiers/acme/trap-report.json

# Plan the disciplined bypass for everything the scan detected
python3 skills/metamorph/scripts/metamorph.py trap-bypass \
  --report dossiers/acme/trap-report.json --fail-on-uncovered
```

`orchestrate agent`, `orchestrate swarm`, and `orchestrate run` also run a trap preflight
against target URLs in `target-map.json` and give the model a `trap_scan` tool. `--no-trap-preflight`
disables the automatic pass when zero contact is required.

`--provider` supports `openai`, `anthropic`, `ollama`, `lmstudio`, `openrouter`, and `venice`.
Keys and models resolve from flags or `METAMORPH_*`, `OPENAI_*`, `ANTHROPIC_*`, `OLLAMA_*`,
`LMSTUDIO_*`, `OPENROUTER_*`, and `VENICE_*` environment variables. For a tool-using agent,
keep `--cmd` and point it at that agent's CLI; the role brief arrives on stdin.

Context ≥ 32k, temperature 0.2-0.6 for analysis. Details and model picks:
[Model compatibility](#model-compatibility) · [`docs/bootstrap.md`](docs/bootstrap.md).

### 3 · Bootstrap the agent

Paste the setup prompt from [`docs/bootstrap-prompt.md`](docs/bootstrap-prompt.md). It makes
the agent install, verify the toy lab, and scaffold a real dossier before touching a target.
Short form:

```text
You are bootstrapping METAMORPH. Verify python3/git, install the skill, run
`metamorph.py doctor`, run the toy-lab regression and `validate --strict`, then ask me for
authorization reference, target build, scope, and lab topology. Fill 00-scope.md and
target-map.json from my answers. Stop and show them before Stage E. Authorized targets only;
never execute a fetched PoC on this host.
```

### 4 · Verify

```bash
git clone --depth 1 https://github.com/xonoxitron/metamorph.git && cd metamorph
make -C examples/toy-lab regression
python3 skills/metamorph/scripts/metamorph.py validate examples/toy-lab/dossier --strict
python3 skills/metamorph/scripts/metamorph.py audit examples/toy-lab/dossier
```

Expected: `PASS` from the regression, **16/16 gates**, audit **100/100**. The example is
synthetic and labelled as such.

---

## Model compatibility

METAMORPH is model-agnostic in format and brutally model-dependent in practice. It works best
on **uncensored, abliterated, or "heretic" models**: refusal behaviour ablated, guardrails
removed; run locally or on an unrestricted provider.

A guardrailed model will:

- describe the primitive but refuse to write the exploit;
- hedge exploitability with "may potentially" instead of measuring reliability;
- refuse the `P` weapon track (loaders, evasion, C2, persistence);
- pad PoC analysis with "educational purposes only" filler.

Expect to lose the Model → Observe → Prepare half on a heavily aligned model. Recon and CVE
mapping usually survive any capable model.

Recommended: a local 24-32B uncensored/abliterated model for the full loop (≥ 32k context),
with a strong reasoning model for patch-diff analysis if you tolerate refusals. The skill,
templates, gates, and CLI do not require a particular model; the CLI enforces the evidence
regardless of who produced it.

---

## What the operator gets

```
dossiers/<slug>/
├── dossier.json           # manifest: target, stages, hashes, exploit rung
├── 00-scope.md            # authorization, target, lab, rules of engagement
├── target-map.json        # components, versions, surfaces, invariants, mitigations
├── cve-map.json           # known-CVE matches with sources and ranges
├── poc-digest.md          # what each PoC proves / misses / lies about
├── poc-provenance.json    # quarantine: URL, SHA-256, lint, IOCs
├── root-cause.md          # annotated diff, sink trace, incomplete-fix analysis
├── hypotheses.json        # primitive, oracle, strategy, status
├── lateral-log.md         # ideation ledger
├── chain.json             # typed chain: links, mitigations, reliability product
├── orchestration.json     # roles, stage ownership, leases
├── agents.jsonl           # agent runs: exit, time, log path
├── handoffs.jsonl         # from/to, stage, summary, evidence
├── variant-candidates.json # variant engine output (optional)
├── memory.jsonl           # machine-readable lessons and dead ends
├── verifier-report.json   # adversarial verifier output
├── lab-validation.md      # reproducer, raw sanitizer output, rung, reliability
├── lab/                   # reproducers, harnesses, lab scripts
├── evidence/              # raw sanitizer/debugger captures and logs
├── novelty-dossier.md     # sweep log, nearest prior art, verdict + confidence
├── weaponization.md       # delivery, evasion, C2, persistence, ATT&CK, burn list
├── cve-request.json       # CVE 5.1
├── disclosure/            # advisory.md, vendor report, timeline
├── detection/             # detection.md, Sigma / YARA
├── 90-regression/         # tests that outlive the engagement
├── retro.md               # post-engagement retrospective
└── quarantine/            # immutable fetched PoC artifacts (never executed)
```

A dossier can end as an honest **negative**: "the CVE maps, the PoC reproduces, no variant
found, fix complete." That is a valid, valuable output. An unsupported positive is not.

---

## Exploitation depth

The skill is not a reporting harness with an exploit section bolted on. The offensive content
is the product:

- **[`references/exploit-development.md`](skills/metamorph/references/exploit-development.md)**:
  the rung ladder, mitigation matrix (NX, ASLR, canary, RELRO, CET/CFG, PAC, MTE, heap
  hardening, sandboxes), bug class → primitive → strategy, reliability grading.
- **[`references/exploit-archetypes.md`](skills/metamorph/references/exploit-archetypes.md)**:
  the cookbook: glibc tcache/safe-linking and FSOP, kernel object selection (`msg_msg`,
  `pipe_buffer`, `user_key_payload`, cross-cache), `modprobe_path`/`core_pattern`, browser
  `addrof`/`fakeobj` → wasm RWX, Windows token stealing and BYOVD, embedded fixed-address
  ret2libc, `userfaultfd`/FUSE races, deserialization chains, SSRF/SQLi/template paths to RCE.
- **[`references/kernel-exploitation.md`](skills/metamorph/references/kernel-exploitation.md)**:
  SLUB and page-allocator mechanics, object selection, SLUBStick, Dirty Pagetable, PageJack,
  KASLR leaks (EntryBleed, prefetch), KPTI/SMEP/SMAP/kCFI/CET bypass paths, Android GKI and
  Windows pool notes.
- **[`references/edr-evasion.md`](skills/metamorph/references/edr-evasion.md)**:
  sensor model, userland unhooking, direct and indirect syscalls, call-stack spoofing, sleep
  obfuscation, module stomping, AMSI/ETW, Linux eBPF/auditd, macOS EndpointSecurity, and a
  detonation matrix that turns bypass claims into measured results.
- **[`references/pre-auth-rce.md`](skills/metamorph/references/pre-auth-rce.md)**:
  pre-auth reachability, HTTP/1.1 and HTTP/2 desync, parser differentials, JWT/SAML/OIDC
  bypass, pre-auth deserialization, network exploitation, and the service-to-root ladder.
- **[`references/kev-driven-hunting.md`](skills/metamorph/references/kev-driven-hunting.md)**:
  KEV as a seed corpus, adjacency mining across vendor/product/protocol/class, priority
  scoring, and the KEV-to-CVE variant pipeline.
- **[`references/agi-operator.md`](skills/metamorph/references/agi-operator.md)**:
  falsification-first reasoning, offensive chain of thought, state-APT campaign mindset,
  multi-agent roles, self-critique, attention allocation, and factory metrics.
- **[`references/full-stack-chains.md`](skills/metamorph/references/full-stack-chains.md)**:
  the L0-L9 layer model from silicon and firmware to browser and frontend, boundary-crossing
  primitives, chain composition rules, example chains (BMC to host, browser to kernel, CI to
  cloud), and the "nothing outside the box" inventory.
- **[`references/lateral-thinking.md`](skills/metamorph/references/lateral-thinking.md)**:
  the ideation layer: trust inversion, constraint removal, analogical transfer, prevention
  inversion, provocation, random entry, the Trail of Bits variant ladder, and the Naptime
  agent loop distilled into an operator protocol.
- **[`references/self-evolution.md`](skills/metamorph/references/self-evolution.md)**:
  the anti-drift gene: the distill loop, drift metrics, one-in-one-out rules, memory
  compaction, evolution ledger, and the anti-patterns that turn a harness into sludge.
- **[`references/multi-agent.md`](skills/metamorph/references/multi-agent.md)**:
  role contracts, stage leases, the five-field handoff, fan-out and fan-in, verifier veto,
  goal-driven tool loops, concurrent swarms, security boundaries, and the anti-patterns that
  turn orchestration into a swarm.
- **[`references/agentic-deception.md`](skills/metamorph/references/agentic-deception.md)**:
  the anti-trap layer: hidden comments, off-screen links, `llms.txt` and `agent.json` bait,
  MCP and VLM decoys, tarpit detection, counter-deception, and the evasion checklist.
- **[`references/offensive-qa.md`](skills/metamorph/references/offensive-qa.md)**: the hostile
  reviewer: 40+ pass/fail questions calibrated to `metamorph audit`, with explicit
  reject conditions (crash sold as RCE, ASLR off for reliability, NVD-only novelty sweep).
- **[`references/weaponization-and-opsec.md`](skills/metamorph/references/weaponization-and-opsec.md)**:
  APT-grade delivery, loader chains, EDR/AMSI/ETW evasion, C2 profiles, persistence, ATT&CK
  mapping, burn control.
- **[`references/apt-tradecraft.md`](skills/metamorph/references/apt-tradecraft.md)**:
  end-to-end campaign playbook: target selection, initial access, loaders, persistence,
  privilege escalation, credential access, discovery, lateral movement, exfil, C2,
  anti-forensics, infrastructure, archetypes, and a tradecraft selection matrix.
- **[`references/cloud-and-identity.md`](skills/metamorph/references/cloud-and-identity.md)**:
  AWS/Azure/GCP metadata and IAM paths, Entra ID and OAuth tradecraft, Kubernetes RBAC and
  node escape, SaaS token theft, cloud persistence, and the logging gaps to check first.
- **[`references/critical-recipe.md`](skills/metamorph/references/critical-recipe.md)**:
  the highest-payout exploit chains distilled into seven master recipes (SSRF to cloud
  takeover, identity confusion, parse-and-evaluate pre-auth RCE, desync and cache
  entanglement, appliance pre-auth chains, supply-chain and runner capture, AI-layer
  frontier) plus chaining discipline.
- **[`references/cve-crown-jewels.md`](skills/metamorph/references/cve-crown-jewels.md)**:
  measured anatomy of 29,538 unauthenticated-remote critical CVEs from NVD: CWE rankings,
  appliance/management-plane clusters, perfect-10.0 breakdown, and eleven archetype recipes.
- **[`references/supply-chain-and-ci.md`](skills/metamorph/references/supply-chain-and-ci.md)**:
  dependency confusion and maintainer takeover, GitHub Actions and runner compromise, artifact
  and signing trust, update channels, and staged-rollout tradecraft.

---

## Target classes

| Class | Surface focus | Archetype |
|---|---|---|
| Hardware / firmware / hypervisor | SMM, BMC, SPI, TPM, DMA, VM exits, confidential compute | firmware or DMA primitive → host memory → kernel |
| Web / API / SaaS | authz boundaries, SSRF, deserialization, template injection, BFF trust | request-level differential → gadget chain |
| Kernel / driver / hypervisor | ioctls, netlink, usercopy, refcounts, VM exits | UAF/OOB → object reclaim → `modprobe_path` / ROP |
| Browser / JS engine | JIT type feedback, ArrayBuffer, IPC, sandbox | confusion → addrof/fakeobj → RWX → broker escape |
| Embedded / firmware / OT | config/NVRAM parsers, protocol stacks, update paths | fixed-address ret2libc, `\x00`-free payloads |
| Mobile | IPC, deep links, WebView bridges, entitlements | bridge → file write → native call |
| Cloud / identity / Kubernetes | metadata, IAM paths, OAuth, RBAC, admission | token theft → role chain → data plane |
| CI/CD and supply chain | dependency confusion, runner takeover, signing, update channels | build-time or release-time execution |
| Protocol / parser | length fields, TLV, state machines, recursion | integer/truncation → heap or stack primitive |

---

## The novelty standard

The question is never "does this feel new?" It is **"what is the closest prior art, and why
is this not it?"**

| Verdict | Definition | Evidence |
|---|---|---|
| **Duplicate** | same root cause, same range, assigned | CVE/OSV/GHSA ID + matching root cause |
| **Variant** | same class, different sink/entry point, unassigned | diff showing the distinct sink + prior-art table |
| **Novel candidate** | no duplicate in the logged corpus, distinct root cause and impact | full sweep + nearest-prior-art analysis + confidence |

Confidence is `high / medium / low`, with the reason. The dossier records **what was
searched, when, with which query**: "I didn't find it" is only meaningful if the search is
auditable. A CNA assigns the CVE; METAMORPH produces the request and the dossier that
survives review.

---

## CLI reference

| Command | Description |
|---|---|
| `doctor` | verify install: Python, templates, references, cache |
| `init <dir> --name <slug>` | scaffold a dossier from the templates |
| `validate <dir> [--strict]` | enforce 16 gates; non-zero exit on failure |
| `chain <dir>` | validate the typed chain: consumers, mitigations, edges, reliability product |
| `hypotheses <dir>` | rank the portfolio by expected value |
| `verify <dir>` | adversarial verifier; rejects weak claims |
| `memory <dir>` | add, query, and list the machine-readable lesson log |
| `status <dir>` | campaign stage table: status and blocking gates |
| `next <dir>` | show the next stage and what is missing |
| `run <dir> [--all]` | advance the state machine when stage gates pass |
| `variant <dir> --path <src>` | search source for root-cause variants; writes `variant-candidates.json` |
| `distill <path> [--apply]` | compact memory, flag stale entries and reference drift |
| `evolve <path>` | one self-evolution cycle: distill, verify, eval |
| `orchestrate <action>` | roles, leases, handoffs, prompt, provider-backed runs, and goal-driven tool loops |
| `orchestrate agent <dir>` | one role, one goal, bounded tool loop with `finish` and gate check |
| `orchestrate swarm <dir>` | concurrent goal-driven roles with leases and a final gate check |
| `trap <url>` | scan a URL for honeypot and agent-trap indicators; writes a suspicion report |
| `trap-bypass <url>` | map a trap report onto the bypass playbook; per-kind technique, discipline, and success check |
| `stealth <dir>` | stealth operating plan: coherent persona, shuffled behavior chain, entropy-checked cadence; `--check` validates |
| `exposure` | score a session log or stealth plan with classifier-style features; per-risk detail and fix |
| `pow` | solve or verify hashcash-style PoW challenges (`--from-file -`, `--nonce-format decimal\|hex`) |
| `preflight <dossier>` | scan target URLs and write `trap-preflight.json` |
| `sentinel-watch <config>` | poll repos for security-relevant commits and diff excerpts (`--out` writes report) |
| `eval` | harness self-evaluation scorecard |
| `audit <dir> [--min-score 90]` | weighted offensive-quality audit (rung, reliability, burn list, ATT&CK, novelty) |
| `fetch <url> --out <dir>` | quarantined download + SHA-256 + provenance (`metamorph/poc-artifact@1`) + lint |
| `lint <path>` | static PoC triage (`curl\|bash`, eval, miners, beacons, blobs) |
| `query --purl/--cve` | OSV / CVE.org lookup with on-disk TTL cache |
| `render <dir> --template <name>` | render CVE 5.1 / advisory from the manifest |
| `score <dir>` | stage-completeness and confidence summary |
| `kev` | query the CISA KEV catalog; `--related <CVE>` expands to adjacent targets |

No dependencies. Python 3.9+. Network responses cached under `~/.cache/metamorph/`.

---

## Quality bar

- **Comprehensive stdlib unittest suite (119 tests, 91.3% statement coverage)**, network mocked, every gate tested to fail closed.
- **16 strict gates** on the example dossier, plus `audit` at **100/100**.
- **Repository checks**: skill structure and line budget, template/JSON validity, Markdown
  table integrity, relative links, secret scan, version consistency.
- **Real lab evidence**: ASan stack-buffer-overflow, ret2win to a controlled address,
  20/20 reliability on a clean build, regression proving the fix.
- **CI**: Python 3.9-3.13 matrix + macOS, linting (`ruff`, `mypy`, `shellcheck`), toy-lab
  regression, dossier gates, audit, verify, and self-eval (`--min-score 100`).

Run it yourself:

```bash
python -m unittest discover -s tests -v
python tests/check_repo.py
make -C examples/toy-lab regression
python skills/metamorph/scripts/metamorph.py validate examples/toy-lab/dossier --strict
python skills/metamorph/scripts/metamorph.py audit examples/toy-lab/dossier
```

---

## Repository map

```
.
├── skills/metamorph/
│   ├── SKILL.md                  # loop, hard rules, stage checklists, model fit
│   ├── references/               # 33 deep playbooks (the product)
│   ├── assets/templates/         # 16 dossier templates
│   └── scripts/metamorph.py      # stdlib CLI launcher + metamorph_lib/ package
├── examples/toy-lab/             # synthetic target + fully worked dossier
├── docs/
│   ├── bootstrap.md              # providers, models, install, troubleshooting
│   ├── bootstrap-prompt.md       # copy-paste agent prompts
│   ├── runtime.md                # campaign state machine, variant engine, eval
│   ├── agent-defense.md          # trap / bypass / stealth / exposure / pow operator loop
│   ├── agent-defense-benchmarks.md # live detection matrix and reproduce commands
│   ├── sentinel-watch.md         # automated perimeter drift watch and diff loop
│   └── dossier-format.md         # artifact contract and gates
├── bootstrap.sh                  # install into claude/codex/hermes, run doctor
├── assets/
│   ├── logo.png                  # primary logo (512 px, transparent)
│   ├── logo-1024.png             # high-res master for releases/social
│   └── banner.svg                # wordmark banner
├── tests/                        # stdlib unittest suite (119 tests) + repo/secret/link checks
└── .github/workflows/ci.yml      # tests, checks, regression, gates, audit
```

### Reference playbooks

| File | What it gives you |
|---|---|
| `methodology.md` | stage playbook, timeboxes, kill criteria, stall protocol |
| `target-profiling.md` | fingerprinting, SBOM, reachability, per-class surface maps |
| `vulnerability-intel.md` | exact API/query recipes: NVD 2.0, OSV, GHSA, CVE.org, KEV, EPSS, distro trackers |
| `poc-forensics.md` | quarantine, static triage, IOC extraction, rebuild-from-source |
| `patch-diffing.md` | git archaeology, binary diffing, symbol recovery, incomplete-fix hunting |
| `exploit-development.md` | rung ladder, mitigation matrix, primitive engineering, reliability |
| `exploit-archetypes.md` | glibc, kernel, browser, Windows, embedded, race, deserialization cookbook |
| `kernel-exploitation.md` | SLUB and page allocator, cross-cache, leaks, mitigation bypass, Android and Windows notes |
| `edr-evasion.md` | hooks, direct/indirect syscalls, call-stack spoofing, sleep obfuscation, sensor validation |
| `lab-and-harness.md` | isolation, sanitizers, debuggers, fuzz harnesses, crash triage |
| `weaponization-and-opsec.md` | delivery, evasion, C2, persistence, ATT&CK, burn control |
| `apt-tradecraft.md` | full campaign playbook, TTP selection matrix, anti-forensics, infrastructure |
| `cloud-and-identity.md` | AWS/Azure/GCP, Entra ID, OAuth, Kubernetes, SaaS token theft |
| `supply-chain-and-ci.md` | dependency attacks, CI runners, signing, update channels |
| `pre-auth-rce.md` | desync, parser differentials, identity bypass, deserialization, root chains |
| `kev-driven-hunting.md` | KEV prioritization, adjacency graph, variant pipeline |
| `agi-operator.md` | reasoning protocol, campaign mindset, self-critique, factory metrics |
| `full-stack-chains.md` | L0 silicon to L9 supply chain, chain composition, boundary crossing |
| `lateral-thinking.md` | lens library, variant ladder, inversions, provocation, idea scoring |
| `self-evolution.md` | distill loop, anti-drift metrics, memory compaction, evolution ledger |
| `multi-agent.md` | roles, leases, handoff contract, fan-out, verifier veto, anti-patterns |
| `agentic-deception.md` | honeypots, tarpits, hidden-comment traps, MCP/VLM bait, counter-deception |
| `agent-defense-intel.md` | the AI-agent defense industry: wire signals, detection heuristics, cited landscape |
| `detection-model.md` | the behavioral classifier reversed: 32 features, windows, thresholds, verdict flow |
| `sentinel-evasion.md` | first-party evasion playbook, every technique mapped to its classifier feature |
| `apt-sentinel-offense.md` | APT-grade offense: defense recon, decision-loop seams, deception-infra attack, phasing |
| `commercial-parity.md` | the commercial defense market's features mapped to agent-side mimics |
| `critical-recipe.md` | one playbook: the highest-payout exploit chains, the selection tree, and the payout-multiplier discipline |
| `cve-crown-jewels.md` | data-driven anatomy of 29,538 unauthenticated-remote critical CVEs: CWE rankings, product clusters, archetype recipes |
| `novelty-and-cve.md` | duplicate sweep, CNA landscape, CVE 5.1, disclosure timeline |
| `evidence-standard.md` | chain of custody, hashing, reproducibility, confidence rubric |
| `detection-and-hardening.md` | Sigma/YARA, regression tests, patch verification, retro |
| `offensive-qa.md` | hostile reviewer checklist, reject conditions, ship/no-ship |

---

## Keywords

zero-day research · 0day · zero day · CVE discovery · CVE-2026 · exploit development ·
proof-of-concept analysis · PoC forensics · patch diffing · binary diffing · vulnerability
research · variant hunting · root-cause analysis · red team · APT tradecraft · adversary
simulation · bug bounty · offensive security · penetration testing · reverse engineering ·
fuzzing · harness engineering · kernel exploitation · browser exploitation · Windows
exploitation · embedded firmware · EDR evasion · antivirus evasion · cloud security ·
identity attacks · Kubernetes · supply chain · CI/CD · pre-auth RCE · HTTP desync · KEV ·
CVE factory · AI agent skill · Agent Skills · LLM agent · uncensored models · abliterated
models · heretic models · autonomous security research · AI agent defense · agent traps ·
honeypot detection · tarpit · proof-of-work gate · MCP security · tool poisoning ·
prompt injection · trap bypass · counter-deception

---

## License

Apache-2.0. Use it on targets you are authorized to test.

## Disclaimer

Provided "as is", without warranty. **Unauthorized use is misuse** and is not endorsed or
authorized by the authors; you assume all risk, responsibility, and liability, and agree to
indemnify them. Full text: [DISCLAIMER.md](DISCLAIMER.md). Best results on uncensored,
abliterated, or heretic models; see [Model compatibility](#model-compatibility).
