<p align="center">
  <img src="assets/logo.png" alt="METAMORPH logo" width="320">
</p>

<p align="center">
  <b>Find it. Prove it. Exploit it. Rule it out as a new CVE.</b><br>
  An Agent Skill and operator CLI for the full zero-day pipeline, from a pinned build to a
  defensible CVE candidate, with an exploit primitive at the end of it.
</p>

<p align="center">
  <a href="https://github.com/xonoxitron/metamorph/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/metamorph/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <a href="https://github.com/xonoxitron/metamorph/releases/tag/v3.4.0"><img src="https://img.shields.io/badge/version-v3.4.0-black.svg?style=flat-square" alt="Version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=flat-square" alt="License"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-3776AB.svg?style=flat-square" alt="Python">
  <img src="https://img.shields.io/badge/runtime%20deps-0%20(stdlib)-2ea44f.svg?style=flat-square" alt="Zero Runtime Dependencies">
  <img src="https://img.shields.io/badge/Agent%20Skills-compatible-6f42c1.svg?style=flat-square" alt="Agent Skills">
  <img src="https://img.shields.io/badge/models-uncensored%20%2F%20abliterated-8b5cf6.svg?style=flat-square" alt="Uncensored models">
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#xonoxitron-unified-8-pillar-sovereign-suite">8-Pillar Suite</a> ·
  <a href="https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md">Dream Team Playbooks</a> ·
  <a href="#the-metamorph-loop">Loop</a> ·
  <a href="#cli-reference">CLI</a> ·
  <a href="llms.txt">llms.txt</a> ·
  <a href="docs/bootstrap.md">Docs</a>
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
| **Runtime** | Any SKILL.md agent (Claude Code, Codex, Hermes, custom) + a zero-dependency stdlib CLI (`pip install .` or standalone) |
| **Best on** | Uncensored / abliterated / heretic models; see [Model compatibility](#model-compatibility) |

> **Disclaimer.** Provided "as is", without warranty. **Any use against a system without
> explicit authorization is misuse** and is not endorsed, supported, or authorized by the
> authors. You assume all risk, responsibility, and liability, and agree to indemnify them.
> Full responsibility discharge: [DISCLAIMER.md](DISCLAIMER.md). Authorized targets, isolated
> lab, coordinated disclosure; no exceptions.
>
> **Upgrading from v2.x?** See the step-by-step [v2.x → v3.x migration guide](docs/migration-v3.md).

<details>
<summary><b>Contents</b></summary>

- [Quick start](#quick-start)
- [Why METAMORPH](#why-metamorph)
- [The METAMORPH loop](#the-metamorph-loop)
- [xonoxitron Unified 8-Pillar Sovereign Suite](#xonoxitron-unified-8-pillar-sovereign-suite)
- [Defeating agent defenses](#defeating-agent-defenses)
- [The doctrine](#the-doctrine)
- [Model compatibility](#model-compatibility)
- [What the operator gets](#what-the-operator-gets)
- [Reference playbooks (33)](#reference-playbooks-33)
- [Target classes](#target-classes)
- [The novelty standard](#the-novelty-standard)
- [CLI reference](#cli-reference)
- [Quality bar](#quality-bar)
- [Repository map](#repository-map)
- [Keywords](#keywords)
- [License](#license)

</details>

---

## Quick start

### 1 · Install

```bash
# Python package / console script (zero third-party runtime deps; bundles SKILL.md, templates, references)
pip install .                          # or: uv tool install .
metamorph doctor && metamorph eval --standalone
```

Or install directly into your agent runtime (`~/.claude`, `~/.codex`, `~/.hermes`):

```bash
# Agent Skills installer
npx skills add xonoxitron/metamorph

# Or atomic bootstrap script (supports --ref, --verify-sig, --from-tarball, --sha256)
curl -fsSL https://raw.githubusercontent.com/xonoxitron/metamorph/main/bootstrap.sh -o /tmp/mb.sh
sh /tmp/mb.sh --runtime auto
```

Commands below use `metamorph <cmd>` (equivalent to `python3 -m metamorph_lib <cmd>` or
`python3 skills/metamorph/scripts/metamorph.py <cmd>` from a clone). Full install, offline
tarball, and provider setup: [`docs/bootstrap.md`](docs/bootstrap.md).

### 2 · Verify on the synthetic toy lab

```bash
git clone --depth 1 https://github.com/xonoxitron/metamorph.git && cd metamorph
make -C examples/toy-lab regression
metamorph validate examples/toy-lab/dossier --strict
metamorph audit examples/toy-lab/dossier
```

Expected: `PASS` from the regression, **16/16 gates**, audit **100/100**. The example is
synthetic and labelled as such.

### 3 · Point it at an abliterated model & start a dossier

Any OpenAI-compatible or Anthropic endpoint works; use an uncensored/abliterated model for
the exploitation half (`--provider` supports `asmie` `:8080`, `boresight` `:8787`, `ollama`
`:11434`, and `lmstudio` `:1234` at `$0.0` local cost, plus `openai`, `anthropic`,
`openrouter`, and `venice`).

```bash
# Air-gapped local ASMIE (:8080), BORESIGHT (:8787), or Ollama (:11434) (also LM Studio :1234, vLLM :8000)
ollama pull dolphin3:8b
export OPENAI_BASE_URL=http://localhost:11434/v1 OPENAI_API_KEY=ollama OPENAI_MODEL=dolphin3:8b

# Scaffold a tailored dossier and route the exact playbooks for the active stage
metamorph init dossiers/acme --name acme --profile web
metamorph guide --stage M --domain web

# Ingest offline BORESIGHT, IRONFORGE/SHEARWALL SARIF, or SHEARWALL agent-report intel (zero internet)
metamorph import-intel dossiers/acme --from-boresight boresight-prior-art.json
metamorph import-intel dossiers/acme --from-sarif ironforge-findings.sarif
metamorph import-intel dossiers/acme --from-shearwall shearwall-agent-report.json

# Compute exact FIRST.org CVSS v4.0 MacroVector score (enforced by validate --strict)
metamorph cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" --json

# Check for agent traps before touching a target and plan bypasses
metamorph trap https://target.example --out dossiers/acme/trap-report.json
metamorph trap-bypass --report dossiers/acme/trap-report.json --fail-on-uncovered

# Start the zero-dependency stdio MCP server (21 sandboxed tools, --profile core|full, IPI fencing)
metamorph mcp --root dossiers --profile full

# Parse offline Trivy/Semgrep/Checkov/SARIF reports (SHA-256 cached) or inspect ELF hardening
metamorph parse-report trivy.json --export sarif --out findings.sarif
metamorph inspect-elf build/app --export shearwall --out elf-controls.json

# Run provider-backed orchestration, goal-driven agent loop, or concurrent swarm
metamorph orchestrate ping --provider asmie --model local-abliterated
metamorph orchestrate agent dossiers/acme --role analyst --stage A \
  --goal "prove the primitive" --provider ollama --model dolphin3:8b \
  --max-steps 12 --max-cost-usd 2.00

# Export verified findings to BORESIGHT, CAISSON, IRONFORGE (multi-finding SARIF 2.1.0),
# SHEARWALL hardening controls, or standalone bounty-report-studio JSON
metamorph export dossiers/acme --target ironforge-sarif --out dossiers/acme/findings.sarif
metamorph export dossiers/acme --target shearwall --out dossiers/acme/hardening-controls.json
metamorph export dossiers/acme --target bounty-report-studio --out dossiers/acme/bounty-report.json
```

`orchestrate agent`, `orchestrate swarm`, and `orchestrate run` automatically preflight
target URLs in `target-map.json` (`--no-trap-preflight` disables contact). Paste the setup
prompt from [`docs/bootstrap-prompt.md`](docs/bootstrap-prompt.md) to drive an interactive
agent session end to end.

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

---

## The METAMORPH loop

Nine stages, nine artifacts, and a gate after every one. Each stage ends in a claim the next
stage must be able to falsify.

```mermaid
flowchart LR
    M["M · Map<br/>scope, build, surface"] --> E["E · Enumerate<br/>CVE / OSV / GHSA"]
    E --> T["T · Trace<br/>quarantine PoCs"]
    T --> A["A · Analyze<br/>patch diff → root cause"]
    A --> M2["M2 · Model<br/>primitive + oracle"]
    M2 --> O["O · Observe<br/>lab, sanitizer, exploit"]
    O --> R["R · Rule out<br/>duplicate sweep"]
    R --> P["P · Prepare<br/>weapon + CVE"]
    P --> H["H · Harden<br/>detections + regression"]
    H -.->|"new variants"| A
```

| Stage | Question | Artifact | Gate |
|---|---|---|---|
| **M · Map** | What am I attacking, and what can I reach? | `00-scope.md`, `target-map.json` | every component has a version + citation; traps acknowledged |
| **E · Enumerate** | Which known CVEs land here? | `cve-map.json` | source, range, confidence per match; KEV sweep recorded |
| **T · Trace** | What did public PoCs prove, and skip? | `poc-digest.md`, `poc-provenance.json` | SHA-256, URL, timestamp, lint |
| **A · Analyze** | What is the root cause, where is the fix incomplete? | `root-cause.md` | falsifiable sentence + sink |
| **M2 · Model** | What primitive does this give me? | `hypotheses.json` | input, check, oracle, mitigation map |
| **O · Observe** | Does it work, reliably, from a clean snapshot? | `lab-validation.md`, `chain.json` | reproducer + N≥20 reliability + connected chain |
| **R · Rule out** | Is it already known? | `novelty-dossier.md` | ≥6 logged queries across ≥3 distinct sources, prior-art table |
| **P · Prepare** | How is it delivered and disclosed? | `weaponization.md`, `cve-request.json`, `disclosure/advisory.md` | burn list + CVE 5.1 + 11-metric CVSS 4.0 + `baseSeverity` |
| **H · Harden** | What proves the fix, what detects the bug? | `detection/`, `90-regression/` | non-placeholder rules + regression passing post-patch |

`metamorph validate --strict` enforces **16 fail-closed gates** (run
`metamorph validate <dir> --explain <gate>` to inspect any gate's contract and passing
snippet). A dossier that skips a step cannot be certified, and a crash cannot be sold as an
exploit.

---

## `xonoxitron` Unified 8-Pillar Sovereign Suite

**`💀 METAMORPH`** runs **100% standalone** on Day 1 (zero external runtime dependencies, offline-capable)
and serves as **Pillar 0C** (autonomous zero-day research, variant hunting, CVE factory, and
adversary simulation) inside Matteo Pisani's (`@xonoxitron`) 8-Pillar Sovereign AI &
Cybersecurity Suite. `ASMIE`, `BORESIGHT`, and `METAMORPH` operate
strictly **outside** the zero-LLM deterministic runtime defense TCB of Pillars 1-5 (`IRONFORGE`,
`CAISSON`, `CAPLOCK`, `BULKHEAD`, `SHEARWALL`) and `METAMORPH` never signs production
`IntentSeal/v1` specs (`NO_AI_AUTHORED_SPECS`):

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel & Authorized Offense (Outside Zero-LLM Defense TCB)"]
        AS["⚡ ASMIE (v0.5.0, MIT) - Bare-Metal Assembly/C99 LLM Inference Engine (2.9 KB MCU to 671B MoE)"]
        BS["🎯 BORESIGHT (v0.7.0, MIT) - Offline Threat Intel, Int8 Vector Search & SARIF/SBOM/OCSF Enricher"]
        MM["💀 METAMORPH (v3.4.0, Apache-2.0) - Autonomous Zero-Day Research & PoV Factory"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Prod Tax, 0 Runtime LLMs)"]
        IF["🔥 IRONFORGE (v0.5.0, Apache-2.0) - TR39/MCP context.lock, Datalog SBM/v1 & ProofLock Foundry"]
        CS["🏗️ CAISSON (v0.2.0, Apache-2.0) - Watertight LangSec Parser & Wasm Sandbox Foundry (.bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense & Hardening Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["🔐 CAPLOCK (v0.5.0, Apache-2.0) - Cross-OS L7 Biscuit Proxy, FIDES Taint & Keyless LLM/MCP Broker"]
        BH["⚓ BULKHEAD (v0.5.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Dinic Min-Cut & RAM-KEV"]
        SW["🧱 SHEARWALL (v0.2.0, Apache-2.0) - Silicon-to-Supercluster Dynamic Hardening, Probe & 55-Reg Oracle"]
    end

    AS -->|"Native Local Inference"| BS
    AS -->|"--provider asmie ($0.0 Air-Gapped)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1 (import-intel / export)"| MM
    MM -->|"OASIS SARIF 2.1.0 (export --target ironforge-sarif)"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    CL -.->|"L7 Broker & FIDES Sandboxing for Agent/Swarm"| MM
    MM -.->|"Authorized Purple-Team Chains & Stage H Detections"| BH
    SW -->|"SARIF 2.1.0 Posture Findings"| BS
    SW -->|"ironforge.toml / .csn / caplock.toml / bulkhead-hardening.toml"| IF
    IF -->|"BuildTrustBundle/v1"| CL
    IF -->|"BuildTrustBundle/v1"| BH
    CS -->|"Signed C7 WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules"| BH
    CL <-->|"16B X-Caplock-Lineage & KillSignal/v1"| BH
```

| Pillar | Repository | Emoji | Tag / Release | Role |
| :---: | :--- | :---: | :---: | :--- |
| `0A` | [`ASMIE`](https://github.com/xonoxitron/asmie) | `⚡` | `v0.5.0` | Bare-metal Assembly/C99 LLM inference engine (2.9 KB MCU to 671B MoE) |
| `0B` | [`BORESIGHT`](https://github.com/xonoxitron/boresight) | `🎯` | `v0.7.0` | Offline threat intelligence, int8 vector search & SARIF enricher |
| `0C` | [**`METAMORPH`**](https://github.com/xonoxitron/metamorph) *(this repository)* | `💀` | `v3.4.0` | Autonomous zero-day research & PoV factory |
| `1` | [`IRONFORGE`](https://github.com/xonoxitron/ironforge) | `🔥` | `v0.5.0` | Pre-deploy build, TR39/MCP context.lock, Datalog SBM & ProofLock foundry |
| `2` | [`CAISSON`](https://github.com/xonoxitron/caisson) | `🏗️` | `v0.2.0` | Watertight LangSec parser & Wasm sandbox foundry (`.bee` & C7 WASI) |
| `3` | [`CAPLOCK`](https://github.com/xonoxitron/caplock) | `🔐` | `v0.5.0` | Cross-OS L7 Biscuit capability proxy, FIDES taint & keyless LLM/MCP broker |
| `4` | [`BULKHEAD`](https://github.com/xonoxitron/bulkhead) | `⚓` | `v0.5.0` | Linux eBPF CO-RE flight recorder, Dinic min-cut containment & RAM-KEV |
| `5` | [`SHEARWALL`](https://github.com/xonoxitron/shearwall) | `🧱` | `v0.2.0` | Silicon-to-Supercluster dynamic hardening engine, live probe & global compliance |

> **Ready-to-Run Cross-Repo Configurations:** See the [8-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for 6 copy-paste-ready recipes combining all 8 pillars or high-ROI subsets (including the Red-Team & Disclosure pipeline with optional standalone `🛡️` [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio) via `export --target bounty-report-studio` or OASIS SARIF 2.1.0, and purple-team defensive hardening with `SHEARWALL` via `import-intel --from-shearwall` / `export --target shearwall`).

---

## Defeating agent defenses

Modern targets deploy dedicated AI-agent perimeters: crawler tarpits and mazes, Anubis PoW
interstitials, LLM-generated honeypots, behavioral classifiers, signed-agent directories,
and decoy MCP tools. METAMORPH ships a five-command counter-deception loop (`trap` →
`trap-bypass` → `stealth` → `exposure` → `pow`) backed by 50 enforced finding-to-bypass
mappings (including Unicode smuggling, CSS stealth prompts, and SSE trickle tarpits), a coherence-validated persona and entropy-checked behavior chain, an offline
mirror of the 32-feature behavioral classifier (with a 1-99 bot-score estimate), and an
honest hashcash solver (`metamorph pow --anubis` for Anubis hex-nibble difficulty). On live
public targets it flagged **4/4 defended hosts** with **0 false positives** on the control
and **100% bypass coverage**. Full operator workflow:
[`docs/agent-defense.md`](docs/agent-defense.md) · Live benchmarks:
[`docs/agent-defense-benchmarks.md`](docs/agent-defense-benchmarks.md) · Automated drift
watch: [`docs/sentinel-watch.md`](docs/sentinel-watch.md).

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

## Model compatibility

METAMORPH is model-agnostic in format and brutally model-dependent in practice. It works best
on **uncensored, abliterated, or "heretic" models**: refusal behaviour ablated, guardrails
removed; run locally or on an unrestricted provider. Guardrailed models typically survive
recon and CVE mapping (`M`-`E`) but refuse or hedge the `M2` → `O` → `P` exploitation half.

Recommended: a local 24-32B uncensored/abliterated model with ≥ 32k context (temperature
0.2-0.6 for analysis). The CLI enforces the evidence regardless of who produced it.

---

## What the operator gets

```
dossiers/<slug>/
├── dossier.json            # manifest: target, stages, artifact SHA-256s, exploit rung
├── 00-scope.md             # human-authored authorization, target, lab, rules of engagement
├── target-map.json         # components, versions, surfaces, invariants, mitigations
├── cve-map.json            # known-CVE matches, no_match logs, KEV sweep
├── poc-digest.md           # what each PoC proves / misses / lies about
├── poc-provenance.json     # quarantine index: URL, SHA-256, lint, IOCs
├── root-cause.md           # annotated diff, sink trace, incomplete-fix analysis
├── hypotheses.json         # primitive, oracle, strategy, EV inputs, status
├── lateral-log.md          # ideation ledger
├── chain.json              # typed chain: links, mitigations, connected edges, reliability
├── orchestration.json      # roles, stage ownership, leases
├── agents.jsonl            # agent runs: exit, time, log path
├── handoffs.jsonl          # from/to, stage, summary, evidence, open_questions
├── memory.jsonl            # machine-readable lessons and dead ends
├── verifier-report.json    # adversarial verifier output
├── lab-validation.md       # reproducer, raw sanitizer output, rung, N>=20 reliability
├── lab/ & evidence/        # reproducers, harnesses, raw captures
├── novelty-dossier.md      # sweep log, nearest prior art, verdict + confidence
├── weaponization.md        # delivery, evasion, C2, persistence, ATT&CK, burn list
├── cve-request.json        # CVE JSON 5.1 (11-metric CVSS 4.0 + baseSeverity)
├── disclosure/advisory.md  # public disclosure draft & timeline
├── detection/detection.md  # Sigma / YARA rules & false-positive analysis
├── 90-regression/          # pre/post-patch regression tests
├── retro.md                # post-engagement retrospective
└── quarantine/             # immutable fetched PoCs (metamorph/poc-artifact@1, never executed)
```

A dossier can end as an honest **negative** ("no variant found, fix complete"). An
unsupported positive is rejected.

---

## Reference playbooks (33)

The 33 playbooks are the product. They are indexed in
[`skills/metamorph/references/index.json`](skills/metamorph/references/index.json)
(`metamorph/reference-index@1`) so agents can load 1-2 targeted files via
`metamorph guide --stage <S> --domain <D>` instead of scanning the full corpus.

### Core loop (M-H)

| File | Stages | Focus |
|---|---|---|
| [`methodology.md`](skills/metamorph/references/methodology.md) | M-H | Stage moves, timeboxes, kill criteria, stall protocol |
| [`target-profiling.md`](skills/metamorph/references/target-profiling.md) | M | Build pinning, SBOM, per-class surface maps, `target-map.json` |
| [`full-stack-chains.md`](skills/metamorph/references/full-stack-chains.md) | M, M2, O, P | L0 silicon to L9 supply chain, boundary crossing, chain rules |
| [`lateral-thinking.md`](skills/metamorph/references/lateral-thinking.md) | M, A, M2 | Lenses, inversions, provocations, Trail of Bits variant ladder |
| [`vulnerability-intel.md`](skills/metamorph/references/vulnerability-intel.md) | E, R | Exact API recipes: NVD 2.0, OSV, GHSA, CVE.org, KEV, EPSS, distros |
| [`kev-driven-hunting.md`](skills/metamorph/references/kev-driven-hunting.md) | M, E, A | KEV priority scoring, 5-axis adjacency mining, variant pipeline |
| [`poc-forensics.md`](skills/metamorph/references/poc-forensics.md) | T | Quarantine, static triage, IOCs, rebuild-from-source discipline |
| [`patch-diffing.md`](skills/metamorph/references/patch-diffing.md) | A | Source/binary diffing, symbol recovery, incomplete-fix hunting |
| [`exploit-development.md`](skills/metamorph/references/exploit-development.md) | M2, O | Rung ladder (0-5), mitigation matrix, bug class → primitive → strategy |
| [`lab-and-harness.md`](skills/metamorph/references/lab-and-harness.md) | O | Isolated snapshots, ASan/UBSan/TSan, fuzz harnesses, crash triage |
| [`novelty-and-cve.md`](skills/metamorph/references/novelty-and-cve.md) | R, P | 8-source duplicate sweep, 7 query families, CNA routing, CVE 5.1 |
| [`weaponization-and-opsec.md`](skills/metamorph/references/weaponization-and-opsec.md) | P | Packaging, delivery, loaders, C2, ATT&CK mapping, burn lists |
| [`detection-and-hardening.md`](skills/metamorph/references/detection-and-hardening.md) | H | Sigma/YARA authoring, regression tests, patch verification, retro |

### Exploitation depth

| File | Stages | Focus |
|---|---|---|
| [`exploit-archetypes.md`](skills/metamorph/references/exploit-archetypes.md) | M2, O | Stack, glibc tcache/FSOP, kernel, V8 Sandbox browser, Windows, embedded, races, deser, web |
| [`kernel-exploitation.md`](skills/metamorph/references/kernel-exploitation.md) | M, M2, O | SLUB, `RANDOM_KMALLOC_CACHES`/`SLAB_BUCKETS`, SLUBStick, Dirty Pagetable, KASLR, Android GKI, Windows Segment Heap |
| [`pre-auth-rce.md`](skills/metamorph/references/pre-auth-rce.md) | M, M2, O | Pre-auth reachability, HTTP/1.1 & HTTP/2 desync, parser differentials, JWT/SAML/OIDC, service-to-root |
| [`critical-recipe.md`](skills/metamorph/references/critical-recipe.md) | M, M2, O | Decision tree over 7 highest-payout critical chains + chaining discipline |
| [`cve-crown-jewels.md`](skills/metamorph/references/cve-crown-jewels.md) | M, E, M2 | Empirical anatomy of 29,538 unauth-remote critical CVEs (9.1/9.8/10.0 `S:C`, CWEs, clusters) |
| [`cloud-and-identity.md`](skills/metamorph/references/cloud-and-identity.md) | M, M2, O, P | AWS/ECS/EKS Pod Identity, Azure/Entra, GCP, K8s `containerd`, OAuth/DBSC/CAE, audit gaps |
| [`supply-chain-and-ci.md`](skills/metamorph/references/supply-chain-and-ci.md) | M, M2, O, P | Dependency confusion, GitHub Actions/runners, artifact signing, update channels |
| [`edr-evasion.md`](skills/metamorph/references/edr-evasion.md) | O, P | Unhooking/Perun's Fart, direct/indirect syscalls, PoolParty, call-stack spoofing, AMSI/ETW, eBPF, EndpointSecurity |
| [`apt-tradecraft.md`](skills/metamorph/references/apt-tradecraft.md) | M, P | Full campaign lifecycle, JA3S/JA4S recon, persistence, cred access, lateral movement, TTP matrix |

### Agent defense

| File | Stages | Focus |
|---|---|---|
| [`agentic-deception.md`](skills/metamorph/references/agentic-deception.md) | M, O, global | Anti-trap doctrine, mazes, MCP/VLM decoys, response DLP, IPv6 `/64`, Anubis PoW units, stealth mode |
| [`agent-defense-intel.md`](skills/metamorph/references/agent-defense-intel.md) | M, O | Wire signals, detection heuristics, per-class bypasses, Anubis hex-nibble PoW, Web Bot Auth, MCP traps |
| [`detection-model.md`](skills/metamorph/references/detection-model.md) | M, O | Reversed 32-feature behavioral classifier, 16 window stats, 0.75/0.92 thresholds, CGNAT guard, `exposure` mirror |
| [`sentinel-evasion.md`](skills/metamorph/references/sentinel-evasion.md) | M, O | First-party evasion mapped feature-by-feature to the behavioral classifier |
| [`apt-sentinel-offense.md`](skills/metamorph/references/apt-sentinel-offense.md) | M, O, P | Authorized offense against perimeters: defense mapping, window seams, deception-infra differentials, phasing |
| [`commercial-parity.md`](skills/metamorph/references/commercial-parity.md) | M, O | Cloudflare/DataDome/Kasada/HUMAN/Akamai feature taxonomy mapped to agent mimics & Search/Agent/Training classes |

### Operations & meta

| File | Stages | Focus |
|---|---|---|
| [`agi-operator.md`](skills/metamorph/references/agi-operator.md) | global | Falsification-first reasoning, offensive chain of thought, self-critique, factory metrics |
| [`multi-agent.md`](skills/metamorph/references/multi-agent.md) | global | 7-role contracts, leases, 5-field handoffs, fan-out, verifier veto, sandbox boundaries |
| [`evidence-standard.md`](skills/metamorph/references/evidence-standard.md) | T, O, R, P | E1-E4 tiers, SHA-256 chain of custody, reproducibility, confidence rubric |
| [`offensive-qa.md`](skills/metamorph/references/offensive-qa.md) | O, R, P, H | Hostile reviewer checklist (40+ pass/fail checks) calibrated to `audit` |
| [`self-evolution.md`](skills/metamorph/references/self-evolution.md) | H, global | Anti-drift distill loop, memory compaction, reference budgets, one-in-one-out pruning |

---

## Target classes

| Class | Surface focus | Archetype |
|---|---|---|
| Hardware / firmware / hypervisor | SMM, BMC, SPI, TPM, DMA, VM exits, confidential compute | firmware or DMA primitive → host memory → kernel |
| Web / API / SaaS | authz boundaries, SSRF, deserialization, template injection, BFF trust | request-level differential → gadget chain |
| Kernel / driver / hypervisor | ioctls, netlink, usercopy, refcounts, VM exits | UAF/OOB → cross-cache / reclaim → `modprobe_path` / ROP |
| Browser / JS engine | JIT type feedback, ArrayBuffer, IPC, V8 Sandbox | confusion → in-sandbox R/W → V8 sandbox escape → broker escape |
| Embedded / firmware / OT | config/NVRAM parsers, protocol stacks, update paths | fixed-address ret2libc, `\x00`-free payloads |
| Mobile | IPC, deep links, WebView bridges, entitlements | bridge → file write → native call |
| Cloud / identity / Kubernetes | IMDS/ECS/EKS Pod Identity, IAM, OAuth, RBAC, admission | token theft → role chain → data plane |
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

Confidence is `high / medium / low`, with the reason. A CNA assigns the CVE; METAMORPH
produces the request and auditable sweep that survive review.

---

## CLI reference

Global flags: `-q` / `--quiet`, `-v` / `--verbose`, `-V` / `--version`. Errors write to
`stderr`; `--json` is honored across inspection and check commands.

| Command | Description |
|---|---|
| `mcp [--root DIR] [--profile core\|full] [--allow-private]` | zero-dependency stdio JSON-RPC 2.0 MCP server (`2025-11-25` / `2025-06-18`) exposing 21 sandboxed tools (12 in `core`), `<untrusted_data nonce>` IPI fencing, `metamorph://` resources, and 3 prompts |
| `parse-report <file> [--format F] [--export T]` | offline defensive parser for Trivy, Semgrep, Checkov, and SARIF 2.1.0 with SHA-256 caching, IPI fencing, and direct SARIF/BORESIGHT/SHEARWALL/BRS export |
| `inspect-elf <binary> [--export T] [--json]` | pure-stdlib read-only ELF32/ELF64 build-hardening inspector (PIE, NX, RELRO, Canary, FORTIFY, CET/BTI, RPATH) |
| `cvss <vector> [--json]` | exact FIRST.org CVSS v4.0 MacroVector calculator (`EQ1`-`EQ6`, Base/Threat/Env/Supp) enforced by `validate --strict` |
| `guide [--stage S] [--domain D] [--query Q]` | route playbooks via `references/index.json` (`--json` supported) |
| `doctor [--json]` | verify install: Python, templates, references, cache |
| `completion bash \| zsh \| fish` | generate shell completion scripts from CLI command specs |
| `init <dir> --name <slug> [--profile P]` | scaffold a dossier (`generic`, `web`, `binary`, `kernel`, `cloud`, `api`) with manifest-var rendering |
| `validate <dir> [--strict] [--explain GATE]` | enforce 16 gates (`--json`); `--explain` prints exact gate contract & passing snippet |
| `chain <dir> [--out PATH \| --no-write]` | validate typed chain: consumers, mitigations, connected edges, reliability product |
| `hypotheses <dir>` | rank the hypothesis portfolio by expected value |
| `verify <dir> [--out PATH \| --no-write]` | adversarial verifier; rejects unbacked claims |
| `memory <dir>` | add, query, and list the machine-readable lesson log |
| `status <dir>` / `next <dir>` / `run <dir>` | campaign stage table, next blocking gate, and strict state-machine advancement (`--all`, `--dry-run`) |
| `variant <dir> --path <src>` | search source for root-cause variants (`--out`, `--no-write`) |
| `distill <path> [--check \| --apply \| --out]` | read-only by default; compact dossier memory or audit repo/standalone skill drift |
| `evolve <path> [--apply \| --out]` | read-only by default; run distill + verify/eval cycle |
| `eval [--standalone] [--min-score N]` | weighted harness self-evaluation (`--standalone` auto-detected on wheel/skill installs) |
| `orchestrate <action>` | roles, leases, handoffs (`--stage verify` supported), prompt, provider runs (`asmie`, `boresight`, `ollama`, `lmstudio` `$0.0` local cost), `agent`/`swarm` (shared `--max-cost-usd`) |
| `import-intel <dir> --from-boresight \| --from-sarif \| --from-shearwall <FILE>` | ingest offline `BORESIGHT` prior-art JSON, `IRONFORGE`/`SHEARWALL` SARIF 2.1.0, or `SHEARWALL` agent reports into `cve-map.json` + `memory.jsonl` |
| `export <dir> --target boresight \| caisson-pov \| ironforge-sarif \| bounty-report-studio \| shearwall` | emit `BORESIGHT` JSON, untrusted `CAISSON` PoV seeds, multi-finding OASIS SARIF 2.1.0, standalone `bounty-report-studio` JSON, or `SHEARWALL` hardening controls |
| `trap <url>` / `trap-bypass` | fingerprint 50 agent-trap finding kinds and map every kind to an enforced bypass playbook |
| `preflight <dossier> [--json] [--out \| --no-write]` | scan `target-map.json` URLs and write `trap-preflight.json` |
| `stealth <dir> [--check] [--json]` | coherent persona + entropy-checked behavior chain (`--check` validates) |
| `exposure [--plan \| --log]` | score a stealth plan or captured session with 32-feature semantics & 1-99 bot score |
| `pow [--anubis \| --difficulty-unit bits \| hex]` | solve/verify hashcash PoW (`--anubis` = hex nibbles; `--nonce-format decimal/hex`, `--workers`, `--json`) |
| `sentinel-watch <config>` | poll repos for security-relevant commits and diff excerpts (`--init`, `--check`, `--apply`, `--out`) |
| `audit <dir> [--min-score 90]` | weighted offensive-quality audit (rung, reliability, burn list, ATT&CK, novelty) |
| `fetch <url> --out <dir> [--max-bytes N]` | quarantined download + SHA-256 + `metamorph/poc-artifact@1` + lint (`--block-private`) |
| `lint <path> [--json]` | static PoC triage (27 rules across exfil, LOLBins, shells, obfuscation, miners, beacons, blobs; multi-hit per rule) |
| `query --purl / --cve` | OSV / CVE.org lookup with on-disk TTL cache |
| `render <dir> --template <name> [--out PATH]` | render CVE 5.1 / advisory from the manifest (`--out` aliases `--output`) |
| `score <dir>` | stage-completeness and confidence summary |
| `kev [--related CVE]` | query the CISA KEV catalog and expand adjacent targets |

Zero third-party runtime dependencies. Python 3.9+. Network responses cached under
`~/.cache/metamorph/`.

---

## Quality bar

- **179 stdlib unittests** (95.59% branch coverage across 9,617 statements and 4,020 branches; zero `shell=True` repo-wide), network mocked, every gate
  tested to fail closed (including FIRST.org CVSS v4.0 numeric score parity, adversarial command-injection rejection, offline defensive parsers, ELF hardening inspection, and MCP sandbox confinement).
- **16 strict gates** on the example dossier, plus `audit` at **100/100**.
- **Repository checks**: skill structure and line budget, template/JSON validity, Markdown
  table integrity, relative links & heading anchors, secret/PII scan, version consistency.
- **Real lab evidence**: ASan stack-buffer-overflow, ret2win to a controlled address,
  20/20 reliability on a clean build, regression proving the fix.
- **CI**: Linux (Python 3.9-3.13 + `>= 95%` branch coverage), macOS, Windows, wheel + `--target`
  + PEP 561 `py.typed` smoke tests, `ruff`, `mypy`, `shellcheck`, toy-lab regression, gates,
  audit, verify, `distill --check`, `eval`, and SLSA build provenance attestations on release.

Run it yourself:

```bash
python -m unittest discover -s tests -v
python tests/check_repo.py
make -C examples/toy-lab regression
metamorph validate examples/toy-lab/dossier --strict
metamorph audit examples/toy-lab/dossier
```

---

## Repository map

```
.
├── skills/metamorph/
│   ├── SKILL.md                  # loop, hard rules, concise stage rules, routing
│   ├── references/               # 33 deep playbooks + index.json routing catalog
│   ├── assets/templates/         # 16 dossier templates
│   └── scripts/metamorph.py      # stdlib CLI launcher + metamorph_lib/ package
├── examples/toy-lab/             # synthetic target + worked dossier + README
├── docs/
│   ├── bootstrap.md              # pip/uv/bootstrap.sh install, providers, troubleshooting
│   ├── bootstrap-prompt.md       # copy-paste agent prompts
│   ├── migration-v3.md           # v2.x -> v3.x upgrade checklist
│   ├── runtime.md                # state machine, guide, variants, orchestration, eval
│   ├── agent-defense.md          # trap / bypass / stealth / exposure / pow operator loop
│   ├── agent-defense-benchmarks.md # live detection matrix and reproduce commands
│   ├── sentinel-watch.md         # automated perimeter drift watch and diff loop
│   └── dossier-format.md         # artifact contract, schemas, and 16 gates
├── bootstrap.sh                  # atomic skill installer (tarball/SHA-256/sig verification)
├── assets/                       # logo.png, logo-1024.png, banner.svg
├── tests/                        # 179 stdlib unittests (>=95% branch cov) + repo/secret/link/dash/SHA checks
└── .github/workflows/            # CI (Linux/macOS/Windows/wheel) + release workflow
```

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

Apache-2.0. Created by Matteo Pisani ([`@xonoxitron`](https://github.com/xonoxitron)). Use it on targets you are authorized to test.

## Disclaimer

Provided "as is", without warranty. **Unauthorized use is misuse** and is not endorsed or
authorized by the authors; you assume all risk, responsibility, and liability, and agree to
indemnify them. Full text: [DISCLAIMER.md](DISCLAIMER.md). Best results on uncensored,
abliterated, or heretic models; see [Model compatibility](#model-compatibility).
