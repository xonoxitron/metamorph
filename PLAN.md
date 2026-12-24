# METAMORPH: Offensive Implementation Plan (v2)

> **Archived:** Historical v0.1.0 design plan, superseded by v3.0.0
> [`docs/runtime.md`](docs/runtime.md) and [`docs/dossier-format.md`](docs/dossier-format.md).
> Retained for design history; see `README.md` and `SKILL.md` for the active contract.

- **Status:** Archived historical v0.1.0 build plan (superseded by v3.0.0)
- **Repository:** `xonoxitron/metamorph` (public)
- **License:** Apache-2.0
- **Default branch:** `main`
- **Positioning:** An Agent Skill + operator CLI for **zero-day finding and exploitation**:
  map a target to the known-CVE corpus, harvest and dissect public PoCs, reverse the root
  cause, forge a **novel exploit**, and **rule it out as a brand-new CVE** with a
  duplicate-proof dossier. Written for the tradecraft level of an advanced persistent
  threat operator, not for a scanner.

---

## 0. Plan review: what v1 got wrong

| # | v1 flaw | Consequence | v2 correction |
|---|---------|-------------|---------------|
| 1 | Treated the job as "vulnerability research + disclosure paperwork" | Produces analysts, not operators | Loop is centered on **exploitability**: every stage feeds a primitive, a strategy, and a reliability number |
| 2 | No exploit-development stage | "Validated" meant "it crashed" | Explicit primitive → strategy → weapon ladder (crash → control → arbitrary R/W → code execution → post-exploitation) |
| 3 | No weaponization or OPSEC layer | Nothing about loaders, evasion, C2, persistence, attribution | `references/weaponization-and-opsec.md`, APT-grade, ATT&CK-mapped |
| 4 | PoC handling was "fetch and hash" | Public PoCs are themselves attack surface (npm postinstall, `curl \| bash`, miner payloads) | Quarantine + static triage + IOC extraction + rebuild-from-source rule; **never execute a fetched PoC on the host** |
| 5 | Novelty gate was one paragraph | "Novel" could be claimed without a corpus or a search log | Hard gate: ≥6 logged queries across ≥3 distinct sources (≥3 query families as qualitative rubric), nearest-prior-art table, timestamped search log, confidence rubric |
| 6 | Tone was vendor-neutral and safe | Not built for the operator who writes the CVE | Doctrine-first, adversary-mindset language, explicit "assume the patch is incomplete" stance |
| 7 | No target-class depth | Web-only thinking | Per-class playbooks: kernel/hypervisor, browser/JS engine, embedded/firmware, mobile, cloud/SaaS, supply chain, protocol/parser, web/API |
| 8 | CLI was a scaffold | No enforcement | `validate` enforces stage gates mechanically; `lint` scans fetched PoCs for weaponized payload patterns |
| 9 | No detection/regression output | Exploit dies with the engagement | Harden stage ships Sigma/YARA + patch-level regression tests, the operator's proof the fix is real |
| 10 | No stall protocol | Operators fossilize on dead lanes (a known failure mode) | Timebox + kill criteria per stage; "pivot, don't pray" rule |

**Verdict:** v1 was a research assistant. v2 is a zero-day pipeline. Build v2.

---

## 1. Operator profile (who this skill is built for)

An operator running an authorized engagement who needs to answer, in order:

1. What is this target, exactly, build, version, patch level, reachable surface?
2. Which known CVEs already land here, and what did their PoCs actually prove?
3. Where is the **incomplete fix**, the unpatched fork, the variant the CVE missed?
4. Can I turn the bug into a primitive, and the primitive into reliable execution?
5. Is it already known? If not, what is the smallest, strongest CVE dossier that survives CNA review?
6. How does the exploit get delivered, survive EDR, and persist, and what burns it?

Skill scope is deliberately offensive end-to-end; the **public repo ships no weaponized
binary and no live-target tooling**, because the value is the method, not the payload.

---

## 2. The METAMORPH loop (v2)

Nine stages. Each stage has an artifact, a gate, a timebox, and a kill criterion.
A stage that cannot pass its gate blocks every downstream claim.

| Stage | Operator action | Artifact | Gate |
|---|---|---|---|
| **M · Map** | Scope/authorization, build fingerprint, component inventory (SBOM), attack-surface graph, trust boundaries, attacker-controlled inputs, invariants | `00-scope.md`, `target-map.json` | Every claim has a version/build/endpoint citation |
| **E · Enumerate** | purl/CPE resolution, version-range matching across NVD/OSV/GHSA/CVE.org/KEV/EPSS/vendor/distro trackers | `cve-map.json` | Every match records source, range, and confidence |
| **T · Trace** | Harvest every public PoC, patch, test, write-up, nuclei template, Metasploit module; quarantine with hashes and provenance; static triage | `poc-digest.md`, `poc-provenance.json` | No artifact enters without SHA-256 + source URL + fetch timestamp + lint result |
| **A · Analyze** | Source and binary diff of vulnerable→fixed; root-cause reconstruction; sink trace; incomplete-fix detection; variant sweep across forks and sibling products | `root-cause.md` | Root cause stated as a falsifiable sentence with file/line or offset evidence |
| **M · Model** | Hypothesis with expected behavior, reachability proof, primitive class, mitigation map, metamorphic/differential oracle, exploit strategy | `hypotheses.json` | Hypothesis names the exact check, input, and observable |
| **O · Observe** | Isolated lab; sanitizer/debugger runs; primitive proof; strategy execution; reliability measured over N runs; impact and CVSS 4.0 | `lab-validation.md` | Reproducer is minimal, deterministic or statistically characterized, and reruns from a clean snapshot |
| **R · Rule out** | Duplicate sweep: CVE/OSV/GHSA/KEV/vendor advisories/commits/Exploit-DB/Metasploit/nuclei/Sploitus/Vulners/oss-security + nearest-prior-art analysis | `novelty-dossier.md` | ≥6 logged queries across ≥3 distinct sources (≥3 query families as qualitative rubric), timestamped log, explicit closest prior art |
| **P · Prepare** | Two tracks: (a) weaponization package, delivery, loader, evasion, C2, persistence, ATT&CK mapping, OPSEC burn list; (b) CVE request in CVE 5.1 JSON + vendor report + advisory + timeline | `weaponization.md`, `cve-request.json`, `disclosure/` | Weapon package declares its detection surface; CVE request has affected/fixed versions and CWEs |
| **H · Harden** | Regression tests, Sigma/YARA detections, patch verification, retro, follow-up hypotheses | `90-regression/`, `detection/`, `retro.md` | Fix verified against the original reproducer; detections fire on vulnerable build only |

### Kill-chain alignment

| METAMORPH | ATT&CK tactic it serves |
|---|---|
| M, E | Reconnaissance · Resource Development |
| T, A | Resource Development · Collection (intel) |
| M (Model), O | Weaponization · Execution |
| P (weapon) | Initial Access · Defense Evasion · Persistence · C2 · Lateral Movement |
| R | (CVE assignment pipeline) |
| H | Defense Evasion validation · Detection engineering |

---

## 3. Repository layout

```text
metamorph/
├── README.md                    # doctrine, loop, gates, quick start
├── PLAN.md                      # this file
├── LICENSE                      # Apache-2.0
├── SECURITY.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── CHANGELOG.md
├── .gitignore
├── .github/workflows/ci.yml     # tests + skill lint + link check
├── skills/metamorph/
│   ├── SKILL.md                 # <500 lines, progressive disclosure
│   ├── references/
│   │   ├── methodology.md
│   │   ├── target-profiling.md
│   │   ├── vulnerability-intel.md
│   │   ├── poc-forensics.md
│   │   ├── patch-diffing.md
│   │   ├── exploit-development.md
│   │   ├── lab-and-harness.md
│   │   ├── weaponization-and-opsec.md
│   │   ├── novelty-and-cve.md
│   │   ├── evidence-standard.md
│   │   └── detection-and-hardening.md
│   ├── assets/templates/        # 14 dossier templates
│   └── scripts/metamorph.py     # stdlib-only CLI
├── tests/                       # unittest, mocked network
├── examples/toy-lab/            # synthetic vulnerable target + full dossier
└── docs/dossier-format.md
```

---

## 4. CLI contract (stdlib only, no deps)

| Command | Function |
|---|---|
| `init <dir> --name <slug>` | Scaffold dossier from templates + manifest |
| `validate <dir> [--strict]` | Enforce stage and novelty gates; non-zero exit on failure |
| `fetch <url> --out <dir>` | Quarantined fetch: SHA-256, size, content-type, provenance JSON, weaponized-pattern lint |
| `lint <path>` | Static PoC triage: `curl\|bash`, `eval`, base64 blobs, miner/beacon indicators |
| `query --purl/--cpe/--cve` | OSV + NVD lookup with on-disk cache and rate-limit backoff |
| `render <dir> --template <t>` | Render CVE 5.1 / advisory / vendor report from `dossier.json` |
| `score <dir>` | Exploitability + novelty confidence score from recorded evidence |

Every network call cached under `~/.cache/metamorph/`; every fetch logged.

---

## 5. Execution sequence

1. Scaffold governance files, license, ignore rules.
2. Write `README.md` (doctrine-first) and `SKILL.md` (hard rules + loop).
3. Write the eleven reference playbooks, this is the product.
4. Add 14 dossier templates and the JSON artifact schemas.
5. Implement CLI + mocked unit tests; all tests green.
6. Build the synthetic toy lab (**one deliberate bug**, clearly labeled), run it under
   ASan, capture **real** output into a fully worked example dossier.
7. CI: tests, skill-structure lint, template/JSON validity, link check, secret scan.
8. `git init` → commit → `gh repo create xonoxitron/metamorph --public --source=. --push`.
9. Set description + topics, tag `v0.1.0`, verify README and CI on the remote.

## 6. Acceptance criteria

- README reads as an operator's doctrine, not a library README.
- SKILL.md stays under 500 lines and every stage has a gate.
- Every reference file is actionable: commands, endpoints, queries, archetypes, no filler.
- CLI passes tests; `validate` fails a dossier missing a novelty search log.
- Toy lab reproduces under ASan from a clean build; dossier matches real captured output.
- Repo public, CI green, tagged.
