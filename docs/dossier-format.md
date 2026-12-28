# Dossier format

A dossier is a self-contained directory produced by `metamorph init` (optionally tailored
with `--profile generic|web|binary|kernel|cloud|api`) and completed through the nine stages.
`metamorph validate` enforces the contract (`--explain <gate>` prints the exact requirement
and minimal passing snippet for any gate); this document explains it.

## Layout

```
dossiers/<slug>/
├── dossier.json                 # manifest: name, target, stage status, history, artifact hashes
├── 00-scope.md                  # M
├── target-map.json              # M
├── cve-map.json                 # E
├── poc-digest.md                # T
├── poc-provenance.json          # T (dossier-level artifact index)
├── root-cause.md                # A
├── hypotheses.json              # M2 (model)
├── lateral-log.md               # M (ideation ledger, optional but recommended)
├── chain.json                   # O (typed chain, required for strict)
├── orchestration.json           # roles, stage ownership, leases (multi-agent)
├── agents.jsonl                 # agent command runs: exit, time, log path
├── agents/                      # per-step tool transcripts and provider replies
├── handoffs.jsonl               # from/to, stage, summary, evidence, open_questions
├── memory.jsonl                 # machine-readable lessons and dead ends
├── verifier-report.json         # adversarial verifier output
├── trap-report.json             # single-target trap scan (optional)
├── trap-preflight.json          # automatic trap scan before orchestration
├── lab-validation.md            # O
├── lab/                         # O (reproducers, harnesses, build scripts)
├── evidence/                    # O (raw sanitizer/debugger captures, logs)
├── novelty-dossier.md           # R
├── weaponization.md             # P (weapon track)
├── cve-request.json             # P (disclosure track, CVE JSON 5.1)
├── disclosure/                  # P (advisory.md, vendor reports, timeline)
│   └── advisory.md              # scaffolded by init; re-rendered by render
├── detection/                   # H (detection.md, Sigma/YARA rules)
│   └── detection.md             # scaffolded by init
├── 90-regression/               # H (automated regression tests)
├── retro.md                     # H (post-engagement retrospective)
└── quarantine/                  # T (immutable fetched artifacts: <stamp>__<slug>__<sha8>/)
    └── <dir>/
        ├── artifact             # raw fetched bytes (literal filename, never executed)
        ├── provenance.json      # per-fetch metadata (metamorph/poc-artifact@1)
        └── lint.txt             # static lint findings
```

## Manifest

```json
{
  "schema": "metamorph/dossier@1",
  "name": "acme-gw",
  "created": "2026-12-20T10:00:00Z",
  "tool_version": "3.4.0",
  "target": {"name": "Acme Gateway", "build": "4.2.1"},
  "stages": {
    "M": "complete",
    "E": "complete",
    "T": "in-progress",
    "A": "pending",
    "M2": "pending",
    "O": "pending",
    "R": "pending",
    "P": "pending",
    "H": "pending"
  },
  "artifacts": [{"path": "evidence/asan.txt", "sha256": "...", "stage": "O", "source": "lab"}],
  "verdict": {"result": "novel-candidate", "confidence": "medium"},
  "exploit": {"rung": 2, "reliability": "20/20", "primitive": "oob_write"},
  "history": [{"stage": "M", "at": "2026-12-20T10:05:00Z", "action": "complete"}]
}
```

Stage status values: `pending | in-progress | complete | blocked | skipped` (with reason).

## Runtime and dossier schema registry

| Schema ID | File / command | Role |
|---|---|---|
| `metamorph/dossier@1` | `dossier.json` (`init`, `run`) | Campaign manifest, stage state, history, verdict, exploit metadata |
| `metamorph/target-map@1` | `target-map.json` | Target build, component inventory, surfaces (`base_url`, `endpoint`), invariants, mitigations |
| `metamorph/cve-map@1` | `cve-map.json` | Known-CVE queries, matches, `no_match` entries, and `kev_sweep` |
| `metamorph/poc-provenance@1` | `poc-provenance.json` | Dossier-root index of harvested PoC artifacts (`{"schema": ..., "artifacts": [...]}`) |
| `metamorph/poc-artifact@1` | `quarantine/<dir>/provenance.json` (`fetch`) | Single fetched artifact metadata (`artifact`, 8-char hash dir, `content_type`, `http_status`, `lint.findings` as `{rule, severity, line, sample}`) |
| `metamorph/hypotheses@1` | `hypotheses.json` | Testable hypotheses with primitive, oracle, strategy, and EV scoring fields |
| `metamorph/chain@1` | `chain.json` | Typed chain links, mitigations, edges, and link reliability |
| `metamorph/chain-report@1` | `chain-report.json` (`chain`) | Chain validation errors and aggregate reliability product |
| `metamorph/orchestration@1` | `orchestration.json` (`orchestrate init`) | Multi-agent roles, stage ownership, and active leases |
| `metamorph/variant-candidates@1` | `variant-candidates.json` (`variant`) | Source variant search queries, counts, and matched locations |
| `metamorph/verifier-report@1` | `verifier-report.json` (`verify`) | Strict gate summary and adversarial verifier vetoes |
| `metamorph/distill-report@1` | `distill-report.json` (`distill`) | Dossier memory compaction or repository reference-drift report |
| `metamorph/trap-report@1` | `trap-report.json` (`trap`) | Single-target trap findings, probes, score, and verdict |
| `metamorph/trap-preflight@1` | `trap-preflight.json` (`preflight`) | Multi-URL dossier preflight scan and operator `acknowledged` flag |
| `metamorph/trap-bypass@1` | `trap-bypass.json` (`trap-bypass`) | Per-finding bypass playbook mapping and coverage ratio |
| `metamorph/stealth-plan@1` | `stealth-plan.json` (`stealth`) | Coherent persona, entropy-checked behavior chain, window budget, rotation, and phases |
| `metamorph/exposure-report@1` | `exposure-report.json` (`exposure`) | Feature summary, risk findings, outlook band, and 1-99 bot-score estimate |
| `metamorph/pow-solution@1` | `pow-solution.json` (`pow`) | Proof-of-work challenge nonce, digest, attempts, and elapsed time |
| `metamorph/sentinel-watch@1` | `sentinel-watch.json` (`sentinel-watch`) | Tracked repositories, baselines, keyword lists, and `enabled` flags |
| `metamorph/defensive-report@1` | `parse-report` / `metamorph_parse_defensive_report` | Offline normalized Trivy, Semgrep, Checkov, or SARIF 2.1.0 findings with SHA-256 cache & IPI fence |
| `metamorph/elf-hardening@1` | `inspect-elf` / `metamorph_inspect_elf_hardening` | Pure-stdlib ELF32/ELF64 build-hardening report (PIE, NX, RELRO, Canary, FORTIFY, CET/BTI, RPATH) |
| `metamorph/sentinel-watch-report@1` | `sentinel-watch-report.json` (`sentinel-watch --out`) | Security-relevant commit hits, file lists, and diff excerpts |
| `metamorph/reference-index@1` | `skills/metamorph/references/index.json` (`guide`) | Machine-readable routing catalog for all 33 reference playbooks |
| `metamorph/intel-import@1` | `import-intel --from-boresight / --from-sarif / --from-shearwall` | Offline ingestion summary for `BORESIGHT` prior-art bundles, OASIS SARIF 2.1.0 reports, and `SHEARWALL` agent reports merged into `cve-map.json` + `memory.jsonl` |
| `xonoxitron.metamorph.prior-art.v1` | `export --target boresight` | Bidirectional offline prior-art, KEV/CVE variant, and finding bundle for `xonoxitron/boresight` |
| `xonoxitron.caisson.pov-seed.v1` | `export --target caisson-pov` | Untrusted PoV mutation seed (`untrusted_pov_input_only: true`, `no_ai_authored_specs: true`) for `xonoxitron/caisson` |
| OASIS SARIF `2.1.0` | `export --target ironforge-sarif` | Multi-finding SARIF 2.1.0 report (`partialFingerprints`, `ruleIndex`, `security-severity`, exact CVSS 4.0) for `xonoxitron/ironforge` and `xonoxitron/boresight` |
| `xonoxitron.shearwall.hardening-controls.v1` | `export --target shearwall` | Purple-team defensive hardening control mappings (`CWE` -> `SHEARWALL` profiles/domains) for `xonoxitron/shearwall` |
| `bounty-report-studio` report JSON | `export --target bounty-report-studio` | Schema-valid disclosure report JSON for standalone companion `xonoxitron/bounty-report-studio` |

## Gates

| Gate | Mechanically checked | Fails when |
|---|---|---|
| `manifest` | `dossier.json` parses; every declared `artifacts[]` entry exists inside the dossier (non-symlink) and matches its SHA-256 | missing/invalid manifest, escaped/missing artifact, or SHA-256 mismatch |
| `scope` | `00-scope.md` non-template; authorization reference has a value | scaffold text remains |
| `map` | `target-map.json` parses with ≥1 component | no components |
| `intel` | `cve-map.json` parses; matches or explicit `no_match`; KEV sweep recorded | empty map or missing KEV |
| `provenance` | `poc-provenance.json` parses; every artifact has 64-hex sha256 + source | missing hash/source |
| `rootcause` | `root-cause.md` has a non-template Statement | scaffold text remains |
| `hypotheses` | `hypotheses.json` (or `hypotheses.jsonl`) has at least one statement | missing or empty |
| `validation` | `lab-validation.md` records environment, reproducer, reliability | missing sections |
| `novelty` | `novelty-dossier.md` has ≥6 logged queries across ≥3 distinct sources (≥3 query families as qualitative rubric) and a verdict | short log or placeholders |
| `disclosure` | `cve-request.json` parses as CVE JSON 5.1 (`"dataType": "CVE_RECORD"`, `"dataVersion": "5.1"`) with `cveMetadata.cveId` + `affected`; `disclosure/advisory.md` (when present) is non-empty and free of placeholders | invalid JSON, missing fields, or scaffolded advisory |
| `harden` (strict) | Both `detection/` and `90-regression/` contain at least one non-empty, non-placeholder file | either directory is empty or contains only scaffold/placeholder files |
| `weapon` (strict) | `weaponization.md` has a populated burn list and ATT&CK map, no placeholders | missing either or placeholders |
| `reliability` (strict) | `Success rate: X/N` with `N >= 20` and `0 < X <= N` | N < 20, invalid ratio, or absent |
| `cvss` (strict) | Full FIRST.org CVSS 4.0 vector (`AV/AC/AT/PR/UI/VC/VI/VA/SC/SI/SA` + optional Threat/Env/Supp), `0 < baseScore <= 10`, numeric parity (`abs(baseScore - computed) <= 0.1`), and exact `baseSeverity` parity in `cve-request.json` | malformed vector, score mismatch against FIRST.org MacroVector calculation, or `baseSeverity` mismatch |
| `chain` (strict) | `chain.json` validates: consumers, mitigations, connected acyclic edges, finite reliability | missing, cycle, disconnected links, unhandled mitigation, or low reliability |
| `traps` (strict) | `trap-preflight.json` covers target URLs; no unacknowledged suspicious or likely verdict | missing, uncovered URL, unacknowledged trap |

The non-strict run checks the first ten; `--strict` adds the last six (**16 gates**).
`metamorph audit <dir>` is the independent offensive-quality score (rung, reliability, burn
list, ATT&CK, detections, novelty sweep) and defaults to a 90/100 ship threshold.

## Rules

1. **Immutable evidence.** Fetched artifacts are never edited; derived files go in `derived/`.
2. **One dossier per target-build.** Different builds are different dossiers.
3. **Templates are scaffolds.** Placeholder text (`REPLACE`, `<...>`) fails validation.
4. **Negative results are valid.** A complete dossier can end in "no variant found."
5. **No secrets.** No credentials, tokens, client data, or personal information.
