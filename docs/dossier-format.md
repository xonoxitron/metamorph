# Dossier format

A dossier is a self-contained directory produced by `metamorph init` and completed through
the nine stages. `metamorph validate` enforces the contract; this document explains it.

## Layout

```
dossiers/<slug>/
├── dossier.json                 # manifest: name, target, stage status, artifact hashes
├── 00-scope.md                  # M
├── target-map.json              # M
├── cve-map.json                 # E
├── poc-digest.md                # T
├── poc-provenance.json          # T
├── root-cause.md                # A
├── hypotheses.json              # M (model)
├── lateral-log.md               # M (ideation ledger, optional but recommended)
├── chain.json                   # O (typed chain, required for strict)
├── orchestration.json           # roles, stage ownership, leases (multi-agent)
├── agents.jsonl                 # agent command runs: exit, time, log path
├── agents/                      # per-step tool transcripts
├── handoffs.jsonl               # from/to, stage, summary, evidence
├── memory.jsonl                 # machine-readable lessons and dead ends
├── verifier-report.json         # adversarial verifier output
├── trap-report.json             # honeypot and agent-trap scan (optional)
├── trap-preflight.json          # automatic trap scan before orchestration
├── lab-validation.md            # O
├── novelty-dossier.md           # R
├── weaponization.md             # P (weapon track)
├── cve-request.json             # P (disclosure track)
├── disclosure/                  # P (reports, timeline)
├── detection/                   # H
├── 90-regression/               # H
└── quarantine/                  # T (immutable fetched artifacts)
```

## Manifest

```json
{
  "schema": "metamorph/dossier@1",
  "name": "acme-gw",
  "created": "2026-12-20T10:00:00Z",
  "target": {"name": "Acme Gateway", "build": "4.2.1"},
  "stages": {"M": "complete", "E": "complete", "T": "in-progress"},
  "artifacts": [{"path": "...", "sha256": "...", "stage": "T", "source": "..."}],
  "verdict": {"result": "novel-candidate", "confidence": "medium"}
}
```

Stage status values: `pending | in-progress | complete | blocked | skipped` (with reason).

## Gates

| Gate | Mechanically checked | Fails when |
|---|---|---|
| `manifest` | `dossier.json` parses | missing/invalid manifest |
| `scope` | `00-scope.md` non-template; authorization reference has a value | scaffold text remains |
| `map` | `target-map.json` parses with ≥1 component | no components |
| `intel` | `cve-map.json` parses; matches or explicit `no_match`; KEV sweep recorded | empty map or missing KEV |
| `provenance` | `poc-provenance.json` parses; every artifact has 64-hex sha256 + source | missing hash/source |
| `rootcause` | `root-cause.md` has a non-template Statement | scaffold text remains |
| `hypotheses` | `hypotheses.json` has at least one statement | missing or empty |
| `validation` | `lab-validation.md` records environment, reproducer, reliability | missing sections |
| `novelty` | `novelty-dossier.md` has ≥6 logged queries across ≥3 sources and a verdict | short log |
| `disclosure` | `cve-request.json` parses; has cveMetadata + affected versions | invalid JSON / missing fields |
| `harden` (strict) | `detection/` and `90-regression/` non-empty | either empty |
| `weapon` (strict) | `weaponization.md` has a burn list and an ATT&CK map, no placeholders | missing either |
| `reliability` (strict) | `Success rate: X/N` with N ≥ 20 | N < 20 or absent |
| `cvss` (strict) | `CVSS:4.0/AV:...` vector present in `cve-request.json` | absent |
| `chain` (strict) | `chain.json` validates: consumers, mitigations, edges, reliability | missing, cycle, unhandled mitigation, low reliability |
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
