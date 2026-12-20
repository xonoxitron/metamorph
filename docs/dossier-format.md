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
| `scope` | `00-scope.md` non-template; `target-map.json` parses with ≥1 component | scaffold text remains |
| `intel` | `cve-map.json` parses; matches or explicit `no_match` present | empty map |
| `provenance` | `poc-provenance.json` parses; every artifact has 64-hex sha256 + source | missing hash/source |
| `rootcause` | `root-cause.md` has a non-template Statement | scaffold text remains |
| `validation` | `lab-validation.md` records environment, reproducer, reliability | missing sections |
| `novelty` | `novelty-dossier.md` has ≥6 logged queries across ≥3 sources and a verdict | short log |
| `disclosure` | `cve-request.json` parses; has cveMetadata + affected versions | invalid JSON / missing fields |

`--strict` additionally requires `detection/` and `90-regression/` to be non-empty, and
rejects any artifact whose `lint.verdict` is `malicious` without a note.

## Rules

1. **Immutable evidence.** Fetched artifacts are never edited; derived files go in `derived/`.
2. **One dossier per target-build.** Different builds are different dossiers.
3. **Templates are scaffolds.** Placeholder text (`REPLACE`, `<...>`) fails validation.
4. **Negative results are valid.** A complete dossier can end in "no variant found."
5. **No secrets.** No credentials, tokens, client data, or personal information.
