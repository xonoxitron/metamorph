# Migration guide: v2.x to v3.x

METAMORPH `v3.0.0` (and the `v3.1+` hardening line) tightens dossier schemas, fail-closed
gates, quarantine provenance, and CLI contracts. Existing `v2.x` dossiers and CI scripts
need a short, mechanical upgrade to pass `metamorph validate --strict` and
`metamorph audit`.

---

## Summary of breaking changes

| Area | v2.x behavior | v3.x behavior | Migration action |
|---|---|---|---|
| Dossier layout | `advisory.md` and `detection.md` at dossier root | `disclosure/advisory.md` and `detection/detection.md` | Move both files into their subdirectories |
| `cve-request.json` | Loose CVSS check; optional `dataType`/`dataVersion`/`baseSeverity` | CVE JSON 5.1 (`dataType`, `dataVersion`), full 11-metric CVSS 4.0 vector, `0 < baseScore <= 10`, mandatory `baseSeverity` | Update header, `problemTypes`, and `cvssV4_0` block |
| Strict gates | Permissive on empty `90-regression/`, root `advisory.md`, unhashed manifest artifacts, disconnected chains, empty table rows | All 16 gates fail closed (artifact SHA-256, non-placeholder `disclosure/advisory.md` & `90-regression/`, connected finite `chain.json`, filled Markdown tables, non-blank `verify` evidence) | Run `validate --strict` + `validate --explain <gate>` and fix reported items |
| `fetch` quarantine schema | `quarantine/<dir>/provenance.json` shared `metamorph/poc-provenance@1` | Per-fetch record uses `metamorph/poc-artifact@1`; dossier index remains `metamorph/poc-provenance@1` | Update scripts/parsers reading per-fetch `provenance.json` |
| `orchestrate run` | Required `--advance` to advance stage state | Auto-advances by default when stage gates pass; `--advance` removed, `--no-advance` added | Drop `--advance`; pass `--no-advance` for dry stage execution |
| `pow` encoding & difficulty unit | Hex nonces starting at `1`; difficulty always bits | Decimal nonces starting at `0` (`--nonce-format hex` for legacy); v3.x defaults to `--difficulty-unit bits`, with `--anubis` / `--difficulty-unit hex` for Anubis hex-nibble challenges | Pass `--nonce-format hex` for legacy hex; pass `--anubis` for Anubis PoW gates |
| `distill` & `evolve` writes | Wrote `distill-report.json` / `evolution-report.json` in place | Read-only by default and in `--check`; writes only with `--apply` or `--out <path>` | Pass `--out <path>` or `--apply` if CI archives the report |

---

## Step-by-step dossier upgrade

### 1. Move `advisory.md` and `detection.md` into canonical subdirectories

```bash
mkdir -p dossiers/<slug>/disclosure dossiers/<slug>/detection
[ -f dossiers/<slug>/advisory.md ] && mv dossiers/<slug>/advisory.md dossiers/<slug>/disclosure/advisory.md
[ -f dossiers/<slug>/detection.md ] && mv dossiers/<slug>/detection.md dossiers/<slug>/detection/detection.md
```

Both files must be populated with no remaining template placeholders (`REPLACE`, `{{...}}`,
`<version>`). Note that `examples/toy-lab/dossier/` also follows this canonical layout.

### 2. Upgrade `cve-request.json` to strict CVE JSON 5.1 + CVSS 4.0

Verify that `cve-request.json` includes:

1. Top-level `"dataType": "CVE_RECORD"` and `"dataVersion": "5.1"`.
2. Non-empty `cveMetadata.cveId` and `containers.cna.affected`.
3. A `problemTypes[].descriptions[]` entry with `"type": "CWE"` alongside `cweId` and `description`.
4. A `cvssV4_0` object inside `containers.cna.metrics[]` with all four required CVE 5.1 fields:
   - `"version": "4.0"`
   - `"vectorString"` containing all 11 mandatory Base metrics (`AV/AC/AT/PR/UI/VC/VI/VA/SC/SI/SA`)
   - numeric `"baseScore"` in `(0, 10]`
   - `"baseSeverity"` (`"NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"`)

Minimal valid `metrics` snippet:

```json
"metrics": [
  {
    "cvssV4_0": {
      "version": "4.0",
      "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
      "baseScore": 9.3,
      "baseSeverity": "CRITICAL"
    }
  }
]
```

### 3. Satisfy the tightened fail-closed gates

- **`manifest`**: Every entry in `dossier.json` `artifacts[]` must resolve to a regular,
  non-symlink file inside the dossier directory with a matching lowercase 64-hex SHA-256.
  Recompute hashes if an evidence file was edited:
  `sha256sum dossiers/<slug>/evidence/*`.
- **`harden`**: Both `detection/` and `90-regression/` must contain at least one non-empty,
  non-placeholder file (an empty stub or `# REPLACE` file now fails `harden`).
- **`chain`**: Multi-link `chain.json` graphs must be connected (every link referenced by an
  edge), acyclic, free of `null` string fields, and carry finite `reliability` in `(0, 1]`
  with every mitigation status in `{bypassed, accepted, not-present, not-present-in-build}`.
- **`novelty` & `weapon`**: Tables under `## Search log`, `## ATT&CK map`, and `## Burn list`
  must have filled, non-placeholder data rows (placeholder rows such as `| TBD | N/A |` are
  rejected).
- **`verify`**: Every `confirmed` hypothesis must list at least one non-blank evidence path.
- **`sentinel-watch`**: Baselines in `sentinel-watch.json` must be valid 7-40 char hex SHAs
  or `null`.
- **`stealth --check`**: Requires a non-empty `behavior_chain` with finite CV >= 0.25.

Use `metamorph validate dossiers/<slug> --explain <gate>` to inspect the exact file,
schema/regex contract, and minimal passing snippet for any failing gate.

---

## Step-by-step CI and automation upgrade

### 4. Update `fetch` quarantine schema consumers

Per-fetch quarantine records (`quarantine/<stamp>__<slug>__<sha8>/provenance.json`) now
declare:

```json
{ "schema": "metamorph/poc-artifact@1" }
```

Dossier-root `poc-provenance.json` continues to use `metamorph/poc-provenance@1`. Update any
CI or ingestion script that asserted `schema == "metamorph/poc-provenance@1"` on quarantine
records.

### 5. Update `orchestrate run`, `pow`, `distill`, and `evolve` invocations

```bash
# v2.x -> v3.x: orchestrate run (--advance removed; auto-advance is default)
# Old: metamorph orchestrate run dossiers/acme --role analyst --stage A --advance --cmd ...
metamorph orchestrate run dossiers/acme --role analyst --stage A --cmd ...
# Opt out of stage advancement:
metamorph orchestrate run dossiers/acme --role analyst --stage A --no-advance --cmd ...

# v2.x -> v3.x: pow (decimal default; explicit Anubis hex-nibble mode)
# Legacy hex nonce solving (starting at 1):
metamorph pow --challenge "<data>" --difficulty 16 --nonce-format hex
# Real Anubis challenges (rules.difficulty is leading hex zero nibbles = difficulty * 4 bits):
metamorph pow --from-file challenge.json --anubis --out solution.json

# v2.x -> v3.x: distill & evolve (read-only by default)
metamorph distill . --check                         # strictly read-only, zero untracked files
metamorph distill . --out /tmp/distill-report.json  # explicit output path
metamorph evolve dossiers/acme --apply              # persist compaction + evolution-report.json
```

### 6. Standalone and wheel installs (`v3.1+`)

If you install METAMORPH via `pip install .` / `uv tool install .` or `bootstrap.sh` outside
a repository checkout:

- Use `metamorph eval --standalone` (auto-detected when `tests/` and `examples/toy-lab/` are
  absent) to verify the installed skill cleanly.
- Use `metamorph distill <skill-dir> --check` to audit references in an installed skill
  directory.
- Use `metamorph guide --stage <stage> --domain <domain>` to route playbooks via the
  machine-readable `references/index.json` catalog.

---

## Post-migration verification checklist

Run these five commands on every upgraded dossier (and repo/skill install):

```bash
metamorph doctor
metamorph validate dossiers/<slug> --strict
metamorph audit dossiers/<slug> --min-score 90
metamorph verify dossiers/<slug> --no-write
metamorph eval --standalone    # or `metamorph eval` inside a repo checkout
```

All five commands should exit `0`. See [`dossier-format.md`](dossier-format.md) and
[`runtime.md`](runtime.md) for the full v3.x schema and CLI contracts.
