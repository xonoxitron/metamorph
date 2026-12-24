# Evidence standard: the chain of custody

A dossier is only as strong as its weakest citation. This file defines what counts as
evidence, how it is stored, and how a reviewer re-runs it.

---

## 1. What counts as evidence

| Tier | Example | Weight |
|---|---|---|
| **E1, executed** | command + captured output + environment hash + timestamp | strongest |
| **E2, artifact** | fetched file, build binary, patch, logs, hashed and stored | strong |
| **E3, cited** | vendor advisory, CVE record, commit URL, line of source | supporting |
| **E4, inferred** | reasoning from E1-E3 without direct run | hypothesis only |

Every claim in every artifact is tagged with its tier. "Exploitable" without E1 is E4.
"Affected version" without E2/E3 is a guess.

---

## 2. Hashing and naming

- SHA-256 for every fetched artifact, build output, firmware image, and PoC.
- Record the hash **at fetch time**, in the same transaction as the download.
- Artifact naming: `YYYY-MM-DDTHHMMSSZ__<slug>__<sha256[:8]>/` (8-char hex prefix)
- Never edit an artifact. Derived files go in `derived/` with their own hashes.
- Per-fetch `quarantine/<dir>/provenance.json` uses schema `metamorph/poc-artifact@1`;
  dossier-root `poc-provenance.json` indexes all artifacts under `metamorph/poc-provenance@1`.
- The dossier's `dossier.json` carries a manifest: artifact → hash → source → stage.

```json
{"artifacts": [
  {"path": "quarantine/2026-12-20T101500Z__acme-poc__a1b2c3d4/artifact",
   "sha256": "a1b2c3d4...e1", "source": "https://...", "stage": "T",
   "fetched_at": "2026-12-20T10:15:00Z"}
]}
```

---

## 3. Reproducibility contract

For every experiment, record:

1. **Environment:** OS, arch, kernel, libc, compiler + flags, package versions, container
   image digest, VM hash.
2. **Input:** exact bytes, file, or request, stored, not described.
3. **Command:** the literal command line.
4. **Output:** raw stdout/stderr/backtrace, not a summary.
5. **Date/time:** UTC, ISO-8601.
6. **Result:** pass/fail plus the observable.

If a reviewer cannot reproduce it from the dossier alone, it is not evidence, it is an
anecdote with formatting.

---

## 4. Confidence rubric

| Level | Meaning | Typical basis |
|---|---|---|
| **high** | reproduced from a clean snapshot, ≥ 20 runs, production mitigations, root cause confirmed at the sink | E1 + E2 |
| **medium** | reproduced, fewer runs or non-production mitigations, or root cause partially inferred | E1 + E3 |
| **low** | single run, lab-specific, or inferred from a diff without a live repro | E1 partial or E4 |

Confidence attaches to **claims**, not to the dossier as a whole. A dossier can be
high-confidence on the crash and low-confidence on exploitability, say so.

Never omit the level. Never round up.

---

## 5. Anti-fabrication rules

1. Do not paste output you did not capture. If a command failed, show the failure.
2. Do not "reconstruct" a backtrace from memory. Re-run and capture.
3. Do not label a PoC's output as your run. Attribute prior art.
4. Do not cite a CVE by number without checking the record resolves and matches.
5. Do not claim a version is affected without a range check or a live test.
6. If a source was blocked (403/429), record "blocked", not "no results."
7. Synthetic material is labeled **SYNTHETIC** in the artifact title and first paragraph.

---

## 6. Negative results are first-class

"Known CVE maps, PoC reproduces, no variant found, fix complete" is a valid, useful output.
Record it with the same rigor: queries, dates, versions, why the fix is believed complete.
An honest negative saves the next operator a week.

---

## 7. Review checklist (run before `validate --strict`)

- [ ] Every artifact has a hash and a source or a build command
- [ ] Every claim cites a tier and an artifact
- [ ] Root cause is one falsifiable sentence with file:line or offset
- [ ] Reproducer runs from a clean snapshot in the recorded environment
- [ ] Reliability has N and a distribution
- [ ] Novelty log has source, query, timestamp, result for every entry
- [ ] Nearest-prior-art table is filled or explicitly "none found"
- [ ] CVE JSON validates; CVSS vector parses
- [ ] Synthetic/third-party material labeled
- [ ] No real credentials, client data, or personal information anywhere in the dossier

---

## 8. Storage layout

```
dossiers/<slug>/
├── dossier.json                # manifest (metamorph/dossier@1)
├── 00-scope.md … retro.md      # stage artifacts (M through H)
├── quarantine/                 # Stage T artifacts (immutable: artifact, provenance.json, lint.txt)
├── lab/                        # compose file, harness, reproducers, build scripts
├── evidence/                   # captured outputs, backtraces, pcaps
├── disclosure/                 # advisory.md, vendor reports, timeline
├── detection/                  # detection.md, Sigma / YARA rules (separate from regression)
└── 90-regression/              # automated regression tests
```

One directory, self-contained, tar-able for review. The manifest is the index; nothing
lives outside it.
