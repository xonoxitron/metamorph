# Changelog

All notable changes to METAMORPH are documented here. Format: Keep a Changelog; versioning:
SemVer.

## [0.1.0] — 2026-12-20

### Added

- `SKILL.md`: the nine-stage METAMORPH loop with hard gates, stage checklists, stall
  protocol, and reference routing.
- Eleven reference playbooks: methodology, target profiling, vulnerability intel, PoC
  forensics, patch diffing, exploit development, lab and harness, weaponization and OPSEC,
  novelty and CVE, evidence standard, detection and hardening.
- Fourteen dossier templates covering scope through retro, plus CVE 5.1 and advisory drafts.
- `metamorph.py` CLI (stdlib only): `init`, `validate`, `fetch`, `lint`, `query`, `render`,
  `score`.
- Quarantined PoC fetch with SHA-256 provenance and weaponized-pattern lint.
- Mechanical novelty gate: ≥6 logged queries across ≥3 sources, nearest-prior-art table.
- Synthetic toy lab (`morphd`) with a deliberate CWE-121 bug, ASan evidence, ret2win
  demonstration, 20/20 reliability run, fixed build, regression, and Sigma/YARA detections.
- A fully worked example dossier that passes `validate --strict` (10/10 gates).
- CI: unit tests, JSON validity, skill structure, relative links, secret scan, toy-lab
  regression, dossier gates.

### Security

- The CLI never executes fetched artifacts.
- The public repository ships no weaponized payload.

## [Unreleased]

- `DISCLAIMER.md`: full responsibility discharge (no warranty, assumption of risk, misuse,
  liability limitation, indemnity, export control, third-party material, severability).
- README: disclaimer callout, model-compatibility guidance for uncensored / abliterated /
  heretic models, and a closing disclaimer section.
- SKILL.md: operator-responsibility rule and a model-fit note.
- Additional target-class profiles and exploit archetypes.
- Optional NVD/OSV key handling and richer cache metadata.
