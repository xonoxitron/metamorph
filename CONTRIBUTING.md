# Contributing

METAMORPH is a playbook repository. Contributions are judged by one question: **would an
operator run this at 03:00 on an engagement?**

## What we want

- New **query recipes** with real endpoints, parameters, and rate-limit notes.
- New **exploit archetypes**: bug class → primitive → strategy → mitigation matrix.
- New **target-class profiles** (kernel, firmware, mobile, cloud, supply chain).
- **Templates** that make a gate harder to fake.
- **CLI improvements** that enforce a gate mechanically.
- Corrections: wrong endpoint, stale parameter, misleading technique.

## What we reject

- Filler prose, vendor marketing, "could potentially" claims.
- Weapons, payloads, or live-target tooling in the public repo.
- Unlabeled third-party work.
- Anything requiring real credentials, client data, or personal information.
- Instructions that break program scope or disclosure norms.

## Style

- Imperative, operator voice. Commands that run. Endpoints that answer.
- One idea per paragraph; tables over prose for matrices.
- Every technique names its **detection surface** where relevant.
- Reference files: markdown, no images unless they carry information.
- No emoji in reference files. README may use badges.

## CLI changes

- Stdlib only. Python 3.9+.
- Every new gate needs a test that fails closed and a test that passes.
- Network calls: cached, time-bounded, and mockable (`_fetch_bytes`, `cached_json`).
- No command may execute a fetched artifact.

## Process

1. Fork, branch (`feat/<topic>`), commit.
2. `python -m unittest discover -s tests -v` must pass.
3. `python tests/check_repo.py` must pass.
4. `python skills/metamorph/scripts/metamorph.py validate examples/toy-lab/dossier --strict`
   must pass.
5. Open a PR describing the operator problem it solves.

## Security

Do not open a public issue for a vulnerability in the tooling. See `SECURITY.md`.
