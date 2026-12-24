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
- Weaponized exploit payloads or unauthorized exploitation tooling in the public repo.
- Unlabeled third-party work.
- Anything requiring real credentials, client data, or personal information.
- Instructions that break program scope or disclosure norms.

## Style

- Imperative, operator voice. Commands that run. Endpoints that answer.
- One idea per paragraph; tables over prose for matrices.
- Every technique names its **detection surface** where relevant.
- Reference files: markdown, no images unless they carry information. Keep each file
  `<= 400` lines and `<= 2,500` words with unique headings, and update
  `skills/metamorph/references/index.json` (`words`, `stages`, `domains`, `load_when`)
  whenever adding or editing a playbook.
- No emoji in reference files. README may use badges.

## CLI changes

- Stdlib only. Python 3.9+.
- Every new gate needs a test that fails closed and a test that passes.
- Network calls: cached, time-bounded, and mockable (`_fetch_bytes`, `cached_json`).
- No command may execute a fetched artifact.

## Process

1. Fork, branch (`feat/<topic>`), commit.
2. Run all checks enforced by CI (install locally with `pip install -e .` to invoke
   `metamorph` directly, or use `python3 skills/metamorph/scripts/metamorph.py`):
   - `python -m unittest discover -s tests -v`
   - `python tests/check_repo.py`
   - `metamorph doctor`
   - `sh bootstrap.sh --dir /tmp/metamorph-smoke --no-doctor`
   - `make -C examples/toy-lab regression`
   - `metamorph validate examples/toy-lab/dossier --strict`
   - `metamorph audit examples/toy-lab/dossier`
   - `metamorph verify examples/toy-lab/dossier --no-write`
   - `metamorph eval --min-score 100` (or `metamorph eval --standalone` on wheel installs)
   - `metamorph distill . --check`
   - `ruff check .`, `mypy skills/metamorph/scripts examples/toy-lab tests`, and `shellcheck bootstrap.sh examples/toy-lab/regression.sh examples/toy-lab/dossier/90-regression/run.sh`
3. Open a PR describing the operator problem it solves.

## Security

Do not open a public issue for a vulnerability in the tooling. See `SECURITY.md`.
