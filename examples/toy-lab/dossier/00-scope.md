# 00 — Scope and rules of engagement

> **SYNTHETIC LAB.** This dossier is a worked example. The target was written for this
> repository, not taken from a live engagement. No client, no production system, no CVE.

## Authorization

- Client / program: self-owned synthetic target (metamorph example)
- Authorization reference (contract, SOW, bounty scope URL, email): SYNTHETIC-LAB-2026-12-20
- Authorized by (name, role): repository maintainer
- Date authorized: 2026-12-20
- Engagement window (start / end, timezone): 2026-12-20 / 2026-12-20, UTC
- Emergency contact / kill-switch procedure: `make clean`; no network egress used

## Target

- Name: morphd (synthetic frame parser)
- Owner / operator: repository maintainer
- Environment (prod / staging / lab clone): lab only
- Build / version / commit / image digest: source `morphd.c` @ v0.0.1 (ASan BuildId
  `6cfa16eb0d59a37846f52700f5ccc31f5e238c86`)
- Network location and access path: stdin, local process
- Credentials or test accounts provided: none required

## In scope

| Asset | Type | Notes |
|---|---|---|
| morphd (all builds) | local binary | synthetic, repository-owned |
| trigger.py, exploit.py | lab tooling | repository-owned |

## Out of scope

| Asset | Reason |
|---|---|
| Any real product or service | demonstration only |
| Network services | target reads stdin only |

## Rules of engagement

- [x] No denial-of-service testing beyond local process crashes
- [x] No data exfiltration (none exists)
- [x] No persistence
- [x] No third-party targets
- [x] Test accounts only (none required)
- [x] Disclosure: labeled SYNTHETIC in every artifact; no CVE requested
- [x] Reporting channel and format: this dossier

## Lab topology

- Host(s), hypervisor/container runtime: Ubuntu, x86_64, local process
- Network isolation method: no network use (`strace -f -e trace=network` shows none)
- Snapshots / clean-state procedure: `make clean && make`
- Evidence storage location: `dossier/evidence/`

## Deviations and amendments

| Date | Change | Approved by |
|---|---|---|
| 2026-12-20 | synthetic target created for the example dossier | maintainer |
