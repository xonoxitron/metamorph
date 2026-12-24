# Lab validation: the run, not the story

## Environment

- Lab definition: `lab/REPLACE` (compose file / run script, committed)
- Image / VM hash: REPLACE
- OS / kernel / libc / compiler: REPLACE
- Build flags: REPLACE
- Mitigations (from checksec / config): ASLR, PIE, canary, NX, RELRO, CET/CFG, PAC/MTE,
  heap hardening, sandbox: REPLACE
- Network isolation: REPLACE, egress capture: REPLACE
- Clean snapshot id: REPLACE

## Reproducer

- Path: `lab/REPLACE`
- Exact command: REPLACE
- Input artifact + SHA-256: REPLACE
- Expected observable: REPLACE
- Observed (verbatim):

```text
REPLACE (raw sanitizer / debugger / server output)
```

## Primitive

- Class: REPLACE
- Demonstrated control: REPLACE (read address / write address / freed object / bypass)
- Registers / heap state (verbatim excerpt):

```text
REPLACE (raw excerpt)
```

## Exploit strategy (if applicable)

- Strategy: REPLACE
- Chain summary: REPLACE
- Preconditions: REPLACE
- Offsets / gadgets derived from: REPLACE (build hash + method)

## Reliability

- Rung: REPLACE (integer 0-5 only, e.g. `3`: 0 crash | 1 controlled crash | 2 primitive | 3 execution | 4 payload | 5 reliable)

| Run | Result | Failure mode | Notes |
|---|---|---|---|
| 1 | REPLACE |  |  |

- Success rate: REPLACE (strict format `X/N` with N >= 20, e.g. `20/20`)
- Failure modes: REPLACE
- Environment assumptions: REPLACE

## Impact

- Confidentiality / Integrity / Availability: REPLACE
- Pre-auth?: REPLACE
- CVSS 4.0 vector: CVSS:4.0/REPLACE
- Operator score (reachability x preconditions x primitive x reliability): REPLACE

## What is not proven

- REPLACE

## Confidence

REPLACE (high | medium | low), reason: REPLACE.
