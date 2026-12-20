# Lab validation — the run, not the story

## Environment

- Lab definition: `lab/REPLACE` (compose file / run script, committed)
- Image / VM hash:
- OS / kernel / libc / compiler:
- Build flags:
- Mitigations (from checksec / config): ASLR, PIE, canary, NX, RELRO, CET/CFG, PAC/MTE,
  heap hardening, sandbox
- Network isolation: `<method>` — egress capture: `<pcap path>`
- Clean snapshot id:

## Reproducer

- Path: `lab/REPLACE`
- Exact command:
- Input artifact + SHA-256:
- Expected observable:
- Observed (verbatim):

```text
<raw sanitizer / debugger / server output>
```

## Primitive

- Class:
- Demonstrated control: `<read address / write address / freed object / bypass>`
- Registers / heap state (verbatim excerpt):

```text
<raw excerpt>
```

## Exploit strategy (if applicable)

- Strategy:
- Chain summary:
- Preconditions:
- Offsets / gadgets derived from: `<build hash + method>`

## Reliability

- Rung: `0 crash | 1 controlled crash | 2 primitive | 3 execution | 4 payload | 5 reliable`

| Run | Result | Failure mode | Notes |
|---|---|---|---|
| 1 |  |  |  |
| … |  |  |  |

- Success rate: `X/N` (N ≥ 20)
- Failure modes:
- Environment assumptions:

## Impact

- Confidentiality / Integrity / Availability:
- Pre-auth?:
- CVSS 4.0 vector:
- Operator score (reachability × preconditions × primitive × reliability):

## What is not proven

- …

## Confidence

`high | medium | low` — `<reason>`.
