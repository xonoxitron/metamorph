# Weaponization: delivery, evasion, persistence, burn list

> Authorized engagements only. Fill every table; an empty burn list means the weapon is not
> ready.

## Package

- Form (standalone / script / memory-only / side-load / document / firmware): REPLACE
- Entry point command: REPLACE
- Dependencies: REPLACE
- Size / footprint: REPLACE
- Exit codes and operator UX: REPLACE

## Delivery

| Vector | Chosen? | Justification | Observable to defenders |
|---|---|---|---|
| Primary vector (e.g. Web/API, Pre-existing access, Supply chain) | REPLACE | REPLACE | REPLACE |
| Fallback vector (or N/A) | REPLACE | REPLACE | REPLACE |

## Loader chain

- Stage 1: REPLACE
- Stage 2 (if any): REPLACE
- Loading method (reflective / side-load / injection / interpreter): REPLACE
- Signed-process context: REPLACE

## Evasion validation

> Add target-relevant rows (e.g. Windows AMSI/ETW, Linux eBPF/auditd, macOS EndpointSecurity) and mark untested controls explicitly.

| Control | Target build | Result | Evidence |
|---|---|---|---|
| Host EDR / AV (or container/kernel sensor) | REPLACE | REPLACE | REPLACE |
| NDR / WAF / egress filter | REPLACE | REPLACE | REPLACE |

## C2

- Transport / profile: REPLACE
- Jitter / sleep: REPLACE
- Fallback channel: REPLACE
- Tasking protection: REPLACE
- Kill switch tested: REPLACE (yes/no)

## Persistence

- Mechanism: REPLACE
- Why it fits the environment: REPLACE
- Removal procedure: REPLACE
- Verified removed: REPLACE (YYYY-MM-DD)

## ATT&CK map

> Add rows for every tactic exercised by the engagement (Initial Access, Persistence, Defense Evasion, Credential Access, Lateral Movement, C2, etc.).

| Tactic | Technique ID | Implementation |
|---|---|---|
| Initial Access / Execution | REPLACE | REPLACE |
| Privilege Escalation / Defense Evasion | REPLACE | REPLACE |

## Burn list

| Artifact | Where | Removed by | Residual risk |
|---|---|---|---|
| REPLACE | REPLACE | REPLACE | REPLACE |

## Cleanup verification

- Commands run: REPLACE
- Verification evidence: REPLACE
- What remains if the operator is killed mid-op: REPLACE
