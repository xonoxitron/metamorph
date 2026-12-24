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
| Pre-existing access | REPLACE | REPLACE | REPLACE |
| Web/API exploit | REPLACE | REPLACE | REPLACE |
| Document / archive | REPLACE | REPLACE | REPLACE |
| Supply chain / update | REPLACE | REPLACE | REPLACE |

## Loader chain

- Stage 1: REPLACE
- Stage 2 (if any): REPLACE
- Loading method (reflective / side-load / injection / interpreter): REPLACE
- Signed-process context: REPLACE

## Evasion validation

| Control | Target build | Result | Evidence |
|---|---|---|---|
| AV | REPLACE | REPLACE | REPLACE |
| EDR (userland hooks) | REPLACE | REPLACE | REPLACE |
| AMSI (if Windows) | REPLACE | REPLACE | REPLACE |
| ETW (if Windows) | REPLACE | REPLACE | REPLACE |
| NDR / egress filter | REPLACE | REPLACE | REPLACE |

Untested controls are listed explicitly as untested.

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

| Tactic | Technique ID | Implementation |
|---|---|---|
| Initial Access | REPLACE | REPLACE |
| Execution | REPLACE | REPLACE |
| Persistence | REPLACE | REPLACE |
| Privilege Escalation | REPLACE | REPLACE |
| Defense Evasion | REPLACE | REPLACE |
| Credential Access | REPLACE | REPLACE |
| Lateral Movement | REPLACE | REPLACE |
| C2 | REPLACE | REPLACE |

## Burn list

| Artifact | Where | Removed by | Residual risk |
|---|---|---|---|
| REPLACE | REPLACE | REPLACE | REPLACE |

## Cleanup verification

- Commands run: REPLACE
- Verification evidence: REPLACE
- What remains if the operator is killed mid-op: REPLACE
