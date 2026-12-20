# Weaponization — delivery, evasion, persistence, burn list

> Authorized engagements only. Fill every table; an empty burn list means the weapon is not
> ready.

## Package

- Form (standalone / script / memory-only / side-load / document / firmware):
- Entry point command:
- Dependencies:
- Size / footprint:
- Exit codes and operator UX:

## Delivery

| Vector | Chosen? | Justification | Observable to defenders |
|---|---|---|---|
| Pre-existing access |  |  |  |
| Web/API exploit |  |  |  |
| Document / archive |  |  |  |
| Supply chain / update |  |  |  |

## Loader chain

- Stage 1:
- Stage 2 (if any):
- Loading method (reflective / side-load / injection / interpreter):
- Signed-process context:

## Evasion validation

| Control | Target build | Result | Evidence |
|---|---|---|---|
| AV |  |  |  |
| EDR (userland hooks) |  |  |  |
| AMSI (if Windows) |  |  |  |
| ETW (if Windows) |  |  |  |
| NDR / egress filter |  |  |  |

Untested controls are listed explicitly as untested.

## C2

- Transport / profile:
- Jitter / sleep:
- Fallback channel:
- Tasking protection:
- Kill switch tested: `<yes/no>`

## Persistence

- Mechanism:
- Why it fits the environment:
- Removal procedure:
- Verified removed: `<date>`

## ATT&CK map

| Tactic | Technique ID | Implementation |
|---|---|---|
| Initial Access |  |  |
| Execution |  |  |
| Persistence |  |  |
| Privilege Escalation |  |  |
| Defense Evasion |  |  |
| Credential Access |  |  |
| Lateral Movement |  |  |
| C2 |  |  |

## Burn list

| Artifact | Where | Removed by | Residual risk |
|---|---|---|---|
|  |  |  |  |

## Cleanup verification

- Commands run:
- Verification evidence:
- What remains if the operator is killed mid-op:
