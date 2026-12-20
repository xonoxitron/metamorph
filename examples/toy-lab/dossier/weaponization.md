# Weaponization: declared track (not built)

> **SYNTHETIC and intentionally unbuilt.** The public repository ships no payload. This file
> shows what the weapon track would record on a real authorized engagement.

## Package

- Form: standalone ELF, memory-only stage optional
- Entry point command: `./morphd < frame.bin` (victim-side feed)
- Dependencies: none beyond libc
- Size / footprint: 302-byte frame, no disk artifacts in the minimal version
- Exit codes and operator UX: one shot; success = target-defined observable

## Delivery

| Vector | Chosen? | Justification | Observable to defenders |
|---|---|---|---|
| Pre-existing access | yes | stdin of a local process is the surface | process ancestry, command line |
| Web/API exploit | no | target has no network listener | n/a |
| Document / archive | no | target reads raw frames | n/a |
| Supply chain / update | no | synthetic | n/a |

## Loader chain

- Stage 1: frame bytes over stdin
- Stage 2: none
- Loading method: none (ret2win into an existing function)
- Signed-process context: none

## Evasion validation

| Control | Target build | Result | Evidence |
|---|---|---|---|
| AV | not applicable | untested | synthetic |
| EDR (userland hooks) | not applicable | untested | synthetic |
| AMSI (if Windows) | n/a | n/a | n/a |
| ETW (if Windows) | n/a | n/a | n/a |
| NDR / egress filter | n/a | no egress | `strace` shows no network |

Untested controls are listed explicitly as untested.

## C2

- Transport / profile: none
- Jitter / sleep: n/a
- Fallback channel: n/a
- Tasking protection: n/a
- Kill switch tested: n/a (process exits)

## Persistence

- Mechanism: none
- Why it fits the environment: one-shot local process
- Removal procedure: none required
- Verified removed: n/a

## ATT&CK map

| Tactic | Technique ID | Implementation |
|---|---|---|
| Initial Access | T1200 (Hardware/Supply, analogue) | local frame feed |
| Execution | T1059 (analogue) | process invocation |
| Persistence | n/a | none |
| Privilege Escalation | T1068 | overflow in the parsing process |
| Defense Evasion | T1027 (analogue) | no disk artifacts |
| Credential Access | n/a | none |
| Lateral Movement | n/a | none |
| C2 | n/a | none |

## Burn list

| Artifact | Where | Removed by | Residual risk |
|---|---|---|---|
| frame bytes | process stdin / transport buffer | process exit | capture in transport logs |
| `win()` banner | stdout | operator redirection | none if redirected |

## Cleanup verification

- Commands run: `make clean`
- Verification evidence: no artifacts written by the exploit itself
- What remains if the operator is killed mid-op: nothing beyond the process
