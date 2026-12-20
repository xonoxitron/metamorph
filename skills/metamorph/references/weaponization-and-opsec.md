# Weaponization and OPSEC — the APT track

Stage P has a disclosure track (CVE) and a **weapon track**. This file is the weapon track:
how a proven primitive becomes a capability — and how it stops being one the moment it is
delivered carelessly.

**Scope:** authorized engagements only. The public repository ships doctrine, not payloads.
Everything below is engineering guidance for an operator who already has permission to
deliver.

---

## 1. The weapon ladder

```
primitive → exploit → payload → loader → delivery → access → persistence → C2 → actions
```

Each rung adds detection surface. Add rungs only when the engagement requires them — every
extra stage is another thing that can be fingerprinted.

---

## 2. Exploit packaging

| Form | When | Trade-off |
|---|---|---|
| Standalone binary | one-shot, local privilege escalation | biggest footprint on disk |
| Script (Python/JS) | web/API exploitation, authenticated | interpreter dependency, logging |
| Memory-only | post-exploitation, no disk writes | needs a loader already on target |
| Reflective/DLL side-load | Windows, signed-process context | needs a writable path adjacent to a signed binary |
| Document/archive | phishing-adjacent delivery | parser dependencies, AV scrutiny |
| Firmware image | embedded/OT | slow, high blast radius, hard to roll back |

Make the exploit **deterministic at the entry point**: one command, one argument, one exit
code. The operator should not have to read a README at 03:00.

---

## 3. Delivery vectors (ranked by noise)

| Vector | Noise | Notes |
|---|---|---|
| Pre-existing access (SSH, VPN, CI runner) | lowest | no exploit delivery at all |
| Supply chain / update channel | low until burned | highest leverage, highest blast radius |
| Web/API exploitation | low-medium | one request; WAF and access logs are the witnesses |
| Spearphish + document/archive | medium | mail gateways, sandbox detonation |
| USB / physical | medium | air-gapped environments |
| Watering hole | high | attribution risk, collateral victims |

Rule: **the delivery vector determines attribution**, not the exploit. Choose deliberately
and record it in `weaponization.md`.

---

## 4. Loader chains (post-exploitation)

Common, well-understood patterns — pick by target OS and EDR maturity:

- **Staged:** small first-stage fetches an encrypted second stage; keeps initial bytes small.
- **Reflective loading:** map a payload into memory without touching disk (PE/ELF).
- **Process injection variants:** APC, thread hijack, `CreateRemoteThread`, `ptrace`,
  `process_vm_writev`, `memfd_create` + `fexecve`.
- **LOLBins / signed binaries:** `rundll32`, `regsvr32`, `mshta`, `wmic`, `certutil`,
  `bitsadmin`, `installutil`; on Linux, `ld.so` tricks and interpreter one-liners.
- **Side-loading:** a signed binary loads a DLL/`dylib`/`.so` from a writable directory.
- **Service/daemon replacement:** swap a rarely-restarted service binary.

Each chain has a detection signature (parent-child anomalies, unsigned modules in signed
processes, `memfd` execution, unusual `LD_PRELOAD`). Record which one you chose and why.

---

## 5. Defense evasion — what you are actually up against

### Windows
- **AMSI**: scan buffer patches, `AmsiScanBuffer` patching, CLM bypass.
- **ETW**: `.NET` ETW patching, `EtwEventWrite` hooks.
- **Userland EDR hooks**: direct/indirect syscalls (`Hell's Gate`, `Halo's Gate`,
  `FreshyCalls`), unhooking, syscall stubs in fresh memory.
- **Memory scanners**: sleep obfuscation (encrypt beacon in memory while idle), module
  stomping, `VirtualProtect` flipping to `PAGE_NOACCESS`.
- **Call stacks**: spoofed return addresses so thread stacks look legitimate.

### Linux
- **Auditd/eBPF**: `bpf`-based EDR sees syscalls; minimize unusual syscall sequences,
  `memfd` + exec is well-known.
- **File integrity**: `fanotify`/`inotify`; prefer memory-only stages.
- **LD_PRELOAD / `ld.so.preload`**: loud, but often unmonitored on appliances.

### macOS
- **Endpoint Security framework**: every exec/file event is visible; notarization and
  hardened runtime constrain loading.
- **TCC**: Full Disk Access prompts are a detection; plan the permission path.
- **dylib hijacking**: still viable on many third-party apps.

### Network
- **NDR/Zeek**: beacon jitter, JA3/JA4 fingerprints, DNS entropy, TLS SNI mismatches.
- Egress allow-lists are the real control; assume only 443/53 works, and only to approved
  destinations.

**The only honest evasion metric:** detonate against the same EDR/AV build the client runs,
and record the verdict. Everything else is hope.

---

## 6. C2 integration

| Property | Guidance |
|---|---|
| Transport | HTTPS to a domain that fits the target's traffic profile; fall back to DNS/DoH only if needed |
| Profile | mimic real app traffic (paths, headers, user-agent, JA3); no default framework profiles |
| Beacon | jitter 20–40%, sleep ≥ 60 s for long-haul, short sleep only for interactive ops |
| Channels | one primary, one fallback; do not open new egress families mid-op |
| Tasking | signed/encrypted tasking; replay protection |
| Kill switch | a task that removes artifacts, clears logs, and exits |

Frameworks (Sliver, Cobalt Strike, Mythic, Havoc) are fine — **defaults are not**. A
default profile is a signature with a version number.

---

## 7. Persistence (by OS, by noise)

| OS | Mechanism | Noise |
|---|---|---|
| Windows | Scheduled task, service, WMI subscription, Run key, COM hijack, DLL side-load | task/service = medium; COM hijack = low |
| Linux | systemd unit, cron, `ld.so.preload`, PAM module, shell profile, `~/.config/autostart` | systemd = medium; PAM = low |
| macOS | LaunchAgent/Daemon, login item, configuration profile, dylib hijack | LaunchAgent = loud on modern macOS |
| Network | impaired/implanted appliance, route injection, DNS record | very low, very persistent |
| Firmware | modified image, bootkit | lowest, highest blast radius |

Prefer the mechanism the environment already uses. A new scheduled task on a box with none
is an anomaly; a new cron entry on a box full of them is not.

---

## 8. Credential access and lateral movement (context)

- Windows: LSASS dump (`comsvcs.dll`, `procdump`), DPAPI, Kerberos tickets, `LSA secrets`,
  browser credential stores.
- Linux: `~/.ssh`, `shadow` (if root), cloud instance metadata, CI tokens, `git` credentials,
  container registry auth.
- macOS: Keychain (`security dump-keychain`), TCC databases, browser cookies.
- Lateral: SMB/WinRM/RDP/SSH, pass-the-hash/ticket, `PsExec`-class service creation, Ansible/
  CI runners as pivot points.

Record the credential path in the dossier only as context for impact — never store real
secrets.

---

## 9. ATT&CK mapping (fill this in for every weapon)

| Tactic | Technique (example) | Artifact |
|---|---|---|
| Initial Access | T1190 Exploit Public-Facing Application | delivery notes |
| Execution | T1059 Command Interpreter | loader |
| Persistence | T1053 Scheduled Task/Job | persistence |
| Privilege Escalation | T1068 Exploitation for Privilege Escalation | exploit |
| Defense Evasion | T1027 Obfuscated Files, T1562 Impair Defenses | evasion notes |
| Credential Access | T1003 OS Credential Dumping | cred path |
| Discovery | T1082 System Information Discovery | recon script |
| Lateral Movement | T1021 Remote Services | pivot |
| Collection | T1005 Data from Local System | loot |
| C2 | T1071 Application Layer Protocol | profile |
| Exfiltration | T1041 Exfil Over C2 Channel | channel |

A weapon without a mapping is a script with ambitions.

---

## 10. The burn list (mandatory)

Every weapon ships with an explicit list of what identifies it:

- file names, paths, mutexes, pipe names, registry keys
- strings, User-Agents, TLS/JA3 profile, URI paths, header order
- parent-child process relationships, command lines
- syscall sequences, module loads, memory permissions transitions
- network destinations, beacon intervals, DNS patterns
- host artifacts (logs, prefetch, shell history, atime changes)

Then: **burn control** — which artifacts are removed automatically, which require a cleanup
task, and what remains if the operator is killed mid-op. If you cannot fill this table, the
weapon is not ready.

---

## 11. Infrastructure and attribution hygiene

- Separate infrastructure per engagement; never reuse a C2 domain across clients.
- Domain age and reputation matter; a 3-day-old domain is a beacon in a trench coat.
- Redirectors in front of the C2; no direct listener exposure.
- Certificates consistent with the cover story (Let's Encrypt is fine; self-signed is not).
- No operator personal infrastructure, no shared VPS provider with the client's region.
- Log egress from the victim side: what the target's NDR would have seen.

Attribution is a subtraction problem: every reused artifact removes a candidate actor. More
importantly for the engagement, it removes **deniability**.

---

## 12. Weapon readiness checklist

- [ ] Primitive proven at rung ≥ 2, reliability measured with production mitigations
- [ ] Delivery vector chosen and justified; footprint documented
- [ ] Loader chain chosen; staged vs. memory-only decided
- [ ] Evasion validated against the client's actual EDR/AV build (or explicitly unvalidated)
- [ ] C2 profile customized; jitter and sleep set; fallback channel tested
- [ ] Persistence mechanism matches environment norms
- [ ] ATT&CK mapping complete
- [ ] Burn list complete + cleanup task tested
- [ ] Kill switch tested
- [ ] No real credentials or client data in the package
