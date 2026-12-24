# EDR evasion: engineering against the sensor

Evasion is not a bag of tricks, it is a model of what the sensor can see. This playbook covers
the telemetry sources, the Windows userland and kernel surfaces, Linux and macOS sensors, and
the validation loop that turns "should bypass" into a measured result.

Rule: an evasion claim without a detonation against the client's actual EDR build is a hope,
not a finding. Record the product, version, policy, and result.

---

## 1. Build the detection model first

| Sensor layer | Typical product telemetry | What it sees |
|---|---|---|
| Userland hooks | inline hooks in `ntdll`, `kernel32`, CLR | API calls, arguments, call stacks |
| Kernel callbacks | process/thread/image/registry/object callbacks | creation, image load, handle operations |
| Minifilter | file system filter | file writes, renames, deletes, ADS |
| WFP/NDIS | network filter | connections, DNS, protocol metadata |
| ETW | Microsoft-Windows-Threat-Intelligence, .NET, PowerShell | memory ops, script blocks, assemblies |
| AMSI | script and .NET scan buffer | decoded script, assembly bytes |
| ELAM/boot | early launch driver | driver trust, boot integrity |
| Hypervisor | VBS/HVCI, Credential Guard | kernel integrity, LSASS protection |
| Linux | eBPF LSM, auditd, fanotify, `/proc` | syscalls, file events, process tree |
| macOS | EndpointSecurity, TCC, AMFI | exec, file, auth, camera/mic, kext |

Map each technique to the layer it must defeat. A syscall stub bypass does nothing against a
kernel callback; a kernel callback bypass does nothing against network detection.

---

## 2. Windows userland: hooks, syscalls, call stacks

### Inline hook reality

- Hooks usually live in `ntdll!Nt*` prologues (`mov r10, rcx; mov eax, SSN; jmp ...`), with
  the EDR's trampoline in a private region.
- Unhooking restores the original `.text` prologue either from disk / `\KnownDlls` (fresh
  section map) or by spawning a **suspended child process** and copying its clean, unhooked
  `ntdll.dll` before the EDR DLL injects ("Perun's Fart").
- Fresh-map unhooking is detectable by comparing module memory to the on-disk image, so pair
  it with a plausible call stack.

### Direct and indirect syscalls

| Technique | Idea | Detection angle |
|---|---|---|
| Hell's Gate | parse `ntdll` for `mov eax, imm` syscall numbers | static stub patterns |
| Halo's Gate | neighbor-walk when the stub is hooked | stub consistency checks |
| Tartarus | gate from a fresh ntdll copy | module backing checks |
| FreshyCalls | sort stubs by address to infer numbers | heuristic stub scanning |
| Indirect syscalls | jump to a `syscall` instruction inside ntdll | return address points to ntdll |
| SysWhispers-style stubs | generated per-version stubs | stub fingerprints |

The durable approach is dynamic stub resolution from a clean copy plus a call stack that
looks like a normal thread. A perfect syscall with a stack ending in unbacked memory is still
an alert.

### Call stack spoofing

- SilentMoonwalk and similar techniques forge return addresses so the stack unwinds through
  legitimate frames.
- Requirements: a valid stack pivot, a fake frame chain with correct unwind metadata, and a
  return to a real call site.
- Detection: stack walking, unwind info validation, return address not backed by a module,
  thread start address mismatch.

### Thread and execution primitives

| Primitive | Use | Notes |
|---|---|---|
| `NtCreateThreadEx` | remote thread | common, heavily monitored |
| `NtQueueApcThreadEx` | APC injection | needs an alertable thread |
| `SetThreadContext` | hijack a suspended thread | thread state telemetry |
| `NtContinue` | exception-driven control | looks like exception handling |
| Thread pool injection (PoolParty) | abuse Windows userland Thread Pool worker factories, timers, I/O, or wait objects | fewer thread-creation events; inspect target process thread-pool handles |
| Fiber | alternate stack execution | unusual but legal |
| `NtCreateSection` + map | image-backed execution | section and image telemetry |
| Transacted NTFS (TxF, deprecated) | file write with rollback | deprecated API, heavily flagged by modern EDRs/Defender |

### Memory and module tricks

- Module stomping: overwrite a loaded, signed DLL's `.text` with shellcode. Detection:
  memory vs disk image comparison, page permission changes.
- DLL hollowing and proxying: a signed host loads a malicious DLL from a writable path.
- Sleep obfuscation: encrypt the beacon in memory while idle (Ekko, Foliage, DeathSleep),
  flip page permissions, and restore on wake. Detection: RW/RX transitions, timers, thread
  stacks.
- Hardware breakpoints (`Dr0-Dr3`) with a vectored exception handler: execute without
  patching code. Detection: debug register telemetry is rare but available.
- `NtSetInformationThread(ThreadHideFromDebugger)`: anti-debug, not evasion against EDR.

---

## 3. AMSI, ETW, and script surfaces

| Target | Technique | Caveat |
|---|---|---|
| AMSI | patch `AmsiScanBuffer` to return clean | content and patch are scanned; do it late |
| AMSI | provider registration hijack | needs COM and timing |
| AMSI | force an error path in the scanner | version-dependent |
| ETW | patch `EtwEventWrite` | .NET and native paths differ |
| ETW-TI | kernel threat-intelligence provider | userland patch does not touch it |
| PowerShell | `-EncodedCommand`, CLM bypass (v2 downgrade removed in Win11 24H2) | script-block logging and Constrained Language Mode policy dependent |
| .NET | assembly load from memory, `InstallUtil` | assembly load telemetry |
| WMI | `Win32_Process.Create`, event subscriptions | WMI activity logging |

Test against the exact Windows build and EDR policy. AMSI providers and ETW consumers change
between releases.

---

## 4. Linux sensors and evasion

| Sensor | Sees | Evasion considerations |
|---|---|---|
| auditd | syscalls, execs, file access | rules are narrow; avoid watched paths and syscalls |
| eBPF LSM (Tetragon, Falco) | syscall and LSM events, process tree | direct syscalls still visible; hide in long-lived processes |
| fanotify/inotify | file events | write via `memfd` or `O_TMPFILE` |
| `/proc` polling | process tree, maps, fds | short-lived processes, `memfd` names |
| YARA on memory | injected code, strings | encrypt/sleep, avoid RWX |
| Network flow | egress, DNS, TLS metadata | domain fronting, jitter, common ports |

Linux execution patterns:

- `memfd_create` + `fexecve`: fileless execution, visible as an anonymous inode.
- `execveat` with `AT_EMPTY_PATH`: execute from a file descriptor.
- `O_TMPFILE` + `linkat`: create a file with no directory entry until linked.
- `LD_PRELOAD`/`LD_AUDIT`: userland hooks, loud on most servers.
- `ptrace` injection: attach, write, `PTRACE_SETREGS`, detach; detectable by `TracerPid`.
- `process_vm_writev`: write into another process without ptrace.
- `pidfd_getfd`: duplicate another process's fd, useful for credential and socket theft.
- Namespaces and `unshare`: reduce visibility, but also create audit events.

Android:

- `app_process` and `dalvikvm` execution, `system_server` injection.
- Binder transactions are visible to SELinux and vendor hooks.
- `init` service definition changes are persistent and monitored.
- `/data/local/tmp` execution is common and often whitelisted.

---

## 5. macOS sensors and evasion

| Control | Effect | Bypass direction |
|---|---|---|
| SIP | protects system paths | target user paths, `/usr/local`, app bundles |
| AMFI | code signing enforcement | ad-hoc signing, developer ID, entitlement abuse |
| Hardened runtime | blocks unsigned dylibs | `com.apple.security.cs.disable-library-validation` |
| TCC | consent for camera, mic, disk, accessibility | inherit from a granted parent, TCC database |
| EndpointSecurity | exec, file, auth events | short-lived processes, `posix_spawn` variants |
| Notarization | gatekeeper | signed installer, `xattr` removal |

macOS persistence and execution: LaunchAgents/Daemons, login items (`SMAppService` +
Background Task Management / BTM — replacing the removed `AuthorizationExecuteWithPrivileges`
API), configuration profiles, dylib hijacking, `osascript`, `launchctl`, and XPC services.
Modern macOS surfaces BTM registrations to both users and EndpointSecurity; evasion is in
parentage, signing trust, and timing, not in hiding the event.

---

## 6. Network and C2 telemetry

- JA3/JA4 fingerprints: customize TLS libraries, cipher order, extensions, and ALPN.
- Beacon shape: jitter 20-40%, sleep >= 60 s for long-haul, no fixed-size requests.
- Domain fronting and CDN abuse: SNI and Host mismatch is visible to some NDR.
- DNS: DoH, TXT records, low-entropy names, long labels; NDR sees query volume and timing.
- Egress allowlists: assume only 443/53, and only to approved destinations.
- Malleable profiles: match the cover application's headers, URI patterns, and body shape.

Measure from the victim side: run a capture during detonation and compare what the sensor
would log with what you intended.

---

## 7. Validation loop

1. Build a matrix: technique x sensor x product x version x policy.
2. Detonate in a lab with the same agent build and policy as the client.
3. Capture telemetry at the sensor, not just the agent console.
4. Record pass/fail and the exact event that fired.
5. Repeat after any change to the loader, packer, or C2 profile.

Evidence to keep in `weaponization.md`:

| Technique | Product/version | Event fired | Result | Notes |
|---|---|---|---|---|
| indirect syscalls | CrowdStrike Falcon 7.x | userland hook miss, kernel callback hit | partial | callback sees process creation |
| sleep obfuscation | Defender for Endpoint | RWX transition | pass | no scan on wake |
| module stomping | SentinelOne | image mismatch | fail | memory integrity check |

Untested is a valid entry. "Bypasses EDR" without a product and version is not.

---

## 8. OPSEC burn list for evasion work

- Stub byte patterns and syscall number tables.
- Hook trampoline addresses and private region names.
- Thread start addresses that do not resolve to a module.
- RWX or RW-to-RX transitions, sleep timers, and APC queues.
- Named pipes, mutexes, event names, and service names.
- Beacon URI, headers, TLS fingerprint, DNS cadence, and payload size.
- Installer paths, temp files, prefetch, shim cache, and recent-files artifacts.
- Command lines, parent-child pairs, and user context.

Every item above is something a detection engineer can write a rule for. The burn list is the
contract: if you cannot name it, you cannot manage it.

---

## 9. Research directions

- Kernel telemetry versus userland hooks: test which events survive a pure indirect-syscall
  loader and which still fire from kernel callbacks.
- Call stack provenance: measure how many spoofed frames a given EDR unwinder accepts.
- Memory scanning cadence: find the scan interval, then sleep longer than it.
- ETW-TI coverage: identify which memory operations are reported and which are not.
- Linux eBPF LSM: find syscalls that reach the target without a hooked LSM path.
- macOS EndpointSecurity: test event loss under process storms and short-lived children.
- Cloud workload EDR: agents in containers see the host kernel; test namespace boundaries.
