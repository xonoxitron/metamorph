# Full-stack chains: hardware to frontend, nothing outside the box

Most operators stop at the layer they know. A state-backed campaign does not: it maps every
layer, finds the cheapest primitive at each boundary, and composes a chain that crosses the
stack with the fewest, most reliable links.

This playbook is the chain-of-thought protocol for the whole stack. Use it in Stage **M** to
map layers and boundaries, in Stage **O** to prove each link, and in Stage **P** to plan the
post-exploitation path.

```mermaid
flowchart TB
  L0["L0 silicon, microcode, side channels"] --> L1["L1 firmware, UEFI, BMC, ME"]
  L1 --> L2["L2 boot, Secure Boot, TPM, attestation"]
  L2 --> L3["L3 hypervisor, VM exits, confidential compute"]
  L3 --> L4["L4 kernel, drivers, modules"]
  L4 --> L5["L5 runtime, libc, JIT, containers"]
  L5 --> L6["L6 browser, JS engine, WASM, renderer sandbox"]
  L6 --> L7["L7 web, API, protocol, framework"]
  L7 --> L8["L8 identity, cloud, Kubernetes, CI"]
  L8 --> L9["L9 supply chain, update, distribution"]
```

---

## 1. The layer model

| Layer | What lives there | Boundary to cross | Primitive classes | Typical mitigations | Telemetry |
|---|---|---|---|---|---|
| L0 silicon | CPU, cache, memory, GPU, NIC, FPGA | microarchitectural state, physical access | side channel, fault injection, Rowhammer, DMA | ECC, TRR, IOMMU, voltage monitors | perf counters, machine checks |
| L1 firmware | UEFI, SMM, BMC, ME/AMT, option ROMs | firmware to OS or network | memory corruption, auth bypass, signed-image confusion | Secure Boot, BootGuard, SPI protections | firmware logs, attestation |
| L2 boot | bootloader, measured boot, TPM, attestation | pre-OS to OS | measurement forgery, PCR replay, key extraction | TPM 2.0, DRTM, vTPM | TPM event log, PCR quotes |
| L3 hypervisor | hypervisor, device emulation, vhost, confidential VMs | guest to host | VM escape, MMIO/PIO, virtio, nested virt | VT-d, SEV-SNP, TDX, IOMMU | hypervisor logs, VM exits |
| L4 kernel | kernel, drivers, eBPF, netfilter, io_uring | user to kernel | UAF, OOB, type confusion, race | KASLR, SMEP/SMAP, kCFI, CET, MTE | auditd, eBPF, dmesg |
| L5 runtime | libc, language runtime, JIT, containers | process to host or peer | heap, JIT confusion, namespace escape | ASLR, seccomp, namespaces, cgroups | process and container events |
| L6 browser | JS engine, DOM, WASM, GPU, renderer | renderer to browser to OS | type confusion, UAF, JIT, sandbox IPC | site isolation, sandbox, CFI, pool partition | browser telemetry, crash reports |
| L7 web | HTTP stack, framework, API, protocol | client to service | desync, injection, deserialization, auth bypass | WAF, authz, input validation | access logs, WAF, RASP |
| L8 identity/cloud | IdP, IAM, Kubernetes, CI | tenant to control plane | token theft, role chain, OIDC trust, RBAC | MFA, conditional access, policy | sign-in, audit, flow logs |
| L9 supply chain | source, build, artifact, update | producer to consumer | dependency, runner, signing, update | provenance, signatures, TUF | build and registry logs |

The list is deliberately broad. If a layer is not in your map, it is not outside the box; it
is outside your attention.

---

## 2. Chain-of-thought protocol

Answer these before writing exploit code:

1. **What is the stack?** Enumerate every layer from silicon to frontend, with build and
   configuration for each.
2. **Which boundary do I actually need to cross?** The objective decides; do not cross layers
   for sport.
3. **What primitive exists at each layer?** Name it: read, write, free, confusion, bypass,
   measurement forgery, physical fault.
4. **What canonicalization happens at the boundary?** Encoding, type, path, privilege, state.
   Mismatches are chain glue.
5. **Which mitigations apply per layer, and at what scope?** A mitigation at L4 does not
   protect L3.
6. **What is the minimal chain?** One link per boundary, each with an oracle.
7. **What does each link consume?** A primitive nobody consumes is not a link.
8. **What is the reliability per link?** Multiply, then measure end to end.
9. **What does each link log?** The chain must survive the sensor, not just the CPU.
10. **What is the fallback?** A second path per boundary, or a reason none exists.
11. **What is the exit?** Persistence, exfil, or clean withdrawal.
12. **What would falsify the chain?** Run that observation first.

---

## 3. Per-layer exploitation notes

### L0 silicon and microarchitecture

| Technique | What it gives | Constraint |
|---|---|---|
| Spectre/Meltdown class | speculative read across a boundary | CPU generation, mitigations, timing |
| MDS, Retbleed, Inception | transient execution leaks | microcode and kernel config |
| Rowhammer | bit flips in adjacent rows | memory geometry, TRR, ECC |
| Plundervolt/undervolting | fault in SGX or secure code | voltage control, firmware |
| Clock/EM fault injection | instruction skips, auth bypass | physical access, equipment |
| DMA (Thunderbolt/PCIe) | memory read/write from a device | IOMMU, kernel DMA protections |
| GPU/NIC/FPGA firmware | privileged DMA and parser bugs | driver and device model |

Physical and microarchitectural links are expensive but bypass whole software stacks. Use
them when the objective justifies lab equipment and repeatability.

### L1 firmware and management

- UEFI: SMM drivers, variable parsing, boot services, option ROMs, Secure Boot policy.
- BMC/IPMI/Redfish: pre-auth parsers, default credentials, KVM, virtual media, SPI access.
- Intel ME/AMT and AMD PSP: management engines with network and memory access.
- SPI flash: descriptor locks, region permissions, update verification, rollback.
- Firmware update: signed image confusion, downgrade, rollback, recovery mode.
- Debug: JTAG/SWD, UART, SPI/I2C, bootloader prompts, test pads.

A BMC or firmware link often yields host memory access and survives OS reinstallation.

### L2 boot and attestation

- Secure Boot: key enrollment, db/dbx, shim, MOK, policy gaps.
- Measured boot: PCR extension order, event log parsing, attestation key.
- TPM: sealing, NV indices, dictionary attack, bus sniffing, fault attacks.
- DRTM: late launch, dynamic root of trust, measured launch environment.
- Attestation: quote validation, nonce freshness, endorsement key trust.

Boot-layer links are persistent and stealthy, but slow to develop and easy to brick. Plan
recovery before writing.

### L3 hypervisor and virtualization

- Device emulation: virtio, e1000, NVMe, USB, VGA, ACPI, PCI config space.
- VM exits: MMIO, PIO, MSR, CPUID, hypercall handling.
- Nested virtualization: L1 hypervisor attacking L0.
- Confidential computing: SEV-SNP, TDX, attestation, interrupt and IOMMU paths.
- Management plane: vCenter, ESXi, Hyper-V, XenAPI, Proxmox.
- Containers and sandboxes: namespaces, cgroups, seccomp, user namespaces.

A hypervisor link turns one VM into the host and often into every sibling VM.

### L4 kernel

See `kernel-exploitation.md`. Key chain points: object lifetime, page-level attacks, KASLR
leaks, KPTI/SMEP/SMAP/kCFI, and data-only targets (`modprobe_path`, `core_pattern`,
`init_cred`).

### L5 runtime and userland

- glibc heap, tcache, FSOP, `__free_hook` removal in 2.34+.
- Language runtimes: JVM, .NET, V8, Python, Ruby, Node, Go.
- Container escapes: `containerd.sock`/`cri-o.sock` (or legacy `docker.sock`), privileged
  mode, `CAP_SYS_ADMIN`, host PID, legacy cgroups v1 `release_agent` (obsolete on cgroups v2),
  `/proc/sys` writes.
- Sandboxes: seccomp filters, Landlock, AppArmor, SELinux, pledge/unveil.
- JIT and interpreters: RWX pages, type feedback, inline caches.

### L6 browser and frontend

- Renderer: V8/JSC/SpiderMonkey type confusion, JIT, WASM, `ArrayBuffer` backing stores.
- Sandbox: Mojo IPC, GPU process, utility processes, site isolation.
- DOM: prototype pollution, DOM clobbering, CSP bypass, mutation XSS.
- Client-side supply chain: npm packages, Electron, browser extensions, auto-update.
- Desktop shells: Electron `nodeIntegration`, preload bridges, custom protocol handlers.

A browser chain is often two links: renderer RCE and sandbox escape. Treat them separately.

### L7 web, API, protocol

See `pre-auth-rce.md` and `exploit-archetypes.md`. Chain points: desync, parser
differentials, auth bypass, deserialization, SSRF, template injection, file write.

### L8 identity, cloud, Kubernetes, CI

See `cloud-and-identity.md` and `supply-chain-and-ci.md`. Chain points: token theft, OIDC
trust, role chaining, RBAC, admission webhooks, runner credentials.

### L9 supply chain and distribution

See `supply-chain-and-ci.md`. Chain points: dependency confusion, build script injection,
artifact substitution, signing keys, update metadata.

---

## 4. Chain composition rules

1. **Minimize crossings.** Every boundary adds failure modes and telemetry. Prefer a
   data-only link over a control-flow link, and a same-layer escalation over a new layer.
2. **Leak before control.** Address-space and layout knowledge usually comes from the layer
   below or the same layer; plan the leak first.
3. **Canonicalization is glue.** Path, encoding, type, and privilege mismatches between
   layers are how primitives become boundary crossings.
4. **State is a link.** A bug that needs a specific state machine position is a link in the
   chain; document the state, not just the input.
5. **Reliability multiplies.** A 90 percent link followed by a 70 percent link is 63 percent.
   Measure per link and end to end.
6. **Mitigations are scoped.** A kernel mitigation does not protect the hypervisor; a browser
   sandbox does not protect the kernel.
7. **One link, one oracle.** If you cannot observe the link working, it is a hypothesis.
8. **Exit before entry.** Know the persistence and exfil path before burning a one-shot link.
9. **Nothing is out of scope.** If a layer is reachable, it is in the threat model. The only
   question is cost.

---

## 5. Example chains

### Edge appliance to hypervisor

```
pre-auth HTTP parser bug -> service RCE -> container escape -> host root
-> hypervisor management API -> VM escape -> sibling tenants
```

Links: pre-auth reachability, service account, container boundary, host kernel, management
plane, hypervisor. The weakest link is usually the management plane credential, not the
parser.

### Browser to kernel

```
renderer type confusion -> addrof/fakeobj -> V8 sandbox escape (or Wasm RWX on unsandboxed engines) -> OS sandbox IPC escape
-> GPU or broker bug -> kernel LPE -> persistence
```

Links: renderer, sandbox, broker/GPU, kernel. Budget for two independent bugs.

### BMC to host

```
BMC pre-auth parser -> BMC root -> SPI flash or KVM -> host memory -> host root
```

Links: BMC network, BMC userspace, SPI or KVM, host. Survives OS reinstall.

### CI to cloud

```
malicious dependency -> CI job execution -> OIDC token -> cloud role
-> data plane -> persistence in a serverless function
```

Links: registry, runner, OIDC trust, role, data plane. Detection is mostly build and identity
logs.

### Firmware to frontend

```
UEFI SMM bug -> bootkit -> OS kernel -> browser renderer -> web app
```

Rare, but the point stands: the stack is one graph, not ten silos.

---

## 6. The "nothing outside the box" inventory

Check every item against the target, and record "not present" explicitly:

- [ ] CPU, microcode, speculative execution, side channels
- [ ] Memory: DDR generation, ECC, Rowhammer surface, memory map
- [ ] GPU, NIC, DPU/SmartNIC, FPGA, accelerator firmware
- [ ] PCIe, CXL, Thunderbolt, USB, DMA and IOMMU
- [ ] UEFI, SMM, option ROMs, Secure Boot, BootGuard
- [ ] BMC/IPMI/Redfish, ME/AMT, PSP, management network
- [ ] SPI flash, TPM, measured boot, attestation, DRTM
- [ ] Hypervisor, device emulation, nested virt, confidential compute
- [ ] Kernel, drivers, eBPF, netfilter, io_uring, filesystems
- [ ] libc, language runtime, JIT, container runtime
- [ ] Browser engine, renderer sandbox, GPU process, extensions
- [ ] Web server, framework, API gateway, WAF, CDN
- [ ] Identity provider, IAM, Kubernetes, service mesh
- [ ] CI/CD, registry, artifact signing, update channel
- [ ] Network stack, VPN, DNS, mail, SMB, industrial protocols
- [ ] Mobile baseband, SIM, Wi-Fi/Bluetooth firmware, TrustZone
- [ ] Physical: JTAG/SWD, UART, SPI/I2C, debug pads, glitching equipment
- [ ] People and process: help desk, MSP, vendor access, build approvals

If an item is missing from the dossier, the reviewer will ask why.

---

## 7. Chain quality gates

- [ ] Every layer in the inventory is marked present, absent, or unknown.
- [ ] Every link names its boundary, primitive, mitigation, and oracle.
- [ ] Each link has raw evidence, not a summary.
- [ ] Reliability is measured per link and end to end.
- [ ] The chain has a fallback per critical boundary.
- [ ] The exit path (persistence, exfil, cleanup) is defined.
- [ ] Telemetry per link is recorded.
- [ ] The weakest link is identified, with a plan to strengthen or avoid it.
- [ ] The chain is documented as a graph in the dossier, not as prose in a chat.
