# APT tradecraft: the operator's end-to-end playbook

A zero-day is one move in a campaign. This playbook covers the rest of the board: target
selection, initial access, execution, persistence, privilege escalation, credential access,
discovery, lateral movement, collection, exfiltration, command and control, anti-forensics,
and the infrastructure that holds it together.

Use it in Stage **P** when the engagement goes beyond a CVE dossier, and in Stage **M** when
the target's defensive posture changes which exploit is worth building.

The lens is the adversary's: **what does this environment trust, and what does it fail to
log?**

---

## 1. Campaign model

```
target selection -> access -> foothold -> privilege -> discovery -> lateral -> objective
        |              |          |           |           |          |          |
     OSINT/scan    phish/edge   loader     kernel/cred   AD/cloud   creds    exfil/C2
```

Every stage has a detection surface. The tradecraft matrix in section 12 maps them.

---

## 2. Target selection and reconnaissance

| Question | Sources | Why it matters |
|---|---|---|
| What is exposed? | Shodan/Censys, certificate transparency, DNS, ASN | edge appliances are the shortest path |
| What is the org chart? | LinkedIn, press releases, conference talks | phishing and help-desk pretexts |
| What identity provider? | login portals, MX, TXT, `/.well-known` | Entra ID, Okta, Google Workspace |
| What cloud? | DNS, IP ranges, S3/GCS/Azure blob names, error pages | determines credential and metadata paths |
| What supply chain? | job posts, GitHub orgs, vendor pages, SBOM leaks | CI/CD and package registries are high leverage |
| What security stack? | job posts, case studies, partner pages, JA3 of portals | EDR, NDR, SIEM, identity provider |
| What is the crown jewel? | filings, architecture talks, job roles | decides the objective and the exfil path |

OSINT is not a separate phase. It feeds the exploit choice: an exposed VPN appliance with a
three-week patch lag is a better target than a hardened web app with a WAF.

---

## 3. Initial access

| Vector | Tradecraft | Detection surface |
|---|---|---|
| Public-facing application | edge appliance 0day, auth bypass, deserialization | WAF, access logs, crash telemetry |
| Spearphishing | document, archive, LNK, ISO, HTML smuggling, QR code | mail gateway, sandbox detonation |
| Valid accounts | credential stuffing, password spray, MFA fatigue, device-code phishing | identity logs, impossible travel |
| Supply chain | dependency confusion, compromised maintainer, CI token | registry and build logs |
| External remote service | VPN, RDP, Citrix, SSH | auth logs, source IP reputation |
| Removable media | USB, physical | endpoint device events |
| Cloud identity | OAuth consent, federated trust, SAML forgery | IdP audit logs |
| MSP/partner | pivot through a managed service provider | cross-tenant logs |

Selection rule: pick the vector with the **lowest detection density**, not the highest
success probability. A valid account with a residential proxy beats a noisy exploit.

---

## 4. Execution and loader chains

| Layer | Options | Notes |
|---|---|---|
| Stage 0 | macro, LNK, ISO, HTML smuggling, archive, DLL side-load | user interaction decides the chain |
| Stage 1 | shellcode loader, BOF/COFF, .NET assembly, script | small, signed-host friendly |
| Stage 2 | beacon, implant, tooling | memory-only where possible |
| Execution host | signed binary, LOLBin, service, scheduled task, WMI | parent-child pairs are telemetry |

Loader principles:

- Keep stage 1 small and generic; fetch the capability later.
- Prefer living-off-the-land parents (`rundll32`, `regsvr32`, `mshta`, `wmic`, `certutil`,
  `bitsadmin`) only when their baseline is normal in the environment.
- On Linux, prefer `memfd` or `execveat` over dropping files when file telemetry is strong.
- On macOS, prefer signed helpers and `launchd` over unsigned binaries in `/tmp`.

---

## 5. Persistence

| OS | Mechanism | Noise | Notes |
|---|---|---|---|
| Windows | service, scheduled task, Run key, WMI subscription, COM hijack, DLL side-load | medium/low | prefer mechanisms already present |
| Linux | systemd unit, cron, `ld.so.preload`, PAM module, shell profile, `~/.config/autostart` | medium/low | PAM and `ld.so.preload` are quiet but broad |
| macOS | LaunchAgent/Daemon, login item, configuration profile, dylib hijack | medium | modern macOS logs launchd well |
| Network | impaired appliance, route injection, DNS record, firmware implant | low | survives reimaging of endpoints |
| Cloud | IAM role, Lambda/Function, webhook, OAuth app, service principal | low | identity-native persistence |
| Container | admission webhook, sidecar, image tag mutation | low | cluster-level persistence |

Persistence rule: match the environment's normal state. A new scheduled task on a host with
none is an anomaly; a new cron entry on a host full of them is not.

---

## 6. Privilege escalation

### Windows

- Token theft and impersonation (`SeImpersonate`, `SeAssignPrimaryToken`), potato family.
- UAC bypass via auto-elevating binaries, COM, and registry hijacks.
- Unquoted service paths, weak service ACLs, writable install directories.
- Kernel drivers and BYOVD; `_EPROCESS.Protection` and token manipulation.
- AD: ACL abuse, Kerberoasting, AS-REP roasting, delegation, ADCS misconfigurations.

### Linux

- SUID/SGID, capabilities, sudo rules, cron and systemd timers, writable service units.
- Container escape: privileged containers, mounted `docker.sock`, host PID namespace,
  `CAP_SYS_ADMIN`, `cgroup` release agent, `/proc/sys` writes.
- Kernel exploits when the surface is reachable; see `kernel-exploitation.md`.

### macOS

- TCC bypass via granted parents, authorization plugins, `sudo` rules, launchd plists.
- Signed helper abuse and dylib hijacking in privileged apps.

### Cloud and identity

- IAM policy mistakes, role chaining, confused deputy, OIDC trust, CI secrets.
- See `cloud-and-identity.md`.

---

## 7. Credential access

| Target | Technique | Notes |
|---|---|---|
| LSASS | `comsvcs.dll` MiniDump, `procdump`, direct read | protected process light changes the path |
| SAM/LSA | registry hives, `secretsdump` | offline parsing |
| DPAPI | master keys, browser cookies, Credential Manager | user context matters |
| Kerberos | ticket extraction, `kirbi`/ccache, delegation | pass-the-ticket |
| Browsers | cookie and password stores, DPAPI | session theft bypasses MFA |
| Cloud | instance metadata, CLI caches, CI variables | role credentials and OIDC tokens |
| CI/CD | runner secrets, environment files, OIDC | build logs often leak |
| Linux | `~/.ssh`, `shadow`, cloud metadata, `git` credentials | container registries too |

Prefer **session material** over passwords: cookies, tokens, and tickets survive MFA and are
often logged less. Record the credential path and its lifetime in the dossier.

---

## 8. Discovery

- AD: BloodHound-style graph collection, SPN enumeration, ACL paths, trusts, sessions.
- Network: ARP, DNS, SMB, LDAP, SNMP, cloud metadata, service discovery.
- Cloud: IAM enumeration, storage listing, function listing, role trust relationships.
- Host: process, service, scheduled task, driver, AV/EDR product, patch level.
- CI/CD: repository listing, runner labels, secret names, deployment targets.

Keep discovery low and slow. A burst of LDAP or SMB queries is one of the most reliable
behavioural detections in an enterprise.

---

## 9. Lateral movement

| Path | Technique | Telemetry |
|---|---|---|
| SMB | service creation, `PsExec`-style, named pipes | service and pipe events |
| WinRM/WMI | remote execution, DCOM | WinRM and WMI logs |
| RDP | credential use, session hijack | logon events, source host |
| SSH | keys, agent forwarding, proxyjump | auth logs |
| Cloud | role assumption, instance connect, SSM | CloudTrail and equivalents |
| Virtualization | vCenter, hypervisor APIs | management plane logs |
| CI/CD | runner takeover, deployment credentials | build and deploy logs |

Prefer the path that uses existing management channels (SSM, WinRM, Ansible, CI runners).
They are expected traffic and often exempt from east-west controls.

---

## 10. Collection, staging, exfiltration

- Stage in a low-noise location: temp, `ProgramData`, cloud storage, a CI artifact.
- Compress and encrypt before transfer; split into chunks that fit the cover protocol.
- Exfil channels: HTTPS to a cover domain, DNS, cloud storage, SaaS APIs, email drafts,
  physical media.
- Measure volume against the baseline. A 2 GB upload from a finance workstation is an alert;
  200 MB spread over a week may not be.
- Verify integrity and delete staging artifacts. The burn list includes every temp path.

---

## 11. Command and control

| Property | Guidance |
|---|---|
| Transport | HTTPS to a domain that matches the target's traffic profile |
| Profile | mimic a real app: paths, headers, user-agent, TLS fingerprint |
| Beacon | jitter 20-40%, sleep >= 60 s for long-haul |
| Channels | one primary, one fallback; do not add new egress families mid-op |
| Tasking | signed/encrypted, replay-protected |
| Topology | star for simplicity, P2P/mesh for resilience |
| Redirectors | separate C2 from infrastructure; rotate independently |
| Kill switch | a task that removes artifacts, clears logs, and exits |

Default framework profiles are signatures. Customize or stay home.

---

## 12. Anti-forensics and log evasion

| Artifact | Action | Detection |
|---|---|---|
| Windows event logs | clear, filter, or avoid generating | event ID 1102, gaps |
| USN journal | delete or flood | `fsutil usn` |
| Prefetch/Amcache/ShimCache | delete or accept | missing entries |
| PowerShell logs | downgrade, disable, or avoid PowerShell | script block gaps |
| Bash history | unset, truncate, or use a non-interactive shell | missing history |
| auditd/eBPF | avoid watched syscalls, use long-lived processes | rule coverage |
| SIEM forwarding | timing and volume | ingestion gaps |
| CloudTrail/flow logs | region and service choice | coverage gaps |
| Memory | sleep obfuscation, no RWX, minimal strings | scan cadence |

Anti-forensics is not "delete everything". It is knowing which artifacts the environment
actually collects, and which gaps are normal.

---

## 13. Infrastructure and attribution

- Separate infrastructure per engagement; never reuse a C2 domain across clients.
- Domain age, reputation, and certificate consistency matter.
- Redirectors in front of the C2; no direct listener exposure.
- VPS provider and region should match the cover story.
- Keep operator infrastructure and client infrastructure disjoint.
- Log egress from the victim side: what the NDR would have seen.
- Attribution is a subtraction problem: every reused artifact removes a candidate actor.

---

## 14. APT archetypes and TTP selection

| Archetype | Objective | Preferred TTPs |
|---|---|---|
| Nation-state espionage | long dwell, intelligence | edge 0day, identity, cloud, low-and-slow C2 |
| Ransomware affiliate | speed, scale | valid accounts, RDP/VPN, LSASS, backup deletion |
| Hacktivist | visibility | defacement, DDoS, leaked credentials |
| Insider | access already held | data staging, SaaS exfil, permission abuse |
| Financial crime | fraud | BEC, device-code phishing, token theft |
| Supply-chain actor | broad reach | build system, package registry, update channel |

Match the TTP set to the archetype's detection tolerance. A ransomware affiliate can be loud;
an espionage actor cannot.

---

## 15. Tradecraft matrix (quick selection)

| Constraint | Choose |
|---|---|
| EDR strong, identity weak | valid accounts, token theft, cloud roles |
| EDR weak, edge exposed | appliance exploit, loader, memory-only implant |
| Network segmented | management channels, CI runners, SaaS APIs |
| MFA everywhere | session theft, device-code phishing, OAuth consent |
| Cloud-native | IAM paths, OIDC, serverless persistence |
| Air-gapped | USB, firmware, supply chain, physical |
| Time-boxed | loud but fast: exploit, dump, exfil, burn |

---

## 16. Operator checklist

- [ ] Objective and crown jewel defined before access.
- [ ] Access vector chosen for detection density, not just success rate.
- [ ] Loader chain documented with parent-child pairs.
- [ ] Persistence matches environment norms.
- [ ] Privilege path recorded with the exact primitive.
- [ ] Credential path and lifetime recorded.
- [ ] Discovery rate limited to the environment baseline.
- [ ] Lateral path uses an existing management channel.
- [ ] Exfil volume and channel justified.
- [ ] C2 profile customized; fallback tested; kill switch tested.
- [ ] Anti-forensics mapped to what the environment collects.
- [ ] Burn list complete; cleanup verified.
- [ ] ATT&CK mapping in `weaponization.md`.
