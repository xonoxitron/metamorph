# Methodology: the operator playbook

This is the long-form companion to `SKILL.md` (pair with `agi-operator.md` for cognitive
principles and `evidence-standard.md` for chain-of-custody rules). It covers how each stage
is actually run: inputs, moves, decision points, timeboxes, kill criteria, and the artifacts
that survive an engagement.

Timeboxes assume a focused operator with lab access. Scale them, but keep the ratio: recon
and intel are cheap; analysis is where the money is; validation is where you find out you
were wrong.

| Stage | Timebox (single operator) | Kill criterion |
|---|---|---|
| M · Map | 2-6 h | surface cannot be fingerprinted or reached |
| E · Enumerate | 1-3 h | no components resolvable to a version |
| T · Trace | 2-8 h | no public PoC and no patch obtainable |
| A · Analyze | 4-16 h | patch diff yields no security-relevant change |
| M2 · Model | 2-4 h | no plausible primitive or oracle |
| O · Observe | 4-24 h | reproducer will not stabilize after two rebuilds |
| R · Rule out | 2-6 h | not applicable (always completes; negative is valid) |
| P · Prepare | 2-8 h | n/a |
| H · Harden | 2-4 h | n/a |

---

## Stage M · Map

**Goal:** an inventory precise enough that "known CVE" becomes a computable question.
See `target-profiling.md` for per-class surface recipes, `lateral-thinking.md` for the
initial lens pass, and `commercial-parity.md` / `agentic-deception.md` before probing
defended HTTP perimeters.

### Moves

1. **Pin the build.** Commit hash, release tag, distro package version + revision, container
   image digest, firmware version + checksum, or APK/IPA versionCode. "Latest" is not a
   version. If the target is a service, capture headers, error pages, TLS fingerprint, and
   any build metadata endpoints, but never confuse banner with build.
2. **Inventory components.** Direct dependencies, transitive dependencies, vendored forks,
   bundled libraries (OpenSSL, zlib, libxml2, sqlite, mbedTLS are everywhere), runtime and
   interpreter versions, kernel and libc.
3. **Resolve identity.** Map each component to a purl (`pkg:generic/foo@1.2.3`) or CPE
   (`cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*`). Record resolution failures, a
   component with no identity is a component with no CVE coverage, which is itself a lead.
4. **Draw the surface.** Every path from an untrusted actor to code or data:
   - network: ports, protocols, parsers, API routes, websockets, gRPC, MQTT, CoAP
   - file: uploads, config, import formats, archives, plugins, templates
   - IPC: sockets, DBus, named pipes, shared memory, ioctls, syscalls
   - identity: deep links, intent extras, URL handlers, OAuth redirects
   - supply: update channels, package feeds, build hooks, plugin registries
5. **List attacker-controlled inputs per boundary** and the invariants the code assumes
   about them (length ≤ N, offset in range, state machine order, charset, type tag).
   Invariants are where bugs live; write them down before reading code.
6. **Reachability.** For each surface: auth required? network position? feature flag?
   default config? A bug behind three preconditions is still a bug, it is a different
   engagement.

### Artifact shape

`target-map.json`:

```json
{
  "schema": "metamorph/target-map@1",
  "target": {"name": "...", "build": "...", "environment": "lab", "evidence": ["sha256:..."]},
  "components": [{"name": "...", "version": "...", "purl": "...", "cpe": "...", "source": "...", "confidence": "high"}],
  "surfaces": [{"kind": "http", "base_url": "https://...", "endpoint": "/api/x", "auth": "none", "inputs": ["json.body"], "parser": "...", "reachability": "pre-auth network"}],
  "invariants": [{"surface": "/api/x", "assumption": "len <= 4096", "evidence": "..."}],
  "mitigations": {"aslr": true, "pie": true, "canary": true, "nx": true, "relro": "full"},
  "notes": []
}
```

### Decision points

- **Binary-only target?** Switch to fingerprint-by-behavior: version strings, protocol
  quirks, error strings, build IDs, symbol tables if present. Binary diffing later depends
  on having a fixed counterpart, check now whether one is obtainable.
- **No version?** Build a differential fingerprint: probe behaviors that changed across
  releases, then bisect the version space. Record the probe set; it becomes evidence.
- **Huge surface?** Rank by (attacker reachability × parser complexity × historical bug
  density). Old C parsers, hand-rolled protocol code, and auth boundaries first.

---

## Stage E · Enumerate

**Goal:** the complete known-CVE set that touches this build, with ranges and confidence.
See `vulnerability-intel.md` for API queries and `cve-crown-jewels.md` for high-density
unauth-remote CWE and product-cluster priors.

### Moves

1. **Broad pass.** Product/vendor keyword search across NVD, OSV, GHSA, CVE.org. Cast wide:
   product aliases, former names, upstream project name, vendor misspellings.
2. **Narrow pass.** For each candidate, verify the **version range**: `versionStartIncluding`,
   `versionEndExcluding`, OSV `affected[].ranges`. Backported distro patches mean a distro
   `1.2.3-4ubuntu1` can be fixed while upstream `1.2.3` is not, and vice versa.
3. **Fix-history pass.** Read the component's release notes and commit log for security
   fixes *without* a CVE. Every silent fix is a potential variant source and a hint at the
   maintainers' blind spots.
4. **Prioritize.** KEV (known exploited) and EPSS (probability of exploitation) tell you
   which known bugs matter operationally, and which PoCs are worth dissecting because
   someone already weaponized the class.
5. **Record the miss.** "No CVE matched" is a finding only with queries and date.

### Anti-patterns

- Matching on product name only (e.g. "nginx" → every nginx-adjacent CVE).
- Trusting the CVE description's version text over the CPE ranges in the record.
- Forgetting the **vendor's own** advisories (often pre-CVE or never-CVE).
- Missing distro trackers (Debian Security Tracker, Ubuntu USN, Red Hat RHSA, SUSE) which
  document backports and "not affected" rationales.

---

## Stage T · Trace

**Goal:** every public artifact that touches the vulnerability, quarantined, hashed, and
summarized for what it proves and what it omits. See `poc-forensics.md` for quarantine,
linting, IOC extraction, and rebuild discipline.

### Moves

1. **Harvest wide.** Exploit-DB, Packet Storm, GitHub code/repo/gist search, GitLab,
   Sploitus, Vulners, nuclei-templates, Metasploit modules, oss-security, seclists, vendor
   blogs, conference slides, X/Twitter threads, SeeBug/先知 for CN ecosystem bugs.
2. **Quarantine.** `metamorph fetch <url> --out quarantine/`, download only. Never execute.
3. **Static triage.** Read every line. Check for install hooks, `curl|bash`, `eval`,
   base64 blobs, unexpected network calls, binary blobs, miner/stealer strings. A "PoC" that
   beacons home is a supply-chain attack wearing a lab coat.
4. **Extract trigger constraints.** Exact version, compile flags, architecture, offsets,
   required config. These tell you whether the PoC generalizes or is a one-build trick.
5. **Read the patch and tests.** Upstream tests added with the fix encode the invariant that
   broke, often more precise than the advisory.
6. **Diff the claims.** Advisory says "heap overflow"; PoC triggers an OOB read. That gap is
   the lane.

### Why this stage pays

Public PoCs are usually **minimum viable crashes**: one input, one build, no reliability, no
primitive. The operator's edge is the delta between "it crashed" and "here is controlled
write, here is the leak, here is the chain." Every PoC is a map of what the community
believed, and belief is where variants hide.

---

## Stage A · Analyze

**Goal:** the root cause as a falsifiable sentence, plus the incomplete-fix and variant
sweep. See `patch-diffing.md` for source/binary diff recipes and `lateral-thinking.md` for
the variant ladder.

### Moves

1. **Get both sides.** Vulnerable and fixed source (tag diff), patch file, or binary pair.
   If only one binary exists, find the fixed release and diff.
2. **Reduce the diff.** Filter to security-relevant hunks: bounds checks, integer math,
   lifetime/ownership, locking, type tags, authz predicates, encoding. Ignore refactors.
3. **Name the broken invariant.** "The parser assumes `declared_len <= sizeof(buf)` but
   never checks it; `memcpy` at `parser.c:112` writes `declared_len` bytes into a 256-byte
   stack buffer." One sentence, testable.
4. **Trace the sink.** From the attacker-controlled input through the call graph to the
   memory operation or privileged action. Record every transformation (byte order, sign
   extension, truncation, decode).
5. **Assume the fix is incomplete.** Search every sibling call site, every other entry
   point into the same parser, every fork, every bundled copy. Vendors fix the reported
   instance, not the class.
6. **Variant sweep.** Grep/semgrep/codeql for the bug pattern across the product family and
   downstream consumers. For binary-only: search for the same code shape in other functions
   and other firmware images.

### Incomplete-fix archetypes

| Archetype | What it looks like |
|---|---|
| Boundary only | Check added at one call site, other callers unguarded |
| Wrong width | `int` check on a `size_t` value; truncation survives |
| Partial state | Fix blocks one state transition, another path reaches the sink |
| Encoder mismatch | Validation on decoded form, sink consumes raw form (or reverse) |
| One-direction check | Upper bound checked, lower bound not (or vice versa) |
| Fork drift | Upstream patched, vendor fork not, or vendor patched differently |

---

## Stage M2 · Model

**Goal:** a testable hypothesis with a primitive and an oracle.

### Moves

1. **Write the sentence.** "Input `X` (attacker-controlled via `Y`) reaches `Z`, violating
   `invariant I`, producing `primitive P`; observable `O` confirms it."
2. **Prove reachability on paper**, then in the lab: auth state, network position, config,
   preceding state machine transitions.
3. **Classify the primitive.** Info leak, OOB read, OOB write, UAF, double free, type
   confusion, race, arbitrary free, logic/authz bypass, injection, deserialization,
   path traversal, SSRF. The class determines the strategy and the mitigation map.
4. **Map mitigations.** What is actually enabled in this build? ASLR/PIE, NX, stack canary,
   FORTIFY, RELRO, CET/CFG, PAC, MTE, heap quarantine/hardening, seccomp/sandbox, CFI.
   Do not design a ROP chain against a target with PAC and no leak.
5. **Design the oracle.** What differential result confirms or refutes? Crash signature,
   output difference, timing, memory state, file created, auth granted. The oracle must be
   cheap to run 20 times.
6. **Pick a strategy** (see `exploit-development.md`): stack pivot/ROP, heap grooming,
   spray + overlap, info-leak chain, race widening, authz state confusion, deserialization
   gadget chain.

### Kill criteria

No plausible primitive after two modeling passes → the bug is a DoS at best; park it, note
why, move to the next surface. A crash-only bug is still a valid CVE, just not a weapon.

---

## Stage O · Observe

**Goal:** prove it, from a clean snapshot, with numbers. See `lab-and-harness.md` for
isolation, sanitizers, and fuzz harnesses, and `evidence-standard.md` for E1-E4 tiers.

### Moves

1. **Snapshot the lab.** Record image digest or VM hash. Fresh state per run. No leftovers
   from the last experiment.
2. **Build with instrumentation.** ASan/UBSan for memory bugs, TSan for races, gdb/lldb for
   primitives, rr for replay, valgrind where useful. Keep a release-like build for
   reliability numbers.
3. **Minimize the reproducer.** Every byte must earn its place. A minimal reproducer is the
   difference between a CVE and an argument.
4. **Prove the primitive, not the crash.** Controlled read, controlled write, controlled
   free, controlled bypass, show the control.
5. **Measure reliability.** N ≥ 20 for timing/heap-dependent bugs. Report successes,
   failures, and the failure mode. "Works sometimes" with a distribution is honest;
   "reliable" without N is fiction.
6. **Score impact.** CVSS 4.0 vector with rationale, plus the operator's own ranking:
   preconditions × reachability × primitive strength.

### Output discipline

Capture raw tool output verbatim into `lab-validation.md` (sanitizer report, registers,
backtrace, heap state). A summary is not evidence.

---

## Stage R · Rule out

**Goal:** a duplicate sweep a reviewer can re-run.

### Moves

1. Sweep the corpus listed in `novelty-and-cve.md`. Log **query, source, timestamp, result**.
2. Build the nearest-prior-art table: closest CVE/commit/advisory, its root cause, its
   affected range, and the precise reason yours differs.
3. Assign verdict + confidence. If the difference is only a version or a parameter on the
   same root cause, it is a **variant**, say so.
4. Check non-CVE prior art: vendor changelogs, distro patches, commit messages, conference
   talks, bug-tracker leaks. Absence from NVD is not absence from the world.

---

## Stage P · Prepare

Two tracks, both optional-but-declared.

**Disclosure track:** CVE 5.1 JSON request to the correct CNA (vendor CNA if one exists,
otherwise MITRE), vendor report with reproducer, advisory draft, timeline with embargo.

**Weapon track (authorized engagements only):** delivery vector, loader chain, evasion notes,
C2 integration, persistence, privilege path, ATT&CK mapping, and the burn list. See
`weaponization-and-opsec.md` for packaging, `edr-evasion.md` for sensor validation, and
`apt-tradecraft.md` for campaign TTP selection.

The rule: **declare the detection surface**. An exploit without a burn list is a liability.

---

## Stage H · Harden

**Goal:** what the operator leaves behind, proof the fix works and detections that catch
the class.

- Regression test built from the minimal reproducer; fails pre-patch, passes post-patch.
- Sigma/YARA rules with false-positive analysis (see `detection-and-hardening.md`).
- Patch completeness verdict: does the fix close the instance or the class?
- Retro: what the loop missed, which query would have found it faster, what to try next
  (run the anti-drift distill cycle per `self-evolution.md`).

---

## Stall protocol (operational)

Signs a lane is dead: no new evidence in a full timebox; the same hypothesis failing the
same way after two rebuilds; a reproducer that only works on one machine with no explanation;
a patch diff with no security-relevant change.

Response: write a three-line post-mortem (what was tried, what failed, what it implies),
park the artifacts, pivot to the next-ranked surface. **Never** keep polishing a dead lane
because it is almost working.

## Multi-operator splitting

For human teams sharing a dossier manually, parallelize by **surface or component** rather
than racing on the same artifact:
- Operator A: network parsers / protocol state machines
- Operator B: file/import formats
- Operator C: authz and identity flows
- Operator D: binary diffing of the fixed build

For automated agent pools, `orchestrate swarm` parallelizes by **role and stage cluster**
under explicit per-stage leases (see `multi-agent.md`). Both modes share one dossier, one
evidence standard, and one set of gates; nothing enters the store without provenance.
