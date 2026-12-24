# Target profiling: from banner to attack surface

Stage M exists because "known CVE" is only computable if the build and components are
pinned. A banner is a claim; a build hash is a fact.

---

## 1. Pin the build

| Target type | What to capture | How |
|---|---|---|
| OSS project | tag, commit, build flags | `git describe --tags --dirty`, `strings` on binary, release notes |
| Distro package | name, version, revision, arch | `dpkg -l`, `rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n'`, `apk info -v` |
| Container | image digest, base image | `docker inspect --format '{{index .RepoDigests 0}}'`, `/etc/os-release` |
| Firmware | vendor, model, fw version, checksum | web UI, update file header, `binwalk`, U-Boot env |
| Mobile app | package, versionCode, signing cert | `aapt dump badging`, `apksigner verify`, `plutil` on iOS |
| SaaS | response headers, JS bundle hashes, build endpoints | `/health`, `/version`, source maps, favicon hash |
| Kernel | `uname -r`, config, module list | `/proc/version`, `/boot/config-*`, `lsmod` |
| Binary-only | build-id, compiler, strings, imports | `readelf -n`, `strings`, `objdump -p` |

**Fingerprint honesty:** a version string in a banner can be spoofed or stale. When the
stakes justify it, confirm with behavior: a probe that only the claimed version answers
correctly. Record both banner and behavioral confirmation.

---

## 2. Component inventory (SBOM)

Goal: every library with a version, including the ones nobody declares.

- **Declared:** lockfiles (`package-lock.json`, `poetry.lock`, `Cargo.lock`, `go.sum`,
  `Gemfile.lock`, `packages.lock.json`), vendored directories, `THIRD_PARTY` files.
- **Bundled:** `strings` for known library banners (`OpenSSL 1.1.1`, `zlib 1.2.11`,
  `libxml2`, `SQLite`, `mbedTLS`, `curl`), or `syft`/`trivy` on images and filesystems.
- **Embedded:** statically linked into the binary, check `nm`/`strings`, and version
  banners emitted on error paths.
- **Runtime:** interpreter and VM versions (Node, Python, JVM.NET, PHP), kernel, libc.

Record resolution failures explicitly:

```json
{"name": "libfoo", "version": "unknown", "evidence": "strings: 'libfoo/2.9'", "purl": null}
```

An unresolvable component is a **coverage gap**, it may still have CVEs; you just cannot
match them mechanically. Manual advisory reading is required.

---

## 3. Surface maps by target class

### Web / API / SaaS
- routes from JS bundles, OpenAPI/Swagger, GraphQL introspection, mobile app traffic
- auth boundaries: anonymous → user → admin; tenant boundaries; BFF/edge trust
- parsers: JSON, multipart, XML, YAML, CSV, protobuf, custom
- outbound: SSRF sinks, webhooks, image fetchers, PDF renderers, URL previews
- file handling: upload, import, export, archive, template
- caching and normalization: path, header, query, unicode

### Kernel / driver / hypervisor
- ioctl numbers, syscalls, netlink families, procfs/sysfs/debugfs entries
- device nodes, character devices, DMA, MMIO
- usercopy boundaries, `copy_from_user`, `get_user`
- object lifetimes: refcounts, RCU, workqueues, timers
- hypervisor: VM exits, MMIO/PIO handlers, device emulation (virtio, e1000, NVMe)

### Browser / JS Engine Surfaces
- JIT tiers and type feedback, `ArrayBuffer`/`DataView` backing stores
- DOM bindings, IPC to broker/GPU, sandbox boundaries
- parser surfaces: HTML, CSS, fonts, images, media containers, PDF
- cross-origin and site-isolation edges

### Embedded / Firmware / OT Surfaces
- web UI on the device, update/restore paths, config import
- protocol stacks: Modbus, DNP3, BACnet, PROFINET, OPC UA, MQTT
- NVRAM/config parsers, bootloader env, recovery partitions
- constraints: watchdog resets, no MMU, fixed addresses, read-only rootfs

### Mobile
- exported activities/services/receivers, intent extras, deep links
- WebView bridges (`addJavascriptInterface`, `WKScriptMessageHandler`)
- content providers, file providers, shared preferences
- entitlements, keychain/keystore, URL schemes, universal links

### Supply chain
- dependency confusion (private namespace vs public registry)
- install hooks, build scripts, CI secrets
- artifact signing, update channel, mirror trust
- typosquats and abandoned packages with active maintainer takeover

### Protocol / parser
- length fields, TLV, state machines, fragmentation/reassembly
- compression (zip bombs, nested archives), encoding (base64, percent, chunked)
- recursion depth, quadratic blowup, integer width

---

## 4. Reachability ranking

Not every surface is equal. Rank by:

```
score = reachability (pre-auth network > auth network > local > physical)
      × input freedom (raw bytes > structured > constrained)
      × parser complexity (hand-rolled C > generated > memory-safe)
      × historical density (CVEs per component per year)
```

Work the top three first. A pre-auth raw-byte parser in hand-written C is the highest-value
surface on almost any target.

---

## 5. Invariants: write them before reading code

For each attacker-controlled input, list what the code *assumes*:

- length ≤ N, offset < size, index ≥ 0
- state machine order (A before B)
- type tag matches the union member
- charset/encoding is ASCII/UTF-8/no NUL
- refcount ≥ 1 for the object's lifetime
- lock held while mutating
- path is inside the sandbox root

Each assumption is a hypothesis. Each violated assumption is a bug class. This list becomes
the checklist for Stage A's variant sweep; the *same* invariant is usually assumed in
several places, and fixed in only one.

---

## 6. Lab mirror

The lab must be close enough that the exploit generalizes:

- same libc/allocator family, same arch and word size
- same mitigations (ASLR, canary, PIE, CET/PAC/MTE, heap hardening)
- same config defaults (debug vs release changes everything)
- same network position (pre-auth vs post-auth)

Record deviations explicitly in `lab-validation.md`. An exploit that only works because your
lab disabled ASLR is not an exploit.

---

## 7. Output contract

`target-map.json` must be machine-readable and complete enough that another operator can
re-run Stage E without touching the target:

```json
{
  "schema": "metamorph/target-map@1",
  "target": {
    "name": "acme-gw",
    "build": "4.2.1+r12",
    "environment": "lab",
    "evidence": ["sha256:...", "header:Server"]
  },
  "components": [
    {
      "name": "acme-gw",
      "version": "4.2.1",
      "purl": "pkg:generic/acme-gw@4.2.1",
      "cpe": "cpe:2.3:a:acme:gateway:4.2.1:*:*:*:*:*:*:*",
      "source": "web-ui /about",
      "confidence": "high"
    }
  ],
  "surfaces": [
    {
      "kind": "http",
      "base_url": "https://acme-gw.lab",
      "endpoint": "/api/import",
      "auth": "none",
      "inputs": ["multipart.file"],
      "parser": "hand-rolled TLV",
      "reachability": "pre-auth network"
    }
  ],
  "invariants": [
    {
      "surface": "/api/import",
      "assumption": "declared_len <= 256",
      "evidence": "parser.c:104-112 (from source 4.2.1)"
    }
  ],
  "mitigations": {"aslr": true, "pie": true, "canary": true, "nx": true, "relro": "full", "cet": false},
  "notes": []
}
```
