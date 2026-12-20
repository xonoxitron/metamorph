# Lab and harness — where hypotheses die honestly

The lab exists for one reason: to make a claim falsifiable. If the lab can leak state between
runs, the reliability number is fiction; if the lab does not mirror the target build, the
exploit is fiction.

---

## 1. Isolation model

| Layer | Requirement |
|---|---|
| Network | host-only or internal bridge; **no internet** during validation; egress blocked at the hypervisor if possible |
| Snapshots | clean snapshot per test series; revert before every N-run reliability set |
| Filesystem | throwaway overlay; never mount host home into the victim |
| Identity | separate VM/container user; no shared SSH agent, no cloud credentials |
| Time | fixed clock where the bug is time-dependent; note it |
| Telemetry | packet capture on, so you can prove the exploit's egress (or its absence) |

Docker is fine for web/API targets; use `--network none` or an internal network, and never
`--privileged` unless the target *is* the host. For kernel and firmware, QEMU with a
snapshot-backed disk.

```bash
# disposable web target
docker run --rm -it --network internal --name lab-victim -p 8080:8080 victim:4.2.1

# kernel lab
qemu-system-x86_64 -m 2G -smp 2 -kernel bzImage -append "console=ttyS0 nokaslr" \
  -drive file=rootfs.img,format=raw -nographic -snapshot
```

**`nokaslr` is for development only.** Reliability numbers come from a build with the same
mitigations as production.

---

## 2. Instrumented builds

| Bug class | Build | Flags |
|---|---|---|
| memory corruption | ASan + UBSan | `-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1` |
| races | TSan | `-fsanitize=thread -g -O1` |
| uninitialized reads | MSan | `-fsanitize=memory -g -O1` |
| coverage | coverage build | `-fsanitize-coverage=trace-pc-guard` or `--coverage` |
| exploit dev | release-like | `-O2 -g`, same hardening as target |
| kernel | KASAN/KCSAN + `CONFIG_DEBUG_*` | separate from the exploit kernel |

Keep **two** builds: instrumented (to find and explain) and release-like (to exploit and to
measure). Never report reliability from the instrumented build.

---

## 3. Fuzzing harness (when the surface is reachable but the bug is not obvious)

### libFuzzer

```c
#include <stdint.h>
#include <stddef.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    frame_parse(data, size);   /* the target entry point */
    return 0;
}
```

```bash
clang -fsanitize=fuzzer,address -g -O1 harness.c parser.c -o fuzz_parser
mkdir -p corpus
./fuzz_parser corpus -max_len=4096 -jobs=8 -workers=8 -dict=frame.dict
```

### AFL++

```bash
afl-clang-fast -fsanitize=address -g -O1 harness.c parser.c -o fuzz_parser_afl
afl-fuzz -i corpus -o findings -m none -- ./fuzz_parser_afl @@
```

- Use a **persistent mode** harness (`__AFL_LOOP`) for parsers to get 10–100× throughput.
- Seed with real protocol captures and the vendor's own test vectors.
- Dictionary: field names, magic values, length tokens, delimiters — hand-written dictionaries
  find parser bugs that generic mutation misses.
- CmpLog (`-c`) for magic-value comparisons; laf-intel for split comparisons.

### Crash triage and dedup

```bash
# dedupe by stack hash / faulting function
casr-cli findings/crashes/* | sort | uniq
afl-cmin -i findings/queue -o minimized -- ./fuzz_parser_afl @@
afl-tmin -i crash -o crash.min -- ./fuzz_parser_afl @@
```

Cluster crashes by **root cause**, not by input hash: same sanitizer report location + same
fault type = one bug. A crash corpus of 300 inputs is usually 3–8 root causes.

### Kernel / syscall surfaces

- `syzkaller` with a description for the device or syscall family; run in QEMU with KASAN.
- Replay: `syz-repro`/`syz-execprog` for a standalone C reproducer.
- Scope the fuzzer to the target's reachable ioctls — fuzzing the whole kernel finds bugs you
  cannot reach.

---

## 4. Debugging and state inspection

```bash
# gdb with pwndbg/gef
gdb -q ./victim
(pwndbg) run < trigger.bin
(pwndbg) bt; info registers; x/32gx $rsp; heap; vis_heap_chunks
(pwndbg) vmmap; checksec

# deterministic replay
rr record ./victim trigger.bin
rr replay

# core from production-like crash
gdb -q ./victim core -ex 'bt full' -ex 'info proc mappings'
```

For heap bugs, dump the chunk metadata around the corruption before and after. The
"before" is what tells you which field you actually control.

---

## 5. Harness patterns for real targets

| Target | Pattern |
|---|---|
| network daemon | Python/Go client speaking the protocol; capture exact bytes, replay from file |
| file parser | harness calling the parse entry point with a byte buffer |
| web app | `requests` session with state machine; raw HTTP when chunking matters |
| mobile | Frida hooks on the parsing method; `adb` intent with crafted extras |
| firmware | QEMU user-mode or full-system; patch the loader to pass a crafted config |
| kernel driver | `ioctl` harness, or a standalone module calling the handler directly |

A harness that cannot reproduce the bug from a **file on disk** is not a harness yet.

---

## 6. Reliability measurement protocol

1. Revert to clean snapshot.
2. Run the exploit N times (N ≥ 20) with production mitigations.
3. Record: success, failure mode, time-to-success, crash signature on failure.
4. Report `successes/N`, failure modes, and the environmental assumptions.
5. Repeat after any change (payload, offsets, libc, build) — reliability is a property of a
   specific artifact pair, not of the exploit idea.

Store raw run logs in `lab-validation.md` as a table, not a summary sentence.

---

## 7. Lab hygiene

- One dossier, one lab definition file (`lab/docker-compose.yml` or `run.sh`) — reproducible.
- Every image by digest, not tag.
- No host credentials, no shared clipboard, no shared folders.
- Snapshot naming: `<dossier>-<stage>-<date>` so you can prove which run produced which
  output.
- Tear-down checklist: kill containers, delete volumes, flush captures to the dossier.
