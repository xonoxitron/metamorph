# Lab validation

> **SYNTHETIC.** All output below was captured from this repository's toy lab.

## Environment

- Lab definition: `../Makefile` targets `asan`, `nopt`, `pwn`, `regression`
- Image / VM hash: host build (Ubuntu, x86_64); ASan BuildId
  `6cfa16eb0d59a37846f52700f5ccc31f5e238c86`
- OS / kernel / libc / compiler: Linux 6.8.0-155-generic, glibc 2.39, gcc 13.2.0
- Build flags: ASan build `-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1`;
  weak build `-fno-stack-protector -no-pie -g -O0`
- Mitigations: weak build has no canary and no PIE; NX enabled; CET `endbr64` present but
  the ret2win lands on a valid `endbr64` target; ASLR enabled
- Network isolation: none used; the target only reads stdin
- Clean snapshot id: `make clean && make asan nopt`

## Reproducer

- Path: `../trigger.py` (crash) and `../exploit.py` (control)
- Exact command: `python3 trigger.py --len 480 --fill A | ./morphd-asan`
- Input artifact + SHA-256: generated deterministically; `trigger.bin` (482 bytes)
- Expected observable: ASan stack-buffer-overflow in `frame_parse`
- Observed (verbatim, `dossier/evidence/asan.txt`):

```text
==1003423==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7e35dae00132
WRITE of size 480 at 0x7e35dae00132 thread T0
    #0 ... in memcpy ...sanitizer_common_interceptors_memintrinsics.inc:115
    #1 ... in memcpy /usr/include/x86_64-linux-gnu/bits/string_fortified.h:29
    #2 ... in frame_parse /home/matteo/Development/metamorph/examples/toy-lab/morphd.c:40
    #3 ... in main /home/matteo/Development/metamorph/examples/toy-lab/morphd.c:53
Address 0x7e35dae00132 is located in stack of thread T0 at offset 306 in frame
    #0 ... in main ... morphd.c:46
  This frame has 1 object(s):
    [48, 306) 'f' (line 49) <== Memory access at offset 306 overflows this variable
```

## Primitive

- Class: stack buffer overflow → linear write past `struct frame`
- Demonstrated control: saved return address overwritten with an attacker-chosen gadget
  (`0x40101a`) followed by `win()` (`0x4011b6`); offset 278 from `frame.data`
- Registers / heap state (verbatim, `dossier/evidence/pwn.txt`):

```text
win          = 0x4011b6
ret gadget   = 0x40101a
offset       = 278
payload      = 302 bytes
frame ok: len=302 first=4141
[+] control flow hijacked: win() reached
```

The post-win crash is expected: the chain ends after `win()` returns, and no payload runs.

## Exploit strategy

- Strategy: ret2win on a non-PIE, non-canary build with one alignment `ret`
- Chain summary: 278 pad + `ret` + `win` + `ret`
- Preconditions: local stdin control; weak build (no canary, no PIE)
- Offsets / gadgets derived from: ASan BuildId build via De Bruijn pattern and gdb, then
  re-derived on the weak build with `nm`/`objdump` (`../exploit.py` does this at runtime)

## Reliability

| Run | Result | Failure mode | Notes |
|---|---|---|---|
| 1–20 | 20 success | none | `stdbuf -o0`, identical payload, clean process per run |

- Success rate: 20/20
- Failure modes: none observed
- Environment assumptions: same libc and build; ASLR does not matter because the binary is
  non-PIE and the chain uses fixed addresses

## Impact

- Confidentiality / Integrity / Availability: full process control in the demonstrated
  build; in a real service this is pre-auth RCE as the service user
- Pre-auth?: yes (stdin, no authentication)
- CVSS 4.0 vector: `CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Operator score: high reachability (local), low preconditions, strong primitive,
  deterministic reliability

## What is not proven

- Exploitation of a canary/PIE build (would need a leak; the bug class supports it via
  partial overwrite, but it was not built here)
- Post-exploitation, delivery, or weaponization — see `weaponization.md` for the declared
  (unbuilt) track
- Any claim about a real product; this is synthetic

## Confidence

`high` — ASan report and control-flow hijack reproduced from a clean build, 20/20 runs.
