# Detection and hardening — what the operator leaves behind

An exploit that is not detected and a fix that is not verified are both guesses. Stage H
produces three things: a regression test that proves the fix, detections that catch the bug
class, and a retro that improves the next run.

---

## 1. Regression test from the reproducer

The minimal reproducer becomes a test that:

1. fails (crashes / returns the wrong value) on the vulnerable build,
2. passes on the fixed build,
3. runs fast enough for CI,
4. does not need a full lab.

```c
/* tests/test_frame_parser.c */
#include <assert.h>
#include <string.h>
#include "parser.h"

int main(void) {
    uint8_t frame[2 + 512];
    frame[0] = 0x01; frame[1] = 0xE0;          /* declared len = 480 > 256 */
    memset(frame + 2, 'A', 480);
    struct frame out;
    int rc = frame_parse(frame, sizeof(frame), &out);
    assert(rc == -1);                           /* fixed build rejects it */
    return 0;
}
```

For web targets, the equivalent is an HTTP-level test (pytest + requests) asserting the
server rejects the payload rather than 500s. For kernels, a tiny module or ioctl harness.

**Patch verification:** run the test against the *actual* vendor build, not just upstream
HEAD. Distro backports differ.

---

## 2. Detection engineering

### Sigma (log-based)

```yaml
title: Acme Gateway oversized frame parse attempt
id: 8f1c2a3e-4b5d-4c6e-9f70-1a2b3c4d5e6f
status: experimental
description: Detects declared_len > 256 in exported gateway frame logs (CVE-XXXX-YYYYY exploitation attempts)
logsource:
  product: acme
  service: gateway
detection:
  selection:
    event: frame_received
  filter:
    declared_len|lte: 256
  condition: selection and not filter
falsepositives:
  - Legitimate clients using extended frames if the feature is enabled
level: high
```

### YARA (artifact/binary-based)

```yara
rule Acme_Gateway_FrameParser_Vulnerable
{
    meta:
        description = "Unchecked declared_len memcpy in acme-gw 4.2.1 frame parser"
        cve = "CVE-XXXX-YYYYY"
        author = "operator"
    strings:
        $msg = "frame_parse: declared_len=%u" ascii
        $pat = { 0F B7 4? ?? 8B D1 E8 ?? ?? ?? ?? }   /* movzx ecx, word [..]; mov edx, ecx; call memcpy */
    condition:
        $msg and $pat
}
```

Rules must include **false-positive analysis**: which legitimate builds match, why, and how
to distinguish them.

### Detection of the bug class, not just the instance

- **Log-based:** out-of-range field values, parse errors followed by connection resets.
- **Network:** oversized declared lengths, malformed TLV, repeated reconnect after a crash.
- **Host:** crash dumps in the target service, supervisor restart loops, core files.
- **Behavioral:** requests with `len` fields near the boundary (255/256/257), fuzzing-shaped
  traffic.

---

## 3. Patch completeness verdict

Answer explicitly:

| Question | Answer |
|---|---|
| Does the fix validate the field at the sink? | yes / no / partially |
| Are all callers of the sink covered? | list |
| Is the same invariant assumed elsewhere? | list with file:line |
| Do sibling parsers share the bug? | list |
| Is the regression test class-complete or instance-only? | verdict |
| Residual risk | low / medium / high + reason |

If the answer is "instance only," you have a **variant lead** — feed it back to Stage A.

---

## 4. Retro (the part most operators skip)

Three questions, written down:

1. **What did the loop miss?** A surface, a query, a tool, a source.
2. **What would have found it faster?** The query or shortcut to try first next time.
3. **What is the next hypothesis?** Variant, incomplete fix, sibling product, new surface.

Promote reusable lessons into the reference file they belong to — the repo is the operator's
memory.

---

## 5. Deliverables checklist

- [ ] Regression test in `90-regression/`, fails pre-patch, passes post-patch
- [ ] Sigma rule + false-positive notes in `detection/`
- [ ] YARA rule (if binary/artifact detection applies)
- [ ] Patch completeness table filled
- [ ] Retro written
- [ ] Follow-up hypotheses appended to `hypotheses.json`
- [ ] Vendor notified of the detection guidance (optional but appreciated)
