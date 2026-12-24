# Detection package

## Sigma rule

```yaml
title: REPLACE
id: REPLACE
status: experimental
description: REPLACE
logsource:
  product: REPLACE
  service: REPLACE
detection:
  selection:
    REPLACE: REPLACE
  condition: selection
falsepositives:
  - REPLACE
level: high
```

## YARA rule (if applicable)

```yara
rule REPLACE
{
    meta:
        description = "REPLACE"
        cve = "CVE-YYYY-NNNNN"
    strings:
        $a = "REPLACE" ascii
    condition:
        $a
}
```

## False-positive analysis

| Build / config | Matches? | Why | Distinguisher |
|---|---|---|---|
| REPLACE | REPLACE | REPLACE | REPLACE |

## Patch verification

| Question | Answer |
|---|---|
| Fix validates at the sink | REPLACE |
| All callers covered | REPLACE |
| Same invariant elsewhere | REPLACE |
| Sibling parsers share the bug | REPLACE |
| Regression test class-complete | REPLACE |
| Residual risk | REPLACE |

## Regression test

- Path: `90-regression/REPLACE`
- Fails on vulnerable build: REPLACE
- Passes on fixed build: REPLACE
