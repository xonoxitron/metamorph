# Root cause: the falsifiable sentence

## Statement

> REPLACE: `<component> <version>` trusts `<attacker-controlled field>` without enforcing
> `<invariant>`. At `<file>:<line>` (or `<function>+0x<offset>`), `<operation>` uses it as
> `<length|index|tag|state>`, producing `<primitive>` when `<condition>`.

## Evidence

- Vulnerable build: REPLACE (hash, tag/commit/url)
- Fixed build: REPLACE (hash, tag/commit/url)
- Fix commit: REPLACE (hash, message)
- Diff reference: REPLACE (file(s), hunk range(s))

## Annotated diff

```diff
-  REPLACE: vulnerable hunk
+  REPLACE: fixed hunk
```

Why it matters: REPLACE (<one paragraph: the invariant, the check that was missing, why the
check is sufficient or not>).

## Sink trace

| Step | Location | Transformation | Attacker control |
|---|---|---|---|
| 1 | REPLACE | REPLACE | REPLACE |

## Incomplete-fix analysis

- Sibling call sites: REPLACE
- Other entry points into the same parser: REPLACE
- Other widths / directions: REPLACE
- Forks and downstream copies: REPLACE
- Verdict: REPLACE (instance-only | class-complete | unknown)

## Variant candidates

| Location | Same invariant? | Reason to believe | Status |
|---|---|---|---|
| REPLACE | REPLACE | REPLACE | REPLACE |

## Confidence

REPLACE (high | medium | low), reason: REPLACE. What would change it: REPLACE.
