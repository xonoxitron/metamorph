# Advisory: public disclosure draft

- Dossier: `{{name}}`
- Target: `{{target.name}}` build `{{target.build}}`
- Rendered: `{{date}}` (metamorph `{{tool_version}}`)

## Title

`<Vendor> <Product> <version>, <impact class> (<CVE-YYYY-NNNNN>)`

## Impact

- Affected: REPLACE
- Fixed in: `<version>`
- Severity: REPLACE (CVSS 4.0 score, vector)
- Authentication required: REPLACE (none / user / admin)
- Exploited in the wild: REPLACE (yes / no / unknown)

## Summary

REPLACE: two or three sentences: what trusts what, what breaks, what an attacker gets.

## Root cause

REPLACE: one paragraph plus the annotated diff snippet. Link the fix commit.

## Reproduction

- Environment: REPLACE
- Steps (minimal): REPLACE
- Expected result: REPLACE

## Mitigation

- Upgrade to `<version>`
- Interim workaround: REPLACE (config / filter / WAF rule)
- Detection guidance: REPLACE (Sigma / YARA reference or path)

## Timeline

| Date | Event |
|---|---|
| REPLACE | Reported to vendor |
| REPLACE | Acknowledged |
| REPLACE | Fix released |
| REPLACE | Published |

## Credit

REPLACE (name / handle, with permission).

## References

- Vendor advisory: REPLACE
- Fix commit: REPLACE
- CVE record: REPLACE
- Detection rules: REPLACE
