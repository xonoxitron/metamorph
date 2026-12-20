# Advisory — public disclosure draft

- Dossier: `{{name}}`
- Target: `{{target.name}}` build `{{target.build}}`
- Rendered: `{{date}}` (metamorph `{{tool_version}}`)

## Title

`<Vendor> <Product> <version> — <impact class> (<CVE-YYYY-NNNNN>)`

## Impact

- Affected: `<ranges>`
- Fixed in: `<version>`
- Severity: `<CVSS 4.0 score> — <vector>`
- Authentication required: `<none / user / admin>`
- Exploited in the wild: `<yes/no/unknown>`

## Summary

Two or three sentences: what trusts what, what breaks, what an attacker gets.

## Root cause

One paragraph plus the annotated diff snippet. Link the fix commit.

## Reproduction

- Environment:
- Steps (minimal):
- Expected result:

## Mitigation

- Upgrade to `<version>`
- Interim workaround: `<config/filter/WAF rule>`
- Detection guidance: `<Sigma/YARA reference or path>`

## Timeline

| Date | Event |
|---|---|
|  | Reported to vendor |
|  | Acknowledged |
|  | Fix released |
|  | Published |

## Credit

`<name/handle>` — with permission.

## References

- Vendor advisory:
- Fix commit:
- CVE record:
- Detection rules:
