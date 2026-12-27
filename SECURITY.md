# Security policy

## Scope

This repository contains **methodology, templates, and a dependency-free CLI**. It ships no
server, no service, and no weaponized payload.

## Reporting

Report vulnerabilities in the CLI, templates, or scripts privately to the maintainer
(`@xonoxitron`): open a GitHub private security advisory at
`https://github.com/xonoxitron/metamorph/security/advisories/new` (Security -> Advisories ->
New advisory), or contact the maintainer listed on the repository profile.

Include:

- affected file/command and version (tag or commit),
- a minimal reproducer,
- impact and suggested fix,
- whether you want credit.

## Response

- Acknowledgement within 5 business days.
- Triage and fix target within 30 days for confirmed issues.
- Coordinated disclosure: 90 days by default, or earlier by agreement.

## Out of scope

- Vulnerabilities in the **targets** an operator tests with this skill (report those to the
  target's vendor/CNA).
- Findings produced by the methodology itself; the repo is not a product.
- Missing best-practice headers in documentation.

## Safe-harbor statement

Security research performed against this repository's own code, in a lab, is authorized.
Nothing in this repository authorizes testing any third-party system.
