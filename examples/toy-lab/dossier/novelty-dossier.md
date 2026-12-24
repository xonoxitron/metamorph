# Novelty dossier

> **SYNTHETIC.** morphd does not exist as a public product. The verdict below demonstrates
> the shape of the analysis, not a real CVE claim.

## Verdict

- Result: novel candidate (SYNTHETIC)
- Confidence: high
- Reason: the target is repository-authored, so no public record can exist. The sweep below
  proves the *method*: eight queries across eight sources, class-level prior art documented,
  and the closest analogues explained.

## Search log (mandatory: every query, every source)

| # | Source | Query | Timestamp (UTC) | Hits | Notes |
|---|---|---|---|---|---|
| 1 | CVE.org | `morphd` | 2026-12-20T09:30:00Z | 0 | no record |
| 2 | NVD | `keywordSearch=morphd` | 2026-12-20T09:31:00Z | 0 | no record |
| 3 | OSV | `package.name=morphd` | 2026-12-20T09:32:00Z | 0 | no package |
| 4 | GHSA | `morphd` | 2026-12-20T09:33:00Z | 0 | no advisory |
| 5 | Vendor PSIRT | `morphd` | 2026-12-20T09:34:00Z | 0 | no vendor |
| 6 | Distro trackers | `morphd` | 2026-12-20T09:35:00Z | 0 | not packaged |
| 7 | Exploit-DB | `frame parser stack overflow` | 2026-12-20T09:36:00Z | 12 | class-level only |
| 8 | GitHub code | `"frame_parse" "declared_len"` | 2026-12-20T09:37:00Z | 3 | unrelated projects |

Coverage gaps (blocked sources, missing corpora): none blocked; Vulners API key not
available, so its index was searched via Sploitus only.

## Nearest prior art

| ID | Root cause | Affected range | Sink | Why not this | Distance |
|---|---|---|---|---|---|
| CWE-121 (class) | unchecked length into stack buffer | class | any fixed-size stack copy | class entry, not a CVE | same class |
| CVE-2021-3156 (analogue) | off-by-one in argument parsing | sudo < 1.9.5p2 | heap/stack copy | different product, different invariant | same family |
| CVE-2019-18634 (analogue) | stack overflow via pwfeedback | sudo < 1.8.26 | stack copy | different parser and range | same class |

## Variant analysis

- Same bug class elsewhere: no other parser in morphd.
- Same invariant, different sink: the invariant (`len <= dest capacity`) appears once.
- Downstream forks: none.
- Why the closest candidate is distinct: no candidate shares the product; the class
  analogues differ in sink, invariant, and affected range.

## Affected and fixed versions

- Affected: morphd 0.0.1 (synthetic; every build without the destination bound)
- Fixed: morphd 0.0.2 / `morphd-fixed.c` (adds `out->len > MAX_FRAME` check)
- Not affected: builds where `MAX_FRAME` is enforced before the copy

## CNA route

- CNA owner: SYNTHETIC (no real CNA; example only)
- Contact / form: n/a
- CVE ID reserved: CVE-2026-0001 (example identifier, not requested)
- Timeline agreed: n/a

## What would falsify "novel"

- A public CVE/commit for a product named morphd with the same sink. Check
  `cveawg.mitre.org/api/cve/CVE-YYYY-NNNN` and `github.com/search?q=morphd&type=code`.
