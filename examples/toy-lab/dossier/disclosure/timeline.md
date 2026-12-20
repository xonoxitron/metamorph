# Disclosure timeline — SYNTHETIC

| Date | Event | Reference |
|---|---|---|
| 2026-12-20 | Synthetic target created; scope recorded | `00-scope.md` |
| 2026-12-20 | Known-CVE pass (no match) | `cve-map.json` |
| 2026-12-20 | ASan root cause captured | `evidence/asan.txt` |
| 2026-12-20 | Primitive demonstrated (ret2win) | `evidence/pwn.txt` |
| 2026-12-20 | Reliability measured 20/20 | `lab-validation.md` |
| 2026-12-20 | Novelty sweep logged (8 queries, 6 sources) | `novelty-dossier.md` |
| 2026-12-20 | CVE 5.1 example drafted | `cve-request.json` |
| 2026-12-20 | Fix applied; regression green | `90-regression/run.sh` |

## Notes

- This is a worked example, not a real disclosure. No CNA was contacted; no CVE was
  requested. The identifier `CVE-2026-0001` is illustrative.
- In a real engagement this file would carry the vendor acknowledgement dates, the agreed
  embargo, and the publication date.
