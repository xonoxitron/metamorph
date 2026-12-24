# Novelty and CVE: proving the bug is new, then getting it assigned

Two different problems that operators routinely confuse:

1. **Novelty**, is this root cause already documented anywhere?
2. **Assignment**, which CNA owns it, what does the request contain, and when does it publish?

You can win (1) and lose (2) with a sloppy dossier. You cannot win (2) without (1).

---

## 1. The duplicate sweep (Stage R)

### Corpus (CLI gate: ≥6 logged queries across ≥3 distinct sources; ≥3 query families rubric)

| # | Source | What it catches |
|---|---|---|
| 1 | CVE.org (`cveawg.mitre.org/api/cve/<id>`, search UI) | assigned records, including ones NVD has not enriched |
| 2 | NVD 2.0 keyword + CPE | enriched records, CPE ranges |
| 3 | OSV / GHSA | OSS ecosystem advisories, often pre-NVD |
| 4 | Vendor PSIRT / security advisories | pre-CVE and never-CVE fixes |
| 5 | Distro trackers (Debian, Ubuntu, Red Hat, SUSE, Alpine) | backports and "not affected" rationales |
| 6 | Exploit/PoC corpora (Exploit-DB, Sploitus, GitHub code, nuclei, Metasploit) | weaponized prior art without a CVE |
| 7 | Commit history (`git log -S/-G`, `range-diff`) | silent fixes |
| 8 | oss-security / seclists / conference archives | disclosed-but-unassigned |

### Query families

1. **ID sweep** around the component/version.
2. **Root-cause sweep** with function/file/error-string keywords.
3. **Commit sweep** with the fix hash or the changed check.
4. **Class sweep** (`CWE-787 <product>`, `<bug class> <component>`).
5. **Advisory-text sweep** across vendor and distro trackers.
6. **PoC sweep** for the vulnerable function name.
7. **Talk sweep** for the product and bug class.

Log every query: `source | query | timestamp | hits | notes`. A sweep without a log is an
opinion.

### Nearest-prior-art table

For the closest 1-3 candidates:

| Field | Value |
|---|---|
| ID | CVE-20xx-yyyy / GHSA / commit |
| Root cause | one sentence |
| Affected range | versions |
| Sink | file:line / function |
| Why not this | the specific difference (different sink, different invariant, different width, different entry point) |
| Distance | `same component / same class / different sink` |

If the only difference is the version or the parameter on the same sink, **it is a
variant**, not novel.

---

## 2. Verdict and confidence

| Verdict | Criteria | Confidence |
|---|---|---|
| Duplicate | same root cause + same range | high if the CVE's own repro matches |
| Variant | same class, distinct sink/entry point, unassigned | medium/high, depends on how distinct the sink is |
| Novel candidate | no duplicate in the logged corpus, distinct root cause and impact | high only with a clean multi-source sweep |

Confidence is recorded **with the reason**: "high: swept 8 sources; the only near match is
CVE-2023-1111 which fixes a different sink in the same parser." Not "high" alone.

---

## 3. Who assigns the CVE

- **Vendor CNA**, if the product owner is a CNA (Microsoft, Google, Apple, Oracle, Apache,
  GitHub, and many others); they assign. Use their security portal or PSIRT email.
- **MITRE as CNA of Last Resort (CNA-LR)**, for products with no CNA. Submit via the CVE
  request form at `cveform.mitre.org` (or your CNA contact channel).
- **Coordinating CNA / CERT**, multi-vendor or infrastructure bugs may route through
  CERT/CC or a national CERT.
- **Third-party CNA**, some ecosystems (e.g., GitHub for GHSA-backed OSS) assign and
  publish.

Check the current CNA list on cve.org before sending anything. Sending to the wrong CNA
costs weeks.

### What the CNA needs

- product and vendor (exact, as they will publish it)
- affected versions (and how you verified them)
- fixed version / commit, if known
- root cause + CWE
- impact statement and CVSS 4.0 vector with rationale
- reproduction steps that a reviewer can run
- references (advisory, commit, PoC if public)
- credit name/handle and whether you want it published
- disclosure timeline and any embargo constraints

---

## 4. CVE 5.1 request (JSON shape)

```json
{
  "dataType": "CVE_RECORD",
  "dataVersion": "5.1",
  "cveMetadata": {
    "cveId": "CVE-2026-XXXXX",
    "assignerOrgId": "<cna-org-uuid>",
    "assignerShortName": "<cna>",
    "dateReserved": "2026-12-20T00:00:00.000Z",
    "datePublished": "2026-12-20T00:00:00.000Z",
    "state": "PUBLISHED"
  },
  "containers": {
    "cna": {
      "providerMetadata": {"orgId": "<cna-org-uuid>", "shortName": "<cna>"},
      "title": "Acme Gateway 4.2.1 stack buffer overflow in frame parser",
      "descriptions": [{"lang": "en", "value": "..."}],
      "affected": [{
        "vendor": "Acme",
        "product": "Gateway",
        "versions": [{"version": "4.2.1", "status": "affected"},
                     {"version": "4.2.2", "status": "unaffected"}],
        "defaultStatus": "unaffected"
      }],
      "problemTypes": [{"descriptions": [{"lang": "en", "cweId": "CWE-121", "description": "Stack-based Buffer Overflow", "type": "CWE"}]}],
      "references": [{"url": "https://...", "name": "Advisory"}],
      "metrics": [{"cvssV4_0": {"version": "4.0", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "baseScore": 9.3, "baseSeverity": "CRITICAL"}}],
      "credits": [{"lang": "en", "value": "Researcher <handle>"}],
      "timeline": [{"time": "2026-12-01T00:00:00.000Z", "lang": "en", "value": "Reported to vendor"}]
    }
  }
}
```

Rules that get requests bounced:

- `defaultStatus` and explicit `versions[]` must be consistent.
- CWE must be the **root cause** class, not the impact.
- CVSS vector must parse; the score must match the vector.
- Every reference must resolve and be relevant.
- `dateReserved` ≤ `datePublished`; state transitions are one-way.

---

## 5. Disclosure timeline

| Day | Action |
|---|---|
| 0 | Report to vendor/CNA with reproducer and impact |
| 0-7 | Confirm receipt; request CVE ID reservation if CNA |
| ≤ 30 | Vendor acknowledges / triages; agree on disclosure date |
| 90 (default) | Public disclosure if no fix, by industry norm |
| 90+30 | Grace period when a fix is imminent and vendor is responsive |
| fix release | Publish advisory + CVE, credit, references |

Norms vary: Project Zero uses 90+30, CERT/CC 45 days, many vendor CNAs negotiate. Record
the agreed dates in `disclosure/timeline.md`. **Publish on the agreed date**, operators who
slip lose credibility; operators who publish early lose relationships.

### Coordinated disclosure checklist

- [ ] Vendor notified, receipt acknowledged
- [ ] CVE ID reserved (or request submitted)
- [ ] Fix version and advisory URL confirmed
- [ ] Credit and wording agreed
- [ ] Embargo end date in writing
- [ ] Public advisory drafted (impact, versions, mitigation, detection)
- [ ] PoC publication decision (full / partial / none) recorded
- [ ] Downstream consumers notified where relevant (distros, integrators)

---

## 6. Duplicate rejection: what to do

If the CNA says "duplicate," do not argue with vibes. Ask for the ID, compare root causes
in writing, and either:

- accept and record it as prior art (your dossier is still valuable, it may extend the
  affected range or add an exploitation primitive), or
- present the sink-level difference with evidence and request reconsideration **once**.

Then update `novelty-dossier.md` with the outcome. The dossier is a living record.

---

## 7. Anti-patterns

- Declaring novelty after searching NVD only (NVD lags 30-90 days behind).
- Searching by product name but not by the vulnerable function name.
- Treating a variant as novel because the CVE description is vague.
- Submitting to a vendor who is not the CNA "because it is faster."
- Inflating CVSS to attract attention; the CNA will recompute.
- Publishing before the fix when the vendor is responsive and asked for time.
