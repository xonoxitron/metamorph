# Offensive QA: the adversarial review

Stage H hardens the target. This file hardens **the dossier**. Run it as a hostile reviewer
who is paid to find the claim you cannot defend. It is a **manual qualitative rubric**
complementary to the automated CLI gates (`validate --strict`) and `metamorph audit`
(score ≥ 90 to ship).

Automated `metamorph audit` (100 points) weights nine mechanical checks: authorization (10),
root cause (10), primitive named (10), exploit rung ≥ 2 (15), reliability N ≥ 20 (15),
burn list (10), ATT&CK map (10), detections (10), and novelty sweep (10). The manual
weights below cover qualitative depth (mapping, PoC forensics, disclosure quality, and
operator rigor) that static checks cannot grade alone.

The reviewer's default verdict is **REJECT**. A claim survives only with evidence that can be
re-run without you in the room.

---

## 1. Scope and legality (10)

- [ ] Authorization reference is specific (contract/SOW/program), not "client said yes".
- [ ] Every tested asset appears in scope; out-of-scope list is non-empty or explicitly "none".
- [ ] Test accounts are synthetic; no real user data in any artifact.
- [ ] Persistence/cleanup obligations are recorded and satisfied.
- [ ] Disclosure channel, embargo, and credit are agreed in writing.

**Reject if:** scope is a screenshot with no reference, or the dossier contains client secrets.

---

## 2. Mapping and intel (20)

- [ ] Build is pinned by hash/tag/digest, not "latest".
- [ ] Every component has a version and a source; unresolved components are marked as
      coverage gaps.
- [ ] Every CVE match records range, source, and whether the build is actually in range.
- [ ] Backports and distro revisions were checked, not just upstream versions.
- [ ] "No known CVE" carries the queries and their timestamps.
- [ ] KEV/EPSS used for prioritisation, not as proof of exploitability.

**Reject if:** a component is matched by product name alone, or NVD is the only source.

---

## 3. PoC and provenance (15)

- [ ] Every artifact has SHA-256, source URL, fetch timestamp, and lint verdict.
- [ ] No fetched artifact was executed on the host; rebuild protocol is documented.
- [ ] The digest states what each PoC **does not** prove.
- [ ] Trigger constraints (version/arch/config) are recorded.
- [ ] Malicious PoCs are flagged and their IOCs extracted.

**Reject if:** a PoC was `pip install`ed, `docker run --privileged`, or `curl | bash`ed.

---

## 4. Root cause and patch (15)

- [ ] Root cause is one falsifiable sentence with file:line or function+offset.
- [ ] Vulnerable and fixed artifacts are both identified by hash.
- [ ] The annotated diff is short and explains the invariant that broke.
- [ ] Sink trace runs from attacker input to the memory operation or privileged action.
- [ ] Incomplete-fix analysis names sibling call sites, widths, directions, and forks.
- [ ] Variant candidates are listed with a reason to believe or reject.

**Reject if:** the "root cause" is a crash signature, or the diff is unannotated.

---

## 5. Exploit reality (20)

- [ ] A primitive is named, and the rung is stated (0-5).
- [ ] Rung ≥ 2 for any "exploitable" claim; rung ≥ 3 for "control flow".
- [ ] The primitive is **consumed** by the program; the corruption has a downstream effect.
- [ ] Every mitigation in the actual build is listed and addressed or accepted.
- [ ] Offsets/gadgets were re-derived for this build, not copied from a PoC.
- [ ] Reliability is measured on a release-like build from a clean snapshot, N ≥ 20.
- [ ] Failure modes and environmental assumptions are stated.
- [ ] Impact is concrete (data, control, blast radius), not "full compromise".

**Reject if:** ASLR was disabled for the reliability run, or "RCE" means a controlled crash.

---

## 6. Novelty (10)

- [ ] ≥ 6 logged queries across ≥ 3 distinct sources (and ≥ 3 query families as qualitative rubric), each timestamped.
- [ ] Nearest-prior-art table names the closest CVE/commit and why it differs.
- [ ] Duplicate / variant / novel is stated with confidence and reason.
- [ ] Vendor advisories, distro trackers, and commit history were searched, not just feeds.
- [ ] Blocked sources are recorded as coverage gaps, not as negatives.

**Reject if:** the sweep is NVD-only, or "novel" is asserted without a prior-art table.

---

## 7. Disclosure (5)

- [ ] CVE 5.1 JSON validates; affected/fixed versions and CWE are correct.
- [ ] CVSS 4.0 vector parses and matches the stated score.
- [ ] The right CNA is identified (vendor CNA vs MITRE CNA-LR).
- [ ] Timeline and credit are recorded.

**Reject if:** the request is sent to a non-CNA "because it is faster".

---

## 8. Weapon track and OPSEC (5)

- [ ] Delivery vector justified; footprint documented.
- [ ] Loader/evasion validated against the client's actual EDR build, or marked untested.
- [ ] ATT&CK mapping present.
- [ ] Burn list complete; cleanup tested; kill switch tested.
- [ ] No real credentials or client data in the package.

**Reject if:** the evasion section is a list of technique names with no test result.

---

## 9. Evidence discipline (global)

- [ ] Every claim is E1-E3; E4 is labelled a hypothesis.
- [ ] Raw tool output is pasted verbatim; no reconstructed backtraces.
- [ ] Negative results are recorded with the same rigor as positives.
- [ ] Synthetic/third-party material is labelled in the artifact itself.
- [ ] `metamorph validate --strict` exits 0 and `metamorph audit` ≥ 90.

---

## 10. Reviewer's closing questions

1. If I re-run only the documented commands, do I get the same verdict?
2. If the exploit fails on my build, what in the dossier tells me why?
3. What is the single strongest reason this is **not** a duplicate?
4. What breaks first under real target conditions (traffic, libc, config)?
5. Would I stake my name on the reliability number?

If any answer is "I think so", the dossier is not ready.
