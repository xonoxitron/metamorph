# KEV-driven hunting: exploit the ecosystem around known exploitation

CISA's Known Exploited Vulnerabilities catalog is not just a patch deadline list. It is a
**seed corpus**: every KEV entry is proof that a bug class, a product family, a protocol, and
a patch-lag pattern were worth exploiting in the wild. The operator's edge is to use KEV as
an adjacency graph and turn each entry into a family of targets and potential CVEs.

This playbook covers KEV mechanics, prioritization, adjacency mining, and the pipeline that
turns a KEV delta into pre-auth RCE candidates.

---

## 1. What KEV is, and what it is not

| Field | Meaning | Operational use |
|---|---|---|
| `cveID` | CVE identifier | join key to NVD, OSV, EPSS, vendor advisories |
| `vendorProject` | vendor as CISA spells it | adjacency seed; spelling varies |
| `product` | product name | adjacency seed; often a family, not a SKU |
| `vulnerabilityName` | short class description | bug-class seed |
| `dateAdded` | KEV addition date | delta hunting; patch-lag window |
| `shortDescription` | one-paragraph description | keyword and protocol extraction |
| `requiredAction` | vendor instruction | patch availability signal |
| `dueDate` | federal remediation deadline | adoption pressure and patch lag |
| `knownRansomwareCampaignUse` | Known or Unknown | impact prior |
| `cwes` | weakness classes | class adjacency |

Caveats:

- KEV is **not** a complete exploitation list. Absence means "not known to CISA", not "not
  exploited".
- Vendor and product strings are inconsistent. Normalize before joining.
- KEV includes old and non-pre-auth bugs. Filter for reachability.
- The catalog changes; cache it, timestamp it, and re-pull on every engagement.
- KEV is a prioritization input, not a novelty verdict.

---

## 2. Priority score

Use a transparent score, not a feeling:

```
score = reachability (pre-auth internet 5, auth 3, local 1)
      * primitive (RCE 5, write 4, leak 2, DoS 1)
      + KEV adjacency (same vendor 3, same product family 2, same protocol 1)
      + EPSS percentile (0-2)
      - patch difficulty (0-2)
```

Record the inputs in `cve-map.json`. The score explains why a target was chosen; it does not
prove exploitability.

---

## 3. Adjacency mining

### The KEV adjacency graph

For each KEV entry, generate neighbors along five axes:

| Axis | Neighbor | Search |
|---|---|---|
| Vendor | other products from the same vendor | vendor advisories, product pages, CPE dictionary |
| Product family | rebrands, OEM versions, SDKs | firmware strings, certificate SANs, login pages |
| Protocol | other stacks parsing the same protocol | HTTP/2, SMB, TLS, SMTP, industrial |
| Bug class | same CWE in nearby code | patch diff, semgrep/codeql, binary diff |
| Fix | incomplete patch or sibling call site | commit history, forks, distro backports |

### Concrete queries

```bash
# KEV entries for a vendor or product
python3 skills/metamorph/scripts/metamorph.py kev --vendor Ivanti
python3 skills/metamorph/scripts/metamorph.py kev --product "Connect Secure"

# related KEV entries around one CVE
python3 skills/metamorph/scripts/metamorph.py kev --related CVE-2024-3400

# pre-auth RCE entries with ransomware use
python3 skills/metamorph/scripts/metamorph.py kev --ransomware --limit 50
```

Then for each hit:

1. Pull the CVE record and the vendor advisory.
2. Find the fix commit or firmware diff.
3. Reconstruct the root cause.
4. Search sibling products and forks for the same code shape.
5. Test whether the fix is complete.
6. Model the pre-auth chain and measure it.

---

## 4. The KEV-to-CVE pipeline

```
KEV delta -> normalize vendor/product -> map to CPE/purl
          -> clone/obtain fixed and vulnerable builds
          -> diff -> root cause -> variant queries
          -> pre-auth reachability check
          -> lab validation -> novelty sweep -> CVE request
```

Run it as a pipeline, not a one-off:

1. **Delta pull:** new entries since the last run.
2. **Normalization:** alias vendor and product names; store the mapping.
3. **Build acquisition:** firmware, container, package, or source for both sides.
4. **Diff and root cause:** the same analysis as Stage A, batched.
5. **Variant sweep:** semgrep/codeql patterns, binary byte patterns, fork search.
6. **Reachability:** pre-auth request path and default configuration.
7. **Validation:** lab reproducer, rung, reliability.
8. **Novelty:** duplicate sweep and nearest prior art.
9. **Request:** CVE 5.1 plus vendor report.
10. **Feed back:** any new variant becomes a new seed.

Throughput comes from batching the diff and variant steps, not from skipping validation.

---

## 5. What "surrounding targets" means

A KEV entry identifies a product, but the exploitable ecosystem around it is larger:

- **Same vendor, different appliance:** the patch team fixed one model; the sibling shares
  the parser.
- **OEM and rebrand:** the same firmware sold under another brand, with the same build ID.
- **Managed instances:** MSP and cloud-hosted deployments with slower patch cycles.
- **Downstream forks:** integrators bundle the vulnerable library without the fix.
- **Protocol peers:** other implementations of the same protocol, especially in edge devices.
- **Patch-lag inventories:** the same CVE still unpatched in the target's estate.

This is why KEV is a targeting oracle, not a checklist. The KEV CVE is the proof of value;
the adjacent product is the opportunity.

---

## 6. Using KEV in the METAMORPH loop

| Stage | KEV use |
|---|---|
| M | map the target to KEV products and protocols; flag any match |
| E | run `metamorph kev` and join to the component inventory; record KEV matches |
| T | prioritize PoCs for KEV entries; they are the most likely to be weaponized |
| A | diff the KEV fix first; it is the highest-signal patch in the corpus |
| M (Model) | prefer pre-auth KEV-adjacent surfaces; score them |
| O | validate the same bug class on the adjacent product |
| R | use KEV and vendor advisories as prior art; a KEV CVE is a duplicate seed, not a dead end |
| P | disclose the variant; credit prior art explicitly |

`validate` requires a KEV sweep block in `cve-map.json`, so a dossier cannot skip the
prioritization step.

---

## 7. Worked pattern

A KEV entry says: vendor X, product Y, pre-auth command injection in the web UI.

1. Pull the advisory and the fixed firmware.
2. Diff the web server binary; find the new sanitizer in `diag.cgi`.
3. Trace the parameter from `POST /diag` to `popen`.
4. Search X's other appliances for `diag.cgi` and the same `popen` pattern.
5. Find a sibling model with the same binary but an older build, still vulnerable.
6. Confirm pre-auth reachability and default configuration.
7. Build a minimal reproducer, measure reliability.
8. Run the duplicate sweep: the sibling may have its own CVE or none.
9. File the variant with the affected range and the shared root cause.
10. Add the vendor and product aliases to the KEV normalization map.

One KEV entry can yield several CVEs. That is the factory.

---

## 8. Detection and defense context

- KEV due dates drive federal patching; many enterprises lag beyond them.
- EDR and WAF signatures are built around KEV entries first.
- Exploit attempts against a patched KEV target are noisy; against an unpatched sibling they
  are not.
- Record the target's KEV posture in the dossier: which entries apply, which are patched,
  and which are mitigated but not fixed.

---

## 9. Checklist

- [ ] KEV catalog pulled, cached, and timestamped.
- [ ] Vendor and product aliases normalized.
- [ ] Target inventory joined to KEV.
- [ ] KEV matches scored by reachability and primitive.
- [ ] Adjacency graph built for the top entries.
- [ ] Fixed and vulnerable builds acquired.
- [ ] Patch diff and root cause reconstructed.
- [ ] Variant sweep run across siblings, OEMs, forks, and protocol peers.
- [ ] Pre-auth reachability confirmed.
- [ ] Lab validation and duplicate sweep complete.
- [ ] New variants fed back as seeds.
- [ ] KEV sweep block recorded in `cve-map.json`.
