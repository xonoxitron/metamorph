# Supply chain and CI/CD: compromise the build, not the box

The build system is the highest-leverage target in a modern estate. One poisoned dependency,
runner, or signing key reaches every consumer, survives reimaging, and often bypasses endpoint
controls entirely because the artifact is signed and expected.

This playbook covers source, build, artifact, distribution, and update channels, plus the CI
systems that connect them.

---

## 1. Threat model

```
source repo -> build runner -> artifact -> registry -> deployment -> update channel
     |              |             |            |             |              |
  maintainer     secret/token   signing      tag mutation   trust policy   TUF/auto-update
```

At each hop, ask: who can write, what is verified, and what is logged?

| Hop | Trust question | Typical failure |
|---|---|---|
| Source | who can merge or force-push? | compromised maintainer, unprotected branch |
| Dependency | is the name/version resolved from the intended registry? | dependency confusion, typosquat |
| Build | what code runs with which secrets? | CI script injection, poisoned cache |
| Signing | who holds the key, and is it hardware-backed? | stolen key, ad-hoc signing |
| Artifact | is the digest verified at deploy? | tag mutation, mutable images |
| Update | is the update signed and pinned? | unsigned auto-update, mirror trust |

---

## 2. Dependency attacks

| Technique | Mechanism | Detection |
|---|---|---|
| Dependency confusion | private package name resolved from public registry | unexpected registry source |
| Typosquatting | near-identical package name | new package, low age, few downloads |
| Maintainer takeover | abandoned package, new maintainer | publish metadata change |
| Malicious install hook | `postinstall`, `setup.py`, build script | install-time network calls |
| Protestware | maintainer intentionally breaks or beacons | code review and egress |
| Starjacking | fake repository links in package metadata | repository mismatch |
| Transitive injection | deep dependency added in a patch release | lockfile diff |

Controls: scoped registries, lockfiles with hashes, `--ignore-scripts`, provenance, and
dependency review. Test whether the client actually enforces them.

---

## 3. CI/CD systems

### GitHub Actions

- `pull_request_target` plus checkout of untrusted code is a classic secret exposure.
- Expression injection in `run:` blocks with issue or PR titles.
- Self-hosted runners persist between jobs; a compromised runner sees later secrets.
- `GITHUB_TOKEN` permissions and OIDC trust policy decide blast radius.
- Cache poisoning: a cache key shared across branches can serve attacker content.

### Jenkins, GitLab, Azure DevOps

- Shared agents and workspaces leak credentials between jobs.
- Build parameters and webhook payloads reach shell steps.
- Artifact repositories often allow tag overwrite.
- Deployment credentials are frequently long-lived and over-scoped.

### Identity in CI

- OIDC federation (GitHub to AWS/Azure/GCP) is the modern path; the trust policy's `sub`
  claim is the security boundary.
- Over-broad subject claims (`repo:*`) turn any repository in the org into a role assumption.
- Long-lived cloud keys in CI variables are still common and often readable by job scripts.

---

## 4. Artifact and signing attacks

| Target | Technique | Impact |
|---|---|---|
| Container registry | tag mutation, unsigned image | deploy attacker image |
| Package registry | version yank/re-publish | consumers pull malicious build |
| Code signing | stolen certificate, timestamp abuse | signed malware |
| macOS notarization | notarize a malicious app, then swap content | Gatekeeper pass |
| Update channel | mirror compromise, metadata replay | fleet-wide compromise |
| SBOM/provenance | forge attestations | trust bypass |

Controls: digest pinning, signature verification at admission, SLSA provenance, TUF metadata,
and reproducible builds. Verify which are enforced, not which are documented.

---

## 5. Case patterns worth studying

- **xz-utils backdoor (CVE-2024-3094):** social engineering of a maintainer, build-time
  injection, test fixtures hiding payload, and a chain that targeted sshd. Lesson: build
  scripts and test data are attack surface.
- **event-stream:** maintainer handoff plus a targeted dependency. Lesson: ownership changes
  are a signal.
- **SolarWinds-style build compromise:** source is clean, the build server is not. Lesson:
  build integrity is separate from source review.
- **Codecov-style script upload:** a CI uploader with a token. Lesson: CI scripts are
  credentials.

Do not copy payloads; copy the trust-boundary lessons.

---

## 6. Tradecraft selection

| Access you have | Best move |
|---|---|
| Repository write | workflow change, dependency bump, release artifact |
| CI token | read secrets, push artifacts, assume cloud roles |
| Runner compromise | steal later jobs' credentials, poison caches |
| Registry write | mutate tags, publish a patch version |
| Signing key | sign an implant, bypass application control |
| Update metadata | staged rollout to a narrow population first |
| Mirror/CDN | serve a malicious update to a region |

Prefer a **narrow, staged** rollout. A failed global update is an incident; a targeted one is
an intrusion.

---

## 7. Detection and OPSEC

- Lockfile diffs, new transitive dependencies, and install-hook network calls.
- Workflow file changes, new secrets, permission changes, and OIDC trust edits.
- Runner registration, new self-hosted runners, and cache key collisions.
- Registry tag mutations and digest changes without a version bump.
- Signing key use outside the normal build window.
- Update metadata changes and rollout skew.

OPSEC:

- Keep the change small enough to pass review; a one-line version bump is quieter than a
  new dependency with a postinstall hook.
- Match the project's commit style, timing, and author metadata.
- Avoid touching the workflow file if a dependency or test fixture will do.
- Remove the persistence path after the objective; the build system is shared with defenders.

---

## 8. Lab

- A private GitHub repository with a workflow that consumes a package.
- A local registry (Verdaccio, devpi) plus a public-name collision to demonstrate confusion.
- A `kind` cluster with an admission policy that requires signed images.
- A self-hosted runner in a VM to test credential persistence and cache poisoning.
- A TUF repository for update metadata experiments.

---

## 9. Checklist

- [ ] Source, dependency, build, signing, artifact, and update trust mapped.
- [ ] Registry resolution and lockfile enforcement tested.
- [ ] CI identity and token scope enumerated.
- [ ] Runner persistence and cache behavior tested.
- [ ] Artifact digest pinning and signature enforcement verified.
- [ ] Update channel signing and rollout controls verified.
- [ ] Persistence path recorded and removed after the engagement.
