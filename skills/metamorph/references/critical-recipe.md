# The critical recipe: one playbook for the highest-payout exploit

This is the single playbook for "what do I actually run to land a critical on any
target". It distills the 2024-2026 public bug-bounty corpus - the patterns that
consistently reach critical severity and five-figure payouts - into one selection
recipe, seven master chains, and the chaining discipline that multiplies payouts. It
sits on top of the depth references (`exploit-archetypes.md`, `pre-auth-rce.md`,
`kev-driven-hunting.md`, `full-stack-chains.md`): those hold the per-class mechanics;
this one holds the order of battle.

The meta, distilled from the last 24 months of disclosed criticals: **pre-auth, no
user interaction, minimal requests, maximum blast radius**. A single request returning
a shell is the five-figure class. Everything below is an arrangement of that idea.

---

## 0. The selection recipe (run in this order)

Walk the decision tree; the first branch that fits is the campaign's main line:

1. **Is there a URL-fetch primitive?** (webhook, import, renderer, preview, PDF
   generator, file import, XXE, RSS/ OG-image fetcher.) → Recipe 1: SSRF to cloud
   takeover. The single most reliable critical-per-prototype chain in the corpus.
2. **Is there an auth surface with SSO/OAuth/JWT?** → Recipe 2: identity-confusion
   chains. ATO of an admin or cross-tenant data reads, consistently four to five
   figures.
3. **Is there a deserialization, template, or script-evaluation surface?** (Java
   gadgets, pickle, template engines, GraphQL `$where`/filter args, expression
   languages.) → Recipe 3: parse-and-evaluate to pre-auth RCE.
4. **Is there a proxy/CDN/cache in front?** (Any cache headers, any frontable
   origin.) → Recipe 4: desync and cache entanglement. Lowest duplicate rate; the
   2026 meta.
5. **Is it an appliance or enterprise bundle?** (help desk, gateway, load balancer,
   backup, CMS installer.) → Recipe 5: appliance pre-auth chains. Patch-diffing pays;
   these products chain one auth-bypass into a deserialization gadget into root.
6. **Is the target's supply chain reachable?** (package registries, CI, GitOps
   controllers, dependency trees.) → Recipe 6: supply-chain and runner capture.
7. **Does the target expose AI machinery?** (MCP servers, agent harnesses, LLM
   caches, embedded models, agent-local services.) → Recipe 7: the 2026 frontier.

KEV-adjacency shortcut: before any of the above, run the KEV seeds against the
fingerprint (see `kev-driven-hunting.md`) - a pinned-but-not-patched KEV on any of the
five hot asset types is the fastest critical on the board.

---

## 1. Recipe 1 - SSRF to cloud takeover

The chain: **fetch primitive → filter bypass → metadata service → IAM credentials →
privilege escalation → full account**.

1. Find the fetch primitive and its sink (webhook, URL import, image preview, PDF
   render, OG fetcher, XXE).
2. Bypass the blocklist in layers: decimal/octal/hex/IPv6 encodings of the metadata
   address, DNS rebinding for dual-resolve, redirect chains into `file://` and
   `gopher://`, suffix tricks where validation is ends-with (`?x=.yaml`).
3. Harvest credentials: IMDSv1 is one unauthenticated GET to the security-credentials
   path; IMDSv2 needs a `PUT` token first - reachable if the primitive can send
   headers or a method. GCP wants `Metadata-Flavor: Google`; Azure wants
   `Metadata: true`. Collect user-data and instance identity too (full cloud IMDS/IAM
   paths: `cloud-and-identity.md`).
4. Assume and escalate with the IAM matrix: `iam:CreateUser` + `AttachUserPolicy`
   (persistent admin), `iam:PassRole` + `lambda:*` or `ec2:RunInstances` (RCE in
   elevated context), `sts:AssumeRole` (lateral hops), `secretsmanager:GetSecretValue`
   and `ssm:GetParameter` with path `/` (every secret in the account).
5. If metadata is header-locked or GET-only, pivot internal instead: `gopher://` into
   Redis `CONFIG SET` → cron/webshell RCE, or into Memcached/MySQL; internal status
   pages often leak the exact next hop.
6. Prove impact as the defender's own telemetry would: the role name, one API call
   listing an owned resource, and the escalation path. Registered canaries stay
   untouched.

Payout shape: one vulnerable fetcher → whole-account compromise; the corpus repeatedly
prices this as the highest signal-to-effort chain on cloud targets.

## 2. Recipe 2 - Identity-confusion chains (OAuth/OIDC/SAML/JWT)

The meta: an auth bypass alone is mid-tier; an auth bypass that mints a session in the
admin plane or crosses a tenant is critical. The universal chains:

1. **Open redirect → OAuth token theft → ATO** (the universal $5K-$15K chain): a
   standalone open redirect is Low; chain it into the authorization-code flow and it
   becomes one-click account takeover across every storefront that shares the flow.
2. **`redirect_uri` validation weaknesses**: substring allowlists
   (`https://target.com.attacker.com`), path-prefix allowlists bypassed by appending
   segments, state removal, `form_post` callback confusion, stale CNAME plus wildcard
   redirect, mobile custom-scheme decoy apps intercepting authorization codes.
3. **JWT**: `alg: none`, RS256→HS256 key confusion (public key as HMAC secret), `kid`
   injection, weak-secret offline cracking, claim forgery (`role`, `is_admin`),
   JWKS-extraction into service-to-service token forgery → cross-service privilege
   escalation.
4. **SAML**: signature stripping, XML signature wrapping (XSW), comment injection,
   assertion-inside-signature forgery, pre-auth assertions accepted by the SP, MFA
   skipped when the assertion carries it.
5. **OAuth device-authorization phishing**: the device flow bypasses MFA when the
   consent UX does not bind the device code to the authenticated session.
6. **PostMessage origin bypass**: wildcard or reflection-based targetOrigin in token
   handoff → cross-origin token theft.

Proof discipline: forged token plus a screenshot-level capture of the privileged
endpoint returning admin data; name exactly what the victim loses.

## 3. Recipe 3 - Parse-and-evaluate to pre-auth RCE

Disclosed 2024-2026 critical reports repeatedly put five asset types at the top:
React/server-component frameworks (the React2Shell-class, exploited in the wild within a
day of disclosure), GitOps and CI controllers (cluster takeover is top-tier), enterprise
Java appliances, PHP installer states, and AI/ML serving stacks (pickle deserialization,
REPL endpoints). The recipe:

1. Fingerprint the evaluation surface: template engine (polyglot probe, then
   arithmetic confirmation per engine), expression language, GraphQL filter arguments
   (a `$where`-style passthrough is direct code evaluation), deserialization entry
   points in patched-but-bypassable form.
2. Patch-diff first: appliance deserialization bypasses are recovered from vendor
   diffs; the bypass usually lives one gadget away from the patched one (seen
   repeatedly across help-desk and gateway chains).
3. Chain small bugs into unauth reach: the GeoServer pattern (five bugs from WFS
   reach into an embedded database) and the installer-confusion pattern (exhaust
   system limits so the app believes it is uninstalled, then write into the webroot)
   both turn medium findings into pre-auth root.
4. Where a prepared-statement-hardened query blocks injection, look one layer down:
   type confusion inside the database engine itself has been turned into RCE.

## 4. Recipe 4 - Desync and cache entanglement (the 2026 meta)

The lowest-duplicate-rate class, and the one the AI-assisted frontier has reopened:

1. **Generate and test vectors mechanically**: feed RFC fragments to a generator,
   validate each on the live target with a separate-connection differential. The
   2026 research found novel triggers (`Content-Type: multipart/byteranges`,
   `Transfer-Encoding: gzip`) and the dangling-byte partial request that makes
   response-queue poisoning race-free - the queue stays poisoned until a victim
   arrives.
2. **Shared-parser confusion**: servers reuse response-parsing code for requests;
   response-only rules firing on request bytes is a desync waiting for a route.
3. **Client-side desync**: the victim's browser is the smuggling engine; cross-origin
   fetches desync per-connection state and hijack the victim's next request.
4. **Cache entanglement**: unkeyed header injection (discover mechanically),
   CDN-versus-origin URL discrepancy systematized into arbitrary cache deception and
   poisoning, Range responses cached without 206 status, and the wildcard path
   confusion that turns cache deception into session theft on the biggest auth
   providers.
5. **Storage-layer response control**: blindly signed storage URLs that honor query
   parameters for `Content-Length`/`Transfer-Encoding`/type become response smuggling
   at the edge; documentation-driven parameter abuse is a first-class recon step.
6. Impact escalation: poisoned request → access admin as victim; captured request →
   credential theft; poisoned cache → stored XSS at scale.

## 5. Recipe 5 - Appliance pre-auth chains

Enterprise bundles (help desks, email gateways, load balancers, backup agents, CMSs)
ship one pre-auth bug and ship the chain by accident: an auth bypass into a
deserialization gadget into file write into root. The recipe is patch-diff-driven:

1. Collect the vendor's patch history; diff the appliance images.
2. Recover the patched gadget, then look for its sibling: bypasses cluster near the
   patch.
3. Chain authentication bypasses and a write primitive (SQL-query gadget, template,
   upload path) into unauthenticated code execution - the corpus shows five-critical
   harvests from one swapped request method and one help-desk bundle.
4. Prefer the memory-corruption class on edge appliances: uninitialized heap in a
   pre-auth handler is a root shell on the box that fronts everything.

## 6. Recipe 6 - Supply-chain and runner capture

- **Cluster takeover via GitOps controllers** is top-tier on cloud-native programs;
   the Tekton/git-resolver and ingress-controller classes show the shape: a resolver
   that takes attacker-controlled repository references into command or path
   injection with cluster credentials attached.
- **CI cache poisoning** is a recognized vulnerability class now; runner-level
   command injection via workflow primitives, artifact takeovers, and dependency
   confusion against internal namespaces remain reliable.
- Map the target's build/ship surface as its own attack target (see
  `supply-chain-and-ci.md` for the mechanics).

## 7. Recipe 7 - The AI-layer frontier (2026)

The newest critical class, and the least-duplicated:

1. **MCP and agent-local services are the new rebinding prey**: a DNS rebinding
   against a locally bound MCP server turns server-held credentials into agent
   privileges; the same class has hit model runtimes and agent toolboxes.
2. **Tool-description poisoning**: descriptions are attacker-controlled text read by
   the model before any invocation; poison tool-selection, not just prompts.
3. **LLM caches**: prompt/response caches at the serving layer are the new cache
   entanglement - poisoning one poisons every session sharing the cache key.
4. **Drive-by agent hijacking**: one website visit persisting model state is the
   browser-exploit analogue for agents.
5. **Harness exploitation**: agent harnesses that execute model-proposed code
   (notebook RCEs, REPL endpoints, eval re-enablement flags) collapse the distance
   from prompt to shell; the happy-dom-style re-enable pattern shows the shape.
6. AI-layer bugs are agent-attack-surface bugs: everything in
   `apt-sentinel-offense.md` about probing agent-local services applies
   with the target's own agents as the foothold.

## 8. Chaining discipline: the payout multiplier

The corpus's clearest economic lesson: escalation by chaining multiplies payouts
roughly tenfold, while duplicate-risk collapses.

1. Never report the "limited" finding alone: XXE alone was $1,000; the same XXE read
   into a Redis session store was $10,000. The chain is the finding.
2. Chain orthogonal classes: auth-bypass → deserialization (appliance), SSRF → IAM →
   RCE (cloud), open redirect → OAuth → ATO (identity), XXE → internal cache →
   session theft (infrastructure).
3. Keep every link independently reproducible; the report shows the chain as
   request/response pairs, not narrative.
4. Prove blast radius once: one admin-actioned screenshot or one cross-tenant read
   beats ten proofs of the same link.
5. Stop at the proof of control: post-exploitation beyond demonstrating impact is
   report material, not dwell time.

(Full per-protocol mechanics for JWT/SAML/OAuth, deserialization, and HTTP/2 desync live
in `pre-auth-rce.md`; this playbook holds the order of battle and chaining discipline.)

## 9. The one-page order of battle

| What you see | Run first | Expected critical path |
|---|---|---|
| URL fetcher anywhere | Recipe 1 | SSRF → IMDS → IAM → account |
| SSO/OAuth/JWT surface | Recipe 2 | identity confusion → admin ATO |
| template/serialize/GraphQL eval | Recipe 3 | parse-eval → pre-auth RCE |
| cache/CDN in front | Recipe 4 | desync/cache → victim-session theft |
| appliance bundle | Recipe 5 | patch-diff → gadget chain → root |
| CI/GitOps reachable | Recipe 6 | resolver/controller → cluster takeover |
| MCP/LLM machinery | Recipe 7 | agent-local service → harness RCE |

Run the recipes with the campaign discipline of `methodology.md`, the mechanics of
`exploit-archetypes.md` and `pre-auth-rce.md`, the KEV seed of
`kev-driven-hunting.md`, and the AI-perimeter awareness of
`apt-sentinel-offense.md`. The payout follows the chain, not the bug.
