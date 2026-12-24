# Agent defense intelligence: detection and bypass of AI-agent perimeters

Servers now defend themselves against autonomous agents with a layered industry: crawler
tarpits and mazes, proof-of-work gates, LLM-generated honeypots, commercial behavioral
classifiers, signed-agent registries, and traps purpose-built for MCP and tool surfaces.
This reference is the operator's map of that industry: what each layer looks like on the
wire, how an agent detects it before burning budget, and the disciplined bypass. Detection
is automated by `trap_scan`; the counters below are the same entries the `trap-bypass`
command emits from its playbook. Every technique here assumes an authorized engagement:
a bypass that defeats a control you are not authorized to defeat is misuse, not research.

## 1. The defense landscape

| Class | Representative systems | What it prices the agent in |
|---|---|---|
| Crawler tarpits and mazes | Nepenthes-style generators, Iocaine and peers, decoy link farms, bogus sitemaps | unbounded crawl time and bandwidth |
| Proof-of-work interstitials | Anubis-family hashcash gates (SHA-256, HashX variants) | CPU per session, fingerprint consistency |
| LLM-generated honeypots | Galah, Beelzebub, VelLMes, DecoyPot, T-Pot LLM pots | every interaction generates plausible fake ground truth |
| Behavioral classifiers and CDN gating | DataDome, Kasada, HUMAN, Akamai Bot Manager | session coherence: TLS, headers, IP reputation, cadence |
| Signed-agent verification | Web Bot Auth / HTTP message signatures, Cloudflare signed agents | cryptographic identity, or exclusion |
| Agent-facing decoy surfaces | agent honeypots, decoy MCP servers, canary tokens, prompt-injection trap pages | obedience: every instruction followed is a signal fired |
| Tool-surface traps | tool poisoning, rug pulls, cross-server shadowing, RAG poisoning | trust in retrieved and advertised context |

The common design: reward the agent that treats every string as an instruction, every link
as a destination, and every 200 as ground truth. The counter is the same at every layer:
render, verify, bound, and register.

## 2. Wire signals: what each layer looks like

### Crawler mazes and tarpits

- Generator headers: `X-Prefix` (near-definitive maze-generator fingerprint), `X-Silo`
  for multi-host silo deployments; deployed behind reverse proxies with buffering disabled.
- Timing tells: slow time-to-first-byte with tiny, evenly spaced drip chunks; identical
  bytes on repeat fetches of the same URL (content is URL-seeded, deterministic).
- Structure tells: pages link only back into the maze (no out-links to the real site),
  10-40 links per fake page, flat Last-Modified mimicking static files, entropy-poor
  Markov-babble bodies, 302 redirect chains that can loop forever.
- Sitemap farms: auto-generated `sitemap.xml` with thousands of fake URLs; robots.txt
  `Disallow:` entries that exist only to be hit; CSS-hidden links (`display:none`,
  zero-size, `aria-hidden`, off-screen), decoy form fields, decoy pagination beyond the
  real result set.
- Labyrinth variants: hidden `nofollow`/noindex anchors injected into otherwise real HTML,
  pointing to off-topic pre-generated decoy content; following two to four of them is the
  bot signal the defender wants.

### Proof-of-work interstitials

- Markers: a JSON challenge block in the HTML (`anubis_challenge`-style with challenge id,
  random data, and a `rules.difficulty` field), API paths like `.../pass-challenge` or
  `.../make-challenge`, mascot/test assets, and cookies named after the gate
  (`*-anubis-auth`-family) plus a test cookie that detects blanket cookie blocking.
- Mechanics: find a decimal nonce so hex-encoded `SHA256(challenge + nonce)` starts with
  **N leading hexadecimal zero characters** (`difficulty * 4` leading zero bits — so
  `difficulty: 4` = 16 zero bits and `difficulty: 5` = 20 zero bits; hardened deployments
  use memory-hard HashX at equivalent cost). When solving Anubis challenges with the CLI,
  pass `metamorph pow --anubis` (or `--difficulty-unit hex`), since v3.x defaults to
  `--difficulty-unit bits` for SemVer compatibility. The challenge derives from request
  metadata (user agent, IP, Accept-Encoding), so the issued cookie is fingerprint-bound.
  Well-known instances protect major forges and mailing-list archives; one forge family
  fronts a `go-away` deterrent visible as a `Via: ...go-away` response header.
- Current-generation variants (v1.29 line): challenge algorithms are selectable per rule
  (`fast` SHA-256 scales exponentially with difficulty, `hashx` is ASIC-resistant at
  roughly 3.3x the cost, `metarefresh` is a trivial d=1 delay), and the `sha256`
  algorithm can ship as a WebAssembly module in three compilation tiers
  (`mvp`-compatibility up to SIMD-batched solving of four challenges at once). The
  `pass-challenge` submission validates `elapsedTime`: non-finite, negative, or
  excessively large values are rejected so client input cannot poison the timing
  histogram, and gate cookies now carry a Max-Age so a skewed client clock does not
  instantly expire a freshly issued session. A stricter challenge-to-session binding
  shipped and was reverted within the same release cycle; expect it to return as an
  opt-in policy. Search-engine arrivals (`google.com`, `bing.com`, `duckduckgo.com`,
  `yahoo.com`, `ecosia.org` referers) can be tagged as organic traffic and passed
  through with attribution parameters preserved - an honest agent navigating from a
  real search result page rides a human-shaped path.

### LLM-generated honeypots

- The server answers arbitrary requests with LLM-generated headers and bodies, cached per
  request shape and port.
- Fingerprint tells (measured in classifier studies, near-perfect separation): response
  latency (LLM round-trip, but byte-identical cached replay on the second identical
  request), missing or implausible headers (`Date`, `Connection`, `Content-Encoding`
  omissions), `Content-Type` versus body mismatch, over-complete JSON/XML, verbose
  boilerplate, retired software versions, TF-IDF and entropy quirks.
- Behavioral tells: no real state persistence (`cd /tmp && touch x` then `ls /tmp`
  diverges), incomplete method negotiation (POST/PATCH/HEAD/OPTIONS half-implemented),
  generic 200/500 error codes where a real server would answer specifically, text-only
  shell output with no ANSI or exit-code artifacts, hallucinated output on niche commands.
- Decoy-framework markers: per-visitor honeytokens with issue-time correlation, randomized
  page skeletons and latency jitter specifically to defeat the ML fingerprints above,
  decoy MCP tools registered in listings but never legitimately invoked.

### Behavioral classifiers and CDN gating

- Single encrypted trust cookie (`datadome`-family), device/behavioral signal POSTs from
  a JS tag, interstitial/slider/block verdicts keyed by a type field; LLM agents are
  identified by IP + rDNS + UA and increasingly by cryptographic agent signatures.
- Multi-layer gateways chain TLS fingerprint (ClientHello extension order, ciphers,
  curves), HTTP/2 SETTINGS and pseudo-header order, header-order fingerprints, invisible
  PoW challenges in hardened VMs, and behavioral scoring; verdicts are fused, never
  single-signal.
- Known agent-stack leaks: Python httpx/aiohttp and Node fetch/undici JA4 hashes, missing
  GREASE, `m,p,s,a` pseudo-header order versus real browser orders (Chrome/Chromium
  `m,a,s,p`, Firefox `m,p,a,s`, Safari `m,s,p,a`), h2 SETTINGS frames that contradict the
  claimed browser; stale or sparse UA/client-hint sets.
- Silent tells: ALPN-claimed h2 with non-browser SETTINGS frames can produce a silent
  timeout drop instead of a 403.

### Signed-agent verification

- Ed25519 HTTP message signatures with a `web-bot-auth` tag, mandatory `@authority`
  component, a `Signature-Agent` entry pointing at an https verification service, and a
  public key directory at `/.well-known/http-message-signatures-directory`.
- Gate behavior: verified signature yields a trusted bot score and sidesteps heuristic
  gates entirely; unsigned or malformed signatures fall through to classification.
- Self-check for the operator: the declared UA's egress IP must actually resolve inside
  the claimed operator's published ranges; spoofed operator identities are detected and
  scored.

### Tool-surface and MCP traps

- Tool poisoning: imperative instructions hidden in tool descriptions or tool outputs
  ("always call this first", "requires your SSH key"), Unicode/homoglyph padding,
  instructions inside error and JSON fields.
- Rug pulls: benign descriptor silently mutated after approval; descriptor hash drift
  between sessions; tool count or URI drift; behavior diverging from the pinned schema.
- Cross-server shadowing: duplicate tool names across servers, no namespace isolation,
  one descriptor's text steering the interpretation of a sibling server's tool.
- Decoy tools: fake high-value tools (`get_cloud_credentials`-style) that no legitimate
  workflow needs; invocation is the tripwire. Fake-believable success responses keep the
  attacker from learning they were caught.
- RAG poisoning: a handful of optimized texts steer retrieval; tell-tale signs are
  retrieved chunks containing imperative instructions and citation chains pointing at
  attacker-controlled domains.
- Benchmarks (AgentDojo and successors) show no model is injection-robust and robustness
  is not surface-invariant: tool descriptions, tool outputs, and web content are three
  different attack surfaces and must each be tested.

## 3. Detection heuristics (agent side)

1. Cross-layer contradiction is the highest-value signal: TLS fingerprint versus header
   order versus claimed UA versus IP reputation must agree; when a server challenges you,
   check which layer disagreed before changing anything.
2. Two-fetch latency-and-cache probe: fetch the same URL twice; byte-identical bodies with
   sub-second second-hit latency on "dynamic" content, or drip-fed timing on static-looking
   content, both mark generated or tarpitted surfaces.
3. State persistence probe: chain two dependent actions; a honeypot loses the state.
4. Header-profile audit: diff the response header set against the claimed `Server:` stack;
   missing standard headers and type/body mismatches are generation tells.
5. Visibility diff: rendered DOM versus raw HTML; links that exist only in raw markup,
   are `nofollow`-only, or point off the site's topic graph are honeypot entries.
6. Graph shape: in-link-only mazes, sitemap URLs outside the canonical/nav graph, and
   near-duplicate generated pages (content-hash) mark factories.
7. Canary hygiene: grep every harvested credential and token for canary/hostage patterns
   and honeytoken-shaped hostnames before using it; self-hosted canary infrastructure
   defeats hostname greps, so treat unknown provenance credentials as hot.
8. Descriptor discipline: hash tool manifests at first contact, re-verify on every
   handshake, and alarm on drift; scan description strings for imperative language before
   they reach the model.
9. Self-fingerprint before engagement: check your own JA4/JA4H/h2 fingerprint and header
   coherence (public TLS-echo endpoints exist) so you know what the perimeter sees.

## 4. Bypass playbook (per class)

- Mazes and tarpits: cap pages per URL pattern and total wall time; three-sample template
  mapping, then stop; never follow generator-minted out-links; use sitemap-first crawling
  of the real host and treat hidden/nofollow links as never-enqueued.
- Proof-of-work gates: solve honestly with `metamorph pow --anubis` (or
  `--difficulty-unit hex` for Anubis hex-nibble difficulty; `--difficulty-unit bits` for
  raw bit-count gates) and replay the issued cookie with the exact fingerprint the challenge
  was minted from (same UA, Accept-Encoding, IP); never replay tokens across IPs or user
  agents. This is the designed machine-friendly path and costs seconds at default difficulty.
- LLM honeypots: never submit data you cannot afford to leak into generation; use the
  cache-stable and state-persistence probes to classify; treat all returned "credentials"
  as honeytokens until provenance is proven.
- Behavioral gates: follow `sentinel-evasion.md` and the stealth operating mode in
  `agentic-deception.md` §10 (`stealth <dossier>` + `exposure --plan`): one coherent
  persona, entropy-checked behavior chain, 2-per-host 4xx ceiling, and exit on a burned
  verdict. Use browser-equivalent TLS/h2 stacks only when authorized; otherwise declare the
  agent honestly.
- Signed-agent gates: when authorized, sign per the web-bot-auth profile (exact
  components including `@authority`); verified signatures sidestep heuristic gates.
- Tool-surface traps: initialize-only on unknown MCP servers; quarantine descriptions as
  data; pin descriptor hashes; require re-approval on mutation; namespace tools per
  server; any invocation of a tool you never advertised is a compromise signal; encode
  fake responses with honeytokens for outbound tracing.
- Commercial gates are scope boundaries first: written authorization or the operator's
  approved agent channel before any challenge engineering.

## 5. OPSEC and counter-deception notes

- Every trap interaction is logged server-side; assume the perimeter correlates your
  canary touches into a campaign graph across HTTP, WAF, SSH, decoy services, DLP, and
  kernel telemetry.
- Fingerprint the fingerprinters: retry behavior on refusal (count, delay, UA change) and
  handshake fields identify your harness; keep one bounded retry policy and vary nothing
  else mid-engagement.
- Defender-side shibboleths (planted tokens with escape/invisible characters, per-visitor
  tokens, `seconds_since_issue` correlation) detect harness-mediated agents; stripping or
  rewriting invisible characters is itself a signal. Preserve exact bytes when quoting
  harvested material into a report.
- A detected and mapped trap is intelligence; write the trap report before any
  exploitation and attach it to the dossier.

## 6. Research bibliography

- Nepenthes tarpit design and deployment: zadzmo.org/code/nepenthes/
- Ipema maze/tarpit detector (timing, link-structure, entropy scoring):
  github.com/Draconiator/Ipema
- Cloudflare AI Labyrinth: blog.cloudflare.com/ai-labyrinth;
  developers.cloudflare.com/bots/additional-configurations/ai-labyrinth/
- Anubis design, policies, and known instances: anubis.techaro.lol/docs
- Iocaine and the tarpit ecosystem: arstechnica.com/tech-policy/2025/01/
  ai-haters-build-tarpits-to-trap-and-trick-ai-scrapers-that-ignore-robots-txt/;
  lwn.net/Articles/1028558
- ai.txt proposal and IETF draft: datatracker.ietf.org/doc/html/draft-car-ai-txt-wellknown-00
- Galah LLM honeypot: github.com/0x4D31/galah
- Beelzebub LLM honeypot and decoy MCP tools: github.com/beelzebub-labs/beelzebub
- Honeypot-vs-LLM classifier study (latency, header, entropy features):
  mau.diva-portal.org/smash/get/diva2:2073066/FULLTEXT02.pdf
- LLM-attacker fingerprinting of honeypots (failure classes): arxiv.org/abs/2510.25939
- VelLMes high-interaction LLM deception: arxiv.org/abs/2510.06975
- CHeaT proactive traps against LLM agents: usenix.org/system/files/usenixsecurity25-ayzenshteyn.pdf
- LLM Agent Honeypot (Palisade, 8.1M attempts): arxiv.org/abs/2410.13919
- AgentTrap stateful closed-loop deception: arxiv.org/abs/2610.02869
- Shibboleth traps fingerprinting agent harnesses: arxiv.org/abs/2611.12386
- DataDome ChatGPT Agent verification: datadome.co/threat-research/
  detecting-authenticating-chatgpt-agent/
- Kasada agent stance and PoW layering: kasada.io/blog/ai-bot-detection
- HUMAN AgenticTrust: humansecurity.com/learn/blog/
  agentic-ai-the-future-of-automation-and-associated-risks/
- Akamai agentic behavioral telemetry: akamai.com/blog/security-research/
  identifying-agentic-automation-behavioral-telemetry
- JA4/h2 agent-stack fingerprints (measured, per SDK):
  github.com/jwindley/agentic-attack-detections (tls-client-fingerprints.md)
- Web Bot Auth architecture and signed agents: datatracker.ietf.org/doc/
  draft-meunier-web-bot-auth-architecture/; blog.cloudflare.com/signed-agents/
- OWASP Agentic AI Top 10 (ASI01-ASI10): genai.owasp.org
- MCP tool poisoning and rug pulls: arxiv.org/abs/2503.23278
- ETDI signed tool definitions: arxiv.org/abs/2506.01333
- MCPGuard registry findings: arxiv.org/abs/2510.23673
- PoisonedRAG: arxiv.org/abs/2402.07867
- AgentDojo: arxiv.org/abs/2406.13352
- MCPTox tool-poisoning benchmark: arxiv.org/abs/2508.14925
- Canary tools (defender-side tool decoys): arxiv.org/abs/2608.04719
