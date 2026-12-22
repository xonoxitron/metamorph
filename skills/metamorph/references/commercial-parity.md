# Commercial parity: what the defense market ships, and the agent-side mimic

The AI-agent defense market is a real industry with a stable feature taxonomy. This
reference maps that taxonomy - what DataDome, Kasada, HUMAN, Akamai, and Cloudflare
ship as of 2026 - to the metamorph capability that mirrors it agent-side, so an
operator gets commercial-grade analytical coverage without the commercial stack. Every
feature here is either shipped in the CLI, covered by a reference, or explicitly out of
scope with the reason.

## 1. The vendor feature taxonomy (2026)

- **Per-request risk scoring**: Akamai Bot Manager scores 0-100 at the edge; Cloudflare
  exposes a 1-99 bot score (lower = more bot-like), JA3/JA4 fingerprint fields, bot
  tags, and per-detection heuristic IDs as rule fields; DataDome and HUMAN emit risk
  scores from ML over device and behavioral signals at the edge (sub-50 ms classes).
- **Detection transparency**: Cloudflare BotBase is a searchable directory of every
  tracked bot and agent with behavior classification and detection IDs; Akamai keeps a
  continuously updated known-bot directory; Business Insights shows crawl-to-referral
  value ratios per operator.
- **Behavior classes for AI traffic**: Cloudflare's AI Crawler and Agent access policies
  split AI traffic into Search, Agent, and Training behaviors with independent
  allow/block/challenge (and monetization) actions; DataDome sells granular LLM and
  agentic-provider visibility with configurable policies.
- **Identity verification**: Web Bot Auth cryptographic HTTP message signatures; agents
  signing correctly are treated as verified (Cloudflare classifies them as intermediary
  verified bots). Account-abuse products surface which agent acted for which user at
  login/signup.
- **Challenge ladder**: invisible device checks (DataDome Device Check), slider and
  adaptive CAPTCHAs, invisible client-side plus proof-of-work challenges (Kasada's
  CAPTCHA-free posture; Akamai ships two PoW types), and interstitials.
- **Deception products**: Cloudflare AI Labyrinth (invisible honeypot links to
  pre-generated decoy content), tarpitting as a response option, synthetic content.
- **Behavioral sensing**: JavaScript sensors collecting mouse, touch, scroll,
  keystroke, and device-motion signals (HUMAN sensor, DataDome `jsData`, Akamai
  `bmak`); hundreds of signals per interaction on the high end.
- **Threat intelligence**: global IP/ASN reputation, continuously updated known-bot
  directories, per-operator ranges and rDNS verification, shared ML fingerprints
  across customers.

## 2. The mimic matrix

| Commercial feature | Metamorph mimic | Where |
|---|---|---|
| per-request bot score | transparent exposure score + 1-99 bot-score estimate with band | `exposure` |
| "why was this flagged" investigation view | ranked top signals with severity and weight, every risk with its fix | `exposure` |
| device/behavioral feature model | the reversed 32-feature proxy-invariant model over session logs | `references/detection-model.md`, `exposure --log` |
| behavioral-signal collection | session log schema (ts, method, path, query, headers, status) scored offline | `exposure --log` |
| JA3/JA4 fingerprint fields | persona coherence gate plus stack-class self-check discipline (echo-endpoint verification recorded in the dossier) | `stealth`, `references/sentinel-evasion.md` |
| known-bot directory (BotBase-style) | UA family classifier with the operator-maintained bot/CLI keyword tables, used both to detect perimeter classification and to pick a persona that reads as the intended family | `exposure` features 19 |
| AI traffic behavior classes (Search/Agent/Training) | campaign shaping doctrine: navigate from real search-result referers (organic class), declare and sign agents (Agent class), keep bulk crawls out of Training-shaped all-novel patterns | `references/sentinel-evasion.md` 2.4 |
| challenge ladder - PoW | honest local solver and verifier for hashcash-style challenges with algorithm and difficulty parsing | `pow` |
| challenge ladder - CAPTCHA/slider | out of scope: interactive and browser-bound challenges are handled by the scope boundary rule (authorization or the operator's agent channel), not solved | `references/agent-defense-intel.md` |
| deception products (AI Labyrinth, tarpits) | maze/tarpit detection kinds plus the goal-sink and puzzle findings, with bounded-sample counters | `trap`, `trap-bypass` |
| threat intelligence feeds | sentinel drift watch over public gate codebases plus the wire-signal research corpus | `sentinel-watch`, `references/agent-defense-intel.md` |
| risk policy thresholds (shadow/tarpit bands) | reversed threshold flow with outlook bands (below-shadow / shadow-zone / tarpit-zone) | `exposure`, `references/detection-model.md` |
| account-abuse visibility | doctrine: agent logins are visible to the operator; declare the agent or expect the correlation | `references/apt-sentinel-offense.md` |
| attack investigation | after-action exposure diff (planned vs observed features) feeding the next epoch | `exposure --log`, dossier |

## 3. The known-bot directory, agent-side

The commercial directories answer "which automated identities does the perimeter
trust, and how are they verified?". Agent-side, the same knowledge works in reverse:

1. **Verified-bot UA markers** are public and stable (search crawlers, social
   preview bots, uptime monitors). The classifier buckets them as their own family -
   impersonating one without the matching network identity is a spoof tell, since
   vendors correlate declared UA against rDNS-resolved operator ranges.
2. **AI operator identities** are published as IP ranges plus verification endpoints;
   the trusted path for an agent is signing per Web Bot Auth or operating from the
   operator's real network, not mimicking their UA.
3. **Common agent-stack fingerprints** (measured, public): Python httpx/aiohttp and
   Node fetch/undici have known JA4 values with no GREASE, pseudo-header order
   `m,p,s,a` versus browser `m,a,s,p`, and h2 SETTINGS that contradict a browser
   claim. A browser-equivalent proxy stack or the real browser is the fix - UA
   spoofing alone is worthless once the handshake speaks.
4. **Perimeter-side bot databases update continuously** (new crawler IPs, refreshed
   UA lists land in point releases). The drift watch over public gate codebases is
   how this table stays current.

## 4. Behavior-class doctrine (Search / Agent / Training)

The market's split of AI traffic into behavior classes is the single most useful
defensive taxonomy to borrow, because it tells the operator exactly which class the
perimeter is willing to tolerate:

- **Search-shaped**: arrives from a real search-result referer with attribution
  parameters, reads rendered pages, sends referral value back. The tolerated class
  almost everywhere; shape organic reconnaissance to look like this.
- **Agent-shaped**: declared, signed, or operator-approved; acts for a user. If the
  engagement supports it, sign the requests - verified identity beats every
  heuristic.
- **Training-shaped**: bulk, novel-path, content-only crawling with no referral
  return. This is the class most likely to be blocked, monetized, or labyrinth-fed.
  An exploitation campaign should never look training-shaped: keep visits bounded,
  refetch real assets, and tie every request to the hypothesis.

## 5. Out of scope, stated plainly

Interactive CAPTCHA solving (slider, image, Turnstile) requires the browser session
the perimeter demands; building a solver industry for those is its own product and
outside metamorph's stdlib-only, authorized-engagement discipline. The scope boundary
rule stands: written authorization or the operator's agent channel. PoW solving is in
scope because it is the gate's designed machine-friendly path; everything interactive
is a business decision, not a hash to mine.
