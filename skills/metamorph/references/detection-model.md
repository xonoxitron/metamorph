# The behavioral detection model, reversed

Modern perimeters no longer block on signatures; they score sessions with a compact
neural classifier over proxy-invariant features. This reference is the ground-truth
model such a classifier implements, reconstructed from first principles so an operator
knows exactly what is measured, what is ignored, and where the decision thresholds sit.
Metamorph mirrors these semantics agent-side in human-readable floating-point form:
`exposure --log` scores a real session, `exposure --plan` audits a stealth plan before
first contact, and the stealth behavior chain satisfies its cadence statistics.

## 1. Pipeline shape

- Requests stream into a bounded sliding window of 32 events per actor.
- Two window levels run in parallel: one keyed by the session identity
  (canonical IP plus a derived session fingerprint), one keyed by IP (native IPv6
  collapses to its /64; IPv4-mapped addresses stay exact).
- Every event contributes 32 fixed-point features; the window also materializes 16
  summary statistics. A small dual-head network (dilated temporal convolutions into an
  MLP trunk, roughly two million parameters) outputs a 4-class prediction
  (benign, stealth-AI-agent, evasive-scraper, slow-attack) with a confidence, plus an
  autoencoder reconstruction error used as an anomaly score.
- Windows are evaluated on a stride once a minimum event count is reached, with a
  cooldown between verdicts per window (10 s class) so one session cannot be re-scored
  into a ban storm.

## 2. What the classifier sees per request (32 features)

| # | Feature | Encoding |
|---|---|---|
| 0 | log2 of ms since previous event in the window | fixed-point, 1.0 = 256 |
| 1 | change of that log-interval versus the previous step (cadence acceleration) | fixed-point |
| 2 | method bucket: GET/HEAD/POST/PUT+PATCH/DELETE/OPTIONS/other = 0..6 | bucket x 256 |
| 3 | path depth (non-empty segments, capped 16) | x 256 |
| 4 | log2 of path length | fixed-point |
| 5 | log2 of query length | fixed-point |
| 6 | query parameter count (capped 32) / 2 | fixed-point |
| 7 | Shannon entropy of the path bytes (0..8 bits) | x 256 |
| 8 | Shannon entropy of the query bytes | x 256 |
| 9 | path class (see 2.1) | class x 256 |
| 10 | first path segment bucket (hashed, 16 buckets) | x 256 |
| 11 | same path as previous event | 0/256 |
| 12 | same first-segment bucket as previous event | 0/256 |
| 13 | clean static-asset request | 0/256 |
| 14 | referer present | 0/256 |
| 15 | referer host matches the request host or allowed origin | 0/256 |
| 16 | cookie header present | 0/256 |
| 17 | client header count, proxy-injected headers excluded, capped 64 / 4 | fixed-point |
| 18 | log2 of user-agent length | fixed-point |
| 19 | UA family (see 2.2) | family x 256 |
| 20 | sec-fetch coherence: count of sec-fetch-site/mode/dest plus accept-language (0..4) | x 256 |
| 21 | accept contains text/html | 0/256 |
| 22 | accept contains application/json | 0/256 |
| 23 | accept-encoding offers br or zstd | 0/256 |
| 24 | sec-ch-ua present | 0/256 |
| 25 | accept-language present | 0/256 |
| 26 | auth-or-origin: origin = 1, any credential = 2 (authorization header OR API credentials in the query: consumer_key+consumer_secret, oauth_signature) | x 256 |
| 27 | user-agent changed versus previous event | 0/256 |
| 28 | path novel within the window | 0/256 |
| 29 | burst: prior events within the last 1 s (capped 64) / 4 | fixed-point |
| 30 | burst: prior events within the last 10 s (capped 255) / 16 | fixed-point |
| 31 | canonical flags bitmask, raw (see 2.3) | 0..255 |

### 2.1 Path classes

0 root; 1 catalog (`/product`, `/shop`, `/category`, `/blog`, `/post`, `/article`,
`/item`, `/p/` prefixes); 2 cart/checkout (`/cart`, `/checkout`, `/basket`, `/order`,
`/wc-ajax`, and `/?wc-ajax=`); 3 auth (`/login`, `/signin`, `/auth`, `/wp-login`,
`/my-account`, `/oauth`, `/token` substrings); 4 API (`/api`, `/wp-json`, `/wc-api`,
`/graphql`, `/v1/`, `/v2/` prefixes, `/webhook` substring, `.json` suffix);
5 clean static assets (21 allowed extensions, no script extensions anywhere in the
directory, query at most 64 bytes of `[A-Za-z0-9._-=&]` with at most 3 parameters);
6 admin (`/admin`, `/wp-admin`, `/internal` prefixes); 7 probes (`/.env`, `/.git`,
`/wp-config`, `/xmlrpc.php`, `/phpmyadmin`, `/.aws`, `/etc/passwd`, `..`); 8 other.

### 2.2 UA families

0 empty; 1 Chrome/Chromium/Edge; 2 Safari; 3 Firefox; 4 mobile keywords; 5 agent
tooling (`curl/`, `wget/`, `python-`, `aiohttp`, `httpx`, `go-http-client`, `java/`,
`okhttp`, `axios`, `node-fetch`, `undici`, `scrapy`, `libwww`, `playwright`,
`puppeteer`, `headlesschrome`, `selenium`); 6 declared bots; 7 anything else.

### 2.3 Canonical flags (feature 31 bits)

bit 0 path invalid (empty, no leading slash, `..`, backslash, NUL, control bytes,
`%00`, `%2e%2e`, `%5c`); bit 1 has query; bit 2 non-GET method; bit 3 missing UA;
bit 4 UA coherence mismatch: a desktop-browser UA family (1..3) carrying none of
accept-language, sec-ch-ua, sec-fetch-site, sec-fetch-mode, sec-fetch-dest;
bits 5-7 post-response status: any 4xx, 404 specifically, and 401/403/429 as the
auth/rate-rejection signal.

### 2.4 Proxy-invariant discipline

Hop-by-hop and proxy/CDN-injected headers are excluded from the client header count so
the feature reads the same through any proxy chain: `x-real-ip`, `cdn-loop`, `via`,
`connection`, `host`, `x-request-id`, `link`, and every `x-forwarded-*`,
`x-original-*`, node-prefixed, and `cf-*` header. Raw URLs, header values, cookies, and
addresses are not features: only hashes (path, UA), counts, ratios, and classes.

## 3. Window summary statistics (16)

Window fill (events/32); mean, standard deviation, coefficient of variation, min, and
max of the log2 inter-event interval in seconds; novel-path ratio; static-asset ratio;
referer ratio; cookie ratio; POST ratio; API-path ratio; auth-or-origin ratio;
UA-switch ratio; mean sec-fetch coherence; mean path entropy.

These are the cadence and diversity numbers the stealth behavior chain is engineered
against: a jittered chain keeps the interval CV above 0.25 (metronomic cadence is a
strong classifier signal), and mixed path classes plus real asset fetches keep the
novelty and class ratios human-shaped.

## 4. Decision flow and thresholds

- Verdicts older than 30 s of clock skew are rejected as stale; duplicated or replayed
  verdicts are inert.
- Allowlisted targets pass unconditionally, including IPv6 overlaps: an IPv6 prefix
  action that would touch an allowlisted CIDR falls back to an exact-IP action.
- Windows smaller than the minimum event count (default 6) never produce a verdict.
- Three triggers: classifier (non-benign class with confidence at or above a threshold),
  anomaly-only (reconstruction error at or above a threshold, with a separate enforce
  switch), or both (either path may enforce).
- Default confidence gates: 0.75 shadow (audit only) and 0.92 tarpit (enforce). Between
  them the session is logged, not acted on. Enforcing additionally requires tarpit mode
  to be enabled and shadow mode off.
- Enforcement is tarpit-only: sessions divert to the passive maze, addresses to an IP
  tarpit with a TTL (default 1800 s, capped at a max TTL). There is no hard drop path
  from the classifier.
- Escalation scope: with nat-safe blocking, a session-scoped verdict keys on the
  session fingerprint (below); otherwise the IP. An IP-or-prefix scope escalates the
  whole IPv6 /64 once triggered.
- A CGNAT guard protects shared addresses: an IP-level verdict requires at least 3
  distinct user agents in the window together with a cookie ratio of at most 0.15 and a
  referer ratio of at most 0.15. A single coherent persona on a shared egress IP is
  therefore shielded by the humans around it; UA scatter plus cookie-free traffic from
  one address invites the prefix-level tarpit.

## 5. The session fingerprint

The nat-safe session identity is a hash over the ordered set of client header names
(after dropping volatile headers: `te`, `dnt`, `range`, `cookie`, `origin`, `pragma`,
`expect`, `referer`, `purpose`, `trailer`, `upgrade`, and similar), plus the exact
user-agent string, plus the TLS/JA4 fingerprint when trusted. Consequences for an
agent:

- Rotating cookies or referers does not escape a session tarpit: the identity does not
  include them.
- Changing the UA, the header-name set, or the TLS stack mints a new session identity.
  That is a legitimate new-session boundary, not an evasion loop: under burst-escalation
  rules, several tripped session identities from one IP still escalate the IP or
  prefix, and the CGNAT guard watches exactly that pattern.
- Keep one identity per engagement phase; re-identity deliberately, between hypotheses,
  with the stealth chain re-sampled, never mid-verdict.

## 6. Agent-side countermeasures (what actually moves the features)

| Feature lever | Discipline |
|---|---|
| UA family (19) | browser-equivalent stack or signed agent; never CLI tooling UAs against guarded surfaces |
| coherence (20, 21-25, flag 4) | full client-hint and sec-fetch set on every request, versions consistent with the UA |
| referer/cookie ratios (summary) | same-origin referer on navigation; one persistent cookie jar |
| cadence (0, 1, CV summary) | jittered stealth chain; CV floor 0.25; no metronomic intervals |
| bursts (29, 30) | bounded requests per 10 s window; slow down after each scored window |
| path entropy (7) and class mix (9) | prefer stable human URLs; mix classes; fetch real assets |
| query-string credentials (26) | move API credentials to headers |
| status flags (5-7) | two 4xx per host, then bail; never probe 404 dictionaries through a scored session |
| novelty (28, summary) | allow revisits; a session that only mints new paths scores as a crawler |

`exposure --log session.jsonl` computes a human-readable float mirror of these semantics
over a captured session (raw inter-event seconds `dt_s` and 20 summary keys — `events`
plus 19 ratio/cadence/coherence metrics — rather than the wire classifier's fixed-point
`log2` encoding and acceleration deltas, plus `auth_ratio` tracking explicit `Authorization`
/ query-string credentials while the classifier's `auth_or_origin` also scores `Origin` = 1)
and lists every risk that fires with its fix. `exposure --plan stealth-plan.json` runs the
same audit over the planned chain before the first packet leaves.
