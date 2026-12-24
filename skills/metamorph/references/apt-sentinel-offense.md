# APT-grade offense against AI-agent perimeters

The sentinel stack is not a wall; it is a system with its own attack surface, its own
telemetry, and its own operational tempo. This reference treats the defense as the
first target: map it, model its decision loop, exploit its mechanics, and run the
campaign with the patience and compartmentation of a long-dwell operation. Everything
here assumes an authorized engagement with a defined scope; a technique applied to a
control you are not authorized to defeat is misuse. Pair with `sentinel-evasion.md`
(coherence engineering) and `detection-model.md` (the reversed feature model) - this
document is the offense that sits on top of them.

## 1. Recon the defense like a target

The defensive stack is inventoried before the application is:

- **Gate fingerprints**: challenge-page markers (PoW JSON blocks, mascot assets,
  gate cookies), commercial-gate script paths and trust cookies, deterrent banners in
  `Via`, maze-generator headers, decoy-framework signatures. Each fingerprints a
  product line with public documentation, known defaults, and known thresholds.
- **Telemetry exposure**: public metrics endpoints leak the defender's decision
  loop - verdict counters with class labels, decision rates, decoy hits, and sometimes
  per-verdict reason strings carrying the predicted class and confidence. A metrics
  endpoint is a read-only oracle into the sentinel's brain.
- **Decision headers**: `*-decision`/`*-action` headers, late-tarpit patterns, and
  challenge-vs-passthrough ratios reveal the enforcement mode (shadow-first, hard
  gate, or tarpit-only).
- **Version tells**: gate software versions from asset paths, changelog references,
  and behavior deltas; a gate's released defaults are its operator's likely
  configuration.
- Write the result as a defense map in the dossier: layer, product guess, confidence,
  evidence, and the bypass playbook entry it implies. `trap` produces the first pass;
  the operator sharpens it.

## 2. Model the decision loop, then act inside its seams

With the reversed model as the map, the seams are mechanical:

- **Window fragmentation**: keep each visit below the minimum scored window (see
  `sentinel-evasion.md` §2.3 and `stealth`'s window budget) so short spaced visits never
  complete a scored window.
- **Cooldown shadows**: after a verdict, a window sits in cooldown (tens of seconds
  class). Activity in the cooldown shadow is not re-scored; dense-but-bounded work
  immediately after a benign window close rides the gap. Do not confuse this with
  burst ceilings - the 10 s burst features still count every request.
- **Threshold band inference**: between the shadow gate and the tarpit gate there is
  an audit-only band. Calibrate against it *between epochs, never within a session*:
  harvest public metric deltas and verdict-shaped observations during the quiet gap,
  re-model the next epoch's chain offline, and arrive calibrated. Mid-session tuning
  is a fingerprint; between-epoch calibration is tradecraft.
- **Feature-boundary probing**: in lab mirrors of the perimeter (never by hammering
  the live target), walk each feature to its band edge - path entropy, header count,
  cadence CV - and record where the class call flips. The live campaign then operates
  strictly inside the measured benign region.
- **Anomaly asymmetry**: the anomaly path enforces on reconstruction error with its
  own switch, independent of the class head. Novelty is expensive; stay near the
  benign centroid (familiar path shapes, ordinary method mix) rather than merely
  "under the risk ceiling". `exposure` reports the per-feature picture; aim for the
  centroid, not the boundary.
- **Decision-telemetry leakage**: where verdict reasons expose class and confidence to
  two decimals, one epoch of honest traffic plus a metrics read converts the black box
  into a labeled oracle against the shadow/tarpit thresholds (`detection-model.md` §4).

## 3. Attack the deception infrastructure

The deception layer is live software with its own bugs and its own model:

- **LLM-driven honeypots** generate responses from a model with a prompt, a cache,
  and a context window. Probing with command edge cases, format switchers, and
  history-dependence chains maps the simulation and can extract the generation
  template - intelligence about what the deception records, correlates, and forwards.
  The four failure classes (unknown command, wrong output format, implausible
  simulation, history inconsistency) are also extraction levers.
- **Decoy services are real listeners**: fake SSH, database, and HTTP surfaces still
  parse your bytes. Protocol-level differentials between the decoy and the real
  service (error shapes, banner timing, capability negotiation) separate the fake
  from the real without touching a canary - and the differential itself maps which
  internal surface each decoy fronts.
- **Cache-shape intelligence**: honeypot response caches are keyed per request shape
  and port; replay probing enumerates the cache and reveals what the honeypot has
  already seen - including other attackers' activity.
- **Feedback poisoning (authorized exercises only)**: a deception layer's value is
  operator trust in its alerts. During an authorized red-team exercise, bounded,
  inert, clearly-labeled noise from the exercise's own identities can measure how
  much false-positive volume the operators tolerate before they start ignoring the
  class of alert your real activity eventually sits inside. Quantify the fatigue
  window; report it.
- **Log-pipeline injection**: where operator-side analysis feeds an LLM, bounded,
  inert prompt-injection strings in request paths can probe how telemetry is
  interpreted. Use only under explicit authorization; treat it as an attack on the
  analysis pipeline, which it is.

## 4. Run the campaign like a long-dwell operation

- **Phase separation & egress hygiene**: split recon (below-shadow ceiling), staging
  (offline persona/chain validation), and action (bounded windows) across separate egress
  planes with zero shared cookies, credentials, or canary contacts; warm action egress
  with ordinary traffic before valuable requests (`stealth` phases encode per-phase
  exposure ceilings).
- **Living-off-the-land & patience economics**: prefer real sitemaps, feeds, and rendered
  pages over synthetic crawls; send only the cheapest request that answers the hypothesis.
- **Attribution & correlation discipline**: assume HTTP, gate, decoy, DLP, and kernel
  events join by canonical identity; never reuse a canary-touched credential, challenged
  cookie, or tripped identity across phases, and keep per-epoch personas plus a burn list.

## 5. Kill-chain mapping for agent campaigns

| Stage | APT pattern | Agent-campaign equivalent | Evasion posture |
|---|---|---|---|
| Recon | external target mapping | defense map + application map, below-shadow | visit budgets, human cadence |
| Weaponize | payload staging | persona + chain + bypass plan, built offline | coherence validated before contact |
| Deliver | initial foothold | first contact under the window threshold | centroid-shaped features |
| Exploit | vulnerability work | the dossier's actual exploitation stages | bounded windows, quiet tails |
| Persist | dwell | identity epochs with quiet gaps | no rotation mid-verdict |
| Exfil | data out | findings to the dossier, evidence sealed | no re-use of touched artifacts |

## 6. Hard rules

1. Scope is the perimeter of permission, not of capability: every technique here
   requires the target to be authorized for it, and the dossier's scope record is
   the source of truth.
2. No destruction, no denial of service, no third-party collateral: deception
   infrastructure is probed, not knocked over.
3. Poisoning techniques exist only inside explicitly authorized exercises, are
   labeled, bounded, and reversible.
4. Every offensive technique ends in a dossier artifact: what was tried, what the
   perimeter did, what changed. An unrecorded technique is an unrepeatable one.
