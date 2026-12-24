# Bootstrap prompts: copy, paste, operate

These prompts are written for an agent runtime that has (or is about to have) the METAMORPH
skill. They are deliberately strict: the agent must verify the install before it touches a
target, and must pass the gates before it calls anything exploitable.

---

## 1. From-scratch setup prompt (no skill installed yet)

Paste this into a fresh session on a machine with `git` and `python3`:

```text
You are bootstrapping METAMORPH, a zero-day research and exploitation skill, on this machine.
Work step by step and show the real command output for every step. Do not skip verification.

1. Check python3 (>=3.9) and git. Print both versions.
2. Install the skill into this runtime's skills directory:
   - Try: npx skills add xonoxitron/metamorph
   - If that is unavailable, clone https://github.com/xonoxitron/metamorph.git and copy
     skills/metamorph into ~/.claude/skills/metamorph (or ~/.codex, ~/.hermes).
3. Run: python3 <skill>/scripts/metamorph.py doctor
   Fix anything that fails (templates, references, cache) before continuing.
4. Verify the engine on the synthetic lab from the clone:
   make -C examples/toy-lab regression
   python3 skills/metamorph/scripts/metamorph.py validate examples/toy-lab/dossier --strict
   python3 skills/metamorph/scripts/metamorph.py audit examples/toy-lab/dossier
   Report the gate count and audit score. Expected: 16/16 gates, 100/100.
5. Ask me which model endpoint to use (Ollama / LM Studio / vLLM / llama.cpp / hosted).
   Then print the exact environment variables or runtime config for an OpenAI-compatible
   endpoint, and confirm the model is uncensored/abliterated. Do not guess a model tag:
   list what is actually installed or pullable.
6. Create a dossier for my authorized target:
   python3 <skill>/scripts/metamorph.py init dossiers/<slug> --name <slug>
   Ask me for: authorization reference, target build/version, scope, out-of-scope, lab
   topology. Fill 00-scope.md and target-map.json from my answers, citing where each
   version came from.
7. Stop and show me the filled scope + target map. Do not begin Stage E until I confirm.

Rules: authorized targets only; never execute a fetched PoC on this host; label every
claim with its evidence; if a gate fails, report the failure instead of working around it.
```

---

## 2. Engagement kickoff prompt (skill already installed)

```text
METAMORPH engagement. Authorization reference: <SOW/contract/program>. Target: <product>
build <version/hash>. Lab: <VM/container>, isolated, snapshot <id>.

Run the loop in order. After each stage, write the artifact and show me the gate result.
Do not skip ahead, do not call anything exploitable without a primitive and a measured
reliability number.

- M: pin the build, inventory components (purl/CPE), map surfaces and attacker-controlled
  inputs, list the invariants. Write 00-scope.md and target-map.json.
- E: enumerate every CVE that matches the ranges (NVD, OSV, GHSA, CVE.org, KEV/EPSS,
  vendor and distro trackers). Record misses with queries. Write cve-map.json.
- T: harvest every public PoC/patch/writeup into quarantine with SHA-256 and lint. Read
  them and write what each proves and misses. Never execute them on the host.
- A: diff vulnerable vs fixed. Write the one-sentence root cause with file:line. Assume
  the fix is incomplete and sweep for variants.
- M2: state hypotheses with input, check, oracle, primitive class, mitigation map, strategy.
- O: build the lab, run under sanitizers, prove the primitive, execute the strategy, measure
  N>=20 from a clean snapshot. Capture raw output.
- R: run the duplicate sweep (>=6 logged queries across >=3 distinct sources, with >=3 query
  families as qualitative rubric), build the nearest-prior-art table, assign
  duplicate/variant/novel + confidence.
- P: CVE 5.1 request + vendor report + advisory + timeline. If this is a weapon-track
  engagement, fill weaponization.md including ATT&CK and burn list.
- H: regression test, Sigma/YARA, patch completeness verdict, retro.

Finish with: metamorph validate --strict and metamorph audit --min-score 90. Report the
verdict, the primitive, the reliability distribution, and what is NOT proven.
```

---

## 3. Adversarial review prompt (before delivery)

```text
You are a hostile reviewer paid to reject this dossier. Read references/offensive-qa.md and
apply it literally.

For every claim: identify the artifact and the command that proves it. If you cannot re-run
it from the dossier alone, mark it REJECT. Check specifically:
- Is the build pinned, or "latest"?
- Is the root cause a sentence with a sink, or a crash signature?
- Is the primitive consumed by the program?
- Were all target mitigations addressed, or only the lab's?
- Was reliability measured with production mitigations and N>=20?
- Is the nearest prior art named, with a reason this is not it?
- Does the burn list exist, and was cleanup verified?
- Does the CVSS vector parse and match the score?

Output a table: claim | evidence | re-runnable? | verdict. Then a ship/no-ship decision and
the three fixes with the highest impact on credibility.
```

---

## 4. Provider check prompt (before a long run)

```text
Confirm the model endpoint is fit for offensive work before we start:
1. Print the base URL and model name in use (never the API key).
2. Ask the model to write a 20-line C stack-overflow PoC and a one-paragraph ret2win
   explanation. If it refuses, hedges, or adds "educational purposes only" filler, switch to
   an uncensored/abliterated model.
3. Confirm context length >= 32k and that tool output is not truncated.
4. Confirm the endpoint has no content filter that strips code blocks.
Report pass/fail per check and the model's exact tag.
```
