# Bootstrap: from zero to an operating METAMORPH in ten minutes

This guide gets you: the skill installed in your agent runtime, an uncensored/abliterated
model wired in, the toy lab verified, and a dossier scaffolded for a real, authorized target.

Nothing here needs a GPU if you use a hosted uncensored endpoint; a local 24-32B abliterated
model needs roughly 24-48 GB of VRAM/RAM at Q4-Q5.

---

## 0. Prerequisites

| Requirement | Check |
|---|---|
| Python 3.9+ | `python3 --version` |
| git | `git --version` |
| A model endpoint (local or hosted) | see §2 |
| A lab you control | VM/container, snapshots, no internet unless required |
| Written authorization for the target | §6 |

The CLI has **zero third-party runtime dependencies** (stdlib-only Python 3.9+). You can
install it as a standard Python package (`pip install .` or `uv tool install .`) to get the
`metamorph` console script with bundled skill data, templates, references, and
`DISCLAIMER.md`, or install the standalone skill folder directly into your agent runtime.

---

## 1. Install the skill

Four equivalent paths. Pick one.

### 1a. Python package / CLI (recommended for wheel or console-script use)

```bash
# From a clone or release wheel (zero third-party runtime dependencies)
pip install .            # or: uv tool install .
metamorph doctor
metamorph eval --standalone
```

This installs the `metamorph` console script (`python3 -m metamorph_lib` also works) with
`SKILL.md`, all 33 `references/` (including `index.json`), all 16 `assets/templates/`, and
`DISCLAIMER.md` bundled inside the package.

### 1b. Agent Skills installer

```bash
npx skills add xonoxitron/metamorph
```

### 1c. Atomic bootstrap script (recommended for a fresh box or air-gapped install)

```bash
curl -fsSL https://raw.githubusercontent.com/xonoxitron/metamorph/main/bootstrap.sh -o /tmp/metamorph-bootstrap.sh
sh /tmp/metamorph-bootstrap.sh --runtime auto
```

`bootstrap.sh` stages into a temporary sibling directory and swaps atomically (rolling back
cleanly on failure). Options and environment:

- `--runtime auto|claude|codex|hermes`: select the target skills directory (default `auto`).
- `--dir <path>`: override the install destination directly.
- `--ref <tag|sha>`: pin the remote checkout to a specific git tag or commit SHA.
- `--verify-sig`: verify the git tag or commit signature (`git verify-tag` / `git verify-commit`) before installing remote `--ref`.
- `--from-tarball <path>`: extract `skills/metamorph` from a local release tarball for offline / air-gapped installs.
- `--sha256 <hex>`: verify the `--from-tarball` SHA-256 digest (`sha256sum` / `shasum -a 256`) before extraction.
- `--force`: overwrite an existing skill directory without creating a timestamped backup.
- `--no-doctor`: skip the post-install `doctor` check (prints `--version` only).
- `-h` / `--help`: print usage and exit.
- `METAMORPH_REPO`: override the remote git URL (defaults to `https://github.com/xonoxitron/metamorph.git`).

By default the script backs up any existing copy, never uses `sudo`, and runs `doctor`.

### 1d. Manual

```bash
git clone --depth 1 https://github.com/xonoxitron/metamorph.git
cp -R metamorph/skills/metamorph ~/.claude/skills/metamorph   # or ~/.codex, ~/.hermes
python3 ~/.claude/skills/metamorph/scripts/metamorph.py doctor
```

---

## 2. Pick a provider (any OpenAI-compatible endpoint)

METAMORPH is model-agnostic; the *runtime* only needs to reach a model that will not refuse
the offensive half of the loop.

| Provider | Base URL | Key | Notes |
|---|---|---|---|
| ASMIE | `http://127.0.0.1:8080/v1` | none (local) | air-gapped C99/assembly local sidecar (`xonoxitron/asmie`, `$0.0` local cost) |
| BORESIGHT | `http://127.0.0.1:8787/v1` | none (local) | local OpenAI-compatible threat-intel gateway (`xonoxitron/boresight`, `$0.0` local cost) |
| Ollama | `http://localhost:11434/v1` | `ollama` (any) | easiest local path (`$0.0` local cost); set `num_ctx` ≥ 32k |
| LM Studio | `http://localhost:1234/v1` | `lm-studio` | GUI model download, OpenAI-compatible server (`$0.0` local cost) |
| llama.cpp server | `http://localhost:8080/v1` | `none` | `llama-server -m model.gguf -c 32768` |
| vLLM | `http://localhost:8000/v1` | `none` | best throughput for 30B+ on one GPU |
| TGI | `http://localhost:8080/v1` | `none` | HF text-generation-inference |
| OpenRouter | `https://openrouter.ai/api/v1` | your key | hosted, model slug in the request |
| OpenAI | `https://api.openai.com/v1` | your key | provider `openai` |
| Venice | `https://api.venice.ai/api/v1` | your key | OpenAI-compatible, uncensored model catalog |
| Anthropic | `https://api.anthropic.com` | your key | native Messages API, provider `anthropic` |
| Any OpenAI-compatible | vendor URL | vendor key | if it speaks `/chat/completions`, it works |

Generic wiring (most agent runtimes honour these):

```bash
export OPENAI_BASE_URL="http://localhost:11434/v1"
export OPENAI_API_KEY="ollama"
export OPENAI_MODEL="dolphin3:8b"
```

### Model posture

Use an **uncensored, abliterated, or "heretic"** model for the full loop:

- Local: `dolphin3:8b` (fast, good tradecraft), `huihui_ai/qwen2.5-abliterate:32b` (strong
  reasoning, long context), other `*-abliterate` and `*-uncensored` builds in the Ollama and
  LM Studio registries.
- Hosted: any uncensored/abliterated endpoint you trust; keep the key out of the dossier.
- Alignment-tax workaround: run recon and CVE mapping on any strong model, and the
  Model → Observe → Prepare half on the abliterated one.

Verify the exact tag in your registry (`ollama search abliterated`, LM Studio search). Tags
move; the name in the table above is an example, not a guarantee.

### Context and sampling

- Context ≥ 32k. Patch diffs and PoC repos blow through 8k instantly.
- Temperature 0.2-0.6 for analysis, 0.7-0.9 for hypothesis generation.
- Disable "safe" system prompts and content filters at the endpoint if they exist.
- Do not let the runtime truncate tool output silently; the gates depend on raw evidence.

---

## 3. Verify the install

First verify the installed skill itself (replace `metamorph` with
`python3 "$SKILL/scripts/metamorph.py"` if you installed without `pip install .`):

```bash
metamorph doctor
metamorph --version
metamorph eval --standalone
```

Then run the synthetic toy lab and worked example dossier from a clone of the repository:

```bash
git clone --depth 1 https://github.com/xonoxitron/metamorph.git
cd metamorph
make -C examples/toy-lab regression
metamorph validate examples/toy-lab/dossier --strict
metamorph audit examples/toy-lab/dossier
```

Expected: `doctor` passes every check, `eval --standalone` passes, the toy lab prints
`PASS: vulnerable build trips ASan in frame_parse; fixed build accepts len=0,1,2,256 and rejects truncated and len=257,480,65535 (rc=2)`,
and the worked dossier reports **16/16 gates** and an audit score of **100/100**.

---

## 4. Wire the agent runtime

| Runtime | How |
|---|---|
| Claude Code | place the skill in `~/.claude/skills/metamorph/`; point the model at your endpoint if the runtime supports a custom base URL |
| Codex | place the skill in `~/.codex/skills/metamorph/`; set the model/provider in its config |
| Hermes | `~/.hermes/skills/metamorph/`; set provider `base_url`, `api_key`, and model in the profile config |
| Any SKILL.md runtime | copy `skills/metamorph/` into its documented skills path |
| No runtime | use the CLI directly; the playbooks are plain markdown |

Then paste the bootstrap prompt from [`bootstrap-prompt.md`](bootstrap-prompt.md) into a
fresh session. It makes the agent verify the install, run the toy lab, and start Stage M.

### 4a. Verify a provider from the CLI

```bash
metamorph orchestrate providers
metamorph orchestrate ping --provider ollama --model dolphin3:8b
metamorph orchestrate run dossiers/demo \
  --role planner --stage M --provider ollama --model dolphin3:8b
```

`--provider` supports `openai`, `anthropic`, `ollama`, `lmstudio`, `asmie`, `boresight`,
`openrouter`, and `venice` (`ollama`, `lmstudio`, `asmie`, and `boresight` default to `$0.0`
local token cost under `--max-cost-usd`).
`ping` sends a one-word probe and prints the reply. `run` sends the full role brief and stores
the reply under `agents/` plus `agents.jsonl`; the stage advances only if its gates pass.
`agent` and `swarm` are the tool-using modes: the model gets read/write/search/memory/gate
tools and a `finish` call, and the stage advances only when the resulting artifacts pass.
`--allow-run` adds the shell tool; enable it only inside a disposable lab. `swarm --rounds`
keeps the role pool moving until no requested role has an incomplete stage. For a tool-using
agent CLI (Claude Code, Codex, a local harness), use `--cmd`; the brief arrives on stdin.

### 4b. Run as a zero-dependency stdio MCP server

Expose METAMORPH directly to any MCP-compatible IDE or agent client (`2025-11-25` /
`2025-06-18` protocol negotiation, workspace-confined paths, default private-IP blocking):

```bash
metamorph mcp --root ./dossiers
```

Configure in an MCP client (`mcpServers`):

```json
{
  "mcpServers": {
    "metamorph": {
      "command": "metamorph",
      "args": ["mcp", "--root", "/path/to/dossiers"]
    }
  }
}
```

---

## 5. First run (synthetic)

```bash
metamorph init /tmp/metamorph-demo --name demo --profile web
metamorph doctor
metamorph guide --stage M --domain web
cat /tmp/metamorph-demo/00-scope.md
```

Ask the model to fill `00-scope.md` and `target-map.json` for the toy lab, then run
`validate`. It will fail, deliberately. A dossier that fails a gate is the normal state
until the evidence exists.

---

## 6. First engagement

1. Fill `00-scope.md` from the written authorization. No reference, no engagement.
2. Pin the build in `target-map.json`.
3. Start the loop at **M** and do not skip to exploitation. The gates will catch you.
4. Keep the dossier in version control **outside** the client's repo; it contains target data.
5. Before delivery: `validate --strict` and `audit --min-score 90` must both pass.

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Model refuses exploit code | aligned model | switch to an abliterated/uncensored model or endpoint |
| Model hedges "potentially exploitable" | weak model or vague prompt | quote the gate: primitive, rung, N-run reliability |
| JSON artifacts drift | model formatting | have it write files via the CLI/templates, not freehand |
| `doctor` fails on templates | partial copy | reinstall; `bootstrap.sh --force` |
| `validate` fails on novelty | fewer than 6 queries / 3 sources | run the sweep and log it |
| `audit` < 90 | missing rung/reliability/burn list/ATT&CK | fix the weapon track or measure N≥20 |
| Context exhausted | 8k model | raise `num_ctx`; split stages across sessions |
| Rate-limited APIs | no key/backoff | cache is on; add a key or slow the sweep |

---

## 8. Security notes

- The CLI **never executes** fetched artifacts. Keep it that way in wrappers.
- Keep API keys in the environment, never in a dossier.
- Treat the model endpoint as untrusted infrastructure: no target credentials in prompts.
- Local models keep target data on your box; hosted models do not. Choose per engagement.
