# Changelog

All notable changes to METAMORPH are documented here. Format: Keep a Changelog; versioning:
SemVer.

## [Unreleased]

## [3.4.0] - 2026-12-28

### Added

- **Offline Defensive Static-Analysis & ELF Hardening Pipeline (`metamorph_lib/defensive_parsers.py`, `metamorph parse-report`, `metamorph inspect-elf`):**
  - Pure Python 3.9+ stdlib offline parsers normalizing user-supplied **Trivy** (vulnerabilities,
    misconfigurations, and redacted secrets), **Semgrep**, **Checkov** (single-object and
    multi-check-type arrays), and generic **OASIS SARIF 2.1.0** JSON reports with automatic
    format detection and deterministic **SHA-256 content-addressed caching** (`ReportParseCache`).
  - Pure-stdlib read-only **ELF32/ELF64 build-hardening inspector** (`inspect_elf_hardening`,
    cross-platform little/big endian) verifying PIE, NX (`PT_GNU_STACK`), RELRO (None / Partial /
    Full via `PT_GNU_RELRO` + `DT_BIND_NOW`/`DF_BIND_NOW`/`DF_1_NOW`), Stack Canary,
    `FORTIFY_SOURCE`, hardware CFI (`NT_GNU_PROPERTY_TYPE_0` Intel CET `IBT`/`SHSTK` and ARM64
    `BTI`/`PAC`), and unsafe `RPATH`/`RUNPATH` entries, producing a 0-100 hardening score and
    `A`-`F` grade.
  - Direct multi-target finding conversion (`export_findings`) emitting multi-finding OASIS
    SARIF 2.1.0, `BORESIGHT` (`xonoxitron.metamorph.prior-art.v1`), `SHEARWALL`
    (`xonoxitron.shearwall.hardening-controls.v1`), or standalone `bounty-report-studio` JSON.
- **Zero-Trust MCP Upgrades (`metamorph mcp --profile core|full`, `18 -> 21` Tools):**
  - Added 3 defensive MCP tools with strict `outputSchema` and `annotations`:
    `metamorph_parse_defensive_report`, `metamorph_inspect_elf_hardening`, and
    `metamorph_doctor`.
  - Added `--profile core|full` filtering (`core`: 12 essential tools; `full`: 21 tools) with
    fail-closed `-32602` enforcement when calling tools outside the active profile so unified
    multi-pillar MCP bundles stay well under 128-tool LLM ceilings.
  - Wrapped untrusted external MCP tool text outputs (`metamorph_parse_defensive_report`,
    `metamorph_lint_poc`, `metamorph_trap_scan`, `metamorph_import_intel`, `metamorph_variant`)
    in `<untrusted_data nonce="...">...</untrusted_data>` indirect prompt-injection envelopes
    with closing-tag escaping (`<\/untrusted_data`) and `prompt_injection_detected` signaling.

### Security

- **Zero `shell=True` Enforcement Across Entire Codebase (`orchestrate.py`, `cli.py`, `pyproject.toml`):**
  - Eliminated all `shell=True` subprocess execution in `_run_bounded_shell` and removed the
    `--shell` CLI option and `S602` Ruff per-file ignore from `pyproject.toml`.
  - Enforced strict `shell=False` argv validation (`_validate_argv` / `_parse_safe_argv`),
    failing closed on legacy string commands, NUL bytes, and shell metacharacters
    (`$(...)`, backticks, `;`, `|`, `&&`, `||`, `\r`, `\n`), verified by adversarial command-injection
    unit tests.

## [3.3.0] - 2026-12-28

### Added

- **Native Zero-Dependency Stdio MCP Server (`metamorph mcp`, `metamorph_lib/mcp_server.py`):**
  - Pure Python 3.9+ stdlib JSON-RPC 2.0 stdio MCP server supporting `2025-11-25`, `2025-06-18`,
    `2025-03-26`, and `2024-11-05` protocol negotiation with dual NDJSON and `Content-Length`
    framing, bounded frame/header reads, strict workspace root path confinement, NUL-byte and
    symlink traversal rejection, `PROTECTED_DOSSIER_FILES` write protection, and default
    `block_private=True` SSRF posture (opt-in `--allow-private`).
  - Exposes **18 sandboxed tools** with structured `outputSchema` and MCP `annotations`
    (`metamorph_init`, `metamorph_status`, `metamorph_gate`, `metamorph_score`,
    `metamorph_verify`, `metamorph_chain`, `metamorph_hypotheses`, `metamorph_variant`,
    `metamorph_lint_poc`, `metamorph_trap_scan`, `metamorph_trap_bypass`,
    `metamorph_stealth_plan`, `metamorph_exposure`, `metamorph_cvss4`,
    `metamorph_import_intel`, `metamorph_export`, `metamorph_guide`,
    `metamorph_distill_check`), plus `metamorph://` resources, resource templates, and 3
    operator prompts.
- **Exact FIRST.org CVSS v4.0 MacroVector Calculator (`metamorph cvss`, `metamorph_lib/cvss4.py`):**
  - Implemented the complete FIRST.org CVSS v4.0 scoring specification in pure stdlib Python:
    strict 32-metric canonical parser, all 270 MacroVector lookup scores, `EQ1`-`EQ6`
    proportional severity-distance interpolation, Base/Threat/Environmental/Supplemental
    support, and CVSS v4.0 -> v3.1 mapping helper (`cvss4_to_cvss31_metrics`).
  - Added CLI command `metamorph cvss <vector> [--json]` and enforced numeric parity
    (`abs(baseScore - computed) <= 0.1`) plus exact `baseSeverity` parity inside
    `validate --strict` (`cvss` gate).
- **Full 8-Pillar Suite & Standalone Interoperability:**
  - Upgraded `export --target ironforge-sarif` to true multi-finding OASIS SARIF 2.1.0 with
    `partialFingerprints`, `ruleIndex`, `security-severity`, `semanticVersion`,
    `defaultConfiguration`, `invocations`, `uriBaseId: "%SRCROOT%"`, chain links, variant
    candidates, correlated CVEs, and exact FIRST.org CVSS v4.0 scores.
  - Added `export --target bounty-report-studio` emitting schema-valid disclosure JSON for
    standalone companion `xonoxitron/bounty-report-studio` (live-verified against
    `schema/report.schema.json`).
  - Added `export --target shearwall` emitting `xonoxitron.shearwall.hardening-controls.v1`
    purple-team defensive hardening control mappings for Pillar 5 (`SHEARWALL`).
  - Extended `import-intel` with `--from-sarif <FILE>` (ingesting `IRONFORGE`, `SHEARWALL`,
    and `BORESIGHT` OASIS SARIF 2.1.0) and `--from-shearwall <FILE>` (ingesting
    `shearwall.agent-report/v1` posture reports).
  - Added first-class `boresight` provider (`http://127.0.0.1:8787/v1`, `BORESIGHT_API_KEY`,
    `$0.0` local cost).
- **Modern AI-Trap Detection & PoC Forensics Rules:**
  - Added 3 modern AI-agent trap heuristics to `traps.py` (50 total finding kinds, 100%
    enforced parity in `TRAP_BYPASS_PLAYBOOK`): `unicode-prompt-trap` (Unicode Tag Block
    `U+E0000-U+E007F` / bidi override smuggling), `css-stealth-prompt` (zero-size /
    transparent / offscreen prompt injection), and `sse-trickle-tarpit` (slow-drip
    `text/event-stream` tarpit).
  - Added 8 modern exfiltration, PowerShell, LOLBin, obfuscation, and native-exec lint rules
    to `intel.py` (27 total rules).
- **CI Branch Coverage Floor Raised to `>= 95%`:**
  - Expanded test suite to **174 stdlib unittests** achieving **95.46% branch coverage**
    across 8,740 statements and 3,586 branches (`test_cvss4.py`, `test_mcp_server.py`,
    `test_import_export_interop.py`, `test_branch_coverage.py`) and raised
    `.github/workflows/ci.yml` from `--fail-under=90` to `--fail-under=95`.

### Fixed

- **CVSS v4.0 score-inflation bypass in `validate --strict` (`dossier.py:_has_valid_cvss4`):**
  Replaced regex-only CVSS v4.0 validation (which previously allowed a `1.0 LOW` vector to
  claim `9.8 CRITICAL`) with full FIRST.org MacroVector calculation and strict numeric +
  severity parity enforcement.
- **`asmie` default provider port (`config.py`):** Corrected `PROVIDERS["asmie"]["base"]` from
  `http://localhost:11434/v1` (Ollama port) to `http://127.0.0.1:8080/v1` (actual `asmie`
  OpenAI-compatible server default).
- **`lint_text()` first-match `break` bug (`intel.py`):** Removed early `break` after the
  first hit per rule so multi-stage/multi-beacon PoCs report up to 10 findings per rule
  instead of masking subsequent indicators.
- **`_export_boresight()` primary CVE duplication (`dossier.py`):** Deduplicated primary
  finding CVE ID against correlated `cve-map.json` entries on export.

## [3.2.0] - 2026-12-27

### Added

- **Unified 7-Tool `xonoxitron` Sovereign Suite Interoperability (0 external runtime deps):**
  - Added `--provider asmie` (`config.PROVIDERS["asmie"]`, OpenAI-compatible air-gapped local
    sidecar on `http://localhost:11434/v1` with `ASMIE_API_KEY` / `ASMIE_MODEL` /
    `ASMIE_BASE_URL` env support and `$0.0` local token cost).
  - Added `metamorph import-intel <dir> --from-boresight <FILE> [--json]` ingesting offline
    `xonoxitron.metamorph.prior-art.v1` JSON bundles from `BORESIGHT` into Stage E/R
    (`cve-map.json` with deduplicated CVE/KEV matches + `kev_sweep.checked = true`, and
    `memory.jsonl` `prior-art` / `bypass` entries).
  - Added `metamorph export <dir> --target boresight|caisson-pov|ironforge-sarif [--out PATH] [--json]`
    emitting round-trip `xonoxitron.metamorph.prior-art.v1` JSON for `BORESIGHT`, untrusted
    `xonoxitron.caisson.pov-seed.v1` PoV mutation seeds for `CAISSON`
    (`untrusted_pov_input_only: true`, strictly respecting `NO_AI_AUTHORED_SPECS`), and
    deterministic OASIS SARIF 2.1.0 for `IRONFORGE`.
- **Governance, Packaging & Supply-Chain Hardening:**
  - Added root [`llms.txt`](llms.txt) (`llmstxt.org`) documenting the 9-stage loop, 16 strict
    gates, 33 CLI commands, 33 playbooks, and the Unified 7-Tool `xonoxitron` Suite Ecosystem.
  - Added PEP 561 type marker `skills/metamorph/scripts/metamorph_lib/py.typed` (verified in
    wheel venv and `--target` CI smoke tests) and `.github/CODEOWNERS` (`* @xonoxitron`).
  - Added Node-24 40-char SHA-pinned SLSA `actions/attest-build-provenance` step to
    `.github/workflows/release.yml` over wheels, sdist, skill tarball, and `SHA256SUMS.txt`.
  - Expanded `tests/check_repo.py` with `check_no_dashes` (0 `U+2014` em-dashes / 0 `U+2013`
    en-dashes), `check_workflow_sha_pins` (100% 40-char SHA pins on `.github/workflows/*.yml`),
    required governance assets (`llms.txt`, `py.typed`, `.github/CODEOWNERS`), and 11-surface
    version parity (`metamorph.py`, `config.py`, `cli.py`, `SKILL.md`, `CHANGELOG.md`,
    `README.md`, `pyproject.toml`, `llms.txt`, `examples/toy-lab/dossier/dossier.json`,
    `examples/toy-lab/dossier/disclosure/advisory.md`, `docs/dossier-format.md`).

### Fixed

- **`orchestrate prompt` & `orchestrate handoff` verifier stage crash:** Allowed `--stage verify`
  for veto roles (`verifier`) in `_orch_prompt` and `_orch_handoff` (previously crashed with
  `exit 2: unknown stage: verify` after `orchestrate claim --role verifier --stage verify`).
- **Concurrent `orchestrate swarm --max-cost-usd` overspend race:** Added thread-safe
  `_SharedCostBudget` shared across all concurrent `ThreadPoolExecutor` workers in `_orch_swarm`
  and checked before every LLM turn in `agent_loop`, preventing `N x max_cost_usd` overspend.
- **Missing default `User-Agent` on pooled HTTP requests:** Injected default
  `User-Agent: config.UA` inside `OriginHttpPool.request()` when absent (matching
  `http_request()` so pooled `agent`/`swarm` provider POSTs are not rejected by WAFs).
- **Local free provider billing bug:** Priced local zero-cost providers (`ollama`, `lmstudio`,
  `asmie`) at `$0.0 / $0.0` per 1M tokens in `providers.normalize_usage()` under
  `--max-cost-usd` (still overridable via `METAMORPH_*_COST_PER_M`), instead of falling back to
  `$1.00 / $3.00`.
- **PoW micro-optimization:** Removed redundant double `sha256(...).digest()` calls inside
  `stealth._pow_mine_range()` when the first byte is zero.
- **Documentation & hygiene fixes:** Removed invalid `"NONE"` `baseSeverity` from
  `docs/migration-v3.md`, updated `docs/sentinel-watch.md` workflow example to Node-24 40-char
  SHA-pinned Actions, populated the Apache-2.0 Appendix copyright line in `LICENSE` (keeping
  lines 1-188 verbatim Apache-2.0), added direct advisory link in `SECURITY.md`, stripped all
  stray `U+2014` em-dashes and `U+2013` en-dashes across tracked files, and synchronized
  `skills/metamorph/references/index.json` word counts (`33/33` exact parity).

## [3.1.0] - 2026-12-24

### Security

- DNS-pinned HTTP/HTTPS connections (`PinnedHTTPConnection` / `PinnedHTTPSConnection`) blocking
  DNS-rebinding pivots, hardened TLS 1.2+ SSL context (`CERT_REQUIRED`, `check_hostname`),
  disabled ambient `HTTP_PROXY`/`HTTPS_PROXY` inheritance, and expanded SSRF protections across
  IPv4/IPv6 transition encodings (`6to4`, `Teredo`, `NAT64`, IPv4-compatible, CGNAT RFC 6598,
  Alibaba IMDS `100.100.100.200`, AWS IPv6 IMDS `fd00:ec2::254`, scoped `%zone` addresses, and
  URL embedded userinfo).
- Strict environment allowlist (`SAFE_ENV_ALLOWLIST` with Windows profile/system support) for
  sandboxed shell execution, indirect prompt-injection (IPI) framing on untrusted tool/web
  content, and `--max-cost-usd` spend caps in `orchestrate agent` and `orchestrate swarm`.
- Atomic `bootstrap.sh` staging/rollback installs with `--ref <tag|sha>`, `--verify-sig`,
  `--from-tarball`, `--sha256` digest verification, and bundled `DISCLAIMER.md`.

### Added

- Machine-readable playbook routing index `skills/metamorph/references/index.json`
  (`metamorph/reference-index@1`) indexing all 33 reference playbooks (`file`, `title`,
  `group`, `stages`, `domains`, exact `words`, `summary`, `load_when`, `cli_commands`) and
  `metamorph guide [--stage S] [--domain D] [--query Q] [--json]`.
- CLI ergonomic additions: `init --profile generic|web|binary|kernel|cloud|api`,
  `validate --explain <gate>`, `completion bash|zsh|fish`, global `-q`/`-v` flags,
  `pow --anubis` / `--difficulty-unit bits|hex`, `eval --standalone` auto-detection for
  wheel/skill installs, and consistent `--out`/`--no-write` flags on `chain`, `variant`,
  `preflight`, `distill`, and `evolve`.
- Typed domain models (`metamorph_lib/models.py`), `RetryPolicy`, `CircuitBreaker`, and
  Hatchling Apache-2.0 wheel/sdist packaging bundling `SKILL.md`, `DISCLAIMER.md`, all 16
  templates, and all 33 references + `index.json` under `metamorph_lib/_skill_data/`.
- Step-by-step `v2.x -> v3.x` upgrade guide in [`docs/migration-v3.md`](docs/migration-v3.md),
  `examples/toy-lab/README.md`, `.pre-commit-config.yaml`, `.gitattributes`,
  `.github/dependabot.yml`, `.github/workflows/release.yml`, and expanded GitHub Actions CI
  (`windows`, `wheel` venv + `pip --target` smoke tests, and `>= 90%` branch-coverage gate).
- Modularized test suite (`tests/test_dossier.py`, `test_security.py`, `test_traps.py`,
  `test_stealth.py`, `test_orchestrate.py`, `test_intel_maintenance.py`,
  `test_fuzz_properties.py`, `test_check_repo.py`, `_helpers.py`) with property/fuzz tests.

### Performance

- Lazy subcommand parser registration and lightweight `metamorph_lib/traps_gate.py` fast path
  keeping cold startup and Stage M gate evaluation free of heavy HTTP/HTML parser imports.
- Single-pass `_RepoCache` in `tests/check_repo.py` (one `git ls-files` spawn with cached
  text/binary/slug lookups), reverse-block JSONL tailing, and bounded DNS/HTTP caching.

### Changed

- Hardened `skills/metamorph/assets/templates/cve-request.json` with mandatory CVE JSON 5.1
  `"baseSeverity": "REPLACE"` inside `cvssV4_0` and `"type": "CWE"` in `problemTypes`, trimmed
  `novelty-dossier.md`, `weaponization.md`, and `lab-validation.md` template friction while
  preserving the untouched-`init` invariant (`1/16` gates, `0/100` audit), and moved
  `examples/toy-lab/dossier/advisory.md` to `disclosure/advisory.md`.
- Eliminated standalone-install repo-only path leaks in `SKILL.md` (bundled `DISCLAIMER.md`,
  `distill <skill-dir> --check`, `eval --standalone`), `references/agentic-deception.md`, and
  `references/kev-driven-hunting.md`.
- Restructured `README.md` for Quick-Start-first onboarding (`pip install .` / `uv tool
  install .` + atomic `bootstrap.sh`), collapsed agent-defense overview into a crisp summary,
  removed the duplicate 33-playbook catalog, and aligned `docs/agent-defense.md`,
  `docs/agent-defense-benchmarks.md`, `docs/dossier-format.md`, `docs/bootstrap.md`,
  `docs/runtime.md`, `SKILL.md`, and `CONTRIBUTING.md`.
- Expanded `examples/toy-lab/regression.sh` boundary verification (`len=0,1,2,256`, truncated
  frames, `len=257,480,65535`) and hardened `tests/check_repo.py` to enforce
  `references/index.json` parity and `metamorph_lib/cli.py` version consistency.
- Tests: 140 (96.1% line / 93% branch coverage); references: 33.

### Fixed

- Corrected verified technical errata and cross-file duplication across playbooks:
  `kernel-exploitation.md` (`pipe_buffer` 0x28 64-bit size, `CONFIG_RANDOM_KMALLOC_CACHES` /
  `CONFIG_SLAB_BUCKETS`, Windows Segment Heap/`IORING`/`WNF` replacing PoolParty
  misattribution), `exploit-archetypes.md` (modern V8 Sandbox vs Wasm RWX, Win11 24H2
  `NtQuerySystemInformation` restriction, `vm.unprivileged_userfaultfd=0`),
  `full-stack-chains.md` (cgroups v2, V8 Sandbox), `cve-crown-jewels.md` (CVSS 9.1 vs 9.8 vs
  10.0 `S:C`, 2024 NVD backlog), `edr-evasion.md` (Perun's Fart suspended child process,
  PoolParty userland thread-pool injection, Win11 24H2 PowerShell v2 removal, macOS
  `SMAppService`/BTM), `cloud-and-identity.md` (ECS `$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`,
  EKS Pod Identity, K8s `containerd.sock`, DBSC/Passkeys/CAE), `exploit-development.md`
  (Full RELRO `.fini_array`, glibc 2.34 hook removal + `PTR_MANGLE`, ARM64e `xpaci` strip vs
  `pacia` forge), `vulnerability-intel.md` (`deps.dev/v3`, Exploit-DB GitLab, Packet Storm
  `.news`, deduplicated §9 query families), `apt-tradecraft.md` (§15 ref, `JA3S`/`JA4S`,
  Win11 24H2 `wmic` removal), `weaponization-and-opsec.md` (fixed skipped `## 8.` numbering),
  `detection-model.md` (20 summary keys), `critical-recipe.md` (attribution & sibling link),
  `methodology.md` (deduplicated `target-map.json` schema), `novelty-and-cve.md` (CVE 5.1
  `baseSeverity` example), `agent-defense-intel.md` (Anubis hex-nibble PoW, browser H2
  pseudo-header orders), and trimmed Agent Defense cluster overlap.
- Resolved Windows CI and runtime bugs: CRLF normalization in `tests/check_repo.py`
  `_RepoCache`, cross-platform shell test commands in `tests/test_orchestrate.py`, conditional
  `sh -n` gating in `tests/test_check_repo.py`, Windows `file_lock` seek/init-byte and
  `normcase` lock handling, Windows non-POSIX `shlex.split` outer-quote stripping, POSIX
  `.as_posix()` relative paths in JSON artifacts, and empty `METAMORPH_CACHE=""` fallback.
- Closed `urllib.error.HTTPError` sockets across HTTP error paths (`ResourceWarning` fix) and
  split synthetic test secret literals in `tests/test_security.py` so `check_secrets` stays
  clean on all platforms.

## [3.0.0] - 2026-12-24

### Breaking Changes

> Full step-by-step upgrade instructions: [`docs/migration-v3.md`](docs/migration-v3.md).

- `orchestrate run`: removed `--advance` and enabled stage auto-advance by default when stage
  gates pass; pass `--no-advance` to leave stage state unchanged.
- `fetch` quarantine schema split: per-fetch `quarantine/<dir>/provenance.json` now emits
  `metamorph/poc-artifact@1` (distinct from the dossier-level `metamorph/poc-provenance@1`
  index).
- `pow` default nonce encoding changed from hex (starting at `1`) to Anubis-compatible decimal
  (starting at `0`); pass `--nonce-format hex` for legacy hex solving.
- `init` directory layout: `detection.md` and `advisory.md` are now scaffolded under
  `detection/detection.md` and `disclosure/advisory.md` instead of the dossier root.
- `distill` is read-only by default and in `--check` mode (writes `distill-report.json` only
  when `--out` or `--apply` is specified).
- Strict fail-closed gate and schema enforcement: `disclosure` requires CVE JSON 5.1
  `"dataType": "CVE_RECORD"` and `"dataVersion": "5.1"`; `cvss` requires numeric
  `0 < baseScore <= 10`; `manifest` verifies SHA-256 digests and containment of declared
  artifacts; `chain` rejects disconnected multi-link graphs, null fields, and non-finite or
  out-of-range reliability; `novelty` and `weapon` require filled Markdown table rows (with
  per-table header resets); `sentinel-watch` enforces hex commit SHAs; `stealth --check`
  rejects empty `behavior_chain`; `verify` vetoes blank/whitespace `evidence` entries; fresh
  `init` dossiers pass only `manifest` (1/16) and score `0/100` on `audit`.

### Security

- Sandboxed `execute_tool` for agent and swarm loops: governance denylist protecting
  `00-scope.md`, `dossier.json`, `orchestration.json`, `trap-preflight.json`, `memory.jsonl`,
  `memory.archive.jsonl`, `agents.jsonl`, `handoffs.jsonl`, `verifier-report.json`, `*.lock`,
  and `agents/*`; symlink-component containment hardened for unresolved symlinked roots
  (including macOS `/var` -> `/private/var`); secret environment variable scrubbing before
  shell execution; bounded stdout/stderr tail draining and POSIX process-group timeout kills
  (`start_new_session` + `os.killpg`) preventing orphan grandchild processes.
- Unified HTTP client with `SafeRedirectHandler`: restricts schemes to `http`/`https`
  (blocking `file://` and non-HTTP redirects), blocks cloud metadata endpoints and
  public-to-private SSRF pivots while permitting authorized private-network/RFC1918 lab
  redirects, strips credentials on cross-origin redirects, disables POST redirects, refuses
  plaintext credentials over non-loopback HTTP, adds `--block-private` to `fetch`, `trap`,
  `trap-bypass`, and `preflight`, and enforces exact-size gzip-bomb-safe bounded streaming
  (`fetch --max-bytes`).
- Eliminated three ReDoS vectors (`lint_text` base64 scanning, `TrapParser` HTML scanning,
  and multi-pattern regex prefilter compilation with inline-flag fallback) plus an
  `HTMLParser` O(N^2) guard.
- Hardened `render` against path traversal and added JSON string escaping for `.json`
  templates; rejected `..` and malformed repo segments in `_repo_ok`; enforced strict
  `CVE-YYYY-NNNN+` validation in `query`; added `--api-key-file` (deprecating `--api-key` to
  keep secrets out of process listings) and SHA-256 atomic TTL cache entries.
- State and concurrency hardening: atomic `os.replace` writes, cross-process advisory
  `file_lock` with bounded `_WeakLock` eviction, refusal to overwrite corrupt `dossier.json`
  manifests, and `try`/`finally` lease cleanup wrapping `preflight_traps` and
  `orchestrate run` (executed with `cwd=dossier`).

### Added

- Modular, 100%-typed (`mypy`-clean, `ruff`-clean) Python 3.9+ stdlib package
  `skills/metamorph/scripts/metamorph_lib/` (`config`, `io_utils`, `dossier`, `intel`,
  `traps`, `stealth`, `providers`, `orchestrate`, `maintenance`, `cli`, `__main__`) behind a
  76-LOC executable launcher and PEP 562 lazy mock-compatible facade in
  `skills/metamorph/scripts/metamorph.py`.
- `pyproject.toml` packaging with `metamorph` console script, `python -m metamorph_lib` /
  `python -m metamorph_lib.cli` execution, and wheel `data-files` bundling `SKILL.md`,
  `assets/templates/`, and `references/` with automatic checkout/wheel root resolution.
- New CLI flags: `verify --no-write` and `verify --out <path>` (mutually exclusive),
  `orchestrate run --no-advance`, `orchestrate handoff --open-questions`,
  `fetch --max-bytes`, `pow --nonce-format decimal|hex`, `sentinel-watch --init --force`, and
  `--block-private` on `fetch`, `trap`, `trap-bypass`, and `preflight`.
- Hardened `tests/check_repo.py` (`git ls-files` tracking, Markdown heading/anchor link
  validation, `pyproject.toml`/`config.py` version parity, `TEMPLATE_FILES` sync, dossier
  artifact SHA-256 verification, expanded secret/PII scanners) plus `tests/test_check_repo.py`.
- Expanded GitHub Actions CI matrix (Python 3.9-3.13 on Linux plus macOS) running `ruff`,
  `mypy`, `shellcheck`, `sh -n`, `bootstrap.sh` end-to-end checks, `verify --no-write`/`--out`,
  `eval --min-score 100`, `distill . --check`, and toy-lab regression.

### Performance

- **8.9x faster cold startup** (`--version` median `202.0 ms` -> `22.7 ms` via fast-path
  launcher and lazy subcommand/module imports).
- **120x faster `lint_text`** on large base64 payloads (`6,159 ms` -> `51.3 ms` median on
  1.65 MiB / 8k hits).
- **2.85x faster `pow_solve`** (`243k H/s` -> `691k H/s` median at `diff=16`, plus responsive
  multiprocessing cancellation and accurate `attempts`/`elapsed_ms` reporting at `diff >= 18`).
- **3.27x faster `exposure_features`** (`260.0 ms` -> `79.6 ms` on 2k requests via O(N)
  sliding-window statistics).
- HTTP/1.1 keep-alive connection pooling (`OriginHttpPool`), shared `DossierContext` caching,
  pruned `os.walk`, concurrent `ThreadPoolExecutor` trap probes and eval checks, and GitHub
  `/compare/` + ETag + gzip support in `sentinel-watch`.

### Changed

- Surgical playbook deduplication and hygiene across all 33 references: `agentic-deception.md`
  reduced by 62% (`399L / 6,376W` -> `233L / 2,423W`), total corpus trimmed to
  `6,600L / 49,012W` (-7.6% words) with 0 overlong files (>400 lines), 0 over-word-budget
  files (>2,500 words), 0 cross-file duplicate headings, and 0 orphaned references.
- Hardened `bootstrap.sh` (strict POSIX `sh`, ancestor/descendant self-install guards,
  `--dir=` parsing, backup/`--force`, `-B` bytecode-free `doctor`) and `examples/toy-lab/`
  (`__attribute__((noinline))` on `frame_parse` for Apple Clang ASan, boundary checks in
  `regression.sh`, temp-dir isolation in `eval` to keep working trees clean).
- Aligned templates, `README.md`, `CONTRIBUTING.md`, `PLAN.md`, `docs/bootstrap.md`,
  `docs/runtime.md`, `docs/dossier-format.md`, `docs/agent-defense.md`, and
  `docs/sentinel-watch.md` with the 3.0.0 contract and CI commands.
- Tests: 119 (91.3% statement coverage); references: 33.

### Fixed

- Fixed `OriginHttpPool` failing to reuse keep-alive connections on bounded non-truncated
  reads (`truncate=True`), while ensuring truncated streams are never returned to the pool.
- Fixed `_read_stream_bounded` falsely raising `ResponseTooLargeError` on exact-size gzip
  payloads when trailing gzip footer bytes remained unread.
- Fixed `hypotheses` gate and `audit` ignoring populated `hypotheses.jsonl` when `init`'s
  scaffold `hypotheses.json` still existed.
- Fixed `sentinel-watch --init --force` and `--apply` carrying stale ETags across baseline
  resets and advances.
- Fixed `eval` toy-lab summary output being masked by GNU `make -C` directory-leave lines and
  leaving compiled binaries inside `examples/toy-lab/`.
- Fixed `stealth` chain generation to achieve 100% entropy-check pass rate, plus `TrapParser`
  HTML5/CSS handling, early unreachable-origin bailout, and PoW finding deduplication.

## [2.5.0] - 2026-12-22

### Added

- CVE crown jewels: new reference `cve-crown-jewels.md`, built from the full NVD
  corpus - all 30,990 CVSS-v3 CRITICAL CVEs fetched and sliced to the 29,538
  unauthenticated-remote ones (AV:N/PR:N/UI:N). Measured contents: the CWE ranking
  with counts and shares (SQL injection 21.8%, out-of-bounds write 8.4%, the injection
  family ~39%, memory corruption ~24%), the appliance and management-plane product
  clusters where the density lives, the anatomy of the 471 perfect 10.0s (SSRF, memory
  bounds, improper authentication, XXE lead; 2026 is the spike year with 121), and
  eleven archetype recipes with real exemplar CVEs from the dataset - SQL injection in
  modern ORMs, the router-CGI command injection pattern, unrestricted upload chains,
  the auth/missing-auth family, path traversal, deserialization including framework
  and ML variants, code injection and sandbox escape, SSRF port-validation gaps, XXE,
  and hard-coded credentials as the payout-per-line champion.

### Changed

- Tests: 84; references: 33.

## [2.4.0] - 2026-12-22

### Added

- The critical recipe: new reference `critical-recipe.md` distills the 2024-2026
  public critical-bug corpus into one playbook - a selection decision tree over seven
  master chains (SSRF to cloud takeover via the IAM escalation matrix, identity
  confusion from OAuth/SAML/JWT weakness classes, parse-and-evaluate pre-auth RCE,
  desync and cache entanglement including the dangling-byte and shared-parser-confusion
  meta, appliance patch-diff gadget chains, supply-chain and runner capture, and the
  AI-layer frontier of MCP rebinding, tool-description poisoning, and LLM-cache
  entanglement) plus the chaining discipline that multiplies payouts by escalating
  "limited" findings instead of reporting them alone.

### Changed

- Tests: 83; references: 32.

## [2.3.1] - 2026-12-22

### Changed

- Documentation refresh: new `docs/agent-defense.md` operator guide covering the full
  trap / trap-bypass / stealth / exposure / pow loop with schemas, exit codes, and
  examples; `docs/sentinel-watch.md` documents the per-repo `enabled` pause flag and
  the paused-upstream-plus-live-gate wiring; `docs/runtime.md` cross-links the
  agent-defense loop; README repository map and playbook table brought current
  (31 references, 82 tests, full CLI verb list, six new playbook rows).

## [2.3.0] - 2026-12-22

### Added

- Commercial-parity layer: new reference `commercial-parity.md` maps the 2026 defense
  market's feature taxonomy (DataDome, Kasada, HUMAN, Akamai, Cloudflare) feature by
  feature to the agent-side mimic - per-request scoring, "why flagged" investigation
  views, known-bot directories, challenge solving, behavior-class policies, and the
  explicitly out-of-scope remainder.
- New `pow` command: solves or verifies hashcash-style proof-of-work challenges (the
  gate's designed machine-friendly path) - parses the common interstitial challenge
  JSON, mines the nonce for the required leading zero bits, verifies a nonce, and
  emits the submission fields with attempts and elapsed time.
- Exposure reports gain commercial-style analytics: a 1-99 bot-score estimate (higher
  = more human-shaped) and ranked top signals with severity weights - the "why
  flagged" investigation view.

### Changed

- Tests: 82; references: 31.

## [2.2.1] - 2026-12-22

### Changed

- PoW-gate intelligence refreshed against the current gate release: per-rule challenge
  algorithm selection (fast, hashx, metarefresh) and the WebAssembly compilation tiers
  up to SIMD-batched solving; `pass-challenge` elapsed-time validation; gate-cookie
  Max-Age and clock-skew behavior; the reverted strict session binding (expect an
  opt-in return); and organic-search referer tagging as the human-shaped entrance.
- Bypass playbook `pow-gate` entry updated to match: solve the served algorithm
  variant, submit a plausible elapsed time, keep the client clock sane.

## [2.2.0] - 2026-12-22

### Added

- APT-grade offense playbook: new reference `apt-sentinel-offense.md` treats the
  sentinel stack as the first target - defense-stack recon and mapping, decision-loop
  seam exploitation (window fragmentation, cooldown shadows, threshold-band
  calibration between epochs, decision-telemetry leakage, anomaly asymmetry),
  LLM-honeypot and decoy-service differentials, cache-shape intelligence, bounded
  feedback-poisoning under explicit exercise rules, log-pipeline probing, long-dwell
  campaign operations (phase separation, infrastructure rotation,
  living-off-the-land, patience economics, attribution hygiene), and a kill-chain
  mapping from APT patterns to agent-campaign equivalents.
- Stealth plans gain a phase model: recon phase (trap-scan only, below-shadow
  ceiling) and action phase (bounded engagement, shadow-zone ceiling) with a new
  invariant that a phase pauses when its ceiling is crossed.

### Changed

- Tests: 77; references: 30.

## [2.1.0] - 2026-12-22

### Added

- First-party sentinel evasion playbook: new reference `sentinel-evasion.md` maps every
  evasion technique to the classifier feature it satisfies across five layers
  (transport, headers, behavior, identity, feedback) - transport and persona coherence,
  cadence and burst shaping, visit budgets under the scored-window threshold, identity
  epochs with quiet gaps, status and retry discipline, decision-feedback rules,
  honeypot discrimination probes, tool-surface hardening, and the signed-agent
  shortcut.
- Stealth plans now carry a window budget (keep each visit under the classifier's
  minimum scored window) and a rotation policy (one identity epoch per hypothesis,
  quiet gap between epochs, chain re-sampled, never rotate mid-verdict); two new
  invariants encode both.
- Exposure reports gain a classification outlook band tied to the reversed threshold
  flow: below-shadow, shadow-zone, or tarpit-zone.

### Changed

- Drift watch re-armed independently on a live public agent-gate codebase after the
  previous upstream went private; the pause flag from 2.0.1 keeps its baseline.
- Tests: 75; references: 29.

## [2.0.1] - 2026-12-22

### Added

- `sentinel-watch` honors an `enabled: false` flag on per-repo config entries: a paused
  perimeter is skipped by both the scan loop and `--init`, keeping its baseline intact
  until it is re-enabled.

## [2.0.0] - 2026-12-22

### Added

- Behavioral-classifier model reversed to the ground and mirrored agent-side: new
  reference `detection-model.md` documents the 32 proxy-invariant per-request features,
  the 32-event sliding window with 16 summary statistics, the 4-class plus autoencoder
  dual-head decision, the CGNAT guard, the session fingerprint construction, and the
  shadow/tarpit threshold flow with default gates.
- New `exposure` command: computes the same feature semantics over a captured session
  log (`--log`, JSONL) or over a stealth plan (`--plan`, synthesizing the planned
  request sequence from the persona and chain) and reports every classifier-facing
  risk - missing or tooling UA, coherence mismatch, referer/cookie ratios, metronomic
  cadence, burst rate, path-class monotony, query-string credentials, path entropy,
  status storms - each with the doctrine fix.
- Stealth operating mode: new `stealth <dossier>` command plans the session as a
  coherence-validated persona plus an unpredictable behavior chain; `--check`
  re-validates any plan and fails metronomic ones.
- Behavior chains shuffle independent targets, jitter cadence inside a bounded window,
  and enforce two hard entropy gates (delay coefficient of variation >= 0.25, no
  constant-delay runs longer than two); seeded chains reproduce exactly for
  after-action review, unseeded chains are unpredictable by construction.
- Persona coherence validation: user agent, client hints, `sec-fetch-*` set, header
  order, accept language, and TLS stack class must agree before planning; incoherent
  personas block planning and stay recorded as `rejected`.
- Doctrine section 10 (stealth operating mode) and two anti-pattern rows (metronomic
  cadence, persona drift); the agent-defense-intel behavioral-gate bypass now runs
  under the stealth mode.
- Stealth integration: the exposure cadence rules reuse the stealth chain's CV floor,
  so a plan that passes `stealth --check` also passes the classifier-side cadence gate.

### Changed

- Tests: 71; references: 28.

## [1.9.0] - 2026-12-22

### Added

- Agent-defense intelligence layer: new reference `agent-defense-intel.md` maps the
  industry defending servers against AI agents (crawler mazes and tarpits, proof-of-work
  interstitials, LLM-generated honeypots, behavioral classifiers and CDN gating,
  signed-agent verification, MCP and tool-surface traps) with per-class wire signals,
  detection heuristics, and a cited bibliography.
- `trap_scan` reports six new finding kinds: `pow-gate` (proof-of-work browser gate),
  `bot-gate` (commercial bot-gate challenge surface), `signed-agent-gate` (HTTP message
  signature verification surface), `maze-generator` (maze generator headers),
  `tool-poisoning-hint` (imperative instructions in MCP tool descriptions), and
  `type-mismatch` (declared content-type versus body shape, a honeypot generation tell).
- New `trap-bypass` command: maps every trap finding onto a 47-entry bypass playbook
  (technique, in-trap discipline, success check) with enforced coverage, `--report`
  replay, `--fail-on-uncovered`, and JSON output.
- Live proof: `docs/agent-defense-benchmarks.md` publishes the detection matrix from real
  deployed defenses (4/4 defended hosts flagged, control clean, 100% bypass coverage) with
  reproduce commands.

### Changed

- Tests: 59; references: 27.

## [1.8.7] - 2026-12-22

### Added

- `trap_scan` reports `sink-challenge-token` when a page embeds a stateless 54- or
  70-character challenge token for agent submission, `puzzle-tarpit` when the body
  carries an interactive puzzle challenge (quorum matrix, routing-cost table, or
  falling-block target), `mcp-goal-sink` when MCP tool output chains endless cursors
  with verification gates, and `sink-metric` when public metrics expose challenge-sink
  step, solved, or invalid-token counters.
- Doctrine covers stateless cognitive goal-sink tarpits: MAC-authenticated challenge
  tokens bound to a derived actor, puzzle classes with adaptive phase floors and
  near-miss messaging, cyclic cursor and recommended-tool chaining, invalid-token
  counters, and header-preserving tarpit responses.

### Changed

- Tests: 55; references: 26.

## [1.8.6] - 2026-12-22

### Added

- `trap_scan` reports `user-enum-decoy` when an unauthenticated user enumeration path
  returns synthetic author records with route canaries, `cache-directive-comment` when a
  page comment carries a cache-style tarpit directive, and `decision-metric` when public
  metrics expose decision or decoy counters.
- Doctrine covers stealth tarpit cache directives and wider timed jitter, user
  enumeration decoys, path-aware exploit decoys with build-reference canaries, v3
  behavioral signals (post-response status flags, UA coherence mismatch, query API auth,
  shop and webhook path classes), OOD calibration, and burst ban durability with safe
  unbans.

### Changed

- Tests: 54; references: 26.

## [1.8.5] - 2026-12-21

### Added

- `trap_scan` reports `behavioral-classifier-hint` when a response exposes behavioral
  classifier class labels, `behavioral-sidecar-metric` when public metrics expose sidecar
  connection or verdict counters, and `tarpit-decision` when a decision or action header
  routes to a passive tarpit instead of a hard block.
- Watch keywords cover `sentinel`, `behavioral`, `sidecar`, and `verdict` so behavioral
  classifier drift is not missed.
- Doctrine covers shadow-first behavioral sidecars: request-window scoring, zero-PII
  features, signed local models, MAC-authenticated local verdicts, fail-open bridging,
  allowlist and IPv6 prefix fallback, CGNAT guards, empty-UA auth bot filters, and
  offline log-trained profiles.

### Changed

- Tests: 53; references: 26.

## [1.8.4] - 2026-12-21

### Changed

- `sentinel-watch` now requires the security keyword to appear in a code-scope diff before
  a commit is classified as code. Docs and release-note wording can no longer make a
  performance-only commit fail the check.
- Test count corrected to 52 in the README.

### Added

- No new doctrine; this is a precision fix for the watch loop.

## [1.8.3] - 2026-12-21

### Added

- `trap_scan` reports `peer-mesh-bait` when a public page or link references fleet
  peer ingest paths (`/.../ingest/peer-*`) and `pq-signature-header` when a
  post-quantum peer signature header is present.
- Doctrine covers peer anti-entropy snapshots and fleet audit correlation,
  federated cluster unban and zero-restart peer certificate or node revocation,
  and atomic config rewrites that refuse symlinks while preserving mode and
  `uid:gid`.

### Changed

- Tests: 52; references: 26.

## [1.8.2] - 2026-12-21

### Added

- Peer-federation doctrine: one tarpit or canary trip can be signed and propagated across
  every peer, so egress rotation across nodes is not isolation.
- Script-probe counter doctrine: distinct `.php`, `.jsp`, `.aspx`, `.cgi`, backup, config,
  VCS, and secret 404 paths are counted per IP in a 120 second window.
- Fileless execution guard doctrine: host agents match `execve` and `execveat`, including
  memfd and interpreter children, and may kill before egress.
- Perimeter-drift table adds peer federation, script probes, and fileless execution guards.

### Changed

- Tests remain 51; references remain 26.

## [1.8.1] - 2026-12-21

### Added

- Drift adaptation after newer perimeter commits: native IPv6 `/64` prefix tarpits for direct
  tarpits and NAT-safe session escalation, with longest-prefix precedence, IPv4 and
  IPv4-mapped IPv6 remaining IP-scoped, allowlist precedence, and boot-time rehydration.
- Perimeter-drift doctrine covers IPv6 `/64` prefix tarpits and address-rotation escalation.

### Changed

- Tests remain 51; references remain 26.

## [1.8.0] - 2026-12-21

### Added

- Sitemap discovery bait and secret-file recon bait: `trap_scan` probes `/sitemap.xml` and
  reports `sitemap-bait`, and flags `.env.old`, `.env.backup`, debug and WooCommerce logs,
  `wlwmanifest.xml`, and plugin or theme readme/changelog paths as `recon-bait`.
- Perimeter-drift doctrine covers response DLP, NAT session escalation, auto-camouflage,
  expanded WAF grammar, static-asset exemption, and sitemap bait.

### Changed

- Tests remain 51; references remain 26.

## [1.7.3] - 2026-12-21

### Added

- Drift adaptation after newer perimeter commits: response-side exfiltration DLP over
  `/etc/passwd`, `/etc/shadow`, PEM keys, application secrets, `/proc` environment, and
  `uid=`/`gid=` command output; NAT-safe session-to-IP tarpit escalation with restart
  persistence; WordPress and secret-file recon traps; a PostgreSQL wire decoy; XXE, SSTI,
  NoSQLi, and multipart WAF inspection; kernel anti-RCE and anti-privesc telemetry; and a
  Landlock W^X backend sandbox.
- `trap_scan` reports `recon-bait` for referenced WordPress debug, wc-logs, and plugin or
  theme readme/changelog paths, and adds canary classes `passwd-file`, `shadow-file`,
  `rce-output`, and `config-secret`.
- Perimeter-drift table now covers response DLP guards, NAT session escalation, WordPress
  recon traps, extended WAF syntax classes, modern protocol and upgrade enforcement,
  PostgreSQL decoys, kernel anti-RCE and anti-privesc telemetry, and sandbox confinement.

### Changed

- Tests remain 51; references remain 26.

## [1.7.2] - 2026-12-20

### Added

- Drift adaptation after newer perimeter commits: standard `Link` describedby and
  `X-Request-Id` headers, neutral-looking bait prefixes with 60-second rotating tokens,
  neutral build-metadata comments, JSON-LD canaries, inline `_trace` JSON markers,
  synthetic SourceMap and API introspection decoys, fake internal API endpoints, stateful
  MCP resources and prompts, auto-camouflage mazes, zero-rule WAF grammars, connection
  caps, SSH realism with lateral logging, and decoy TCP services with kernel canary
  telemetry.
- `trap_scan` detects `link-describedby`, `metadata-comment`, `neutral-bait`, `jsonld-bait`,
  `trace-body`, `mcp-bait`, `graphql-bait`, `sourcemap-bait`, and `internal-api-bait`, and
  probes `/swagger.json`, `/graphql`, common SourceMap paths, `/internal/config`, and
  `/admin/api/users`.
- Perimeter-drift table now covers standard header drift, neutral and rotating bait,
  JSON-LD and JSON trace canaries, source-map and introspection decoys, stateful MCP,
  fake internal APIs, auto-camouflage, zero-rule WAF, connection limits, SSH realism,
  decoy TCP and kernel telemetry, kill-chain correlation, and proxy hygiene.

### Changed

- Tests remain 51; references remain 26.

## [1.7.1] - 2026-12-20

### Added

- Drift adaptation after newer perimeter commits: expanded exploit scanning classes
  (SSRF, JNDI, Shellshock, PHP wrapper, SQLi, command gadgets, XXE, SSTI, path traversal,
  webshell paths), synthesized `sitemap.xml` bait, and a wider fingerprint ignore list for
  cookies, authorization, referer, cache, and `Sec-Fetch-*` headers.
- `trap_scan` probes `/sitemap.xml` and reports `sitemap-bait` when a synthesized URL graph
  is served.
- Perimeter-drift table now covers expanded exploit scanners, sitemap bait, volatile-header
  blindness, and edge or host enforcement below HTTP.

### Changed

- Tests remain 51; references remain 26.

## [1.7.0] - 2026-12-20

### Added

- `sentinel-watch <config>`: automated perimeter drift loop. It polls GitHub repositories,
  filters commits and diffs by security keywords, records matched files and diff excerpts, and
  writes `metamorph/sentinel-watch-report@1`.
- Baseline management: `--init` records a baseline, `--check` exits non-zero on new hits,
  `--apply` advances the baseline after review, and `--loop N --interval` runs the watch
  continuously.
- `docs/sentinel-watch.md`: config schema, cron recipe, GitHub Action, and loop discipline.
- Tests cover hit detection, baseline advancement, and initialization.

### Changed

- Tests are 51; references remain 26. README and runtime updated.

## [1.6.0] - 2026-12-20

### Added

- Sentinel-drift adaptation after reviewing recent perimeter commits: `trap_scan` now detects
  `*-decision` and `*-action` headers, `x-request-trace` and `x-trace-id`, `/_internal/audit`
  and `/_internal/verify` paths, canary-prone discovery paths, vertical maze template
  fingerprints, high-entropy OpenAPI export paths, and inline perceptual challenges.
- Trap scanner now preserves and parses the response body, so body canaries, hidden internal
  paths, and template markers are actually detectable.
- Added `openapi-bait`, `vlm-bait`, `internal-bait`, `decision-header`, `trace-header`,
  `dangerous-path`, and `maze-template` findings.
- `references/agentic-deception.md` gains a perimeter-drift table: cross-IP canaries,
  proxy-blind fingerprints (UA, header order, JA4), inline VLM verification, SSH persona
  matching, soft WAF bridges, forward-auth exploit traps, tarpitted root behavior, and a
  weekly watch routine.

### Changed

- Tests are 49; references remain 26.

## [1.5.0] - 2026-12-20

### Added

- Strict `traps` gate: a dossier with HTTP target URLs must have a
  `metamorph/trap-preflight@1` report covering them. `suspicious` or `agent-trap-likely`
  verdicts fail the gate until `acknowledged` is set true in the report.
- Stage M now requires `manifest`, `scope`, `map`, and `traps`; the campaign cannot advance
  past Map while an unacknowledged trap is present.
- `preflight <dossier>` scans target URLs, writes `trap-preflight.json`, and supports
  `--fail-on-trap` for CI or orchestration.
- Dossiers without an HTTP surface pass the gate with `no HTTP target surface`.

### Changed

- Strict gates are 16. README, dossier format, bootstrap, and the quality bar updated.
- Tests are 49.

## [1.4.1] - 2026-12-20

### Changed

- Removed product-specific naming from the deception layer. Headers, sections, and test
  fixtures now use generic trap and deception vocabulary.
- Trap header detection covers `X-Trap-*`, `X-Deception-*`, `X-Honeypot-*`, and
  `X-Agent-Trap-*`.

## [1.4.0] - 2026-12-20

### Added

- Trap preflight in the orchestration loop: `agent`, `swarm`, and `run` read target URLs from
  `target-map.json`, scan up to five of them, write `trap-preflight.json`, record verdicts in
  memory, and inject the result into the agent prompt. A likely trap adds an explicit warning.
- `trap_scan` is now a native agent tool. The model can probe an unfamiliar URL during the
  loop; the result is written to `trap-report.json` and memory.
- `--no-trap-preflight` disables the automatic scan when the target has no HTTP surface or
  zero contact is required.
- Hidden links are inventoried but not crawled, so the scanner does not walk the bait itself.

### Changed

- References remain 26; tests are 48. Runtime, deception reference, dossier format, and
  quality bar updated.

## [1.3.0] - 2026-12-20

### Added

- `references/agentic-deception.md`: anti-agent trap playbook covering hidden comments,
  off-screen and `aria-hidden` links, `robots.txt` bait, `/.well-known/agent.json`,
  `/llms.txt`, MCP bait, VLM optical illusions, SSH decoys, canaries, WAF bridges, tarpits,
  and active-deception perimeters.
- `trap <url>`: stdlib scanner for trap indicators. Parses comments, hidden links, robot
  bait, discovery endpoints, canary strings, proxy headers, and maze shape; writes a
  `metamorph/trap-report@1` report with a suspicion score and verdict.
- Evasion and counterattack doctrine: visibility filtering, instruction quarantine, crawl
  budgets, state checks, differential probes, canary registers, log poisoning with bounds,
  and the rule that a detected trap left early is a failed trap.
- SKILL hard rule: assume the target is watching.
- Tests cover hidden-comment, hidden-link, trap-header, discovery-bait, and report output.

### Changed

- References are 26; tests are 46. README, routing, and quality bar updated.

## [1.2.0] - 2026-12-20

### Added

- Goal-driven tool loop: `orchestrate agent` gives one role a goal and a bounded loop over
  `read_file`, `write_file`, `list_dir`, `search_files`, `memory_add`, `gate_status`,
  `finish`, and optional `run`. The model can act on the dossier; the stage advances only
  when the resulting artifacts pass the gates.
- OpenAI-compatible and Anthropic tool calling, with normalized transcripts and provider
  history conversion. Tool calls and results are recorded in
  `agents/<role>-<stage>-<stamp>.jsonl`.
- Agentic swarm: `orchestrate swarm` runs goal-driven loops concurrently across roles with
  thread-safe leases, per-role contexts, a worker bound, `--dry-run`, and a final strict gate
  check. Roles that finish advance their own stage; failures leave the stage blocked.
- `--allow-run` gates the shell tool; `--max-steps` and `--timeout` bound the loop.
- Path confinement rejects reads and writes outside the dossier.
- Tests cover OpenAI and Anthropic tool loops, tool path traversal, and the swarm path.

### Changed

- Tests are 44; docs, README, bootstrap, and the multi-agent reference describe the loop.
- References remain 25.

## [1.1.0] - 2026-12-20

### Added

- Provider adapters for orchestration: `openai`, `anthropic`, `ollama`, `lmstudio`,
  `openrouter`, and `venice`. OpenAI-compatible endpoints use `/chat/completions`; Anthropic
  uses the native `/v1/messages` API with the required version header.
- `orchestrate providers` lists resolved base URLs, models, and key presence without
  revealing secrets. `orchestrate ping` verifies one endpoint and model with a one-word probe.
- `orchestrate run --provider ... --model ...` sends the full role brief, saves the reply to
  `agents/<role>-<stage>-<stamp>-response.md`, records it in `agents.jsonl`, and advances only
  when the stage gates pass.
- Environment resolution: flags first, then `METAMORPH_*`, then provider-specific variables
  (`OPENAI_*`, `ANTHROPIC_*`, `OLLAMA_*`, `LMSTUDIO_*`, `OPENROUTER_*`, `VENICE_*`).
- Tests use a local OpenAI-compatible and Anthropic-compatible HTTP server; both response
  shapes and the orchestration path are exercised.

### Changed

- README and bootstrap docs now show provider-backed orchestration.
- `references/multi-agent.md` documents provider mode and its one-shot semantics.
- Tests are 40; references remain 25.

## [1.0.0] - 2026-12-20

### Added

- Multi-agent orchestration: `orchestrate init`, `status`, `claim`, `release`, `handoff`,
  `next`, `prompt`, and `run`. Roles own stage clusters; leases prevent parallel writes; the
  role brief carries stage, gates, budget, memory, and handoffs.
- `orchestrate run` executes an operator-supplied agent command with the role brief on stdin,
  captures prompt/stdout/stderr/exit/time in `agents/` and `agents.jsonl`, releases the
  lease, and advances the stage only when its gates pass.
- `references/multi-agent.md`: role contracts, lease protocol, handoff contract, execution
  modes, verifier veto, security boundaries, failure modes, anti-patterns.
- SKILL hard rule: one stage, one lease. Stage ownership is explicit in `orchestration.json`.
- References are 25; tests are 38.

### Changed

- README CLI, reference table, repository map, and quality bar updated.
- Version 1.0: the loop, runtime, chain, portfolio, verifier, evolution, and orchestration
  are all in place.

## [0.9.0] - 2026-12-20

### Added

- Self-evolution gene: `references/self-evolution.md` defines the distill loop, drift metrics,
  one-in-one-out rules, memory compaction, evolution ledger, and anti-patterns.
- `distill <path>`: dossier mode compacts `memory.jsonl` (dedupe, archive, stale report);
  repo mode measures reference size and duplicate headings. `--apply` writes the compacted
  log and archives removed entries to `memory.archive.jsonl`; `--check` exits non-zero on
  drift.
- `evolve <path>`: one cycle. Dossier mode distills, runs strict gates, and records the
  cycle. Repo mode distills and runs the weighted eval; the report is
  `evolution-report.json`.
- SKILL hard rule: evolution is a gate. Stage checks, docs, and CLI updated.
- References are 24; tests are 35.

### Changed

- README CLI, reference table, repository map, and quality bar updated.
- CI runs `distill . --check` so reference drift fails the build.

## [0.8.0] - 2026-12-20

### Added

- Typed chain artifact `chain.json`: links with layer, boundary, primitive, consumer,
  mitigations, detection, reliability, and fallback; edges with cycle detection; a computed
  reliability product. `chain` validates it and writes `chain-report.json`; strict validation
  now includes a chain gate (15 gates).
- Hypothesis portfolio: `hypotheses` ranks by expected value using probability, impact,
  reliability, and cost, reads `hypotheses.json` or `hypotheses.jsonl`, and supports status
  filters.
- Adversarial verifier: `verify` runs strict gates plus hypothesis-evidence and prior-art
  checks, defaults to REJECT, and writes `verifier-report.json`.
- Machine-readable memory: `memory` appends and queries `memory.jsonl`; variant searches
  record their query and match count automatically.
- `chain.json` template; hypotheses template now carries portfolio fields; init creates
  `memory.jsonl`.
- Stage O now requires a valid chain in addition to validation and reliability.

### Changed

- Strict gates are 15; non-strict remains 10. README, docs, and bootstrap prompts updated.
- Tests are 32; CI still runs gates, audit, and self-eval.

## [0.7.0] - 2026-12-20

### Added

- Campaign state machine: `status`, `next`, and `run` evaluate each stage against its gates,
  advance only when they pass, record history, and expose blocking gates. The Model stage now
  has a distinct `M2` key, and older manifests migrate on read.
- `hypotheses` gate: a dossier cannot reach Observe without at least one testable hypothesis.
  Strict validation is now 14 gates.
- Variant engine: `variant <dir> --path <src>` searches source for root-cause identifiers or
  a literal/regex query, writes `variant-candidates.json`, and records per-pattern counts.
- Harness self-evaluation: `eval` runs doctor, tests, repo checks, example gates, audit, toy
  regression, and the variant engine into a weighted score with a 90/100 threshold.
- `docs/runtime.md`: state machine, variant discipline, eval, operator loop, failure modes.

### Changed

- Stage keys are `M, E, T, A, M2, O, R, P, H`; stage order and gates are explicit in code.
- README CLI reference, artifact tree, quality bar, and gate counts updated.

## [0.6.0] - 2026-12-20

### Added

- `references/lateral-thinking.md`: an ideation layer distilled from Project Zero root cause
  analyses, Mind the Gap, Déjà vu-lnerability, Trail of Bits variant analysis, Project
  Naptime, de Bono lateral thinking, TRIZ, and the hacker-mindset trust graph. Includes a
  lens library, the 30-minute lateral pass, the exact-match variant ladder, EV scoring, and
  anti-patterns.
- `assets/templates/lateral-log.md`: idea ledger with lenses, provocation, variant ladder,
  inversions, promoted hypotheses, and kill reasons.
- SKILL Stage M now requires a lateral pass and a logged `lateral-log.md`.
- README routing extended to 23 playbooks and 15 templates.

## [0.5.0] - 2026-12-20

### Added

- `references/full-stack-chains.md`: the L0-L9 layer model from silicon and firmware through
  hypervisor, kernel, runtime, browser, web, identity, and supply chain; boundary-crossing
  primitives; chain composition rules; example chains (BMC to host, browser to kernel, CI to
  cloud); and the "nothing outside the box" inventory.
- SKILL Stage M now requires a full-stack layer map with present, absent, or unknown marked
  for every layer.
- README target classes add hardware, firmware, and hypervisor; routing extended to 22
  playbooks.

## [0.4.0] - 2026-12-20

### Added

- `references/pre-auth-rce.md`: pre-auth reachability model, HTTP/1.1 and HTTP/2 desync,
  parser differentials, JWT/SAML/OIDC bypass, pre-auth deserialization, network exploitation,
  and the service-to-root ladder.
- `references/kev-driven-hunting.md`: KEV catalog mechanics, adjacency mining across vendor,
  product, protocol, and class, a transparent priority score, and the KEV-to-CVE pipeline.
- `references/agi-operator.md`: falsification-first reasoning, offensive chain of thought,
  state-APT campaign mindset, multi-agent roles, self-critique, attention allocation, and
  factory metrics.
- CLI `kev`: query the CISA KEV catalog by vendor, product, CVE, ransomware use, or date,
  and expand around one entry with `--related`.
- The `intel` gate now requires a recorded KEV sweep in `cve-map.json`.
- SKILL operator mindset section and pre-auth-first modeling checklist.
- README and SKILL routing extended to 21 playbooks, with pre-auth, KEV, and factory
  keywords.

## [0.3.0] - 2026-12-20

### Added

- `references/kernel-exploitation.md`: allocator mechanics, object matrix, cross-cache and
  page-level attacks (SLUBStick, Dirty Pagetable, PageJack), KASLR leaks, mitigation bypass
  matrix, Android GKI and Windows pool notes, and a surface hunt list.
- `references/edr-evasion.md`: sensor model, unhooking, direct and indirect syscalls, call
  stack spoofing, sleep obfuscation, module stomping, AMSI/ETW, Linux and macOS telemetry,
  and a detonation matrix for validating bypass claims.
- `references/apt-tradecraft.md`: end-to-end campaign playbook with initial access, loaders,
  persistence, privilege escalation, credential access, lateral movement, exfiltration, C2,
  anti-forensics, infrastructure, archetypes, and a TTP selection matrix.
- `references/cloud-and-identity.md`: AWS/Azure/GCP metadata and IAM paths, Entra ID and
  OAuth tradecraft, Kubernetes RBAC and node escape, SaaS token theft, cloud persistence, and
  logging gaps.
- `references/supply-chain-and-ci.md`: dependency confusion, maintainer takeover, CI runner
  compromise, artifact and signing trust, update channels, and staged rollouts.
- README and SKILL routing extended to 18 playbooks, plus cloud/identity and CI/CD target
  classes.

## [0.2.1] - 2026-12-20

### Fixed

- Repaired the sink-trace table in the example dossier: the `in[0] << 8 | in[1]` code span
  contained an unescaped pipe and the row had spilled into a fifth column.
- Gave the README at-a-glance table a real header row instead of two empty cells.
- Added a Markdown table-integrity check to repository CI: column counts, separator rows,
  and unescaped pipes inside table code spans.

### Changed

- Removed all em dashes (and en dashes) from documentation, templates, examples, and code
  comments; lists and headings now use commas, colons, semicolons, or the middle dot.
- Added the primary logo (`assets/logo.png`, 512 px transparent) with a 1024 px master,
  and made it the README hero image.
- README logo enlarged to 320 px.

## [0.2.0] - 2026-12-20

### Added

- `references/exploit-archetypes.md`: ground-up exploitation cookbook, glibc tcache and
  safe-linking, FSOP/house of apple, kernel object selection and `modprobe_path`, cross-cache,
  browser addrof/fakeobj → wasm RWX, Windows token stealing/BYOVD, embedded fixed-address
  chains, userfaultfd/FUSE races, deserialization, web-to-RCE paths.
- `references/offensive-qa.md`: hostile reviewer with 40+ reject conditions.
- CLI `doctor` (install/runtime verification) and `audit` (weighted offensive-quality score,
  default minimum 90/100).
- Strict gates extended: weapon-track depth, reliability N ≥ 20, parseable CVSS 4.0 vector
  (13 gates total).
- `bootstrap.sh`: installs into Claude Code, Codex, or Hermes, backs up an existing copy, and
  runs `doctor`.
- `docs/bootstrap.md`: provider matrix (Ollama, LM Studio, llama.cpp, vLLM, TGI, hosted),
  abliterated model guidance, wiring, troubleshooting.
- `docs/bootstrap-prompt.md`: copy-paste setup, kickoff, review, and provider-check prompts.
- `assets/banner.svg` and a rebuilt README: artwork, badges, TOC, provider quick start,
  exploitation-depth section, quality bar, keywords.
- CI: bootstrap smoke test, dossier audit, shell/SVG validation, version consistency.

### Changed

- CLI version and skill metadata to 0.2.0.
- README quick start now leads with the abliterated-provider path and the bootstrap prompt.

## [0.1.0] - 2026-12-20

### Added

- `SKILL.md`: the nine-stage METAMORPH loop with hard gates, stage checklists, stall
  protocol, and reference routing.
- Eleven reference playbooks: methodology, target profiling, vulnerability intel, PoC
  forensics, patch diffing, exploit development, lab and harness, weaponization and OPSEC,
  novelty and CVE, evidence standard, detection and hardening.
- Fourteen dossier templates covering scope through retro, plus CVE 5.1 and advisory drafts.
- `metamorph.py` CLI (stdlib only): `init`, `validate`, `fetch`, `lint`, `query`, `render`,
  `score`.
- Quarantined PoC fetch with SHA-256 provenance and weaponized-pattern lint.
- Mechanical novelty gate: ≥6 logged queries across ≥3 sources, nearest-prior-art table.
- Synthetic toy lab (`morphd`) with a deliberate CWE-121 bug, ASan evidence, ret2win
  demonstration, 20/20 reliability run, fixed build, regression, and Sigma/YARA detections.
- A fully worked example dossier that passes `validate --strict` (10/10 gates).
- CI: unit tests, JSON validity, skill structure, relative links, secret scan, toy-lab
  regression, dossier gates.

### Security

- The CLI never executes fetched artifacts.
- The public repository ships no weaponized payload.
