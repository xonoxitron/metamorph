"""Lazy-loading CLI argument parser, shell completion generator, and command dispatcher."""

from __future__ import annotations

import importlib
import sys
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import argparse

VERSION = "3.4.0"

RegisterFn = Callable[["argparse.ArgumentParser"], None]

_PROVIDER_CHOICES: tuple[str, ...] = (
    "anthropic",
    "asmie",
    "boresight",
    "lmstudio",
    "ollama",
    "openai",
    "openrouter",
    "venice",
)
_PROFILE_CHOICES: tuple[str, ...] = ("generic", "web", "binary", "kernel", "cloud", "api")


def _add_global_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("-q", "--quiet", action="store_true", help="suppress non-essential warnings")
    p.add_argument("-v", "--verbose", action="store_true", help="enable verbose stderr diagnostics")


def _add_out_or_nowrite(p: argparse.ArgumentParser, default_label: str) -> None:
    out_group = p.add_mutually_exclusive_group()
    out_group.add_argument(
        "--out",
        help=f"write report to a custom path instead of {default_label}",
    )
    out_group.add_argument(
        "--no-write",
        action="store_true",
        help=f"do not write {default_label} to disk",
    )


def _add_provider_auth_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--model", help="model identifier override")
    p.add_argument("--base-url", help="provider API base URL override")
    p.add_argument(
        "--api-key",
        help="deprecated (exposes secret in process list); prefer env vars or --api-key-file",
    )
    p.add_argument("--api-key-file", help="path to file containing the provider API key")


def _reg_init(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="target directory for the new dossier")
    p.add_argument("--name", default=None, help="campaign/dossier name")
    p.add_argument("--target", default=None, help="target product name to prefill in manifest")
    p.add_argument(
        "--profile",
        choices=list(_PROFILE_CHOICES),
        default="generic",
        help="tailor templates for a target domain (default: generic)",
    )
    p.add_argument("--force", action="store_true", help="overwrite existing files in directory")


def _reg_validate(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", nargs="?", help="dossier directory (optional with --explain)")
    p.add_argument("--strict", action="store_true", help="enforce all 16 strict stage gates")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON output")
    p.add_argument(
        "--explain",
        metavar="GATE",
        help="explain required files, rules, and minimal snippet for one of the 16 gates",
    )


def _reg_status(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--json", action="store_true", help="emit JSON status rows")


def _reg_next(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")


def _reg_run(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--all", action="store_true", help="advance all ready stages sequentially")
    p.add_argument("--dry-run", action="store_true", help="check readiness without mutating dossier")


def _reg_variant(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--path", required=True, help="source directory or file to scan")
    p.add_argument("--query", help="literal or regex pattern (with --regex)")
    p.add_argument("--regex", action="store_true", help="interpret --query as a regex")
    p.add_argument("--extensions", help="comma-separated extensions, e.g. c,h,py")
    p.add_argument("--max-files", type=int, default=200, help="maximum files to inspect")
    p.add_argument("--json", action="store_true", help="emit JSON report")
    _add_out_or_nowrite(p, "<dir>/variant-candidates.json")


def _reg_eval(p: argparse.ArgumentParser) -> None:
    p.add_argument("--min-score", type=int, default=90, help="minimum passing score (0..100)")
    p.add_argument(
        "--standalone",
        action="store_true",
        help="run wheel/standalone evaluation checks without repo tests or toy-lab",
    )
    p.add_argument("--json", action="store_true", help="emit JSON report")
    p.add_argument("--out", help="write evaluation JSON report to path")


def _reg_trap(p: argparse.ArgumentParser) -> None:
    p.add_argument("url", help="target HTTP/HTTPS URL to scan")
    p.add_argument("--crawl", type=int, default=1, help="max same-origin visible links to crawl")
    p.add_argument("--timeout", type=int, default=15, help="per-request HTTP timeout in seconds")
    p.add_argument("--out", help="write trap report JSON to path")
    p.add_argument("--json", action="store_true", help="emit JSON report")
    p.add_argument("--fail-on-trap", action="store_true", help="exit 1 if verdict != low-signal")
    p.add_argument(
        "--block-private",
        action="store_true",
        help="block private/loopback IP destinations",
    )


def _reg_trap_bypass(p: argparse.ArgumentParser) -> None:
    p.add_argument("url", nargs="?", help="target URL to scan (omit when using --report)")
    p.add_argument("--report", help="existing trap-report JSON instead of a live scan")
    p.add_argument("--crawl", type=int, default=1, help="max same-origin visible links to crawl")
    p.add_argument("--timeout", type=int, default=15, help="per-request HTTP timeout in seconds")
    p.add_argument("--out", help="write bypass plan JSON to path")
    p.add_argument("--json", action="store_true", help="emit JSON report")
    p.add_argument("--fail-on-uncovered", action="store_true", help="exit 1 on uncovered trap kinds")
    p.add_argument(
        "--block-private",
        action="store_true",
        help="block private/loopback IP destinations",
    )


def _reg_stealth(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument(
        "--seed",
        type=int,
        default=None,
        help="reproducible chain seed; omit for CSPRNG unpredictable order",
    )
    p.add_argument(
        "--check",
        action="store_true",
        help="validate an existing stealth-plan.json instead of building one",
    )
    p.add_argument(
        "--force",
        action="store_true",
        help="plan even if the stored persona fails coherence",
    )
    p.add_argument("--out", help="custom stealth-plan.json output or check path")
    p.add_argument("--json", action="store_true", help="emit JSON output")


def _reg_exposure(p: argparse.ArgumentParser) -> None:
    p.add_argument("--log", help="JSONL session log, one request per line")
    p.add_argument("--plan", help="stealth-plan.json: score the planned chain")
    p.add_argument("--out", help="write exposure report JSON to path")
    p.add_argument("--json", action="store_true", help="emit JSON report")
    p.add_argument(
        "--allow-high",
        action="store_true",
        help="exit 0 even on high-exposure verdicts",
    )


def _reg_pow(p: argparse.ArgumentParser) -> None:
    p.add_argument("--challenge", help="challenge string; omit to parse JSON")
    p.add_argument(
        "--difficulty",
        type=int,
        help="difficulty value (bits by default; hex nibbles with --difficulty-unit hex / --anubis)",
    )
    p.add_argument(
        "--difficulty-unit",
        choices=["bits", "hex"],
        default="bits",
        help="difficulty unit: leading zero bits (default) or hex nibbles (x4 bits, Anubis style)",
    )
    p.add_argument(
        "--anubis",
        action="store_true",
        help="alias for --difficulty-unit hex (Anubis rules.difficulty = leading hex zero chars)",
    )
    p.add_argument("--from-file", help="challenge JSON file (or '-' for stdin)")
    p.add_argument("--nonce", help="nonce to verify instead of solving")
    p.add_argument("--verify", action="store_true", help="verify --nonce instead of solving")
    p.add_argument(
        "--nonce-format",
        choices=["decimal", "hex"],
        default="decimal",
        help="nonce encoding (default: decimal starting at 0)",
    )
    p.add_argument("--max-attempts", type=int, default=1 << 24, help="maximum nonces to try")
    p.add_argument("--workers", type=int, default=None, help="worker processes for difficulty>=20")
    p.add_argument("--out", help="write solution JSON to path")
    p.add_argument("--json", action="store_true", help="emit JSON output")


def _reg_preflight(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--crawl", type=int, default=1, help="max same-origin visible links to crawl")
    p.add_argument("--timeout", type=int, default=10, help="per-request HTTP timeout in seconds")
    p.add_argument("--json", action="store_true", help="emit JSON report")
    p.add_argument("--fail-on-trap", action="store_true", help="exit 1 if any target is trapped")
    p.add_argument("--block-private", action="store_true", help="block private/loopback IPs")
    _add_out_or_nowrite(p, "<dir>/trap-preflight.json")


def _reg_sentinel_watch(p: argparse.ArgumentParser) -> None:
    p.add_argument("config", nargs="?", default="sentinel-watch.json", help="watch config JSON path")
    p.add_argument("--repo", help="owner/name repository to watch")
    p.add_argument("--init", action="store_true", help="initialize baselines from HEAD")
    p.add_argument("--force", action="store_true", help="with --init, reset existing baselines")
    p.add_argument("--apply", action="store_true", help="advance saved baselines after scanning")
    p.add_argument("--check", action="store_true", help="exit 1 when security code hits are found")
    p.add_argument("--include-docs", action="store_true", help="also fail --check on doc-only hits")
    p.add_argument("--limit", type=int, default=20, help="max commits examined per repo per round")
    p.add_argument("--loop", type=int, default=1, help="number of polling rounds")
    p.add_argument("--interval", type=int, default=3600, help="seconds between rounds")
    p.add_argument("--api-url", default="https://api.github.com", help="GitHub API base URL")
    p.add_argument("--token-env", default="GITHUB_TOKEN", help="env var holding GitHub bearer token")
    p.add_argument("--json", action="store_true", help="emit JSON report")
    p.add_argument("--out", help="write watch report JSON to path")


def _reg_chain(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument(
        "--min-reliability",
        type=float,
        default=0.5,
        help="minimum acceptable cumulative chain reliability (0..1)",
    )
    p.add_argument("--json", action="store_true", help="emit JSON report")
    _add_out_or_nowrite(p, "<dir>/chain-report.json")


def _reg_hypotheses(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--status", help="filter by hypothesis status")
    p.add_argument("--top", type=int, default=20, help="show top N ranked hypotheses")
    p.add_argument("--json", action="store_true", help="emit JSON list")


def _reg_verify(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--min-reliability", type=float, default=0.5, help="minimum chain reliability")
    p.add_argument("--json", action="store_true", help="emit JSON report")
    _add_out_or_nowrite(p, "<dir>/verifier-report.json")


def _reg_memory(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--add", nargs=2, metavar=("KIND", "TEXT"), help="append one memory record")
    p.add_argument("--query", help="substring filter across memory records")
    p.add_argument("--kind", help="filter by exact memory kind")
    p.add_argument("--limit", type=int, default=20, help="return at most the latest N matches")
    p.add_argument("--json", action="store_true", help="emit JSON list")


def _reg_distill(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", help="dossier directory, skill directory, or repo root")
    p.add_argument("--apply", action="store_true", help="write deduplicated memory and report")
    p.add_argument("--check", action="store_true", help="exit 1 if drift is detected (read-only)")
    p.add_argument("--max-memory", type=int, default=200, help="max kept memory entries")
    p.add_argument("--max-ref-lines", type=int, default=400, help="playbook line budget")
    p.add_argument("--max-ref-words", type=int, default=2500, help="playbook word budget")
    p.add_argument("--out", help="write distill report JSON to path")
    p.add_argument("--json", action="store_true", help="emit JSON report")


def _reg_evolve(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", help="dossier directory, skill directory, or repo root")
    p.add_argument("--apply", action="store_true", help="apply distillation and write report")
    p.add_argument("--min-score", type=int, default=90, help="minimum passing eval score")
    p.add_argument("--max-memory", type=int, default=200, help="max kept memory entries")
    p.add_argument("--max-ref-lines", type=int, default=400, help="playbook line budget")
    p.add_argument("--max-ref-words", type=int, default=2500, help="playbook word budget")
    p.add_argument("--out", help="write evolution report JSON to path")
    p.add_argument("--json", action="store_true", help="emit JSON report")


def _reg_fetch(p: argparse.ArgumentParser) -> None:
    p.add_argument("url", help="HTTP/HTTPS artifact URL to download into quarantine")
    p.add_argument("--out", required=True, help="quarantine output directory")
    p.add_argument("--timeout", type=int, default=30, help="HTTP timeout in seconds")
    p.add_argument("--max-bytes", type=int, default=50 * 1024 * 1024, help="download size cap")
    p.add_argument("--block-private", action="store_true", help="block private/loopback IPs")


def _reg_lint(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", help="file or directory to statically triage")
    p.add_argument(
        "--fail-on",
        choices=["none", "suspicious", "malicious"],
        default="none",
        help="exit 3 when verdict meets or exceeds threshold",
    )
    p.add_argument("--json", action="store_true", help="emit JSON lint report")


def _reg_query(p: argparse.ArgumentParser) -> None:
    p.add_argument("--cve", help="CVE identifier (e.g. CVE-2025-12345)")
    p.add_argument("--purl", help="Package URL for OSV query")
    p.add_argument("--version", help="optional package version for OSV query")
    p.add_argument("--refresh", action="store_true", help="bypass local cache")
    p.add_argument("--max-chars", type=int, default=6000, help="truncate JSON output above N chars")


def _reg_render(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--template", required=True, help="template filename (e.g. advisory.md)")
    p.add_argument("--output", "--out", dest="output", help="custom output file path")


def _reg_score(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")


def _reg_doctor(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="emit JSON health report")


def _reg_audit(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--min-score", type=int, default=90, help="minimum passing audit score")
    p.add_argument("--json", action="store_true", help="emit JSON audit report")


def _reg_kev(p: argparse.ArgumentParser) -> None:
    p.add_argument("--vendor", help="filter by vendor substring")
    p.add_argument("--product", help="filter by product substring")
    p.add_argument("--cve", help="filter by exact CVE ID")
    p.add_argument("--related", help="expand around one KEV CVE")
    p.add_argument("--ransomware", action="store_true", help="filter to known ransomware use")
    p.add_argument("--since", help="dateAdded >= YYYY-MM-DD")
    p.add_argument("--limit", type=int, default=25, help="max results to return")
    p.add_argument("--json", action="store_true", help="emit JSON output")
    p.add_argument("--refresh", action="store_true", help="bypass local KEV cache")


def _reg_import_intel(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    src_group = p.add_mutually_exclusive_group(required=True)
    src_group.add_argument(
        "--from-boresight",
        metavar="FILE",
        help="path to xonoxitron.metamorph.prior-art.v1 JSON exported by BORESIGHT",
    )
    src_group.add_argument(
        "--from-sarif",
        metavar="FILE",
        help="path to OASIS SARIF 2.1.0 report (IRONFORGE, SHEARWALL, BORESIGHT, etc.)",
    )
    src_group.add_argument(
        "--from-shearwall",
        metavar="FILE",
        help="path to shearwall.agent-report/v1 JSON posture report",
    )
    p.add_argument("--json", action="store_true", help="emit JSON import report")


def _reg_export(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument(
        "--target",
        required=True,
        choices=[
            "boresight",
            "caisson-pov",
            "ironforge-sarif",
            "bounty-report-studio",
            "shearwall",
        ],
        help=(
            "downstream format: boresight, caisson-pov, ironforge-sarif, "
            "bounty-report-studio, or shearwall"
        ),
    )
    p.add_argument("--out", help="write exported JSON to file path")
    p.add_argument("--json", action="store_true", help="print exported JSON to stdout")


def _reg_cvss(p: argparse.ArgumentParser) -> None:
    p.add_argument("vector", help="FIRST.org CVSS 4.0 vector string (CVSS:4.0/AV:...)")
    p.add_argument("--json", action="store_true", help="emit JSON score breakdown")


def _reg_mcp(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--root",
        default=None,
        help="workspace directory confining all MCP file and dossier operations (default: cwd)",
    )
    p.add_argument(
        "--profile",
        choices=["core", "full"],
        default="full",
        help="MCP tool profile: core (12 tools) or full (21 tools, default)",
    )
    p.add_argument(
        "--allow-private",
        action="store_true",
        help="allow metamorph_trap_scan to contact private/loopback IP targets",
    )


def _reg_parse_report(p: argparse.ArgumentParser) -> None:
    p.add_argument("file", help="offline Trivy, Semgrep, Checkov, or SARIF 2.1.0 JSON report")
    p.add_argument(
        "--format",
        choices=["auto", "trivy", "semgrep", "checkov", "sarif"],
        default="auto",
        help="report format (default: auto-detect)",
    )
    p.add_argument(
        "--export",
        choices=["sarif", "boresight", "shearwall", "bounty-report-studio"],
        default=None,
        help="convert parsed findings directly to a downstream suite/companion format",
    )
    p.add_argument("--out", help="write parsed or exported JSON to file path")
    p.add_argument("--no-cache", action="store_true", help="bypass SHA-256 content-addressed cache")
    p.add_argument("--json", action="store_true", help="emit JSON output")


def _reg_inspect_elf(p: argparse.ArgumentParser) -> None:
    p.add_argument("binary", help="local ELF32/ELF64 binary to inspect for build mitigations")
    p.add_argument(
        "--export",
        choices=["sarif", "boresight", "shearwall", "bounty-report-studio"],
        default=None,
        help="convert hardening findings directly to a downstream suite/companion format",
    )
    p.add_argument("--out", help="write hardening report or exported JSON to file path")
    p.add_argument("--json", action="store_true", help="emit JSON output")


def _reg_guide(p: argparse.ArgumentParser) -> None:
    p.add_argument("--stage", help="filter playbooks by METAMORPH stage (M, E, T, A, M2, O, R, P, H)")
    p.add_argument("--domain", help="filter playbooks by domain (web, binary, kernel, cloud, api, ...)")
    p.add_argument("--query", help="keyword search across titles, summaries, and triggers")
    p.add_argument("--json", action="store_true", help="emit JSON output")


def _reg_completion(p: argparse.ArgumentParser) -> None:
    p.add_argument("shell", choices=["bash", "zsh", "fish"], help="target shell")


# --- orchestrate sub-actions -------------------------------------------------


def _reg_orch_init(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--force", action="store_true", help="overwrite existing orchestration.json")


def _reg_orch_status(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--json", action="store_true", help="emit JSON state")


def _reg_orch_claim(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--role", required=True, help="role name to lease")
    p.add_argument("--stage", help="stage key (or omit for role's default stage)")
    p.add_argument("--lease", type=int, default=120, help="lease duration in minutes")


def _reg_orch_release(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--role", required=True, help="role name to release")
    p.add_argument("--status", default="idle", help="post-release role status")


def _reg_orch_handoff(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--from", dest="from_role", required=True, help="sending role")
    p.add_argument("--to", dest="to_role", required=True, help="receiving role")
    p.add_argument("--stage", required=True, help="stage key")
    p.add_argument("--summary", required=True, help="concise handoff summary")
    p.add_argument("--evidence", help="supporting artifact path or note")
    p.add_argument("--open-questions", help="open questions carried to the receiving role")


def _reg_orch_next(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")


def _reg_orch_prompt(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--role", required=True, help="role name")
    p.add_argument("--stage", required=True, help="stage key")


def _reg_orch_providers(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="emit JSON provider table")


def _reg_orch_ping(p: argparse.ArgumentParser) -> None:
    p.add_argument("--provider", default="openai", choices=list(_PROVIDER_CHOICES), help="provider name")
    _add_provider_auth_args(p)
    p.add_argument("--timeout", type=int, default=60, help="HTTP timeout in seconds")


def _reg_orch_agent(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--role", required=True, help="agent role")
    p.add_argument("--stage", help="stage key (defaults to first incomplete stage)")
    p.add_argument("--goal", required=True, help="agent mission objective")
    p.add_argument("--provider", required=True, choices=list(_PROVIDER_CHOICES), help="LLM provider")
    _add_provider_auth_args(p)
    p.add_argument("--temperature", type=float, default=0.3, help="sampling temperature")
    p.add_argument("--max-tokens", type=int, default=4096, help="max response tokens per turn")
    p.add_argument("--max-steps", type=int, default=10, help="max tool-loop turns")
    p.add_argument("--max-cost-usd", type=float, default=None, help="stop when estimated USD cost exceeds cap")
    p.add_argument("--allow-run", action="store_true", help="enable sandboxed shell `run` tool")
    p.add_argument(
        "--allow-private-targets",
        action="store_true",
        help="permit agent trap_scan tool to reach private/loopback targets",
    )
    p.add_argument("--timeout", type=int, default=600, help="per-turn HTTP timeout in seconds")
    p.add_argument("--system", help="extra system prompt instructions")
    p.add_argument(
        "--no-trap-preflight", dest="trap_preflight", action="store_false", default=True
    )


def _reg_orch_swarm(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--goal", required=True, help="shared campaign goal")
    p.add_argument("--roles", help="comma-separated subset of roles to run")
    p.add_argument("--workers", type=int, default=3, help="max concurrent role workers")
    p.add_argument("--rounds", type=int, default=3, help="max swarm coordination rounds")
    p.add_argument("--provider", required=True, choices=list(_PROVIDER_CHOICES), help="LLM provider")
    _add_provider_auth_args(p)
    p.add_argument("--temperature", type=float, default=0.3, help="sampling temperature")
    p.add_argument("--max-tokens", type=int, default=4096, help="max response tokens per turn")
    p.add_argument("--max-steps", type=int, default=10, help="max turns per agent run")
    p.add_argument("--max-cost-usd", type=float, default=None, help="cumulative swarm USD cost cap")
    p.add_argument("--allow-run", action="store_true", help="enable sandboxed shell `run` tool")
    p.add_argument(
        "--allow-private-targets",
        action="store_true",
        help="permit agent trap_scan tool to reach private/loopback targets",
    )
    p.add_argument("--timeout", type=int, default=600, help="per-turn HTTP timeout in seconds")
    p.add_argument(
        "--no-trap-preflight", dest="trap_preflight", action="store_false", default=True
    )
    p.add_argument("--dry-run", action="store_true", help="print swarm plan without executing")


def _reg_orch_run(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir", help="dossier directory")
    p.add_argument("--role", required=True, help="role name")
    p.add_argument("--stage", help="stage key")
    p.add_argument("--cmd", help="external command to execute")
    p.add_argument("--provider", choices=list(_PROVIDER_CHOICES), help="LLM provider")
    _add_provider_auth_args(p)
    p.add_argument("--temperature", type=float, default=0.4, help="sampling temperature")
    p.add_argument("--max-tokens", type=int, default=4096, help="max response tokens")
    p.add_argument("--lease", type=int, default=120, help="lease duration in minutes")
    p.add_argument("--timeout", type=int, default=3600, help="execution timeout in seconds")
    p.add_argument(
        "--no-trap-preflight", dest="trap_preflight", action="store_false", default=True
    )
    p.add_argument(
        "--no-advance",
        dest="advance",
        action="store_false",
        default=True,
        help="disable auto-advance when the stage gates pass",
    )


_ORCH_SPECS: dict[str, tuple[str, RegisterFn]] = {
    "init": ("create orchestration.json and roles", _reg_orch_init),
    "status": ("roles, leases, stage ownership", _reg_orch_status),
    "claim": ("lease a stage to a role", _reg_orch_claim),
    "release": ("release a role lease", _reg_orch_release),
    "handoff": ("record a handoff between roles", _reg_orch_handoff),
    "next": ("show the next stage and its owner", _reg_orch_next),
    "prompt": ("print the role brief", _reg_orch_prompt),
    "providers": ("show configured model providers", _reg_orch_providers),
    "ping": ("verify a provider endpoint and model", _reg_orch_ping),
    "agent": ("goal-driven tool loop for one role", _reg_orch_agent),
    "swarm": ("run goal-driven agents concurrently across roles", _reg_orch_swarm),
    "run": ("lease, execute an agent command, gate the result", _reg_orch_run),
}


def _reg_orchestrate_full(p: argparse.ArgumentParser) -> None:
    osub = p.add_subparsers(dest="action", required=True)
    for act_name, (act_help, reg_fn) in _ORCH_SPECS.items():
        sub_p = osub.add_parser(act_name, help=act_help)
        _add_global_flags(sub_p)
        reg_fn(sub_p)


# Maps command -> (help_text, module_name, handler_name, register_fn)
_COMMAND_SPECS: dict[str, tuple[str, str, str, RegisterFn]] = {
    "init": ("scaffold a dossier", "dossier", "cmd_init", _reg_init),
    "validate": ("enforce stage gates (or --explain <gate>)", "dossier", "cmd_validate", _reg_validate),
    "status": ("show campaign stage status", "dossier", "cmd_status", _reg_status),
    "next": ("show the next stage and its blocking gates", "dossier", "cmd_next", _reg_next),
    "run": ("advance the campaign state machine", "dossier", "cmd_run", _reg_run),
    "variant": ("search for root-cause variants in source", "intel", "cmd_variant", _reg_variant),
    "eval": ("run the harness self-evaluation", "maintenance", "cmd_eval", _reg_eval),
    "trap": ("scan a URL for agent-trap and honeypot indicators", "traps", "cmd_trap", _reg_trap),
    "trap-bypass": ("map a trap report onto the bypass playbook", "traps", "cmd_trap_bypass", _reg_trap_bypass),
    "stealth": (
        "build or check a stealth operating plan with a shuffled, entropy-checked behavior chain",
        "stealth",
        "cmd_stealth",
        _reg_stealth,
    ),
    "exposure": (
        "score a session log or stealth plan with classifier-style features and list the risks",
        "stealth",
        "cmd_exposure",
        _reg_exposure,
    ),
    "pow": (
        "solve or verify a proof-of-work challenge (hashcash-style, the machine-friendly gate path)",
        "stealth",
        "cmd_pow",
        _reg_pow,
    ),
    "preflight": ("scan target URLs and write trap-preflight.json", "traps", "cmd_preflight", _reg_preflight),
    "sentinel-watch": ("watch repos for security-relevant commits", "intel", "cmd_sentinel_watch", _reg_sentinel_watch),
    "chain": ("validate the typed exploitation chain", "dossier", "cmd_chain", _reg_chain),
    "hypotheses": ("rank the hypothesis portfolio by expected value", "dossier", "cmd_hypotheses", _reg_hypotheses),
    "verify": ("adversarial verifier; rejects weak claims", "dossier", "cmd_verify", _reg_verify),
    "memory": ("machine-readable dead-end and lesson log", "dossier", "cmd_memory", _reg_memory),
    "distill": ("declutter memory and measure reference drift", "maintenance", "cmd_distill", _reg_distill),
    "evolve": ("one self-evolution cycle: distill, verify, eval", "maintenance", "cmd_evolve", _reg_evolve),
    "orchestrate": ("multi-agent orchestration over the dossier", "orchestrate", "cmd_orchestrate", _reg_orchestrate_full),
    "fetch": ("quarantined download", "intel", "cmd_fetch", _reg_fetch),
    "lint": ("static PoC triage", "intel", "cmd_lint", _reg_lint),
    "query": ("OSV / CVE.org lookup", "intel", "cmd_query", _reg_query),
    "render": ("render a template from the manifest", "dossier", "cmd_render", _reg_render),
    "score": ("exploitability / completeness summary", "dossier", "cmd_score", _reg_score),
    "doctor": ("verify the skill install and runtime", "maintenance", "cmd_doctor", _reg_doctor),
    "audit": ("strict offensive-quality audit of a dossier", "dossier", "cmd_audit", _reg_audit),
    "kev": ("query and expand the CISA KEV catalog", "intel", "cmd_kev", _reg_kev),
    "import-intel": (
        "ingest offline BORESIGHT, OASIS SARIF 2.1.0, or SHEARWALL intelligence into Stage M/E/M2/R",
        "intel",
        "cmd_import_intel",
        _reg_import_intel,
    ),
    "export": (
        "export dossier for BORESIGHT, CAISSON PoV, IRONFORGE SARIF 2.1.0, Bounty Report Studio, or SHEARWALL",
        "dossier",
        "cmd_export",
        _reg_export,
    ),
    "cvss": (
        "calculate exact FIRST.org CVSS v4.0 MacroVector score and qualitative severity",
        "cvss4",
        "cmd_cvss",
        _reg_cvss,
    ),
    "mcp": (
        "run zero-dependency JSON-RPC 2.0 stdio MCP server (2025-11-25 / 2025-06-18)",
        "mcp_server",
        "cmd_mcp",
        _reg_mcp,
    ),
    "parse-report": (
        "parse offline Trivy, Semgrep, Checkov, or SARIF 2.1.0 reports with SHA-256 caching and IPI fencing",
        "defensive_parsers",
        "cmd_parse_report",
        _reg_parse_report,
    ),
    "inspect-elf": (
        "pure-stdlib read-only ELF build-hardening inspector (PIE, NX, RELRO, Canary, CET/BTI)",
        "defensive_parsers",
        "cmd_inspect_elf",
        _reg_inspect_elf,
    ),
    "guide": ("find targeted reference playbooks by stage, domain, or query", "maintenance", "cmd_guide", _reg_guide),
    "completion": ("generate bash, zsh, or fish shell completions", "cli", "cmd_completion", _reg_completion),
}


def _collect_flags(reg_fn: RegisterFn) -> list[str]:
    import argparse

    tmp = argparse.ArgumentParser(add_help=False)
    _add_global_flags(tmp)
    reg_fn(tmp)
    flags: list[str] = []
    for action in tmp._actions:
        flags.extend(opt for opt in action.option_strings if opt.startswith("--"))
    return sorted(set(flags))


def generate_completion(shell: str) -> str:
    """Generate zero-dependency shell completion scripts directly from CLI specs."""
    commands = sorted(_COMMAND_SPECS)
    orch_actions = sorted(_ORCH_SPECS)
    cmd_flags = {
        name: _collect_flags(spec[3])
        for name, spec in _COMMAND_SPECS.items()
        if name != "orchestrate"
    }
    orch_flags = {name: _collect_flags(spec[1]) for name, spec in _ORCH_SPECS.items()}

    if shell == "bash":
        cases = []
        for cmd in commands:
            if cmd == "orchestrate":
                continue
            cases.append(f'        {cmd}) COMPREPLY=( $(compgen -W "{" ".join(cmd_flags[cmd])}" -- "$cur") ); return 0 ;;')
        orch_cases = [
            f'            {act}) COMPREPLY=( $(compgen -W "{" ".join(orch_flags[act])}" -- "$cur") ); return 0 ;;'
            for act in orch_actions
        ]
        return "\n".join(
            [
                "_metamorph_completions() {",
                '    local cur="${COMP_WORDS[COMP_CWORD]}"',
                '    if [[ ${COMP_CWORD} -eq 1 ]]; then',
                f'        COMPREPLY=( $(compgen -W "{" ".join(commands)} --version --help --quiet --verbose" -- "$cur") )',
                "        return 0",
                "    fi",
                '    local cmd="${COMP_WORDS[1]}"',
                '    if [[ "$cmd" == "orchestrate" ]]; then',
                '        if [[ ${COMP_CWORD} -eq 2 ]]; then',
                f'            COMPREPLY=( $(compgen -W "{" ".join(orch_actions)}" -- "$cur") )',
                "            return 0",
                "        fi",
                '        case "${COMP_WORDS[2]}" in',
                *orch_cases,
                "        esac",
                "        return 0",
                "    fi",
                '    case "$cmd" in',
                *cases,
                "    esac",
                "}",
                "complete -F _metamorph_completions metamorph",
            ]
        ) + "\n"

    if shell == "zsh":
        top_items = [
            f"        '{cmd}:{_COMMAND_SPECS[cmd][0].replace(chr(39), '')}'"
            for cmd in commands
        ]
        orch_items = [
            f"        '{act}:{_ORCH_SPECS[act][0].replace(chr(39), '')}'"
            for act in orch_actions
        ]
        return "\n".join(
            [
                "#compdef metamorph",
                "",
                "_metamorph() {",
                "    local -a commands orch_actions",
                "    commands=(",
                *top_items,
                "    )",
                "    orch_actions=(",
                *orch_items,
                "    )",
                "    if (( CURRENT == 2 )); then",
                "        _describe 'command' commands",
                '    elif [[ "${words[2]}" == "orchestrate" && CURRENT == 3 ]]; then',
                "        _describe 'orchestrate action' orch_actions",
                "    else",
                "        _files",
                "    fi",
                "}",
                'compdef _metamorph metamorph',
            ]
        ) + "\n"

    if shell == "fish":
        lines = [
            "# Fish completions for metamorph",
            "complete -c metamorph -f",
        ]
        for cmd in commands:
            desc = _COMMAND_SPECS[cmd][0].replace("'", "")
            lines.append(
                f"complete -c metamorph -n '__fish_use_subcommand' -a '{cmd}' -d '{desc}'"
            )
        for act in orch_actions:
            desc = _ORCH_SPECS[act][0].replace("'", "")
            lines.append(
                f"complete -c metamorph -n '__fish_seen_subcommand_from orchestrate' -a '{act}' -d '{desc}'"
            )
        return "\n".join(lines) + "\n"

    raise ValueError(f"unsupported shell: {shell}")


def cmd_completion(args: Any) -> int:
    print(generate_completion(str(args.shell)), end="")
    return 0


def _dispatch_lazy(mod_name: str, func_name: str, args: argparse.Namespace) -> int:
    mod = importlib.import_module(f"metamorph_lib.{mod_name}")
    handler: Callable[[Any], int] = getattr(mod, func_name)
    return int(handler(args) or 0)


def build_parser() -> argparse.ArgumentParser:
    """Build the complete CLI parser (used for --help and direct inspection)."""
    import argparse

    root_parser = argparse.ArgumentParser(
        prog="metamorph", description="zero-day metamorphosis operator CLI"
    )
    root_parser.add_argument(
        "-V", "--version", action="version", version="metamorph " + VERSION
    )
    _add_global_flags(root_parser)
    sub = root_parser.add_subparsers(dest="command", required=True)
    for cmd_name, (cmd_help, mod_name, func_name, reg_fn) in _COMMAND_SPECS.items():
        cmd_parser = sub.add_parser(cmd_name, help=cmd_help)
        _add_global_flags(cmd_parser)
        reg_fn(cmd_parser)
        cmd_parser.set_defaults(_mod=mod_name, _func=func_name)
    return root_parser


def _extract_leading_global_flags(argv: list[str]) -> tuple[list[str], bool, bool]:
    quiet = False
    verbose = False
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        if tok in ("-q", "--quiet"):
            quiet = True
            idx += 1
        elif tok in ("-v", "--verbose"):
            verbose = True
            idx += 1
        else:
            break
    return argv[idx:], quiet, verbose


def _parse_single_command(argv: list[str]) -> argparse.Namespace | None:
    """Fast-path: build only the requested subcommand's ArgumentParser instead of all 44."""
    import argparse

    if not argv:
        return None
    cmd_name = argv[0]
    spec = _COMMAND_SPECS.get(cmd_name)
    if spec is None:
        return None
    cmd_help, mod_name, func_name, reg_fn = spec

    if cmd_name == "orchestrate":
        if len(argv) < 2 or argv[1] not in _ORCH_SPECS:
            return None
        action_name = argv[1]
        act_help, act_reg = _ORCH_SPECS[action_name]
        act_parser = argparse.ArgumentParser(
            prog=f"metamorph orchestrate {action_name}", description=act_help
        )
        _add_global_flags(act_parser)
        act_reg(act_parser)
        ns = act_parser.parse_args(argv[2:])
        ns.command = "orchestrate"
        ns.action = action_name
        ns._mod = mod_name
        ns._func = func_name
        return ns

    cmd_parser = argparse.ArgumentParser(
        prog=f"metamorph {cmd_name}", description=cmd_help
    )
    _add_global_flags(cmd_parser)
    reg_fn(cmd_parser)
    ns = cmd_parser.parse_args(argv[1:])
    ns.command = cmd_name
    ns._mod = mod_name
    ns._func = func_name
    return ns


def main(argv: list[str] | None = None) -> int:
    argv_list = list(sys.argv[1:] if argv is None else argv)
    if len(argv_list) == 1 and argv_list[0] in ("--version", "-V"):
        print("metamorph " + VERSION)
        return 0
    rest, lead_quiet, lead_verbose = _extract_leading_global_flags(argv_list)
    if len(rest) == 1 and rest[0] in ("--version", "-V"):
        print("metamorph " + VERSION)
        return 0
    args = _parse_single_command(rest)
    if args is None:
        args = build_parser().parse_args(argv_list)

    quiet = bool(lead_quiet or getattr(args, "quiet", False))
    verbose = bool(lead_verbose or getattr(args, "verbose", False))
    if quiet or verbose or args._mod != "cli":
        from . import config

        config.VERBOSITY = -1 if quiet else (1 if verbose else 0)

    if args.command == "init" and not args.name:
        from pathlib import Path

        args.name = Path(args.dir).resolve().name
    return _dispatch_lazy(args._mod, args._func, args)


if __name__ == "__main__":
    raise SystemExit(main())
