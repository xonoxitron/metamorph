"""Lazy-loading CLI argument parser and command dispatcher for METAMORPH."""

from __future__ import annotations

import argparse
import importlib
import sys
from collections.abc import Callable
from pathlib import Path

from . import config

RegisterFn = Callable[[argparse.ArgumentParser], None]


def _add_provider_auth_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--model")
    p.add_argument("--base-url")
    p.add_argument(
        "--api-key",
        help="deprecated (exposes secret in process list); prefer env vars or --api-key-file",
    )
    p.add_argument("--api-key-file", help="path to file containing the provider API key")


def _reg_init(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--name", default=None)
    p.add_argument("--force", action="store_true")


def _reg_validate(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--strict", action="store_true")


def _reg_status(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--json", action="store_true")


def _reg_next(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")


def _reg_run(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--all", action="store_true")
    p.add_argument("--dry-run", action="store_true")


def _reg_variant(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--path", required=True)
    p.add_argument("--query", help="literal or regex (with --regex)")
    p.add_argument("--regex", action="store_true")
    p.add_argument("--extensions", help="comma-separated, e.g. c,h,py")
    p.add_argument("--max-files", type=int, default=200)
    p.add_argument("--json", action="store_true")


def _reg_eval(p: argparse.ArgumentParser) -> None:
    p.add_argument("--min-score", type=int, default=90)
    p.add_argument("--json", action="store_true")
    p.add_argument("--out")


def _reg_trap(p: argparse.ArgumentParser) -> None:
    p.add_argument("url")
    p.add_argument("--crawl", type=int, default=1)
    p.add_argument("--timeout", type=int, default=15)
    p.add_argument("--out")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-trap", action="store_true")
    p.add_argument(
        "--block-private",
        action="store_true",
        help="block private/loopback IP destinations",
    )


def _reg_trap_bypass(p: argparse.ArgumentParser) -> None:
    p.add_argument("url", nargs="?")
    p.add_argument("--report", help="existing trap-report JSON instead of a live scan")
    p.add_argument("--crawl", type=int, default=1)
    p.add_argument("--timeout", type=int, default=15)
    p.add_argument("--out")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-uncovered", action="store_true")
    p.add_argument(
        "--block-private",
        action="store_true",
        help="block private/loopback IP destinations",
    )


def _reg_stealth(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument(
        "--seed",
        type=int,
        default=None,
        help="reproducible chain seed; omit for unpredictable",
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
    p.add_argument("--out")
    p.add_argument("--json", action="store_true")


def _reg_exposure(p: argparse.ArgumentParser) -> None:
    p.add_argument("--log", help="JSONL session log, one request per line")
    p.add_argument("--plan", help="stealth-plan.json: score the planned chain")
    p.add_argument("--out")
    p.add_argument("--json", action="store_true")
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
        help="leading zero bits (1..256); parsed from JSON when omitted",
    )
    p.add_argument("--from-file", help="challenge JSON file (or '-' for stdin)")
    p.add_argument("--nonce", help="nonce to verify instead of solving")
    p.add_argument("--verify", action="store_true")
    p.add_argument(
        "--nonce-format",
        choices=["decimal", "hex"],
        default="decimal",
        help="nonce encoding (default: decimal starting at 0)",
    )
    p.add_argument("--max-attempts", type=int, default=1 << 24)
    p.add_argument("--out")
    p.add_argument("--json", action="store_true")


def _reg_preflight(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--crawl", type=int, default=1)
    p.add_argument("--timeout", type=int, default=10)
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-trap", action="store_true")
    p.add_argument("--block-private", action="store_true")


def _reg_sentinel_watch(p: argparse.ArgumentParser) -> None:
    p.add_argument("config", nargs="?", default="sentinel-watch.json")
    p.add_argument("--repo")
    p.add_argument("--init", action="store_true")
    p.add_argument("--force", action="store_true", help="with --init, reset existing baselines")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--check", action="store_true")
    p.add_argument("--include-docs", action="store_true")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--loop", type=int, default=1)
    p.add_argument("--interval", type=int, default=3600)
    p.add_argument("--api-url", default="https://api.github.com")
    p.add_argument("--token-env", default="GITHUB_TOKEN")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out")


def _reg_chain(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--min-reliability", type=float, default=0.5)
    p.add_argument("--json", action="store_true")


def _reg_hypotheses(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--status")
    p.add_argument("--top", type=int, default=20)
    p.add_argument("--json", action="store_true")


def _reg_verify(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--min-reliability", type=float, default=0.5)
    p.add_argument("--json", action="store_true")
    out_group = p.add_mutually_exclusive_group()
    out_group.add_argument(
        "--out",
        help="write verifier report to a custom path instead of <dir>/verifier-report.json",
    )
    out_group.add_argument(
        "--no-write",
        action="store_true",
        help="do not write verifier-report.json to disk",
    )


def _reg_memory(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--add", nargs=2, metavar=("KIND", "TEXT"))
    p.add_argument("--query")
    p.add_argument("--kind")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--json", action="store_true")


def _reg_distill(p: argparse.ArgumentParser) -> None:
    p.add_argument("path")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--check", action="store_true")
    p.add_argument("--max-memory", type=int, default=200)
    p.add_argument("--max-ref-lines", type=int, default=400)
    p.add_argument("--max-ref-words", type=int, default=2500)
    p.add_argument("--out")
    p.add_argument("--json", action="store_true")


def _reg_evolve(p: argparse.ArgumentParser) -> None:
    p.add_argument("path")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--min-score", type=int, default=90)
    p.add_argument("--max-memory", type=int, default=200)
    p.add_argument("--max-ref-lines", type=int, default=400)
    p.add_argument("--max-ref-words", type=int, default=2500)
    p.add_argument("--out")
    p.add_argument("--json", action="store_true")


def _reg_fetch(p: argparse.ArgumentParser) -> None:
    p.add_argument("url")
    p.add_argument("--out", required=True)
    p.add_argument("--timeout", type=int, default=30)
    p.add_argument("--max-bytes", type=int, default=50 * 1024 * 1024)
    p.add_argument("--block-private", action="store_true")


def _reg_lint(p: argparse.ArgumentParser) -> None:
    p.add_argument("path")
    p.add_argument("--fail-on", choices=["none", "suspicious", "malicious"], default="none")


def _reg_query(p: argparse.ArgumentParser) -> None:
    p.add_argument("--cve")
    p.add_argument("--purl")
    p.add_argument("--version")
    p.add_argument("--refresh", action="store_true")
    p.add_argument("--max-chars", type=int, default=6000)


def _reg_render(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--template", required=True)
    p.add_argument("--output")


def _reg_score(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")


def _reg_doctor(p: argparse.ArgumentParser) -> None:
    pass


def _reg_audit(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--min-score", type=int, default=90)
    p.add_argument("--json", action="store_true")


def _reg_kev(p: argparse.ArgumentParser) -> None:
    p.add_argument("--vendor")
    p.add_argument("--product")
    p.add_argument("--cve")
    p.add_argument("--related", help="expand around one KEV CVE")
    p.add_argument("--ransomware", action="store_true")
    p.add_argument("--since", help="dateAdded >= YYYY-MM-DD")
    p.add_argument("--limit", type=int, default=25)
    p.add_argument("--json", action="store_true")
    p.add_argument("--refresh", action="store_true")


# --- orchestrate sub-actions -------------------------------------------------


def _reg_orch_init(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--force", action="store_true")


def _reg_orch_status(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--json", action="store_true")


def _reg_orch_claim(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--role", required=True)
    p.add_argument("--stage")
    p.add_argument("--lease", type=int, default=120)


def _reg_orch_release(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--role", required=True)
    p.add_argument("--status", default="idle")


def _reg_orch_handoff(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--from", dest="from_role", required=True)
    p.add_argument("--to", dest="to_role", required=True)
    p.add_argument("--stage", required=True)
    p.add_argument("--summary", required=True)
    p.add_argument("--evidence")
    p.add_argument("--open-questions", help="open questions carried to the receiving role")


def _reg_orch_next(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")


def _reg_orch_prompt(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--role", required=True)
    p.add_argument("--stage", required=True)


def _reg_orch_providers(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true")


def _reg_orch_ping(p: argparse.ArgumentParser) -> None:
    p.add_argument("--provider", default="openai", choices=sorted(config.PROVIDERS))
    _add_provider_auth_args(p)
    p.add_argument("--timeout", type=int, default=60)


def _reg_orch_agent(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--role", required=True)
    p.add_argument("--stage")
    p.add_argument("--goal", required=True)
    p.add_argument("--provider", required=True, choices=sorted(config.PROVIDERS))
    _add_provider_auth_args(p)
    p.add_argument("--temperature", type=float, default=0.3)
    p.add_argument("--max-tokens", type=int, default=4096)
    p.add_argument("--max-steps", type=int, default=10)
    p.add_argument("--allow-run", action="store_true")
    p.add_argument("--timeout", type=int, default=600)
    p.add_argument("--system")
    p.add_argument(
        "--no-trap-preflight", dest="trap_preflight", action="store_false", default=True
    )


def _reg_orch_swarm(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--goal", required=True)
    p.add_argument("--roles")
    p.add_argument("--workers", type=int, default=3)
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--provider", required=True, choices=sorted(config.PROVIDERS))
    _add_provider_auth_args(p)
    p.add_argument("--temperature", type=float, default=0.3)
    p.add_argument("--max-tokens", type=int, default=4096)
    p.add_argument("--max-steps", type=int, default=10)
    p.add_argument("--allow-run", action="store_true")
    p.add_argument("--timeout", type=int, default=600)
    p.add_argument(
        "--no-trap-preflight", dest="trap_preflight", action="store_false", default=True
    )
    p.add_argument("--dry-run", action="store_true")


def _reg_orch_run(p: argparse.ArgumentParser) -> None:
    p.add_argument("dir")
    p.add_argument("--role", required=True)
    p.add_argument("--stage")
    p.add_argument("--cmd")
    p.add_argument("--provider", choices=sorted(config.PROVIDERS))
    _add_provider_auth_args(p)
    p.add_argument("--temperature", type=float, default=0.4)
    p.add_argument("--max-tokens", type=int, default=4096)
    p.add_argument("--shell", action="store_true")
    p.add_argument("--lease", type=int, default=120)
    p.add_argument("--timeout", type=int, default=3600)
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
        reg_fn(sub_p)


# Maps command -> (help_text, module_name, handler_name, register_fn)
_COMMAND_SPECS: dict[str, tuple[str, str, str, RegisterFn]] = {
    "init": ("scaffold a dossier", "dossier", "cmd_init", _reg_init),
    "validate": ("enforce stage gates", "dossier", "cmd_validate", _reg_validate),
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
}


def _dispatch_lazy(mod_name: str, func_name: str, args: argparse.Namespace) -> int:
    mod = importlib.import_module(f"metamorph_lib.{mod_name}")
    handler: Callable[[argparse.Namespace], int] = getattr(mod, func_name)
    return int(handler(args) or 0)


def build_parser() -> argparse.ArgumentParser:
    """Build the complete CLI parser (used for --help and direct inspection)."""
    root_parser = argparse.ArgumentParser(
        prog="metamorph", description="zero-day metamorphosis operator CLI"
    )
    root_parser.add_argument(
        "-V", "--version", action="version", version="metamorph " + config.VERSION
    )
    sub = root_parser.add_subparsers(dest="command", required=True)
    for cmd_name, (cmd_help, mod_name, func_name, reg_fn) in _COMMAND_SPECS.items():
        cmd_parser = sub.add_parser(cmd_name, help=cmd_help)
        reg_fn(cmd_parser)
        cmd_parser.set_defaults(_mod=mod_name, _func=func_name)
    return root_parser


def _parse_single_command(argv: list[str]) -> argparse.Namespace | None:
    """Fast-path: build only the requested subcommand's ArgumentParser instead of all 42."""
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
    reg_fn(cmd_parser)
    ns = cmd_parser.parse_args(argv[1:])
    ns.command = cmd_name
    ns._mod = mod_name
    ns._func = func_name
    return ns


def main(argv: list[str] | None = None) -> int:
    argv_list = list(sys.argv[1:] if argv is None else argv)
    if len(argv_list) == 1 and argv_list[0] in ("--version", "-V"):
        print("metamorph " + config.VERSION)
        return 0
    args = _parse_single_command(argv_list)
    if args is None:
        args = build_parser().parse_args(argv_list)
    if args.command == "init" and not args.name:
        args.name = Path(args.dir).resolve().name
    return _dispatch_lazy(args._mod, args._func, args)


if __name__ == "__main__":
    raise SystemExit(main())
