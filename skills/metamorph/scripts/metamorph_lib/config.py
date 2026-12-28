"""Shared configuration, constants, and typed contracts for METAMORPH."""

from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NoReturn, TypedDict

VERSION = "3.4.0"
SCRIPT_PATH = Path(__file__).resolve().parent.parent / "metamorph.py"
VERBOSITY: int = 0


def _resolve_root() -> Path:
    """Locate the skill root containing assets/templates and references.

    Search order:
    1. Checkout / bootstrap layout (`SCRIPT_PATH.parent.parent`).
    2. Bundled wheel package data (`metamorph_lib/_skill_data`).
    3. Installed wheel `sysconfig.get_path("data") / "share/metamorph"` (and prefix fallbacks).
    4. User-base install `site.USER_BASE / "share/metamorph"` (and legacy parent fallback).
    """
    checkout_root = SCRIPT_PATH.parent.parent
    if (checkout_root / "assets" / "templates").is_dir():
        return checkout_root

    pkg_dir = Path(__file__).resolve().parent
    bundled_root = pkg_dir / "_skill_data"
    if (bundled_root / "assets" / "templates").is_dir():
        return bundled_root

    import site
    import sysconfig

    candidates: list[Path] = []
    data_path = sysconfig.get_path("data")
    if data_path:
        candidates.append(Path(data_path) / "share" / "metamorph")
    candidates.extend(
        [
            Path(sys.prefix) / "share" / "metamorph",
            Path(sys.base_prefix) / "share" / "metamorph",
        ]
    )
    user_base = site.getuserbase()
    if user_base:
        candidates.append(Path(user_base) / "share" / "metamorph")
    resolved_file = Path(__file__).resolve()
    if len(resolved_file.parents) > 4:
        candidates.append(resolved_file.parents[4] / "share" / "metamorph")
    for candidate in candidates:
        if (candidate / "assets" / "templates").is_dir():
            return candidate
    return checkout_root


def cli_command(*args: str) -> tuple[list[str], dict[str, str]]:
    """Return (argv, env) invoking `python -m metamorph_lib` reliably in checkout, wheel, and --target installs."""
    py_prefix = [sys.executable, "-B"] if sys.dont_write_bytecode else [sys.executable]
    argv = [*py_prefix, "-m", "metamorph_lib", *args]
    env = dict(os.environ)
    pkg_parent = str(Path(__file__).resolve().parent.parent)
    existing_py_path = env.get("PYTHONPATH", "")
    parts = [p for p in existing_py_path.split(os.pathsep) if p]
    if pkg_parent not in parts:
        env["PYTHONPATH"] = os.pathsep.join([pkg_parent, *parts]) if parts else pkg_parent
    return argv, env


ROOT = _resolve_root()
REPO_ROOT = ROOT.parent.parent
TEMPLATES = ROOT / "assets" / "templates"
CACHE = Path(os.environ.get("METAMORPH_CACHE") or str(Path.home() / ".cache" / "metamorph"))
UA = f"metamorph/{VERSION} (authorized vulnerability research)"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

STAGES: list[tuple[str, str]] = [
    ("M", "Map"),
    ("E", "Enumerate"),
    ("T", "Trace"),
    ("A", "Analyze"),
    ("M2", "Model"),
    ("O", "Observe"),
    ("R", "Rule out"),
    ("P", "Prepare"),
    ("H", "Harden"),
]
STAGE_KEYS: frozenset[str] = frozenset(k for k, _ in STAGES)

STAGE_GATES: dict[str, list[str]] = {
    "M": ["manifest", "scope", "map", "traps"],
    "E": ["intel"],
    "T": ["provenance"],
    "A": ["rootcause"],
    "M2": ["hypotheses"],
    "O": ["validation", "reliability", "chain"],
    "R": ["novelty"],
    "P": ["disclosure", "weapon", "cvss"],
    "H": ["harden"],
}

DEFAULT_ROLES: dict[str, dict[str, Any]] = {
    "planner": {"stages": ["M", "R"], "budget_minutes": 30},
    "intel": {"stages": ["E"], "budget_minutes": 45},
    "tracer": {"stages": ["T"], "budget_minutes": 30},
    "analyst": {"stages": ["A", "M2"], "budget_minutes": 60},
    "exploiter": {"stages": ["O"], "budget_minutes": 90},
    "scribe": {"stages": ["P", "H"], "budget_minutes": 45},
    "verifier": {"stages": [], "budget_minutes": 20, "veto": True},
}

PROVIDERS: dict[str, dict[str, Any]] = {
    "openai": {
        "api": "openai",
        "default_base": "https://api.openai.com/v1",
        "key_env": ("METAMORPH_API_KEY", "OPENAI_API_KEY"),
        "model_env": ("METAMORPH_MODEL", "OPENAI_MODEL"),
        "base_env": ("METAMORPH_BASE_URL", "OPENAI_BASE_URL"),
    },
    "anthropic": {
        "api": "anthropic",
        "default_base": "https://api.anthropic.com",
        "key_env": ("METAMORPH_API_KEY", "ANTHROPIC_API_KEY"),
        "model_env": ("METAMORPH_MODEL", "ANTHROPIC_MODEL"),
        "base_env": ("METAMORPH_BASE_URL", "ANTHROPIC_BASE_URL"),
    },
    "ollama": {
        "api": "openai",
        "default_base": "http://localhost:11434/v1",
        "key_env": ("METAMORPH_API_KEY",),
        "model_env": ("METAMORPH_MODEL", "OLLAMA_MODEL"),
        "base_env": ("METAMORPH_BASE_URL", "OLLAMA_BASE_URL"),
    },
    "asmie": {
        "api": "openai",
        "default_base": "http://127.0.0.1:8080/v1",
        "key_env": ("METAMORPH_API_KEY", "ASMIE_API_KEY"),
        "model_env": ("METAMORPH_MODEL", "ASMIE_MODEL"),
        "base_env": ("METAMORPH_BASE_URL", "ASMIE_BASE_URL"),
    },
    "boresight": {
        "api": "openai",
        "default_base": "http://127.0.0.1:8787/v1",
        "key_env": ("METAMORPH_API_KEY", "BORESIGHT_API_KEY"),
        "model_env": ("METAMORPH_MODEL", "BORESIGHT_MODEL"),
        "base_env": ("METAMORPH_BASE_URL", "BORESIGHT_BASE_URL"),
    },
    "lmstudio": {
        "api": "openai",
        "default_base": "http://localhost:1234/v1",
        "key_env": ("METAMORPH_API_KEY", "LMSTUDIO_API_KEY"),
        "model_env": ("METAMORPH_MODEL", "LMSTUDIO_MODEL"),
        "base_env": ("METAMORPH_BASE_URL", "LMSTUDIO_BASE_URL"),
    },
    "openrouter": {
        "api": "openai",
        "default_base": "https://openrouter.ai/api/v1",
        "key_env": ("METAMORPH_API_KEY", "OPENROUTER_API_KEY"),
        "model_env": ("METAMORPH_MODEL", "OPENROUTER_MODEL"),
        "base_env": ("METAMORPH_BASE_URL", "OPENROUTER_BASE_URL"),
    },
    "venice": {
        "api": "openai",
        "default_base": "https://api.venice.ai/api/v1",
        "key_env": ("METAMORPH_API_KEY", "VENICE_API_KEY"),
        "model_env": ("METAMORPH_MODEL", "VENICE_MODEL"),
        "base_env": ("METAMORPH_BASE_URL", "VENICE_BASE_URL"),
    },
}

TEMPLATE_FILES: list[str] = [
    "00-scope.md",
    "target-map.json",
    "cve-map.json",
    "poc-digest.md",
    "poc-provenance.json",
    "root-cause.md",
    "hypotheses.json",
    "lateral-log.md",
    "chain.json",
    "lab-validation.md",
    "novelty-dossier.md",
    "weaponization.md",
    "cve-request.json",
    "advisory.md",
    "detection.md",
    "retro.md",
]

# Maps template filenames whose init destination lives in a subdirectory.
TEMPLATE_SUBDIRS: dict[str, str] = {
    "detection.md": "detection",
    "advisory.md": "disclosure",
}

PLACEHOLDER_RE = re.compile(
    r"REPLACE"
    r"|CVE-YYYY-NNNNN"
    r"|<REPLACE"
    r"|<one paragraph"
    r"|<Vendor>|<Product>|<CVE-|<version>|<ranges>|<evidence>"
    r"|<artifact name>|<source>|<dir>|<hash>"
    r"|<yes/no(?:/unknown)?>|<date>|<list>|<method>|<reason>|<pcap path>"
    r"|<component>|<raw [a-z]|<exact ranges|<vendor CNA|<specific CVE"
    r"|<name/handle>|<CVSS |<build hash|<file>|<change made>"
    r"|\{\{\s*[A-Za-z0-9_.-]+\s*\}\}"
)

NOVELTY_SOURCES_MIN = 3
NOVELTY_ROWS_MIN = 6
MIN_REFERENCE_PLAYBOOKS = 33

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")

# Governance and audit files that agent write_file must never overwrite.
PROTECTED_DOSSIER_FILES: frozenset[str] = frozenset({
    "00-scope.md",
    "dossier.json",
    "orchestration.json",
    "trap-preflight.json",
    "memory.jsonl",
    "memory.archive.jsonl",
    "agents.jsonl",
    "handoffs.jsonl",
    "verifier-report.json",
})

# Environment variables stripped before agent shell execution.
SECRET_ENV_NAMES: frozenset[str] = frozenset({
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "METAMORPH_API_KEY",
    "OPENROUTER_API_KEY",
    "VENICE_API_KEY",
    "LMSTUDIO_API_KEY",
    "ASMIE_API_KEY",
    "BORESIGHT_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "HF_TOKEN",
    "HUGGINGFACE_HUB_TOKEN",
    "DOCKER_PASSWORD",
    "AZURE_CLIENT_SECRET",
    "GOOGLE_APPLICATION_CREDENTIALS",
})
SECRET_ENV_PREFIXES: tuple[str, ...] = ("AWS_", "GCP_", "AZURE_")
SECRET_ENV_SUFFIXES: tuple[str, ...] = (
    "_API_KEY",
    "_SECRET",
    "_TOKEN",
    "_PASSWORD",
    "_PRIVATE_KEY",
    "_CREDENTIAL",
    "_CREDENTIALS",
)


# Strict environment allowlist for sandboxed agent shell execution.
SAFE_ENV_ALLOWLIST: frozenset[str] = frozenset({
    "PATH",
    "HOME",
    "USER",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "LANG",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "PYTHONPATH",
    "VIRTUAL_ENV",
    "PYTHONDONTWRITEBYTECODE",
})
SAFE_ENV_PREFIXES: tuple[str, ...] = ("LC_",)

__all__ = [
    "CACHE",
    "CVE_ID_RE",
    "DEFAULT_ROLES",
    "GIT_SHA_RE",
    "GateResult",
    "KEV_URL",
    "MIN_REFERENCE_PLAYBOOKS",
    "NOVELTY_ROWS_MIN",
    "NOVELTY_SOURCES_MIN",
    "PLACEHOLDER_RE",
    "PROTECTED_DOSSIER_FILES",
    "PROVIDERS",
    "ProviderConfig",
    "REPO_ROOT",
    "ROOT",
    "SAFE_ENV_ALLOWLIST",
    "SAFE_ENV_PREFIXES",
    "SCRIPT_PATH",
    "SECRET_ENV_NAMES",
    "SECRET_ENV_PREFIXES",
    "SECRET_ENV_SUFFIXES",
    "SHA256_RE",
    "STAGES",
    "STAGE_GATES",
    "STAGE_KEYS",
    "StageRow",
    "TEMPLATES",
    "TEMPLATE_FILES",
    "TEMPLATE_SUBDIRS",
    "TrapFinding",
    "UA",
    "VERBOSITY",
    "VERSION",
    "cli_command",
    "die",
    "has_placeholder",
    "log_verbose",
    "log_warn",
    "now_iso",
]


class GateResult(TypedDict):
    gate: str
    ok: bool
    detail: str


class StageRow(TypedDict):
    key: str
    name: str
    status: str
    ready: bool
    missing: list[str]


class ProviderConfig(TypedDict):
    provider: str
    api: str
    base_url: str
    model: str
    api_key: str | None


class TrapFinding(TypedDict):
    kind: str
    detail: str
    points: int


def now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 Z format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def has_placeholder(text: str | None) -> bool:
    """Return True when text still contains unfilled template placeholders."""
    return bool(PLACEHOLDER_RE.search(text or ""))


def log_verbose(msg: str) -> None:
    """Emit diagnostic details to stderr when --verbose is active."""
    if VERBOSITY > 0:
        print(f"[verbose] {msg}", file=sys.stderr)


def log_warn(msg: str) -> None:
    """Emit a warning to stderr unless --quiet is active."""
    if VERBOSITY >= 0:
        print(f"warning: {msg}", file=sys.stderr)


def die(msg: str, code: int = 1) -> NoReturn:
    """Emit an error message to stderr and exit with `code`."""
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(code)
