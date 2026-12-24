"""Shared configuration, constants, and typed contracts for METAMORPH."""

from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NoReturn, TypedDict

VERSION = "2.5.0"
SCRIPT_PATH = Path(__file__).resolve().parent.parent / "metamorph.py"


def _resolve_root() -> Path:
    """Locate the skill root containing assets/templates and references.

    Checks the checkout / bootstrap layout first (`skills/metamorph`), then
    falls back to installed wheel data under `<prefix>/share/metamorph`.
    """
    checkout_root = SCRIPT_PATH.parent.parent
    if (checkout_root / "assets" / "templates").is_dir():
        return checkout_root
    candidates: list[Path] = [
        Path(sys.prefix) / "share" / "metamorph",
        Path(sys.base_prefix) / "share" / "metamorph",
    ]
    resolved_file = Path(__file__).resolve()
    if len(resolved_file.parents) > 4:
        candidates.append(resolved_file.parents[4] / "share" / "metamorph")
    for candidate in candidates:
        if (candidate / "assets" / "templates").is_dir():
            return candidate
    return checkout_root


ROOT = _resolve_root()
REPO_ROOT = ROOT.parent.parent
TEMPLATES = ROOT / "assets" / "templates"
CACHE = Path(os.environ.get("METAMORPH_CACHE", str(Path.home() / ".cache" / "metamorph")))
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


def die(msg: str, code: int = 1) -> NoReturn:
    """Emit an error message to stderr and exit with `code`."""
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(code)
