"""Python-3.9-compatible typed domain models, protocols, and value objects for METAMORPH."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, TypedDict, runtime_checkable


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


class TokenUsage(TypedDict, total=False):
    input_tokens: int
    output_tokens: int
    total_tokens: int
    estimated_cost_usd: float


class HandoffEntry(TypedDict):
    at: str
    stage: str
    summary: str
    evidence: str
    open_questions: str


class AgentRunRecord(TypedDict, total=False):
    at: str
    role: str
    stage: str
    goal: str
    exit: int
    steps: int
    finished: bool
    error: str | None
    ready: bool
    transcript: str
    usage: TokenUsage
    cost_usd: float
    elapsed_s: float


class ExposureSummary(TypedDict):
    events: int
    window_fill: float
    mean_dt_s: float
    std_dt_s: float
    cv_dt: float
    min_dt_s: float
    max_dt_s: float
    novel_path_ratio: float
    static_ratio: float
    referer_ratio: float
    cookie_ratio: float
    post_ratio: float
    api_ratio: float
    auth_ratio: float
    query_auth_ratio: float
    ua_switch_ratio: float
    mean_sec_fetch_coherence: float
    mean_path_entropy: float
    max_burst_10s: int
    status_4xx_ratio: float


class TrapPageSummary(TypedDict, total=False):
    url: str
    final_url: str | None
    status: int | None
    headers: dict[str, str]
    body_sha256: str
    body_len: int
    body_excerpt: str
    words: int
    links: list[str]
    hidden_links: list[str]
    hidden_nodes: list[str]
    comments: list[str]
    jsonld_scripts: list[str]
    error: str | None


class TrapReport(TypedDict, total=False):
    schema: str
    generated_at: str
    url: str
    origin: str
    redirected_origin: str
    probes_skipped: bool
    warnings: list[str]
    score: int
    verdict: str
    error: str
    findings: list[TrapFinding]
    robots: dict[str, Any]
    probes: dict[str, dict[str, Any]]
    pages: list[TrapPageSummary]


class ChainLink(TypedDict, total=False):
    id: str
    layer: str
    boundary: str
    primitive: str
    consumer: str
    mitigations: list[dict[str, Any]]
    detection: str
    reliability: float


class ChainSpec(TypedDict, total=False):
    schema: str
    links: list[ChainLink]
    edges: list[list[str]]


class StealthPlan(TypedDict, total=False):
    schema: str
    generated_at: str
    seed: int | None
    persona: dict[str, Any]
    limits: dict[str, Any]
    entropy: dict[str, Any]
    window_budget: dict[str, Any]
    rotation_policy: dict[str, Any]
    behavior_chain: list[dict[str, Any]]
    phases: list[dict[str, Any]]
    invariants: list[str]
    verdict: str
    reasons: list[str]


class DossierManifest(TypedDict, total=False):
    schema: str
    name: str
    profile: str
    created: str
    tool_version: str
    target: dict[str, Any]
    stages: dict[str, str]
    artifacts: list[dict[str, Any]]
    verdict: dict[str, Any]
    exploit: dict[str, Any]
    history: list[dict[str, Any]]


class ReferenceEntry(TypedDict, total=False):
    file: str
    title: str
    group: str
    stages: list[str]
    domains: list[str]
    words: int
    summary: str
    load_when: str
    cli_commands: list[str]


class GateExplanation(TypedDict):
    gate: str
    stage: str
    strict_only: bool
    required_files: list[str]
    checks: list[str]
    schema_or_regex: str
    minimal_snippet: str


@dataclass(frozen=True)
class RetryPolicy:
    """Retry, backoff, jitter, and circuit-breaker policy for HTTP callers."""

    max_retries: int = 3
    base_delay_s: float = 0.25
    max_delay_s: float = 30.0
    jitter_ratio: float = 0.25
    retry_statuses: frozenset[int] = frozenset({429, 500, 502, 503, 504, 529})
    circuit_threshold: int = 5
    circuit_cooldown_s: float = 30.0


@dataclass(frozen=True)
class NormalizedUsage:
    """Provider-agnostic token and cost accounting."""

    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0

    def add(self, other: NormalizedUsage) -> NormalizedUsage:
        return NormalizedUsage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            total_tokens=self.total_tokens + other.total_tokens,
            estimated_cost_usd=round(self.estimated_cost_usd + other.estimated_cost_usd, 6),
        )

    def to_dict(self) -> TokenUsage:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "estimated_cost_usd": round(self.estimated_cost_usd, 6),
        }


@dataclass(frozen=True)
class ResolvedEndpoint:
    """Validated, DNS-pinned connection target."""

    scheme: str
    host: str
    port: int
    pinned_ip: str
    family: int


class BudgetExceededError(RuntimeError):
    """Raised when an agent or swarm exceeds its time or cost ceiling."""


@runtime_checkable
class CliNamespace(Protocol):
    """Structural typing protocol for argparse CLI namespaces."""

    command: str
