"""Unified OpenAI-compatible and Anthropic LLM provider transport and tool schemas."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import stat
import urllib.error
from pathlib import Path
from typing import Any

from . import config, io_utils, models

_PROVIDER_MAX_BYTES = 16 * 1024 * 1024
_API_KEY_MAX_BYTES = 4096
_PROVIDER_BREAKER = io_utils.CircuitBreaker(threshold=5, cooldown_s=30.0)
_PROVIDER_RETRY = models.RetryPolicy(max_retries=2, base_delay_s=0.1, max_delay_s=10.0)
_LOCAL_FREE_PROVIDERS: frozenset[str] = frozenset({"ollama", "lmstudio", "asmie", "boresight"})

# Conservative baseline per-1M-token USD estimates (overridable via METAMORPH_*_COST_PER_M).
_DEFAULT_COST_PER_M: tuple[tuple[str, float, float], ...] = (
    ("claude-3-5-haiku", 0.80, 4.00),
    ("claude-haiku", 0.80, 4.00),
    ("claude-sonnet", 3.00, 15.00),
    ("claude-opus", 15.00, 75.00),
    ("gpt-4o-mini", 0.15, 0.60),
    ("gpt-4o", 2.50, 10.00),
    ("o3-mini", 1.10, 4.40),
    ("o1", 15.00, 60.00),
)


class ProviderError(Exception):
    """Raised on provider configuration, HTTP, or response parsing errors."""


def _first_env(names: tuple[str, ...]) -> str | None:
    for name in names:
        value = os.environ.get(name)
        if value:
            return value
    return None


def _cost_rates_for_model(model: str, provider: str = "") -> tuple[float, float]:
    env_in = os.environ.get("METAMORPH_INPUT_COST_PER_M")
    env_out = os.environ.get("METAMORPH_OUTPUT_COST_PER_M")
    if env_in and env_out:
        try:
            return max(0.0, float(env_in)), max(0.0, float(env_out))
        except ValueError:
            pass
    if provider.strip().lower() in _LOCAL_FREE_PROVIDERS:
        return 0.0, 0.0
    model_lo = model.lower()
    for prefix, in_rate, out_rate in _DEFAULT_COST_PER_M:
        if prefix in model_lo:
            return in_rate, out_rate
    return 1.0, 3.0


def normalize_usage(
    raw_usage: dict[str, Any] | None, *, model: str = "", provider: str = ""
) -> models.NormalizedUsage:
    """Normalize OpenAI and Anthropic token usage dicts into uniform counts and USD estimate."""
    if not isinstance(raw_usage, dict):
        return models.NormalizedUsage()

    def _to_int(val: Any) -> int:
        if isinstance(val, bool) or val is None:
            return 0
        try:
            return max(0, int(val))
        except (TypeError, ValueError):
            return 0

    in_tok = _to_int(raw_usage.get("input_tokens")) or _to_int(raw_usage.get("prompt_tokens"))
    out_tok = _to_int(raw_usage.get("output_tokens")) or _to_int(
        raw_usage.get("completion_tokens")
    )
    total_tok = _to_int(raw_usage.get("total_tokens")) or (in_tok + out_tok)
    in_rate, out_rate = _cost_rates_for_model(model, provider=provider)
    est_cost = (in_tok * in_rate + out_tok * out_rate) / 1_000_000.0
    return models.NormalizedUsage(
        input_tokens=in_tok,
        output_tokens=out_tok,
        total_tokens=total_tok,
        estimated_cost_usd=round(est_cost, 6),
    )


def resolve_api_key(
    api_key: str | None = None, api_key_file: str | None = None
) -> str | None:
    """Resolve an explicit CLI API key, preferring --api-key-file and checking POSIX permissions."""
    if api_key_file:
        key_path = Path(api_key_file)
        try:
            st = os.lstat(key_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ProviderError(
                    f"--api-key-file must be a regular non-symlink file: {api_key_file}"
                )
            if os.name == "posix" and (st.st_mode & 0o077):
                config.log_warn(
                    f"--api-key-file {api_key_file} has overly permissive mode "
                    f"{oct(st.st_mode & 0o777)}; run chmod 600"
                )
            raw_bytes, truncated = io_utils.read_bounded_bytes(key_path, _API_KEY_MAX_BYTES)
            if truncated:
                raise ProviderError(
                    f"--api-key-file exceeds {_API_KEY_MAX_BYTES} bytes: {api_key_file}"
                )
            key = raw_bytes.decode("utf-8").strip()
        except OSError as exc:
            raise ProviderError(f"cannot read --api-key-file {api_key_file}: {exc}") from exc
        if not key:
            raise ProviderError(f"--api-key-file is empty: {api_key_file}")
        return key
    if api_key:
        config.log_warn(
            "--api-key is deprecated and exposes credentials in process listings; "
            "use environment variables or --api-key-file instead"
        )
        return api_key
    return None


def resolve_provider(
    provider: str,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    api_key_file: str | None = None,
) -> config.ProviderConfig:
    if provider not in config.PROVIDERS:
        choices = ", ".join(sorted(config.PROVIDERS))
        raise ProviderError(f"unknown provider: {provider} (choose {choices})")
    meta = config.PROVIDERS[provider]
    resolved_base = base_url or _first_env(meta["base_env"]) or meta["default_base"]
    resolved_model = model or _first_env(meta["model_env"])
    explicit_key = resolve_api_key(api_key, api_key_file)
    resolved_key = explicit_key or _first_env(meta["key_env"])
    if not resolved_model:
        envs = " / ".join(meta["model_env"])
        raise ProviderError(f"no model: pass --model or set {envs}")
    # Static URL/scheme/credential validation (actual DNS pinning happens on request).
    try:
        io_utils.validate_http_url(
            resolved_base.rstrip("/"),
            has_credentials=bool(resolved_key),
            block_private=False,
            resolve_dns=False,
        )
    except io_utils.HttpSecurityError as exc:
        raise ProviderError(str(exc)) from exc
    return {
        "provider": provider,
        "api": str(meta["api"]),
        "base_url": resolved_base.rstrip("/"),
        "model": str(resolved_model),
        "api_key": resolved_key,
    }


def _provider_post(
    cfg: config.ProviderConfig | dict[str, Any],
    body: dict[str, Any],
    timeout: float,
    *,
    pool: io_utils.OriginHttpPool | None = None,
    retry_policy: models.RetryPolicy | None = None,
) -> tuple[str, dict[str, Any]]:
    """Shared HTTP POST transport with retries, gzip error decoding, pooling, and redaction."""
    provider = str(cfg["provider"])
    api = str(cfg.get("api", provider))
    base = str(cfg["base_url"]).rstrip("/")
    key = cfg.get("api_key")
    extra_secrets = (str(key),) if key else ()
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if api == "openai":
        url = base + "/chat/completions"
        if key:
            headers["Authorization"] = f"Bearer {key}"
    elif api == "anthropic":
        url = base + ("/messages" if base.endswith("/v1") else "/v1/messages")
        if key:
            headers["x-api-key"] = str(key)
        headers["anthropic-version"] = "2023-06-01"
    else:
        raise ProviderError(f"unsupported provider: {provider}")

    payload = json.dumps(body).encode("utf-8")
    pol = retry_policy if retry_policy is not None else _PROVIDER_RETRY
    safe_url = io_utils.redact_secrets(url, extra_secrets)

    try:
        if pool is not None:
            active_pool = pool

            def _do_pool() -> tuple[int, str, dict[str, str], bytes]:
                return active_pool.request(
                    url,
                    method="POST",
                    headers=headers,
                    data=payload,
                    timeout=timeout,
                    max_bytes=_PROVIDER_MAX_BYTES,
                )

            status, _, _, raw_bytes = io_utils.retry_http_call(
                _do_pool,
                policy=pol,
                origin=base,
                breaker=_PROVIDER_BREAKER,
                status_extractor=lambda res: (res[0], res[2]),
            )
            if status >= 400:
                detail = io_utils.redact_secrets(
                    raw_bytes.decode("utf-8", errors="replace")[:500], extra_secrets
                )
                raise ProviderError(f"HTTP {status} from {safe_url}: {detail}")
        else:

            def _do_oneshot() -> tuple[int, str, dict[str, str], bytes]:
                return io_utils.http_request(
                    url,
                    method="POST",
                    headers=headers,
                    data=payload,
                    timeout=timeout,
                    max_bytes=_PROVIDER_MAX_BYTES,
                    allow_redirects=False,
                )

            _, _, _, raw_bytes = io_utils.retry_http_call(
                _do_oneshot,
                policy=pol,
                origin=base,
                breaker=_PROVIDER_BREAKER,
            )
    except urllib.error.HTTPError as exc:
        try:
            detail = io_utils.redact_secrets(
                io_utils.read_http_error_body(exc, max_bytes=4096).decode(
                    "utf-8", errors="replace"
                )[:500],
                extra_secrets,
            )
            raise ProviderError(f"HTTP {exc.code} from {safe_url}: {detail}") from exc
        finally:
            with contextlib.suppress(Exception):
                exc.close()
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        reason = io_utils.redact_secrets(str(getattr(exc, "reason", exc)), extra_secrets)
        raise ProviderError(f"cannot reach {safe_url}: {reason}") from exc

    raw = raw_bytes.decode("utf-8", errors="replace")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ProviderError(
            f"provider returned non-JSON: {io_utils.redact_secrets(raw[:300], extra_secrets)}"
        ) from exc
    if not isinstance(data, dict):
        raise ProviderError(
            f"provider returned non-object JSON: {io_utils.redact_secrets(raw[:300], extra_secrets)}"
        )
    return url, data


def call_provider(
    cfg: config.ProviderConfig | dict[str, Any],
    system: str,
    prompt: str,
    temperature: float = 0.4,
    max_tokens: int = 4096,
    timeout: float = 600.0,
    *,
    pool: io_utils.OriginHttpPool | None = None,
) -> dict[str, Any]:
    provider = str(cfg["provider"])
    api = str(cfg.get("api", provider))
    if api == "openai":
        body: dict[str, Any] = {
            "model": cfg["model"],
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "temperature": float(temperature),
            "max_tokens": int(max_tokens),
        }
    elif api == "anthropic":
        body = {
            "model": cfg["model"],
            "system": system,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": float(temperature),
            "max_tokens": int(max_tokens),
        }
    else:
        raise ProviderError(f"unsupported provider: {provider}")

    url, data = _provider_post(cfg, body, timeout, pool=pool)
    text = ""
    stop_reason: str | None = None
    if api == "openai":
        choices = data.get("choices")
        first = choices[0] if isinstance(choices, list) and choices else None
        if isinstance(first, dict):
            raw_finish = first.get("finish_reason")
            stop_reason = str(raw_finish) if raw_finish is not None else None
        message = first.get("message") if isinstance(first, dict) else None
        content = message.get("content", "") if isinstance(message, dict) else ""
        if isinstance(content, list):
            text = "".join(
                str(part.get("text", "")) if isinstance(part, dict) else str(part)
                for part in content
            )
        elif content is not None:
            text = str(content)
    else:
        raw_stop = data.get("stop_reason")
        stop_reason = str(raw_stop) if raw_stop is not None else None
        blocks = data.get("content")
        if isinstance(blocks, list):
            text = "".join(
                str(block.get("text", ""))
                for block in blocks
                if isinstance(block, dict) and block.get("text") is not None
            )
    if not text.strip():
        raise ProviderError(f"provider returned no text: {json.dumps(data)[:300]}")
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    model_used = str(data.get("model", cfg["model"]))
    return {
        "text": text,
        "model": model_used,
        "usage": usage,
        "normalized_usage": normalize_usage(
            usage, model=model_used, provider=provider
        ).to_dict(),
        "stop_reason": stop_reason,
        "provider": provider,
        "url": url,
    }


def provider_table() -> list[dict[str, str]]:
    return [
        {
            "provider": name,
            "base_url": _first_env(meta["base_env"]) or str(meta["default_base"]),
            "model": _first_env(meta["model_env"]) or "",
            "key": "set" if _first_env(meta["key_env"]) else "absent",
        }
        for name, meta in config.PROVIDERS.items()
    ]


def tool_schemas(allow_run: bool = False) -> list[dict[str, Any]]:
    schemas: list[dict[str, Any]] = [
        {
            "name": "read_file",
            "description": "Read a UTF-8 text file from the dossier.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
        {
            "name": "write_file",
            "description": "Write a UTF-8 text artifact inside the dossier.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
            },
        },
        {
            "name": "list_dir",
            "description": "List files and directories in the dossier.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": [],
            },
        },
        {
            "name": "search_files",
            "description": "Search dossier text files for a literal string.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "max_results": {"type": "integer"},
                },
                "required": ["query"],
            },
        },
        {
            "name": "memory_add",
            "description": "Record a dead end or lesson in memory.jsonl.",
            "parameters": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string"},
                    "text": {"type": "string"},
                },
                "required": ["kind", "text"],
            },
        },
        {
            "name": "gate_status",
            "description": "Return the stage gate status for the dossier.",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
        {
            "name": "trap_scan",
            "description": "Scan a scoped target URL for honeypot, response-leak, and agent-trap indicators.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "crawl": {"type": "integer"},
                },
                "required": ["url"],
            },
        },
        {
            "name": "finish",
            "description": "End the loop with a short summary of what was proven.",
            "parameters": {
                "type": "object",
                "properties": {"summary": {"type": "string"}},
                "required": ["summary"],
            },
        },
    ]
    if allow_run:
        schemas.append(
            {
                "name": "run",
                "description": (
                    "Run a bounded argv command (shell=False, no shell metacharacters) "
                    "in the dossier (tests, builds, reproducers)."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "argv": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Explicit argv list executed with shell=False.",
                        },
                        "command": {
                            "type": "string",
                            "description": "Simple command string split to argv (shell metacharacters rejected).",
                        },
                        "timeout": {"type": "integer"},
                    },
                    "required": [],
                },
            }
        )
    return schemas


def _openai_tools(schemas: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"type": "function", "function": schema} for schema in schemas]


def _anthropic_tools(schemas: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "name": s["name"],
            "description": s["description"],
            "input_schema": s["parameters"],
        }
        for s in schemas
    ]


def _openai_messages(system: str, history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for event in history:
        etype = event.get("type")
        if etype == "user":
            messages.append({"role": "user", "content": event["content"]})
        elif etype == "assistant":
            message: dict[str, Any] = {"role": "assistant", "content": event.get("text") or None}
            if event.get("tool_calls"):
                message["tool_calls"] = [
                    {
                        "id": call["id"],
                        "type": "function",
                        "function": {
                            "name": call["name"],
                            "arguments": json.dumps(call["arguments"]),
                        },
                    }
                    for call in event["tool_calls"]
                ]
            messages.append(message)
        elif etype == "tool":
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": event["id"],
                    "content": event["content"],
                }
            )
    return messages


def _anthropic_messages(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    for event in history:
        etype = event.get("type")
        if etype == "user":
            messages.append(
                {"role": "user", "content": [{"type": "text", "text": event["content"]}]}
            )
        elif etype == "assistant":
            blocks: list[dict[str, Any]] = []
            if event.get("text"):
                blocks.append({"type": "text", "text": event["text"]})
            blocks.extend(
                {
                    "type": "tool_use",
                    "id": call["id"],
                    "name": call["name"],
                    "input": call["arguments"],
                }
                for call in event.get("tool_calls", [])
            )
            if blocks:
                messages.append({"role": "assistant", "content": blocks})
        elif etype == "tool":
            block = {
                "type": "tool_result",
                "tool_use_id": event["id"],
                "content": event["content"],
            }
            if (
                messages
                and messages[-1]["role"] == "user"
                and isinstance(messages[-1]["content"], list)
                and messages[-1]["content"]
                and messages[-1]["content"][-1].get("type") == "tool_result"
            ):
                messages[-1]["content"].append(block)
            else:
                messages.append({"role": "user", "content": [block]})
    return messages


def _parse_openai_tool_calls(
    raw_calls: list[Any], *, recoverable: bool
) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for index, call in enumerate(raw_calls):
        if not isinstance(call, dict):
            continue
        function = call.get("function")
        if not isinstance(function, dict):
            continue
        call_id = str(call.get("id") or f"call_{index}")
        call_name = str(function.get("name", ""))
        raw_args = function.get("arguments")
        parse_err: str | None = None
        arguments: dict[str, Any] = {}
        if isinstance(raw_args, dict):
            arguments = raw_args
        else:
            try:
                decoded = json.loads(raw_args or "{}")
            except (ValueError, TypeError) as exc:
                if not recoverable:
                    raise ProviderError(f"bad tool arguments: {raw_args}") from exc
                parse_err = f"invalid JSON in tool arguments: {exc}"
                decoded = {}
            if parse_err is None:
                if not isinstance(decoded, dict):
                    if not recoverable:
                        raise ProviderError(
                            f"tool arguments must decode to an object: {raw_args}"
                        )
                    parse_err = "tool arguments must decode to a JSON object"
                else:
                    arguments = decoded
        entry: dict[str, Any] = {"id": call_id, "name": call_name, "arguments": arguments}
        if parse_err is not None:
            entry["parse_error"] = parse_err
        calls.append(entry)
    return calls


def _parse_anthropic_tool_blocks(
    raw_blocks: list[Any], *, recoverable: bool
) -> tuple[str, list[dict[str, Any]]]:
    text = ""
    calls: list[dict[str, Any]] = []
    for block in raw_blocks:
        if not isinstance(block, dict):
            continue
        btype = block.get("type")
        if btype == "text":
            text += str(block.get("text", ""))
        elif btype == "tool_use":
            raw_in = block.get("input")
            parse_err: str | None = None
            if raw_in is None:
                arguments: dict[str, Any] = {}
            elif isinstance(raw_in, dict):
                arguments = raw_in
            elif recoverable:
                arguments = {}
                parse_err = f"Anthropic tool_use input must be an object (got {type(raw_in).__name__})"
            else:
                raise ProviderError(
                    f"Anthropic tool_use input must be an object: {raw_in!r}"
                )
            entry: dict[str, Any] = {
                "id": str(block.get("id") or f"toolu_{len(calls)}"),
                "name": str(block.get("name", "")),
                "arguments": arguments,
            }
            if parse_err is not None:
                entry["parse_error"] = parse_err
            calls.append(entry)
    return text, calls


def call_provider_tools(
    cfg: config.ProviderConfig | dict[str, Any],
    system: str,
    history: list[dict[str, Any]],
    schemas: list[dict[str, Any]],
    temperature: float = 0.3,
    max_tokens: int = 4096,
    timeout: float = 600.0,
    *,
    pool: io_utils.OriginHttpPool | None = None,
    recoverable_tool_errors: bool = False,
) -> dict[str, Any]:
    api = str(cfg.get("api", cfg["provider"]))
    if api == "openai":
        body: dict[str, Any] = {
            "model": cfg["model"],
            "messages": _openai_messages(system, history),
            "tools": _openai_tools(schemas),
            "tool_choice": "auto",
            "temperature": float(temperature),
            "max_tokens": int(max_tokens),
        }
    elif api == "anthropic":
        body = {
            "model": cfg["model"],
            "system": system,
            "messages": _anthropic_messages(history),
            "tools": _anthropic_tools(schemas),
            "temperature": float(temperature),
            "max_tokens": int(max_tokens),
        }
    else:
        raise ProviderError(f"unsupported provider: {cfg['provider']}")

    _, data = _provider_post(cfg, body, timeout, pool=pool)
    calls: list[dict[str, Any]] = []
    text = ""
    stop_reason: str | None = None
    if api == "openai":
        choices = data.get("choices")
        first = choices[0] if isinstance(choices, list) and choices else None
        if isinstance(first, dict):
            raw_finish = first.get("finish_reason")
            stop_reason = str(raw_finish) if raw_finish is not None else None
        message = first.get("message") if isinstance(first, dict) else None
        raw_content = message.get("content") if isinstance(message, dict) else None
        text = str(raw_content) if isinstance(raw_content, str) else ""
        raw_calls = message.get("tool_calls") if isinstance(message, dict) else None
        if isinstance(raw_calls, list):
            calls = _parse_openai_tool_calls(raw_calls, recoverable=recoverable_tool_errors)
    else:
        raw_stop = data.get("stop_reason")
        stop_reason = str(raw_stop) if raw_stop is not None else None
        raw_blocks = data.get("content")
        if isinstance(raw_blocks, list):
            text, calls = _parse_anthropic_tool_blocks(
                raw_blocks, recoverable=recoverable_tool_errors
            )
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    model_used = str(data.get("model", cfg["model"]))
    return {
        "type": "assistant",
        "text": text,
        "tool_calls": calls,
        "usage": usage,
        "normalized_usage": normalize_usage(
            usage, model=model_used, provider=str(cfg["provider"])
        ).to_dict(),
        "stop_reason": stop_reason,
    }
