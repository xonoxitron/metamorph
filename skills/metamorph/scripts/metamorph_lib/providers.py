"""Unified OpenAI-compatible and Anthropic LLM provider transport and tool schemas."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import sys
import urllib.error
from pathlib import Path
from typing import Any

from . import config, io_utils

_PROVIDER_MAX_BYTES = 16 * 1024 * 1024


class ProviderError(Exception):
    """Raised on provider configuration, HTTP, or response parsing errors."""


def _first_env(names: tuple[str, ...]) -> str | None:
    for name in names:
        value = os.environ.get(name)
        if value:
            return value
    return None


def resolve_api_key(
    api_key: str | None = None, api_key_file: str | None = None
) -> str | None:
    """Resolve an explicit CLI API key, preferring --api-key-file and warning on --api-key."""
    if api_key_file:
        try:
            key = Path(api_key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ProviderError(f"cannot read --api-key-file {api_key_file}: {exc}") from exc
        if not key:
            raise ProviderError(f"--api-key-file is empty: {api_key_file}")
        return key
    if api_key:
        print(
            "warning: --api-key is deprecated and exposes credentials in process listings; "
            "use environment variables or --api-key-file instead",
            file=sys.stderr,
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
    # Validate scheme & credential transport eagerly before making network calls.
    try:
        io_utils.validate_http_url(
            resolved_base.rstrip("/"),
            has_credentials=bool(resolved_key),
            block_private=False,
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
) -> tuple[str, dict[str, Any]]:
    """Shared HTTP POST transport for OpenAI-compatible and Anthropic endpoints."""
    provider = str(cfg["provider"])
    api = str(cfg.get("api", provider))
    base = str(cfg["base_url"]).rstrip("/")
    key = cfg.get("api_key")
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
    try:
        # Redirects are strictly disabled on API POSTs to prevent credential leakage.
        _, _, _, raw_bytes = io_utils.http_request(
            url,
            method="POST",
            headers=headers,
            data=payload,
            timeout=timeout,
            max_bytes=_PROVIDER_MAX_BYTES,
            allow_redirects=False,
        )
    except urllib.error.HTTPError as exc:
        detail = ""
        with contextlib.suppress(OSError, http.client.HTTPException):
            detail = exc.read(4096).decode("utf-8", errors="replace")[:500]
        raise ProviderError(f"HTTP {exc.code} from {url}: {detail}") from exc
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        reason = getattr(exc, "reason", exc)
        raise ProviderError(f"cannot reach {url}: {reason}") from exc

    raw = raw_bytes.decode("utf-8", errors="replace")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ProviderError(f"provider returned non-JSON: {raw[:300]}") from exc
    if not isinstance(data, dict):
        raise ProviderError(f"provider returned non-object JSON: {raw[:300]}")
    return url, data


def call_provider(
    cfg: config.ProviderConfig | dict[str, Any],
    system: str,
    prompt: str,
    temperature: float = 0.4,
    max_tokens: int = 4096,
    timeout: float = 600.0,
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

    url, data = _provider_post(cfg, body, timeout)
    text = ""
    if api == "openai":
        choices = data.get("choices")
        first = choices[0] if isinstance(choices, list) and choices else None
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
    return {
        "text": text,
        "model": data.get("model", cfg["model"]),
        "usage": usage,
        "provider": provider,
        "url": url,
    }


def provider_table() -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for name, meta in config.PROVIDERS.items():
        rows.append(
            {
                "provider": name,
                "base_url": _first_env(meta["base_env"]) or str(meta["default_base"]),
                "model": _first_env(meta["model_env"]) or "",
                "key": "set" if _first_env(meta["key_env"]) else "absent",
            }
        )
    return rows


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
            "description": "Scan a URL for honeypot, response-leak, and agent-trap indicators.",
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
                "description": "Run a shell command in the dossier (tests, builds, reproducers).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string"},
                        "timeout": {"type": "integer"},
                    },
                    "required": ["command"],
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
            for call in event.get("tool_calls", []):
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": call["id"],
                        "name": call["name"],
                        "input": call["arguments"],
                    }
                )
            # Anthropic rejects empty assistant content arrays; skip empty turns cleanly.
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


def call_provider_tools(
    cfg: config.ProviderConfig | dict[str, Any],
    system: str,
    history: list[dict[str, Any]],
    schemas: list[dict[str, Any]],
    temperature: float = 0.3,
    max_tokens: int = 4096,
    timeout: float = 600.0,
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

    _, data = _provider_post(cfg, body, timeout)
    calls: list[dict[str, Any]] = []
    text = ""
    if api == "openai":
        choices = data.get("choices")
        first = choices[0] if isinstance(choices, list) and choices else None
        message = first.get("message") if isinstance(first, dict) else None
        raw_content = message.get("content") if isinstance(message, dict) else None
        text = str(raw_content) if isinstance(raw_content, str) else ""
        raw_calls = message.get("tool_calls") if isinstance(message, dict) else None
        if isinstance(raw_calls, list):
            for index, call in enumerate(raw_calls):
                if not isinstance(call, dict):
                    continue
                function = call.get("function")
                if not isinstance(function, dict):
                    continue
                raw_args = function.get("arguments")
                if isinstance(raw_args, dict):
                    arguments = raw_args
                else:
                    try:
                        arguments = json.loads(raw_args or "{}")
                    except (ValueError, TypeError) as exc:
                        raise ProviderError(f"bad tool arguments: {raw_args}") from exc
                if not isinstance(arguments, dict):
                    raise ProviderError(
                        f"tool arguments must decode to an object: {raw_args}"
                    )
                calls.append(
                    {
                        "id": str(call.get("id") or f"call_{index}"),
                        "name": str(function.get("name", "")),
                        "arguments": arguments,
                    }
                )
    else:
        raw_blocks = data.get("content")
        if isinstance(raw_blocks, list):
            for block in raw_blocks:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "text":
                    text += str(block.get("text", ""))
                elif btype == "tool_use":
                    raw_in = block.get("input")
                    if raw_in is None:
                        arguments = {}
                    elif isinstance(raw_in, dict):
                        arguments = raw_in
                    else:
                        raise ProviderError(
                            f"Anthropic tool_use input must be an object: {raw_in!r}"
                        )
                    calls.append(
                        {
                            "id": str(block.get("id") or f"toolu_{len(calls)}"),
                            "name": str(block.get("name", "")),
                            "arguments": arguments,
                        }
                    )
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    return {
        "type": "assistant",
        "text": text,
        "tool_calls": calls,
        "usage": usage,
    }
