"""Lightweight target URL extraction and Stage M trap gate (zero heavy imports)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import config, io_utils


def target_urls(
    d: Path | str,
    *,
    ctx: io_utils.DossierContext | None = None,
    max_urls: int | None = None,
) -> list[str]:
    """Extract unique HTTP(S) target URLs from target-map.json, ignoring notes/evidence."""
    urls: list[str] = []
    seen: set[str] = set()
    data = (
        ctx.json("target-map.json")
        if ctx is not None
        else io_utils.load_json(Path(d) / "target-map.json")
    )
    if not isinstance(data, dict):
        return urls

    def walk(value: Any, key: str = "") -> None:
        if key in {"notes", "evidence"}:
            return
        if isinstance(value, dict):
            for child_key, child in value.items():
                walk(child, str(child_key))
        elif isinstance(value, list):
            for child in value:
                walk(child, key)
        elif (
            isinstance(value, str)
            and key in {"url", "base_url", "target_url", "endpoint"}
            and value.startswith(("http://", "https://"))
            and value not in seen
        ):
            seen.add(value)
            urls.append(value)

    walk(data)
    return urls[:max_urls] if max_urls is not None else urls


def trap_gate(
    d: Path | str, *, ctx: io_utils.DossierContext | None = None
) -> tuple[bool, str]:
    """Fail-closed trap preflight gate for Stage M."""
    tmap_raw = (
        ctx.text("target-map.json")
        if ctx is not None
        else io_utils.read_text(Path(d) / "target-map.json")
    )
    tmap = (
        ctx.json("target-map.json")
        if ctx is not None
        else io_utils.load_json(Path(d) / "target-map.json")
    )
    if not isinstance(tmap, dict) or config.has_placeholder(tmap_raw):
        return False, "target-map.json missing, invalid, or still scaffolded"

    urls = target_urls(d, ctx=ctx)
    if not urls:
        return True, "no HTTP target surface"
    data = (
        ctx.json("trap-preflight.json")
        if ctx is not None
        else io_utils.load_json(Path(d) / "trap-preflight.json")
    )
    if not isinstance(data, dict) or data.get("schema") != "metamorph/trap-preflight@1":
        return False, f"missing trap-preflight.json for {len(urls)} target URL(s)"
    reports = data.get("reports")
    if not isinstance(reports, list) or not reports:
        return False, "trap-preflight.json has no reports"
    covered = {str(r.get("url")) for r in reports if isinstance(r, dict)}
    missing = [u for u in urls if u not in covered]
    if missing:
        return False, "trap preflight missing URL(s): " + ", ".join(missing)
    unreachable = [
        r
        for r in reports
        if isinstance(r, dict) and r.get("verdict") == "unreachable"
    ]
    if unreachable:
        items = ", ".join(str(r.get("url")) for r in unreachable)
        return False, f"unreachable target during trap preflight: {items}"
    blocked = [
        r
        for r in reports
        if isinstance(r, dict)
        and r.get("verdict") in {"suspicious", "agent-trap-likely"}
    ]
    if blocked and not data.get("acknowledged"):
        kinds = ", ".join(f"{r.get('url')}={r.get('verdict')}" for r in blocked)
        return False, "unacknowledged trap verdict: " + kinds
    return True, f"{len(reports)} URL(s), trap verdicts accepted"
