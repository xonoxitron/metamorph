"""Shared filesystem, locking, caching, redaction, context, and hardened HTTP utilities."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import stat
import threading
import time
import weakref
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

from . import config

if TYPE_CHECKING:
    import re

    from . import models

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows fallback
    _fcntl = None  # type: ignore[assignment]

_msvcrt: Any
try:
    import msvcrt as _msvcrt
except ImportError:  # pragma: no cover - POSIX
    _msvcrt = None

_T = TypeVar("_T")


class _WeakLock:
    """Thin weak-referenceable wrapper around threading.Lock for WeakValueDictionary."""

    __slots__ = ("_lock", "__weakref__")

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def __enter__(self) -> None:
        self._lock.acquire()

    def __exit__(self, *exc: object) -> None:
        self._lock.release()


_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: weakref.WeakValueDictionary[str, _WeakLock] = weakref.WeakValueDictionary()

_SENSITIVE_HEADERS: frozenset[str] = frozenset({
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "cookie",
})
_METADATA_HOSTS: frozenset[str] = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "instance-data",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
})

_REDACT_PATTERNS_CACHE: tuple[tuple[re.Pattern[str], str], ...] | None = None


def _get_redact_patterns() -> tuple[tuple[re.Pattern[str], str], ...]:
    global _REDACT_PATTERNS_CACHE
    if _REDACT_PATTERNS_CACHE is None:
        import re as _re

        _REDACT_PATTERNS_CACHE = (
            (
                _re.compile(
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
                ),
                "[REDACTED_PRIVATE_KEY]",
            ),
            (_re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
            (_re.compile(r"(?i)\b(Basic\s+)[A-Za-z0-9+/=]{8,}"), r"\1[REDACTED]"),
            (_re.compile(r"(?i)\b(x-api-key\s*[:=]\s*)[^\s,;\"']+"), r"\1[REDACTED]"),
            (_re.compile(r"\bsk-ant-[A-Za-z0-9_-]{8,}\b"), "[REDACTED]"),
            (_re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), "[REDACTED]"),
            (_re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{12,}\b"), "[REDACTED]"),
            (_re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b"), "[REDACTED]"),
            (_re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED]"),
            (_re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED]"),
            (_re.compile(r"(https?://)[^/\s@]+@"), r"\1[REDACTED]@"),
            (
                _re.compile(
                    r"(?i)([?&](?:api_?key|access_token|token|secret|password|sig|signature|auth)=)"
                    r"[^&\s\"'<>]+"
                ),
                r"\1[REDACTED]",
            ),
        )
    return _REDACT_PATTERNS_CACHE

_JSON_STRUCT_CHARS: frozenset[str] = frozenset('":,{}[]\\\n\r\t')
_DNS_CACHE_TTL_S = 60.0
_DNS_CACHE_MAX = 256
_POOL_MAX_PER_ORIGIN = 8
_POOL_MAX_TOTAL = 32
_POOL_IDLE_TTL_S = 60.0


class HttpSecurityError(ValueError):
    """Raised when an HTTP request violates URL scheme, SSRF, or credential rules."""


class ResponseTooLargeError(ValueError):
    """Raised when an HTTP response exceeds the configured byte cap."""


def redact_secrets(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub API keys, bearer tokens, PEM blocks, and sensitive URL/query creds."""
    if not text:
        return text
    cleaned = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4 and secret in cleaned:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    for rx, repl in _get_redact_patterns():
        cleaned = rx.sub(repl, cleaned)
    return cleaned


def ensure_private_dir(path: Path | str, mode: int = 0o700) -> Path:
    """Create directory (and parents) and harden permissions to `mode` on POSIX."""
    target = Path(path)
    target.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(target, mode)
    return target


def _thread_lock_for(key: str) -> _WeakLock:
    norm_key = os.path.normcase(key)
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(norm_key)
        if lock is None:
            lock = _WeakLock()
            _PATH_LOCKS[norm_key] = lock
        return lock


def _try_msvcrt_lock(fh: Any) -> bool:  # pragma: no cover
    if _msvcrt is None:
        return False
    try:
        fh.seek(0)
        _msvcrt.locking(fh.fileno(), _msvcrt.LK_NBLCK, 1)
        return True
    except OSError:
        return False


def _windows_lock_acquire(fh: Any, timeout_s: float = 60.0) -> bool:  # pragma: no cover
    if _msvcrt is None:
        return False
    deadline = time.monotonic() + timeout_s
    delay = 0.005
    while True:
        if _try_msvcrt_lock(fh):
            return True
        if time.monotonic() >= deadline:
            raise OSError("timed out waiting for Windows advisory file lock")
        time.sleep(delay)
        delay = min(delay * 1.5, 0.1)


def _windows_lock_release(fh: Any) -> None:  # pragma: no cover
    if _msvcrt is None:
        return
    with contextlib.suppress(OSError):
        fh.seek(0)
        _msvcrt.locking(fh.fileno(), _msvcrt.LK_UNLCK, 1)


@contextlib.contextmanager
def file_lock(path: Path | str) -> Iterator[None]:
    """Acquire an in-process thread lock and cross-process advisory file lock (POSIX + Windows)."""
    target = Path(path).resolve()
    lock_path = target.parent / f".{target.name}.lock"
    tlock = _thread_lock_for(os.path.normcase(str(lock_path.resolve())))
    with tlock:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = lock_path.open("a+b", buffering=0)
        win_locked = False
        try:
            if _fcntl is not None:
                _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX)
            elif _msvcrt is not None:  # pragma: no cover - Windows fallback
                fh.seek(0, os.SEEK_END)
                if fh.tell() == 0:
                    with contextlib.suppress(OSError):
                        fh.write(b"\0")
                win_locked = _windows_lock_acquire(fh)
            yield
        finally:
            try:
                if _fcntl is not None:
                    _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
                elif win_locked:  # pragma: no cover - Windows fallback
                    _windows_lock_release(fh)
            finally:
                fh.close()


def atomic_write_bytes(
    path: Path | str, data: bytes, *, mode: int | None = None
) -> None:
    """Atomically write bytes via a same-directory temp file and os.replace."""
    import tempfile

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            with contextlib.suppress(OSError):
                os.fsync(fh.fileno())
        if mode is not None and os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(tmp_name, mode)
        for attempt in range(5):
            try:
                os.replace(tmp_name, target)
                break
            except PermissionError:  # pragma: no cover - Windows transient share violation
                if os.name != "nt" or attempt == 4:
                    raise
                time.sleep(0.02 * (attempt + 1))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def atomic_write_text(
    path: Path | str,
    content: str,
    encoding: str = "utf-8",
    *,
    mode: int | None = None,
) -> None:
    """Atomically write UTF-8 text via a same-directory temp file and os.replace."""
    atomic_write_bytes(path, content.encode(encoding), mode=mode)


def atomic_write_json(
    path: Path | str,
    data: Any,
    *,
    compact: bool = False,
    mode: int | None = None,
) -> None:
    """Atomically write JSON (disallowing NaN/Infinity)."""
    if compact:
        rendered = json.dumps(data, separators=(",", ":"), allow_nan=False)
    else:
        rendered = json.dumps(data, indent=2, allow_nan=False) + "\n"
    atomic_write_text(path, rendered, encoding="utf-8", mode=mode)


def locked_append_jsonl(
    path: Path | str, entry: dict[str, Any], *, mode: int = 0o600
) -> None:
    """Append one JSONL record under a cross-process/thread advisory lock with private perms."""
    target = Path(path)
    line = json.dumps(entry, allow_nan=False) + "\n"
    with file_lock(target):
        target.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(str(target), flags, mode)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
        else:  # pragma: no cover - Windows
            with target.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()


def unique_stamp() -> str:
    """Return a collision-resistant UTC timestamp with microseconds, PID, and random suffix."""
    import uuid
    from datetime import datetime, timezone

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%S%fZ")
    return f"{ts}-{os.getpid()}-{uuid.uuid4().hex[:6]}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str, chunk_size: int = 65536) -> str:
    """Stream-hash a file with SHA-256."""
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def read_text(path: Path | str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def load_json(path: Path | str) -> Any:
    try:
        return json.loads(read_text(path))
    except (ValueError, TypeError):
        return None


def load_json_strict(path: Path | str, label: str = "JSON") -> dict[str, Any]:
    """Load a JSON object strictly; raise ValueError instead of masking corruption."""
    target = Path(path)
    if not target.exists():
        raise ValueError(f"{label} missing: {target}")
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read {label} {target}: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"corrupt {label} {target}: {exc}") from exc
    if type(parsed) is not dict:
        raise ValueError(f"{label} must be a JSON object: {target}")
    return parsed


def append_memory(d: Path | str, kind: str, text: str, source: str = "") -> dict[str, Any]:
    """Append a structured entry to dossier memory.jsonl safely under lock."""
    entry: dict[str, Any] = {
        "at": config.now_iso(),
        "kind": kind,
        "text": text,
        "source": source,
    }
    locked_append_jsonl(Path(d) / "memory.jsonl", entry)
    return entry


def _json_contains(obj: Any, needle_lo: str) -> bool:
    """Return True if `needle_lo` appears inside any decoded key/value or JSON encoding."""
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if needle_lo in cur.lower():
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and needle_lo in k.lower():
                    return True
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
        elif cur is not None and needle_lo in str(cur).lower():
            return True
    return needle_lo in json.dumps(obj, ensure_ascii=False).lower()


def _parse_and_match_jsonl_line(
    line: str,
    *,
    needle: str | None,
    can_prefilter_needle: bool,
    kind_lo: str | None,
    can_prefilter_kind: bool,
) -> dict[str, Any] | None:
    if not line:
        return None
    has_escape = "\\" in line
    if not has_escape:
        line_lo: str | None = None
        if can_prefilter_kind and kind_lo is not None:
            line_lo = line.lower()
            if kind_lo not in line_lo:
                return None
        if can_prefilter_needle and needle is not None:
            if line_lo is None:
                line_lo = line.lower()
            if needle not in line_lo:
                return None
    try:
        item = json.loads(line)
    except ValueError:
        return None
    if not isinstance(item, dict):
        return None
    if kind_lo is not None and str(item.get("kind", "")).lower() != kind_lo:
        return None
    if needle is not None and not _json_contains(item, needle):
        return None
    return item


def _iter_lines_reverse(target: Path, block_size: int = 8192) -> Iterator[str]:
    """Yield non-empty stripped lines from EOF backwards in `block_size`-byte chunks."""
    with target.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        pos = fh.tell()
        carry = b""
        while pos > 0:
            read_len = min(block_size, pos)
            pos -= read_len
            fh.seek(pos)
            buf = fh.read(read_len) + carry
            parts = buf.split(b"\n")
            carry = parts[0]
            for raw_part in reversed(parts[1:]):
                stripped = raw_part.strip()
                if stripped:
                    yield stripped.decode("utf-8", errors="replace")
        if carry:
            stripped = carry.strip()
            if stripped:
                yield stripped.decode("utf-8", errors="replace")


def read_jsonl_rows(
    path: Path | str,
    *,
    query: str | None = None,
    kind: str | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Stream JSONL rows with reverse-block EOF tailing and escape-safe pre-filtering."""
    target = Path(path)
    if not target.exists() or (limit is not None and limit <= 0):
        return []
    needle = query.lower() if query else None
    kind_lo = kind.lower() if kind else None
    can_prefilter_needle = needle is not None and not any(c in _JSON_STRUCT_CHARS for c in needle)
    can_prefilter_kind = kind_lo is not None and not any(c in _JSON_STRUCT_CHARS for c in kind_lo)

    try:
        if limit is not None:
            found: list[dict[str, Any]] = []
            for line in _iter_lines_reverse(target):
                matched = _parse_and_match_jsonl_line(
                    line,
                    needle=needle,
                    can_prefilter_needle=can_prefilter_needle,
                    kind_lo=kind_lo,
                    can_prefilter_kind=can_prefilter_kind,
                )
                if matched is not None:
                    found.append(matched)
                    if len(found) >= limit:
                        break
            found.reverse()
            return found

        out: list[dict[str, Any]] = []
        with target.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                matched = _parse_and_match_jsonl_line(
                    raw_line.strip(),
                    needle=needle,
                    can_prefilter_needle=can_prefilter_needle,
                    kind_lo=kind_lo,
                    can_prefilter_kind=can_prefilter_kind,
                )
                if matched is not None:
                    out.append(matched)
        return out
    except OSError:
        return []


def _inside(root: Path | str, path: Path | str) -> bool:
    """Return True if resolved `path` is inside resolved `root`."""
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except (ValueError, OSError):
        return False


def has_symlink_component(root: Path | str, path: Path | str) -> bool:
    """Return True if `path` or any intermediate component below `root` is a symlink."""
    root_path = Path(root)
    root_resolved = root_path.resolve()
    candidate = Path(path)
    if candidate.is_symlink():
        return True

    rel: Path | None = None
    for base in (root_path, root_resolved):
        try:
            rel = candidate.relative_to(base)
            break
        except ValueError:
            continue
    if rel is None:
        cand_abs = candidate if candidate.is_absolute() else (Path.cwd() / candidate)
        root_abs = root_path if root_path.is_absolute() else (Path.cwd() / root_path)
        for base in (root_abs, root_resolved):
            try:
                rel = cand_abs.relative_to(base)
                break
            except ValueError:
                continue
        if rel is None:
            parts = cand_abs.parts
            if parts:
                prefix = Path(parts[0])
                try:
                    if prefix.resolve() == root_resolved:
                        rel = Path(*parts[1:])
                except OSError:
                    rel = None
                if rel is None:
                    for idx, part in enumerate(parts[1:], 1):
                        prefix = prefix / part
                        try:
                            if prefix.resolve() == root_resolved:
                                rel = Path(*parts[idx + 1 :])
                                break
                        except OSError:
                            break
            if rel is None:
                return True

    cur = root_resolved
    for part in rel.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if cur == root_resolved:
                return True
            cur = cur.parent
            continue
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def is_safe_regular_file(root: Path | str, path: Path | str) -> bool:
    """Verify `path` is an existing regular non-symlink file strictly inside `root`."""
    target = Path(path)
    if has_symlink_component(root, target):
        return False
    if not _inside(root, target):
        return False
    try:
        st = os.lstat(target)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def read_bounded_bytes(path: Path | str, limit: int) -> tuple[bytes, bool]:
    """Read at most `limit` bytes from a non-symlink regular file (O_NOFOLLOW on POSIX)."""
    target = Path(path)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if os.name == "posix" and nofollow:
        flags = os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(str(target), flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(f"refusing non-regular file: {target}")
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                data = fh.read(limit + 1)
        finally:
            if fd >= 0:
                os.close(fd)
    else:  # pragma: no cover - Windows fallback
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing non-regular or symlink file: {target}")
        with target.open("rb") as fh:
            data = fh.read(limit + 1)
    if len(data) > limit:
        return data[:limit], True
    return data, False


def walk_files(
    root: Path | str,
    skip_dirs: frozenset[str] = frozenset(),
    *,
    follow_symlinks: bool = False,
    exts: frozenset[str] | None = None,
    max_size: int | None = None,
) -> Iterator[Path]:
    """Deterministically walk regular non-symlink files via os.scandir with optional filters."""
    stack: list[str] = [os.fspath(root)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            continue
        entries.sort(key=lambda e: e.name)
        subdirs: list[str] = []
        for entry in entries:
            try:
                if not follow_symlinks and entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=follow_symlinks):
                    if entry.name not in skip_dirs:
                        subdirs.append(entry.path)
                    continue
                if not entry.is_file(follow_symlinks=follow_symlinks):
                    continue
            except OSError:
                continue
            if exts is not None:
                _, ext = os.path.splitext(entry.name)
                if ext.lower() not in exts:
                    continue
            if max_size is not None:
                try:
                    if entry.stat(follow_symlinks=follow_symlinks).st_size > max_size:
                        continue
                except OSError:
                    continue
            yield Path(entry.path)
        if subdirs:
            stack.extend(reversed(subdirs))


class DossierContext:
    """Per-command cached dossier reader to eliminate redundant disk reads."""

    def __init__(self, d: Path | str) -> None:
        self.root = Path(d)
        self._text_cache: dict[str, str] = {}
        self._json_cache: dict[str, Any] = {}
        self._json_loaded: set[str] = set()

    def text(self, rel: str) -> str:
        if rel not in self._text_cache:
            self._text_cache[rel] = read_text(self.root / rel)
        return self._text_cache[rel]

    def json(self, rel: str) -> Any:
        if rel not in self._json_loaded:
            raw = self.text(rel)
            try:
                self._json_cache[rel] = json.loads(raw)
            except (ValueError, TypeError):
                self._json_cache[rel] = None
            self._json_loaded.add(rel)
        return self._json_cache[rel]


# --------------------------------------------------------------------------- hardened HTTP & SSRF

_NETS_CACHE: tuple[Any, Any, Any, Any] | None = None


def _special_networks() -> tuple[Any, Any, Any, Any]:
    global _NETS_CACHE
    if _NETS_CACHE is None:
        import ipaddress

        _NETS_CACHE = (
            ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC 6598)
            ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64 well-known (RFC 6052)
            ipaddress.IPv6Network("64:ff9b:1::/48"),  # NAT64 local-use (RFC 8215)
            ipaddress.IPv6Network("::/96"),  # IPv4-compatible IPv6
        )
    return _NETS_CACHE


def _strip_ipv6_zone(host: str) -> tuple[str, bool]:
    """Strip IPv6 brackets and `%zone` / `%25zone` suffixes; return (clean, had_zone)."""
    clean = host.strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    had_zone = False
    if ":" in clean:
        lower = clean.lower()
        idx25 = lower.find("%25")
        idx_pct = clean.find("%")
        if idx25 != -1 and (idx_pct == -1 or idx25 <= idx_pct):
            clean = clean[:idx25]
            had_zone = True
        elif idx_pct != -1:
            clean = clean[:idx_pct]
            had_zone = True
    return clean, had_zone


def _parse_ip_literal(host: str) -> Any:
    import ipaddress

    clean, _ = _strip_ipv6_zone(host)
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        return None


def _extract_embedded_ipv4s(ip_obj: Any) -> list[Any]:
    """Extract all IPv4 addresses embedded inside IPv6 transition mechanisms."""
    import ipaddress

    if ip_obj.version != 6:
        return []
    embedded: list[Any] = []
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        embedded.append(mapped)
    stf = getattr(ip_obj, "sixtofour", None)
    if stf is not None:
        embedded.append(stf)
    teredo = getattr(ip_obj, "teredo", None)
    if teredo is not None:
        embedded.extend(teredo)
    _, nat64_wk, nat64_local, v4_compat = _special_networks()
    if ip_obj in nat64_wk or ip_obj in nat64_local or (ip_obj in v4_compat and int(ip_obj) > 1):
        embedded.append(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))
    return embedded


def _is_loopback_host(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if host in ("localhost", "localhost.localdomain"):
        return True
    ip_obj = _parse_ip_literal(host)
    if ip_obj is None:
        return False
    if ip_obj.is_loopback:
        return True
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    return bool(mapped is not None and mapped.is_loopback)


def _is_metadata_or_link_local_ip(ip_obj: Any) -> bool:
    for inner in _extract_embedded_ipv4s(ip_obj):
        if _is_metadata_or_link_local_ip(inner):
            return True
    return bool(ip_obj.is_link_local or str(ip_obj).lower() in _METADATA_HOSTS)


_is_metadata_ip = _is_metadata_or_link_local_ip


def _is_private_or_internal_ip(ip_obj: Any) -> bool:
    cgnat, nat64_wk, nat64_local, v4_compat = _special_networks()
    for inner in _extract_embedded_ipv4s(ip_obj):
        if _is_private_or_internal_ip(inner):
            return True
    if ip_obj.version == 4 and ip_obj in cgnat:
        return True
    if ip_obj.version == 6 and (
        ip_obj in nat64_wk or ip_obj in nat64_local or ip_obj in v4_compat
    ):
        return True
    if str(ip_obj).lower() in _METADATA_HOSTS:
        return True
    return bool(
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _make_ssl_context() -> Any:
    """Create a hardened TLS context enforcing certificate verification and TLS 1.2+."""
    import ssl

    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _validate_resolved_ips(
    hostname: str,
    endpoints: list[tuple[int, str]],
    *,
    block_private: bool,
    block_metadata: bool,
) -> bool:
    """Validate every resolved IP against metadata/private rules. Returns True if any IP is public."""
    has_public = False
    for _, addr in endpoints:
        ip_obj = _parse_ip_literal(addr)
        if ip_obj is None:
            raise HttpSecurityError(f"host {hostname} resolved to unparseable IP {addr!r}")
        if block_metadata and _is_metadata_or_link_local_ip(ip_obj):
            raise HttpSecurityError(
                f"host {hostname} resolves to blocked link-local/metadata IP {addr}"
            )
        if block_private and _is_private_or_internal_ip(ip_obj):
            raise HttpSecurityError(
                f"host {hostname} resolves to blocked private/internal IP {addr}"
            )
        if not _is_private_or_internal_ip(ip_obj):
            has_public = True
    return has_public


def _resolve_and_validate_ips(
    hostname: str,
    port: int | None = None,
    *,
    block_private: bool,
    block_metadata: bool,
    dns_cache: dict[tuple[str, int], tuple[float, list[tuple[int, str]]]] | None = None,
    dns_lock: threading.Lock | None = None,
    cache_ttl: float = _DNS_CACHE_TTL_S,
) -> tuple[list[tuple[int, str]], bool]:
    """Resolve `hostname` once, fail closed on DNS error, validate all IPs, and return pinned list."""
    import socket

    host_lo = hostname.strip().lower().rstrip(".")
    clean_host, had_zone = _strip_ipv6_zone(host_lo)
    if block_metadata and (host_lo in _METADATA_HOSTS or clean_host in _METADATA_HOSTS):
        raise HttpSecurityError(f"blocked metadata host: {hostname}")

    ip_literal = _parse_ip_literal(host_lo)
    if ip_literal is not None:
        if block_metadata and _is_metadata_or_link_local_ip(ip_literal):
            raise HttpSecurityError(f"blocked link-local/metadata IP: {hostname}")
        if block_private and _is_private_or_internal_ip(ip_literal):
            raise HttpSecurityError(f"blocked private/internal IP: {hostname}")
        fam: int = int(socket.AF_INET6 if ip_literal.version == 6 else socket.AF_INET)
        return [(fam, str(ip_literal))], not _is_private_or_internal_ip(ip_literal)
    if had_zone:
        raise HttpSecurityError(f"invalid scoped IPv6 literal: {hostname}")

    eff_port = int(port or 0)
    cache_key = (host_lo, eff_port)
    cached_eps: list[tuple[int, str]] | None = None
    now_mono = time.monotonic()
    if dns_cache is not None:
        if dns_lock is not None:
            with dns_lock:
                entry = dns_cache.get(cache_key)
                if entry is not None and entry[0] > now_mono:
                    cached_eps = entry[1]
        else:
            entry = dns_cache.get(cache_key)
            if entry is not None and entry[0] > now_mono:
                cached_eps = entry[1]

    if cached_eps is None:
        try:
            infos = socket.getaddrinfo(host_lo, eff_port or None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise HttpSecurityError(
                f"DNS resolution failed for {hostname}: {exc}"
            ) from exc
        endpoints: list[tuple[int, str]] = []
        seen: set[tuple[int, str]] = set()
        for info in infos:
            info_fam = int(info[0])
            raw_addr = str(info[4][0])
            addr_clean, _ = _strip_ipv6_zone(raw_addr)
            pair = (info_fam, addr_clean)
            if pair not in seen:
                seen.add(pair)
                endpoints.append(pair)
        if not endpoints:
            raise HttpSecurityError(f"DNS resolution returned no addresses for {hostname}")
        if dns_cache is not None:
            if dns_lock is not None:
                with dns_lock:
                    if len(dns_cache) >= _DNS_CACHE_MAX:
                        dns_cache.clear()
                    dns_cache[cache_key] = (now_mono + cache_ttl, endpoints)
            else:
                if len(dns_cache) >= _DNS_CACHE_MAX:
                    dns_cache.clear()
                dns_cache[cache_key] = (now_mono + cache_ttl, endpoints)
    else:
        endpoints = cached_eps

    has_public = _validate_resolved_ips(
        hostname,
        endpoints,
        block_private=block_private,
        block_metadata=block_metadata,
    )
    return endpoints, has_public


def _is_public_host(hostname: str) -> bool:
    """Return True if `hostname` is a public IP or resolves to any public IP.

    Fails closed (True) on DNS errors so redirects from unknown/public hosts to
    private/loopback/internal IPs stay blocked.
    """
    host_lo = hostname.strip().lower().rstrip(".")
    if not host_lo:
        return True
    if _is_loopback_host(host_lo):
        return False
    ip_literal = _parse_ip_literal(host_lo)
    if ip_literal is not None:
        return not _is_private_or_internal_ip(ip_literal)
    try:
        _, has_public = _resolve_and_validate_ips(
            host_lo, None, block_private=False, block_metadata=False
        )
        return has_public
    except HttpSecurityError:
        return True


def _check_host_ips(
    hostname: str,
    *,
    block_private: bool,
    block_metadata: bool,
    resolve_dns: bool = True,
) -> None:
    host_lo = hostname.strip().lower().rstrip(".")
    clean_host, had_zone = _strip_ipv6_zone(host_lo)
    if block_metadata and (host_lo in _METADATA_HOSTS or clean_host in _METADATA_HOSTS):
        raise HttpSecurityError(f"blocked metadata host: {hostname}")
    ip_literal = _parse_ip_literal(host_lo)
    if ip_literal is not None:
        if block_metadata and _is_metadata_or_link_local_ip(ip_literal):
            raise HttpSecurityError(f"blocked link-local/metadata IP: {hostname}")
        if block_private and _is_private_or_internal_ip(ip_literal):
            raise HttpSecurityError(f"blocked private/internal IP: {hostname}")
        return
    if had_zone:
        raise HttpSecurityError(f"invalid scoped IPv6 literal: {hostname}")
    if not resolve_dns or (not block_private and not block_metadata):
        return
    _resolve_and_validate_ips(
        host_lo,
        None,
        block_private=block_private,
        block_metadata=block_metadata,
    )


def validate_http_url(
    url: str,
    *,
    has_credentials: bool = False,
    allow_insecure_creds: bool = False,
    block_private: bool = False,
    block_metadata: bool = True,
    resolve_dns: bool = True,
) -> Any:
    """Validate URL scheme (http/https only), userinfo, credential transport, and IP guardrails."""
    import urllib.parse

    if not isinstance(url, str) or not url.strip():
        raise HttpSecurityError("empty URL")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise HttpSecurityError("URL contains control or whitespace characters")
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise HttpSecurityError(
            f"disallowed URL scheme: {parsed.scheme or '(none)'} (http/https only)"
        )
    if parsed.username is not None or parsed.password is not None:
        raise HttpSecurityError("URL must not contain embedded userinfo credentials")
    if not parsed.hostname:
        raise HttpSecurityError(f"URL missing hostname: {url}")
    if has_credentials and scheme == "http" and not _is_loopback_host(parsed.hostname):
        allow_env = os.environ.get("METAMORPH_ALLOW_INSECURE_HTTP", "") == "1"
        if not allow_insecure_creds and not allow_env:
            raise HttpSecurityError(
                f"refusing to send credentials over plaintext http:// to {parsed.hostname} "
                "(set METAMORPH_ALLOW_INSECURE_HTTP=1 to override)"
            )
    _check_host_ips(
        parsed.hostname,
        block_private=block_private,
        block_metadata=block_metadata,
        resolve_dns=resolve_dns,
    )
    return parsed


def _strip_sensitive_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _SENSITIVE_HEADERS}


def _strip_entity_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in ("content-length", "content-type", "transfer-encoding")
    }


def _connect_pinned_socket(
    endpoints: list[tuple[int, str]],
    port: int,
    timeout: float | None,
    source_address: tuple[str, int] | None = None,
) -> Any:
    """Open a TCP socket directly to a pre-validated (family, ip) without a second DNS lookup."""
    import socket

    last_err: OSError | None = None
    for family, ip_str in endpoints:
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            if timeout is not None:
                sock.settimeout(timeout)
            if source_address is not None:
                sock.bind(source_address)
            sock.connect((ip_str, port))
            return sock
        except OSError as exc:
            last_err = exc
            with contextlib.suppress(OSError):
                sock.close()
    if last_err is not None:
        raise last_err
    raise OSError("no pinned endpoints available to connect")


def _make_pinned_http_classes() -> tuple[type[Any], type[Any]]:
    """Build PinnedHTTPConnection and PinnedHTTPSConnection lazily to keep startup fast."""
    import http.client

    class PinnedHTTPConnection(http.client.HTTPConnection):
        def __init__(
            self,
            host: str,
            port: int | None = None,
            timeout: float | None = None,
            source_address: tuple[str, int] | None = None,
            *,
            pinned_endpoints: list[tuple[int, str]] | None = None,
            pinned_map: dict[tuple[str, int], list[tuple[int, str]]] | None = None,
            block_private: bool = False,
            block_metadata: bool = True,
        ) -> None:
            super().__init__(
                host,
                port=port,
                timeout=timeout,
                source_address=source_address,
            )
            self._pinned_source_address = source_address
            self._pinned_endpoints = pinned_endpoints
            self._pinned_map = pinned_map
            self._block_private = block_private
            self._block_metadata = block_metadata

        def _get_endpoints(self) -> list[tuple[int, str]]:
            if self._pinned_endpoints is not None:
                return self._pinned_endpoints
            host_lo = self.host.strip().lower().rstrip(".")
            if self._pinned_map is not None:
                cached = self._pinned_map.get((host_lo, self.port))
                if cached is not None:
                    return cached
            eps, _ = _resolve_and_validate_ips(
                host_lo,
                self.port,
                block_private=self._block_private,
                block_metadata=self._block_metadata,
            )
            return eps

        def connect(self) -> None:
            endpoints = self._get_endpoints()
            timeout = self.timeout if isinstance(self.timeout, (int, float)) else None
            self.sock = _connect_pinned_socket(
                endpoints, self.port, timeout, self._pinned_source_address
            )

    class PinnedHTTPSConnection(http.client.HTTPSConnection):
        def __init__(
            self,
            host: str,
            port: int | None = None,
            timeout: float | None = None,
            source_address: tuple[str, int] | None = None,
            *,
            context: Any = None,
            pinned_endpoints: list[tuple[int, str]] | None = None,
            pinned_map: dict[tuple[str, int], list[tuple[int, str]]] | None = None,
            block_private: bool = False,
            block_metadata: bool = True,
        ) -> None:
            ssl_ctx = context if context is not None else _make_ssl_context()
            super().__init__(
                host,
                port=port,
                timeout=timeout,
                source_address=source_address,
                context=ssl_ctx,
            )
            self._pinned_source_address = source_address
            self._pinned_ssl_ctx = ssl_ctx
            self._pinned_endpoints = pinned_endpoints
            self._pinned_map = pinned_map
            self._block_private = block_private
            self._block_metadata = block_metadata

        def _get_endpoints(self) -> list[tuple[int, str]]:
            if self._pinned_endpoints is not None:
                return self._pinned_endpoints
            host_lo = self.host.strip().lower().rstrip(".")
            if self._pinned_map is not None:
                cached = self._pinned_map.get((host_lo, self.port))
                if cached is not None:
                    return cached
            eps, _ = _resolve_and_validate_ips(
                host_lo,
                self.port,
                block_private=self._block_private,
                block_metadata=self._block_metadata,
            )
            return eps

        def connect(self) -> None:
            endpoints = self._get_endpoints()
            timeout = self.timeout if isinstance(self.timeout, (int, float)) else None
            raw_sock = _connect_pinned_socket(
                endpoints, self.port, timeout, self._pinned_source_address
            )
            try:
                self.sock = self._pinned_ssl_ctx.wrap_socket(
                    raw_sock, server_hostname=self.host
                )
            except BaseException:
                with contextlib.suppress(OSError):
                    raw_sock.close()
                raise

    return PinnedHTTPConnection, PinnedHTTPSConnection


_PINNED_CLASSES: tuple[type[Any], type[Any]] | None = None


def _get_pinned_classes() -> tuple[type[Any], type[Any]]:
    global _PINNED_CLASSES
    if _PINNED_CLASSES is None:
        _PINNED_CLASSES = _make_pinned_http_classes()
    return _PINNED_CLASSES


def _read_stream_bounded(
    stream: Any,
    *,
    max_bytes: int,
    content_encoding: str = "",
    truncate: bool = False,
    chunk_size: int = 65536,
) -> tuple[bytes, bool]:
    """Read an HTTP response stream in chunks with gzip-bomb-safe byte cap.

    Returns (body_bytes, was_truncated).
    """
    import zlib

    is_gzip = "gzip" in content_encoding.lower()
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS) if is_gzip else None
    chunks: list[bytes] = []
    total = 0
    was_truncated = False
    while True:
        remaining = max_bytes - total
        if remaining <= 0:
            if decompressor is not None:
                if truncate:
                    # In truncate mode, check only immediate overflow without draining extra raw bytes.
                    if decompressor.unconsumed_tail:
                        try:
                            if decompressor.decompress(decompressor.unconsumed_tail, 1):
                                was_truncated = True
                        except zlib.error as exc:
                            raise ValueError(f"corrupt gzip response: {exc}") from exc
                    if not was_truncated:
                        raw_probe = stream.read(1)
                        if raw_probe:
                            try:
                                if decompressor.decompress(raw_probe, 1):
                                    was_truncated = True
                            except zlib.error:
                                was_truncated = True
                    break
                overflow = False
                if decompressor.unconsumed_tail:
                    try:
                        extra_out = decompressor.decompress(decompressor.unconsumed_tail, 1)
                    except zlib.error as exc:
                        raise ValueError(f"corrupt gzip response: {exc}") from exc
                    if extra_out:
                        overflow = True
                extra_raw_cap = max(chunk_size, max_bytes)
                extra_raw_read = 0
                while not overflow:
                    raw_tail = stream.read(chunk_size)
                    if not raw_tail:
                        break
                    extra_raw_read += len(raw_tail)
                    try:
                        extra_out = decompressor.decompress(raw_tail, 1)
                    except zlib.error as exc:
                        raise ValueError(f"corrupt gzip response: {exc}") from exc
                    if extra_out or extra_raw_read > extra_raw_cap:
                        overflow = True
                        break
                if not overflow:
                    try:
                        flush_extra = decompressor.flush(1)
                    except zlib.error:
                        flush_extra = b""
                    if flush_extra:
                        overflow = True
                if overflow:
                    raise ResponseTooLargeError(
                        f"decompressed response exceeded max_bytes ({max_bytes})"
                    )
                break
            extra = stream.read(1)
            if extra:
                if truncate:
                    was_truncated = True
                else:
                    raise ResponseTooLargeError(f"response exceeded max_bytes limit ({max_bytes})")
            break
        raw_chunk = stream.read(min(chunk_size, remaining + 1) if not is_gzip else chunk_size)
        if not raw_chunk:
            break
        if decompressor is not None:
            try:
                out = decompressor.decompress(raw_chunk, remaining + 1)
            except zlib.error as exc:
                raise ValueError(f"corrupt gzip response: {exc}") from exc
            if len(out) > remaining:
                if truncate:
                    chunks.append(out[:remaining])
                    total = max_bytes
                    was_truncated = True
                    break
                raise ResponseTooLargeError(
                    f"decompressed response exceeded max_bytes ({max_bytes})"
                )
            chunks.append(out)
            total += len(out)
            if decompressor.unconsumed_tail:
                try:
                    extra_out = decompressor.decompress(decompressor.unconsumed_tail, 1)
                except zlib.error as exc:
                    raise ValueError(f"corrupt gzip response: {exc}") from exc
                if extra_out:
                    if truncate:
                        was_truncated = True
                        break
                    raise ResponseTooLargeError(
                        f"decompressed response exceeded max_bytes ({max_bytes})"
                    )
        else:
            if len(raw_chunk) > remaining:
                if truncate:
                    chunks.append(raw_chunk[:remaining])
                    total = max_bytes
                    was_truncated = True
                    break
                raise ResponseTooLargeError(f"response exceeded max_bytes limit ({max_bytes})")
            chunks.append(raw_chunk)
            total += len(raw_chunk)
    if decompressor is not None and total < max_bytes:
        try:
            tail = decompressor.flush(max_bytes - total + 1)
        except zlib.error:
            tail = b""
        if len(tail) > max_bytes - total:
            if truncate:
                chunks.append(tail[: max_bytes - total])
                was_truncated = True
            else:
                raise ResponseTooLargeError(
                    f"decompressed response exceeded max_bytes ({max_bytes})"
                )
        elif tail:
            chunks.append(tail)
    return b"".join(chunks), was_truncated


def read_http_error_body(exc: Any, *, max_bytes: int = 64 * 1024) -> bytes:
    """Safely read and decompress (gzip-aware) a bounded urllib HTTPError body."""
    import http.client

    headers = getattr(exc, "headers", None)
    ce = ""
    if headers is not None:
        with contextlib.suppress(Exception):
            ce = str(headers.get("Content-Encoding") or headers.get("content-encoding") or "")
    if "gzip" in ce.lower():
        try:
            body, _ = _read_stream_bounded(
                exc, max_bytes=max_bytes, content_encoding=ce, truncate=True
            )
            return body
        except (OSError, ValueError, http.client.HTTPException):
            return b""
    try:
        raw = exc.read(max_bytes)
        return bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
    except (OSError, http.client.HTTPException):
        return b""


def _build_safe_opener(
    *,
    allow_redirects: bool,
    origin_is_public: bool,
    block_private: bool,
    block_metadata: bool,
    max_redirects: int = 10,
    pinned_map: dict[tuple[str, int], list[tuple[int, str]]] | None = None,
) -> Any:
    import urllib.error
    import urllib.parse
    import urllib.request

    pinned_http_cls, pinned_https_cls = _get_pinned_classes()
    active_map: dict[tuple[str, int], list[tuple[int, str]]] = (
        pinned_map if pinned_map is not None else {}
    )
    ssl_ctx = _make_ssl_context()

    class PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            def _factory(host: str, **kwargs: Any) -> Any:
                return pinned_http_cls(
                    host,
                    pinned_map=active_map,
                    block_private=block_private,
                    block_metadata=block_metadata,
                    **kwargs,
                )

            return self.do_open(_factory, req)

    class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def __init__(self) -> None:
            super().__init__(context=ssl_ctx)

        def https_open(self, req: urllib.request.Request) -> Any:
            def _factory(host: str, **kwargs: Any) -> Any:
                return pinned_https_cls(
                    host,
                    pinned_map=active_map,
                    block_private=block_private,
                    block_metadata=block_metadata,
                    **kwargs,
                )

            return self.do_open(_factory, req, context=ssl_ctx)

    class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
        def __init__(self) -> None:
            self._count = 0

        def redirect_request(
            self,
            req: urllib.request.Request,
            fp: Any,
            code: int,
            msg: str,
            headers: Any,
            newurl: str,
        ) -> urllib.request.Request | None:
            if not allow_redirects:
                raise urllib.error.HTTPError(
                    req.full_url,
                    code,
                    f"redirects disabled for {req.get_method()} ({newurl})",
                    headers,
                    fp,
                )
            try:
                self._count += 1
                if self._count > max_redirects:
                    raise HttpSecurityError(f"too many redirects (>{max_redirects})")
                old_parsed = urllib.parse.urlparse(req.full_url)
                resolved_new = urllib.parse.urljoin(req.full_url, newurl)
                eff_block_priv = block_private or origin_is_public
                new_parsed = validate_http_url(
                    resolved_new,
                    block_private=eff_block_priv,
                    block_metadata=block_metadata,
                    resolve_dns=False,
                )
                new_host = (new_parsed.hostname or "").lower().rstrip(".")
                new_port = new_parsed.port or (
                    443 if new_parsed.scheme.lower() == "https" else 80
                )
                eps, _ = _resolve_and_validate_ips(
                    new_host,
                    new_port,
                    block_private=eff_block_priv,
                    block_metadata=block_metadata,
                )
                active_map[(new_host, new_port)] = eps
                origin_changed = (
                    old_parsed.scheme.lower() != new_parsed.scheme.lower()
                    or (old_parsed.hostname or "").lower() != (new_parsed.hostname or "").lower()
                    or old_parsed.port != new_parsed.port
                )
                if origin_changed and code in (307, 308) and req.data is not None:
                    raise HttpSecurityError(
                        "refusing cross-origin 307/308 redirect with request body"
                    )
                new_req = super().redirect_request(req, fp, code, msg, headers, resolved_new)
                if new_req is None:
                    return None
                if origin_changed:
                    for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                        for key in [k for k in hdr_dict if k.lower() in _SENSITIVE_HEADERS]:
                            del hdr_dict[key]
                if code in (301, 302, 303):
                    for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                        for key in [
                            k
                            for k in hdr_dict
                            if k.lower()
                            in ("content-length", "content-type", "transfer-encoding")
                        ]:
                            del hdr_dict[key]
                return new_req
            except BaseException:
                with contextlib.suppress(Exception):
                    fp.close()
                raise

    # Construct OpenerDirector explicitly: ProxyHandler({}) disables env proxies,
    # and FileHandler / FTPHandler / DataHandler are excluded altogether.
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler({}),
        urllib.request.UnknownHandler(),
        PinnedHTTPHandler(),
        PinnedHTTPSHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        SafeRedirectHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener


def http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = 30.0,
    max_bytes: int = 25 * 1024 * 1024,
    truncate: bool = False,
    allow_redirects: bool = True,
    block_private: bool = False,
    block_metadata: bool = True,
    allow_insecure_creds: bool = False,
) -> tuple[int, str, dict[str, str], bytes]:
    """Execute a DNS-pinned, TLS-hardened HTTP(S) request with safe redirects, gzip, and cap."""
    import urllib.request

    req_headers = dict(headers or {})
    has_creds = any(k.lower() in _SENSITIVE_HEADERS for k in req_headers)
    parsed = validate_http_url(
        url,
        has_credentials=has_creds,
        allow_insecure_creds=allow_insecure_creds,
        block_private=block_private,
        block_metadata=block_metadata,
        resolve_dns=False,
    )
    host_lo = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    endpoints, origin_is_public = _resolve_and_validate_ips(
        host_lo,
        port,
        block_private=block_private,
        block_metadata=block_metadata,
    )
    pinned_map: dict[tuple[str, int], list[tuple[int, str]]] = {(host_lo, port): endpoints}

    if not any(k.lower() == "accept-encoding" for k in req_headers):
        req_headers["Accept-Encoding"] = "gzip"
    if not any(k.lower() == "user-agent" for k in req_headers):
        req_headers["User-Agent"] = config.UA

    opener = _build_safe_opener(
        allow_redirects=allow_redirects,
        origin_is_public=origin_is_public,
        block_private=block_private,
        block_metadata=block_metadata,
        pinned_map=pinned_map,
    )
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)  # noqa: S310
    with opener.open(req, timeout=timeout) as resp:
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        body, _ = _read_stream_bounded(
            resp,
            max_bytes=max_bytes,
            content_encoding=resp_headers.get("content-encoding", ""),
            truncate=truncate,
        )
        final_url = resp.geturl() if hasattr(resp, "geturl") else url
        status = int(getattr(resp, "status", None) or resp.getcode() or 200)
        return status, final_url, resp_headers, body


class OriginHttpPool:
    """Thread-safe DNS-pinned, TLS-hardened keep-alive HTTP/HTTPS connection pool."""

    def __init__(
        self,
        *,
        timeout: float = 15.0,
        block_private: bool = False,
        block_metadata: bool = True,
        allow_redirects: bool = True,
        max_redirects: int = 8,
        dns_cache_ttl: float = _DNS_CACHE_TTL_S,
    ) -> None:
        self.timeout = timeout
        self.block_private = block_private
        self.block_metadata = block_metadata
        self.allow_redirects = allow_redirects
        self.max_redirects = max_redirects
        self._dns_cache_ttl = dns_cache_ttl
        self._lock = threading.Lock()
        self._idle: dict[tuple[str, str, int], list[Any]] = {}
        self._idle_ts: dict[int, float] = {}
        self._dns_cache: dict[tuple[str, int], tuple[float, list[tuple[int, str]]]] = {}
        self._ssl_ctx: Any = None

    def _get_ssl_ctx(self) -> Any:
        if self._ssl_ctx is None:
            self._ssl_ctx = _make_ssl_context()
        return self._ssl_ctx

    def _get_pinned_endpoints(self, host: str, port: int) -> list[tuple[int, str]] | None:
        key = (host.strip().lower().rstrip("."), port)
        with self._lock:
            entry = self._dns_cache.get(key)
            if entry is not None and entry[0] > time.monotonic():
                return entry[1]
        return None

    def _checkout(self, scheme: str, host: str, port: int, timeout: float) -> Any:
        key = (scheme, host, port)
        now_mono = time.monotonic()
        with self._lock:
            bucket = self._idle.get(key)
            while bucket:
                conn = bucket.pop()
                ts = self._idle_ts.pop(id(conn), now_mono)
                if now_mono - ts > _POOL_IDLE_TTL_S:
                    with contextlib.suppress(Exception):
                        conn.close()
                    continue
                conn.timeout = timeout
                sock = getattr(conn, "sock", None)
                if sock is not None:
                    with contextlib.suppress(OSError):
                        sock.settimeout(timeout)
                return conn
            if bucket is not None and not bucket:
                self._idle.pop(key, None)

        pinned_http_cls, pinned_https_cls = _get_pinned_classes()
        endpoints = self._get_pinned_endpoints(host, port)
        if scheme == "https":
            return pinned_https_cls(
                host,
                port,
                timeout=timeout,
                context=self._get_ssl_ctx(),
                pinned_endpoints=endpoints,
                block_private=self.block_private,
                block_metadata=self.block_metadata,
            )
        return pinned_http_cls(
            host,
            port,
            timeout=timeout,
            pinned_endpoints=endpoints,
            block_private=self.block_private,
            block_metadata=self.block_metadata,
        )

    def _checkin(self, scheme: str, host: str, port: int, conn: Any) -> None:
        key = (scheme, host, port)
        with self._lock:
            total_idle = sum(len(b) for b in self._idle.values())
            bucket = self._idle.setdefault(key, [])
            if len(bucket) < _POOL_MAX_PER_ORIGIN and total_idle < _POOL_MAX_TOTAL:
                bucket.append(conn)
                self._idle_ts[id(conn)] = time.monotonic()
                return
        with contextlib.suppress(Exception):
            conn.close()

    def close(self) -> None:
        with self._lock:
            buckets = list(self._idle.values())
            self._idle.clear()
            self._idle_ts.clear()
            self._dns_cache.clear()
        for bucket in buckets:
            for conn in bucket:
                with contextlib.suppress(Exception):
                    conn.close()

    def __enter__(self) -> OriginHttpPool:  # noqa: PYI034
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _prepare_hop(
        self,
        current_url: str,
        *,
        hop: int,
        origin_is_public: bool | None,
        has_creds: bool,
        allow_insecure_creds: bool,
    ) -> tuple[str, str, int, str, bool]:
        eff_block_priv = self.block_private or (hop > 0 and bool(origin_is_public))
        parsed = validate_http_url(
            current_url,
            has_credentials=has_creds,
            allow_insecure_creds=allow_insecure_creds,
            block_private=eff_block_priv,
            block_metadata=self.block_metadata,
            resolve_dns=False,
        )
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port or (443 if scheme == "https" else 80)
        _, hop_is_public = _resolve_and_validate_ips(
            host,
            port,
            block_private=eff_block_priv,
            block_metadata=self.block_metadata,
            dns_cache=self._dns_cache,
            dns_lock=self._lock,
            cache_ttl=self._dns_cache_ttl,
        )
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        resolved_public = hop_is_public if origin_is_public is None else origin_is_public
        return scheme, host, port, path, resolved_public

    def _send_once(
        self,
        scheme: str,
        host: str,
        port: int,
        method: str,
        path: str,
        data: bytes | None,
        headers: dict[str, str],
        eff_timeout: float,
        max_bytes: int,
        truncate: bool,
    ) -> tuple[int, dict[str, str], bytes]:
        import http.client

        attempts = 2 if method in ("GET", "HEAD") else 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            conn = self._checkout(scheme, host, port, eff_timeout)
            reusable = False
            try:
                conn.request(method, path, body=data, headers=headers)
                resp = conn.getresponse()
                resp_status = int(resp.status)
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                resp_body, was_truncated = _read_stream_bounded(
                    resp,
                    max_bytes=max_bytes,
                    content_encoding=resp_headers.get("content-encoding", ""),
                    truncate=truncate,
                )
                conn_hdr = resp_headers.get("connection", "").lower()
                resp_closed = getattr(resp, "isclosed", lambda: True)()
                reusable = (
                    not resp.will_close
                    and conn_hdr != "close"
                    and getattr(resp, "version", 10) >= 11
                    and not was_truncated
                    and bool(resp_closed)
                )
                return resp_status, resp_headers, resp_body
            except (
                http.client.RemoteDisconnected,
                http.client.BadStatusLine,
                ConnectionResetError,
                BrokenPipeError,
            ) as exc:
                last_exc = exc
                with contextlib.suppress(Exception):
                    conn.close()
                if attempt + 1 >= attempts:
                    raise
            except Exception:
                with contextlib.suppress(Exception):
                    conn.close()
                raise
            finally:
                if reusable:
                    self._checkin(scheme, host, port, conn)
                else:
                    with contextlib.suppress(Exception):
                        conn.close()
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("keep-alive retry loop exited without response")

    def _resolve_redirect(
        self,
        resp_status: int,
        current_url: str,
        scheme: str,
        host: str,
        port: int,
        current_method: str,
        current_data: bytes | None,
        req_headers: dict[str, str],
        location: str,
        hop: int,
    ) -> tuple[str, str, bytes | None, dict[str, str]]:
        import urllib.parse

        if hop >= self.max_redirects:
            raise HttpSecurityError(f"too many redirects (>{self.max_redirects})")
        next_url = urllib.parse.urljoin(current_url, location)
        next_parsed = urllib.parse.urlparse(next_url)
        next_scheme = next_parsed.scheme.lower()
        next_port = next_parsed.port or (443 if next_scheme == "https" else 80)
        origin_changed = (
            scheme != next_scheme
            or host.lower() != (next_parsed.hostname or "").lower()
            or port != next_port
        )
        if origin_changed and resp_status in (307, 308) and current_data is not None:
            raise HttpSecurityError("refusing cross-origin 307/308 redirect with request body")
        next_headers = _strip_sensitive_headers(req_headers) if origin_changed else req_headers
        next_method = current_method
        next_data = current_data
        if resp_status in (301, 302, 303) and current_method not in ("GET", "HEAD"):
            next_method = "GET"
            next_data = None
            next_headers = _strip_entity_headers(next_headers)
        return next_url, next_method, next_data, next_headers

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
        timeout: float | None = None,
        deadline: float | None = None,
        max_bytes: int = 512 * 1024,
        truncate: bool = False,
        allow_insecure_creds: bool = False,
    ) -> tuple[int, str, dict[str, str], bytes]:
        """Send an HTTP(S) request reusing DNS-pinned pooled connections per origin."""
        req_headers = dict(headers or {})
        if not any(k.lower() == "user-agent" for k in req_headers):
            req_headers["User-Agent"] = config.UA
        if not any(k.lower() == "accept-encoding" for k in req_headers):
            req_headers["Accept-Encoding"] = "gzip"
        if not any(k.lower() == "connection" for k in req_headers):
            req_headers["Connection"] = "keep-alive"

        current_url = url
        current_method = method.upper()
        current_data = data
        origin_is_public: bool | None = None

        for hop in range(self.max_redirects + 1):
            has_creds = any(k.lower() in _SENSITIVE_HEADERS for k in req_headers)
            scheme, host, port, path, origin_is_public = self._prepare_hop(
                current_url,
                hop=hop,
                origin_is_public=origin_is_public,
                has_creds=has_creds,
                allow_insecure_creds=allow_insecure_creds,
            )
            eff_timeout = self.timeout if timeout is None else timeout
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"scan deadline exceeded before {current_url}")
                eff_timeout = min(eff_timeout, remaining)

            resp_status, resp_headers, resp_body = self._send_once(
                scheme,
                host,
                port,
                current_method,
                path,
                current_data,
                req_headers,
                eff_timeout,
                max_bytes,
                truncate,
            )

            location = resp_headers.get("location")
            if resp_status in (301, 302, 303, 307, 308) and location:
                if not self.allow_redirects:
                    return resp_status, current_url, resp_headers, resp_body
                current_url, current_method, current_data, req_headers = self._resolve_redirect(
                    resp_status,
                    current_url,
                    scheme,
                    host,
                    port,
                    current_method,
                    current_data,
                    req_headers,
                    location,
                    hop,
                )
                continue

            return resp_status, current_url, resp_headers, resp_body

        raise HttpSecurityError("redirect loop exceeded limit")


# --------------------------------------------------------------------------- RetryPolicy & CircuitBreaker


class CircuitBreaker:
    """Thread-safe per-origin sliding failure circuit breaker."""

    def __init__(self, threshold: int = 5, cooldown_s: float = 30.0) -> None:
        self.threshold = max(1, int(threshold))
        self.cooldown_s = max(0.0, float(cooldown_s))
        self._lock = threading.Lock()
        self._failures: dict[str, int] = {}
        self._open_until: dict[str, float] = {}

    def check(self, origin: str) -> None:
        if not origin:
            return
        with self._lock:
            until = self._open_until.get(origin, 0.0)
            now_mono = time.monotonic()
            if until > now_mono:
                wait_s = round(until - now_mono, 1)
                raise OSError(f"circuit breaker open for {origin} ({wait_s}s remaining)")

    def record_success(self, origin: str) -> None:
        if not origin:
            return
        with self._lock:
            self._failures.pop(origin, None)
            self._open_until.pop(origin, None)

    def record_failure(self, origin: str) -> None:
        if not origin:
            return
        with self._lock:
            count = self._failures.get(origin, 0) + 1
            self._failures[origin] = count
            if count >= self.threshold:
                self._open_until[origin] = time.monotonic() + self.cooldown_s


def parse_retry_after(headers: dict[str, str] | None) -> float | None:
    """Parse Retry-After (seconds or HTTP-date) or X-RateLimit-Reset header into delay seconds."""
    if not headers:
        return None
    lower = {k.lower(): v for k, v in headers.items()}
    ra = lower.get("retry-after")
    if ra:
        ra_s = ra.strip()
        try:
            return max(0.0, float(ra_s))
        except ValueError:
            import email.utils

            with contextlib.suppress(TypeError, ValueError):
                dt = email.utils.parsedate_to_datetime(ra_s)
                return max(0.0, dt.timestamp() - time.time())
    if lower.get("x-ratelimit-remaining") == "0" and lower.get("x-ratelimit-reset"):
        with contextlib.suppress(ValueError):
            reset_ts = float(lower["x-ratelimit-reset"])
            return max(0.0, reset_ts - time.time())
    return None


def retry_http_call(
    fn: Callable[[], _T],
    *,
    policy: models.RetryPolicy | None = None,
    origin: str = "",
    breaker: CircuitBreaker | None = None,
    status_extractor: Callable[[_T], tuple[int, dict[str, str]]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> _T:
    """Execute `fn()` with exponential backoff, jitter, Retry-After, and circuit breaker."""
    import http.client
    import random
    import urllib.error

    from . import models as _models

    pol = policy if policy is not None else _models.RetryPolicy()
    if breaker is not None:
        breaker.check(origin)

    rng = random.Random()  # noqa: S311 - backoff jitter only
    for attempt in range(pol.max_retries + 1):
        retry_delay: float | None = None
        try:
            result = fn()
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            if code in pol.retry_statuses and attempt < pol.max_retries:
                hdrs = (
                    {k.lower(): v for k, v in exc.headers.items()}
                    if exc.headers is not None
                    else {}
                )
                with contextlib.suppress(Exception):
                    exc.close()
                ra = parse_retry_after(hdrs)
                base = min(pol.max_delay_s, pol.base_delay_s * (2**attempt))
                jitter = base * pol.jitter_ratio * rng.random()
                retry_delay = min(pol.max_delay_s, ra if ra is not None else (base + jitter))
                config.log_verbose(
                    f"retrying {origin or 'http'} after HTTP {code} in {retry_delay:.2f}s "
                    f"(attempt {attempt + 1}/{pol.max_retries})"
                )
            else:
                if breaker is not None and code >= 500:
                    breaker.record_failure(origin)
                raise
        except (
            http.client.RemoteDisconnected,
            http.client.BadStatusLine,
            ConnectionResetError,
            BrokenPipeError,
            TimeoutError,
        ) as exc:
            if attempt < pol.max_retries:
                base = min(pol.max_delay_s, pol.base_delay_s * (2**attempt))
                retry_delay = min(pol.max_delay_s, base + base * pol.jitter_ratio * rng.random())
                config.log_verbose(
                    f"retrying {origin or 'http'} after {type(exc).__name__} in {retry_delay:.2f}s"
                )
            else:
                if breaker is not None:
                    breaker.record_failure(origin)
                raise
        except HttpSecurityError:
            raise
        else:
            if status_extractor is not None:
                code, resp_headers = status_extractor(result)
                if code in pol.retry_statuses and attempt < pol.max_retries:
                    ra = parse_retry_after(resp_headers)
                    base = min(pol.max_delay_s, pol.base_delay_s * (2**attempt))
                    jitter = base * pol.jitter_ratio * rng.random()
                    retry_delay = min(pol.max_delay_s, ra if ra is not None else (base + jitter))
                    config.log_verbose(
                        f"retrying {origin or 'http'} after HTTP {code} in {retry_delay:.2f}s"
                    )
                else:
                    if breaker is not None:
                        if code >= 500:
                            breaker.record_failure(origin)
                        else:
                            breaker.record_success(origin)
                    return result
            else:
                if breaker is not None:
                    breaker.record_success(origin)
                return result

        if retry_delay is not None and retry_delay > 0:
            sleep_fn(retry_delay)

    raise RuntimeError("retry loop exited unexpectedly")
