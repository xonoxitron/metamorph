"""Shared filesystem, locking, caching, context, and safe HTTP utilities."""

from __future__ import annotations

import collections
import contextlib
import hashlib
import json
import os
import stat
import tempfile
import threading
import time
import uuid
import weakref
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import config

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows fallback
    _fcntl = None  # type: ignore[assignment]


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
    "instance-data",
    "169.254.169.254",
    "fd00:ec2::254",
})


class HttpSecurityError(ValueError):
    """Raised when an HTTP request violates URL scheme, SSRF, or credential rules."""


class ResponseTooLargeError(ValueError):
    """Raised when an HTTP response exceeds the configured byte cap."""


def _thread_lock_for(key: str) -> _WeakLock:
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = _WeakLock()
            _PATH_LOCKS[key] = lock
        return lock


@contextlib.contextmanager
def file_lock(path: Path | str) -> Iterator[None]:
    """Acquire an in-process thread lock and cross-process advisory file lock."""
    target = Path(path).resolve()
    lock_path = target.parent / f".{target.name}.lock"
    tlock = _thread_lock_for(str(lock_path))
    with tlock:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = lock_path.open("a+b")
        try:
            if _fcntl is not None:
                _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX)
            yield
        finally:
            try:
                if _fcntl is not None:
                    _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
            finally:
                fh.close()


def atomic_write_bytes(path: Path | str, data: bytes) -> None:
    """Atomically write bytes via a same-directory temp file and os.replace."""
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
        os.replace(tmp_name, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def atomic_write_text(path: Path | str, content: str, encoding: str = "utf-8") -> None:
    """Atomically write UTF-8 text via a same-directory temp file and os.replace."""
    atomic_write_bytes(path, content.encode(encoding))


def atomic_write_json(path: Path | str, data: Any, *, compact: bool = False) -> None:
    """Atomically write JSON (disallowing NaN/Infinity)."""
    if compact:
        rendered = json.dumps(data, separators=(",", ":"), allow_nan=False)
    else:
        rendered = json.dumps(data, indent=2, allow_nan=False) + "\n"
    atomic_write_text(path, rendered, encoding="utf-8")


def locked_append_jsonl(path: Path | str, entry: dict[str, Any]) -> None:
    """Append one JSONL record under a cross-process/thread advisory lock."""
    target = Path(path)
    line = json.dumps(entry, allow_nan=False) + "\n"
    with file_lock(target):
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()


def unique_stamp() -> str:
    """Return a collision-resistant UTC timestamp with microseconds, PID, and random suffix."""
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


def read_jsonl_rows(
    path: Path | str,
    *,
    query: str | None = None,
    kind: str | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Stream JSONL rows with raw query pre-filtering and bounded deque tailing."""
    target = Path(path)
    if not target.exists() or (limit is not None and limit <= 0):
        return []
    needle = query.lower() if query else None
    kind_lo = kind.lower() if kind else None
    buf: collections.deque[dict[str, Any]] | None = (
        collections.deque(maxlen=limit) if limit is not None else None
    )
    out: list[dict[str, Any]] = []
    try:
        with target.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                if needle is not None and "\\u" not in line and needle not in line.lower():
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(item, dict):
                    continue
                if kind_lo is not None and str(item.get("kind", "")).lower() != kind_lo:
                    continue
                if needle is not None and needle not in json.dumps(item).lower():
                    continue
                if buf is not None:
                    buf.append(item)
                else:
                    out.append(item)
    except OSError:
        return []
    return list(buf) if buf is not None else out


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
            # Match symlinked root aliases shallowest-first without dereferencing
            # any component below `root`.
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
    """Read at most `limit` bytes from a non-symlink regular file. Returns (data, truncated)."""
    target = Path(path)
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
) -> Iterator[Path]:
    """Deterministically walk regular non-symlink files while pruning excluded directories."""
    root_path = Path(root)
    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=follow_symlinks):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in skip_dirs and (follow_symlinks or not os.path.islink(os.path.join(dirpath, d)))
        )
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if not follow_symlinks and full.is_symlink():
                continue
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                yield full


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


# --------------------------------------------------------------------------- safe HTTP


def _is_loopback_host(hostname: str) -> bool:
    import ipaddress

    host = hostname.strip().lower().rstrip(".")
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_metadata_or_link_local_ip(ip_obj: Any) -> bool:
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None and _is_metadata_or_link_local_ip(mapped):
        return True
    return bool(ip_obj.is_link_local or str(ip_obj) in _METADATA_HOSTS)


def _is_private_or_internal_ip(ip_obj: Any) -> bool:
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None and _is_private_or_internal_ip(mapped):
        return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _is_public_host(hostname: str) -> bool:
    """Return True if `hostname` is a public IP or resolves to any public IP.

    Fails closed (True) on DNS errors so redirects from unknown/public hosts to
    private/loopback/internal IPs stay blocked.
    """
    import ipaddress
    import socket

    host_lo = hostname.strip().lower().rstrip(".")
    if not host_lo:
        return True
    if _is_loopback_host(host_lo):
        return False
    try:
        ip_literal = ipaddress.ip_address(host_lo)
    except ValueError:
        ip_literal = None
    if ip_literal is not None:
        return not _is_private_or_internal_ip(ip_literal)
    try:
        infos = socket.getaddrinfo(host_lo, None)
    except OSError:
        return True
    saw_ip = False
    for info in infos:
        addr = str(info[4][0])
        try:
            ip_obj = ipaddress.ip_address(addr.split("%", 1)[0])
        except ValueError:
            continue
        saw_ip = True
        if not _is_private_or_internal_ip(ip_obj):
            return True
    return not saw_ip


def _check_host_ips(
    hostname: str,
    *,
    block_private: bool,
    block_metadata: bool,
) -> None:
    import ipaddress
    import socket

    host_lo = hostname.strip().lower().rstrip(".")
    if block_metadata and host_lo in _METADATA_HOSTS:
        raise HttpSecurityError(f"blocked metadata host: {hostname}")
    # Direct IP literal check first (zero DNS overhead).
    try:
        ip_literal = ipaddress.ip_address(host_lo)
    except ValueError:
        ip_literal = None
    if ip_literal is not None:
        if block_metadata and _is_metadata_or_link_local_ip(ip_literal):
            raise HttpSecurityError(f"blocked link-local/metadata IP: {hostname}")
        if block_private and _is_private_or_internal_ip(ip_literal):
            raise HttpSecurityError(f"blocked private/internal IP: {hostname}")
        return
    if not block_private and not block_metadata:
        return
    try:
        infos = socket.getaddrinfo(host_lo, None)
    except OSError:
        # Let the actual connect surface DNS errors consistently.
        return
    for info in infos:
        addr = str(info[4][0])
        try:
            ip_obj = ipaddress.ip_address(addr.split("%", 1)[0])
        except ValueError:
            continue
        if block_metadata and _is_metadata_or_link_local_ip(ip_obj):
            raise HttpSecurityError(f"host {hostname} resolves to blocked link-local/metadata IP {addr}")
        if block_private and _is_private_or_internal_ip(ip_obj):
            raise HttpSecurityError(f"host {hostname} resolves to blocked private/internal IP {addr}")


def validate_http_url(
    url: str,
    *,
    has_credentials: bool = False,
    allow_insecure_creds: bool = False,
    block_private: bool = False,
    block_metadata: bool = True,
) -> Any:
    """Validate URL scheme (http/https only), credential transport, and IP guardrails."""
    import urllib.parse

    if not isinstance(url, str) or not url.strip():
        raise HttpSecurityError("empty URL")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise HttpSecurityError("URL contains control or whitespace characters")
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise HttpSecurityError(f"disallowed URL scheme: {parsed.scheme or '(none)'} (http/https only)")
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
    )
    return parsed


def _strip_sensitive_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _SENSITIVE_HEADERS}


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
                # Drain any remaining gzip trailer and reject only if extra
                # decompressed bytes are produced (exact-size gzip bodies succeed).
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
                    if truncate:
                        was_truncated = True
                    else:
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
                raise ResponseTooLargeError(f"decompressed response exceeded max_bytes ({max_bytes})")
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
                raise ResponseTooLargeError(f"decompressed response exceeded max_bytes ({max_bytes})")
        elif tail:
            chunks.append(tail)
    return b"".join(chunks), was_truncated


def _build_safe_opener(
    *,
    allow_redirects: bool,
    origin_is_public: bool,
    block_private: bool,
    block_metadata: bool,
    max_redirects: int = 10,
) -> Any:
    import urllib.error
    import urllib.parse
    import urllib.request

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
                    req.full_url, code, f"redirects disabled for {req.get_method()} ({newurl})", headers, fp
                )
            self._count += 1
            if self._count > max_redirects:
                raise HttpSecurityError(f"too many redirects (>{max_redirects})")
            old_parsed = urllib.parse.urlparse(req.full_url)
            resolved_new = urllib.parse.urljoin(req.full_url, newurl)
            new_parsed = validate_http_url(
                resolved_new,
                block_private=block_private or origin_is_public,
                block_metadata=block_metadata,
            )
            new_req = super().redirect_request(req, fp, code, msg, headers, resolved_new)
            if new_req is None:
                return None
            origin_changed = (
                old_parsed.scheme.lower() != new_parsed.scheme.lower()
                or (old_parsed.hostname or "").lower() != (new_parsed.hostname or "").lower()
                or old_parsed.port != new_parsed.port
            )
            if origin_changed:
                for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                    for key in [k for k in hdr_dict if k.lower() in _SENSITIVE_HEADERS]:
                        del hdr_dict[key]
            return new_req

    return urllib.request.build_opener(SafeRedirectHandler())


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
    """Execute a validated HTTP(S) request with safe redirects, gzip, and byte cap.

    Returns (status_code, final_url, lowercased_headers, body_bytes).
    Raises urllib.error.HTTPError on HTTP >= 400 (with capped body readable),
    HttpSecurityError / ResponseTooLargeError / urllib.error.URLError /
    http.client.HTTPException / TimeoutError / OSError on failures.
    """
    import urllib.request

    req_headers = dict(headers or {})
    has_creds = any(k.lower() in ("authorization", "x-api-key") for k in req_headers)
    parsed = validate_http_url(
        url,
        has_credentials=has_creds,
        allow_insecure_creds=allow_insecure_creds,
        block_private=block_private,
        block_metadata=block_metadata,
    )
    if not any(k.lower() == "accept-encoding" for k in req_headers):
        req_headers["Accept-Encoding"] = "gzip"
    if not any(k.lower() == "user-agent" for k in req_headers):
        req_headers["User-Agent"] = config.UA

    origin_is_public = _is_public_host(parsed.hostname or "")
    opener = _build_safe_opener(
        allow_redirects=allow_redirects,
        origin_is_public=origin_is_public,
        block_private=block_private,
        block_metadata=block_metadata,
    )
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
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
    """Thread-safe keep-alive HTTP/HTTPS connection pool with safe redirects and gzip."""

    def __init__(
        self,
        *,
        timeout: float = 15.0,
        block_private: bool = False,
        block_metadata: bool = True,
        allow_redirects: bool = True,
        max_redirects: int = 8,
    ) -> None:
        self.timeout = timeout
        self.block_private = block_private
        self.block_metadata = block_metadata
        self.allow_redirects = allow_redirects
        self.max_redirects = max_redirects
        self._lock = threading.Lock()
        self._idle: dict[tuple[str, str, int], list[Any]] = {}

    def _checkout(self, scheme: str, host: str, port: int, timeout: float) -> Any:
        import http.client

        key = (scheme, host, port)
        with self._lock:
            bucket = self._idle.get(key)
            if bucket:
                conn = bucket.pop()
                conn.timeout = timeout
                return conn
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def _checkin(self, scheme: str, host: str, port: int, conn: Any) -> None:
        key = (scheme, host, port)
        with self._lock:
            bucket = self._idle.setdefault(key, [])
            if len(bucket) < 8:
                bucket.append(conn)
                return
        with contextlib.suppress(Exception):
            conn.close()

    def close(self) -> None:
        with self._lock:
            buckets = list(self._idle.values())
            self._idle.clear()
        for bucket in buckets:
            for conn in bucket:
                with contextlib.suppress(Exception):
                    conn.close()

    def __enter__(self) -> OriginHttpPool:  # noqa: PYI034
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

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
        """Send an HTTP(S) request reusing pooled connections per origin."""
        import http.client
        import urllib.parse

        req_headers = dict(headers or {})
        if not any(k.lower() == "accept-encoding" for k in req_headers):
            req_headers["Accept-Encoding"] = "gzip"
        if not any(k.lower() == "connection" for k in req_headers):
            req_headers["Connection"] = "keep-alive"

        current_url = url
        current_method = method.upper()
        current_data = data
        origin_is_public: bool | None = None

        for hop in range(self.max_redirects + 1):
            has_creds = any(k.lower() in ("authorization", "x-api-key") for k in req_headers)
            parsed = validate_http_url(
                current_url,
                has_credentials=has_creds,
                allow_insecure_creds=allow_insecure_creds,
                block_private=self.block_private or (hop > 0 and bool(origin_is_public)),
                block_metadata=self.block_metadata,
            )
            scheme = parsed.scheme.lower()
            host = parsed.hostname or ""
            port = parsed.port or (443 if scheme == "https" else 80)
            if origin_is_public is None:
                origin_is_public = _is_public_host(host)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"

            eff_timeout = self.timeout if timeout is None else timeout
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"scan deadline exceeded before {current_url}")
                eff_timeout = min(eff_timeout, remaining)

            # Retry once on stale pooled keep-alive socket for idempotent GET/HEAD.
            attempts = 2 if current_method in ("GET", "HEAD") else 1
            last_exc: Exception | None = None
            resp_status = 0
            resp_headers: dict[str, str] = {}
            resp_body = b""
            for attempt in range(attempts):
                conn = self._checkout(scheme, host, port, eff_timeout)
                reusable = False
                try:
                    conn.request(current_method, path, body=current_data, headers=req_headers)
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
                    last_exc = None
                    break
                except (http.client.RemoteDisconnected, http.client.BadStatusLine, ConnectionResetError, BrokenPipeError) as exc:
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

            if resp_status in (301, 302, 303, 307, 308) and resp_headers.get("location"):
                if not self.allow_redirects:
                    return resp_status, current_url, resp_headers, resp_body
                if hop >= self.max_redirects:
                    raise HttpSecurityError(f"too many redirects (>{self.max_redirects})")
                next_url = urllib.parse.urljoin(current_url, resp_headers["location"])
                next_parsed = urllib.parse.urlparse(next_url)
                origin_changed = (
                    scheme != next_parsed.scheme.lower()
                    or host.lower() != (next_parsed.hostname or "").lower()
                    or port != (next_parsed.port or (443 if next_parsed.scheme.lower() == "https" else 80))
                )
                if origin_changed:
                    req_headers = _strip_sensitive_headers(req_headers)
                if resp_status in (301, 302, 303) and current_method not in ("GET", "HEAD"):
                    current_method = "GET"
                    current_data = None
                current_url = next_url
                continue

            return resp_status, current_url, resp_headers, resp_body

        raise HttpSecurityError("redirect loop exceeded limit")
