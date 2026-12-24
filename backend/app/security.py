import hmac
import json
import logging
import os
import re
import threading
import time
import unicodedata
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional
from urllib.parse import urlparse

from fastapi import HTTPException, Request, UploadFile

from backend.app.auth import decode_access_token
from backend.app.cache.redis_client import get_redis_client
from backend.app.db.connection import get_db_conn

logger = logging.getLogger("kaaval.security")

BASE_DIR = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = BASE_DIR / "evidence_store"
LEGAL_DIR = BASE_DIR / "templates" / "generated"
DATASETS_DIR = BASE_DIR / "datasets"
RULES_FILE = BASE_DIR / "config" / "rules.yaml"

DEFAULT_CORS_ORIGINS = "http://127.0.0.1:5173,http://localhost:5173"
MAX_UPLOAD_BYTES = int(os.getenv("KAAVAL_MAX_UPLOAD_BYTES", str(15 * 1024 * 1024)))
RATE_LIMIT_ENABLED = os.getenv("KAAVAL_RATE_LIMIT_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")

_UNSAFE_FILENAME_TOKENS = ("/", "\\", "..", "%2e%2e", "%2f", "%5c")
_FORBIDDEN_FILENAME_CHARS = frozenset('<>:"|?*;`$\x7f')


def get_allowed_cors_origins() -> List[str]:
    """Return explicit CORS origin allowlist; wildcard '*' is never permitted."""
    raw = os.getenv("KAAVAL_CORS_ORIGINS", DEFAULT_CORS_ORIGINS)
    origins: List[str] = []
    for item in raw.split(","):
        origin = item.strip().rstrip("/")
        if not origin or origin == "*":
            continue
        parsed = urlparse(origin)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            origins.append(f"{parsed.scheme}://{parsed.netloc}")
    return origins or ["http://127.0.0.1:5173", "http://localhost:5173"]


def _origin_from_referer(referer: str) -> Optional[str]:
    if not referer:
        return None
    parsed = urlparse(referer.strip())
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return None


def validate_csrf_request(request: Request) -> None:
    """
    Enforce CSRF protections on state-changing requests:
    1. If Origin or Referer is present, it must match KAAVAL_CORS_ORIGINS.
    2. If Cookie auth context is present, or an Origin header is sent on an authenticated
       non-login request, require a valid X-CSRF-Token matching the Bearer token's csrf claim.
    """
    if request.method.upper() in ("GET", "HEAD", "OPTIONS"):
        return

    allowed_origins = set(get_allowed_cors_origins())
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    referer_origin = _origin_from_referer(request.headers.get("referer") or "")

    if origin and origin not in allowed_origins:
        raise HTTPException(status_code=403, detail=f"CSRF Origin rejected: '{origin}' is not an allowed origin.")
    if not origin and referer_origin and referer_origin not in allowed_origins:
        raise HTTPException(status_code=403, detail="CSRF Referer rejected.")

    path = request.url.path
    if path == "/api/auth/login":
        return

    has_cookie = bool(request.headers.get("cookie"))
    enforce_header = os.getenv("KAAVAL_ENFORCE_CSRF_HEADER", "").strip().lower() in ("1", "true", "yes")
    auth_header = request.headers.get("authorization") or ""
    if not (has_cookie or origin or enforce_header):
        return
    if not auth_header.lower().startswith("bearer "):
        if has_cookie:
            raise HTTPException(status_code=403, detail="CSRF protection: cookie-bearing request requires Bearer + X-CSRF-Token.")
        return

    token = auth_header.split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    expected_csrf = str(payload.get("csrf") or "")
    provided_csrf = (request.headers.get("x-csrf-token") or "").strip()
    if not expected_csrf or not provided_csrf or not hmac.compare_digest(provided_csrf, expected_csrf):
        raise HTTPException(status_code=403, detail="CSRF validation failed: missing or invalid X-CSRF-Token.")


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter with Redis support and in-memory fallback."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: Dict[str, Deque[float]] = {}

    def reset(self) -> None:
        with self._lock:
            self._windows.clear()

    def check(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        now = time.time()
        client = get_redis_client()
        if client is not None:
            rkey = f"kaaval:rl:{key}"
            member = f"{now}:{time.perf_counter_ns()}"
            try:
                pipe = client.pipeline()
                pipe.zremrangebyscore(rkey, 0, now - window_seconds)
                pipe.zadd(rkey, {member: now})
                pipe.zcard(rkey)
                pipe.expire(rkey, window_seconds + 5)
                _, _, count, _ = pipe.execute()
                if int(count) > max_requests:
                    client.zrem(rkey, member)
                    return False, max(1, window_seconds)
                return True, 0
            except Exception:
                pass

        with self._lock:
            dq = self._windows.setdefault(key, deque())
            cutoff = now - window_seconds
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0


rate_limiter = SlidingWindowRateLimiter()


def _resolve_rate_limit_identity(request: Request) -> str:
    """Resolve client identity across Nginx reverse proxy headers without letting clients spoof login limits."""
    forwarded_for = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    real_ip = (request.headers.get("x-real-ip") or "").strip()
    peer_ip = request.client.host if request.client else "unknown"
    # Honor proxy headers only when request arrived from local/private proxy subnet
    if real_ip and (peer_ip in ("127.0.0.1", "::1") or peer_ip.startswith(("10.", "172.", "192.168."))):
        return real_ip
    if forwarded_for and (peer_ip in ("127.0.0.1", "::1") or peer_ip.startswith(("10.", "172.", "192.168."))):
        return forwarded_for
    return peer_ip


def rate_limit(bucket: str, max_requests: int, window_seconds: int = 60):
    """FastAPI dependency enforcing per-IP sliding-window rate limits."""
    def _dep(request: Request) -> None:
        if not RATE_LIMIT_ENABLED and os.getenv("KAAVAL_RATE_LIMIT_ENABLED", "").strip().lower() not in ("1", "true", "yes", "on"):
            return
        client_ip = _resolve_rate_limit_identity(request)
        allowed, retry_after = rate_limiter.check(f"{bucket}:{client_ip}", max_requests, window_seconds)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded for {bucket}. Retry after {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )

    return _dep


def _is_safe_filename_char(ch: str) -> bool:
    if ord(ch) < 32 or ch in _FORBIDDEN_FILENAME_CHARS:
        return False
    cat = unicodedata.category(ch)
    # Allow Unicode letters (incl. Tamil), digits, combining marks (Tamil vowel/pulli signs),
    # spaces, commas, brackets, dots, underscores, hyphens, ampersands, plus, and apostrophe.
    if cat.startswith(("L", "N", "M")):
        return True
    return ch in " .,_()-[]&+'#@"


def sanitize_filename(filename: str) -> str:
    """Validate and sanitize a single-segment filename supporting spaces, commas, brackets, and Unicode/Tamil while blocking traversal."""
    if not filename or "\x00" in filename:
        raise HTTPException(status_code=400, detail="Invalid filename.")
    raw_low = filename.lower()
    if any(tok in raw_low for tok in _UNSAFE_FILENAME_TOKENS):
        raise HTTPException(status_code=400, detail="Invalid filename.")
    clean = unicodedata.normalize("NFC", filename.strip())
    if not clean or clean != os.path.basename(clean) or len(clean) > 200:
        raise HTTPException(status_code=400, detail="Invalid filename.")
    if clean.startswith(".") or clean.endswith("."):
        raise HTTPException(status_code=400, detail="Invalid filename.")
    if not unicodedata.category(clean[0]).startswith(("L", "N")):
        raise HTTPException(status_code=400, detail="Invalid filename characters.")
    if any(not _is_safe_filename_char(ch) for ch in clean):
        raise HTTPException(status_code=400, detail="Invalid filename characters.")
    return clean


def safe_resolve_under_dir(
    base_dir: Path,
    filename: str,
    allowed_exts: Optional[Iterable[str]] = None,
) -> Path:
    """Strictly resolve a filename under base_dir, rejecting any directory traversal."""
    clean = sanitize_filename(filename)
    if allowed_exts is not None:
        ext = Path(clean).suffix.lower()
        if ext not in {e.lower() for e in allowed_exts}:
            raise HTTPException(status_code=400, detail=f"File type '{ext}' is not permitted on this endpoint.")

    base_resolved = base_dir.resolve()
    target = (base_resolved / clean).resolve()
    try:
        target.relative_to(base_resolved)
    except ValueError:
        raise HTTPException(status_code=403, detail="Path traversal blocked.")
    if target == base_resolved:
        raise HTTPException(status_code=400, detail="Invalid target path.")
    return target


def _validate_file_signature(ext: str, data: bytes) -> None:
    if ext == ".pdf":
        if not data.startswith(b"%PDF-"):
            raise HTTPException(status_code=400, detail="Invalid PDF file header.")
    elif ext in (".xlsx", ".docx"):
        if not data.startswith(b"PK\x03\x04"):
            raise HTTPException(status_code=400, detail=f"Invalid {ext} archive header.")
    elif ext == ".doc":
        is_ole = data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        is_rtf = data.lstrip().startswith(b"{\\rtf")
        is_zip = data.startswith(b"PK\x03\x04")
        is_text = b"\x00" not in data[:4096]
        if not (is_ole or is_rtf or is_zip or is_text):
            raise HTTPException(status_code=400, detail="Invalid .doc file format.")
    elif ext == ".png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(status_code=400, detail="Invalid PNG image header.")
    elif ext in (".jpg", ".jpeg"):
        if not data.startswith(b"\xff\xd8\xff"):
            raise HTTPException(status_code=400, detail="Invalid JPEG image header.")
    elif ext in (".csv", ".txt", ".json"):
        if b"\x00" in data:
            raise HTTPException(status_code=400, detail=f"Binary NUL bytes are not allowed in {ext} uploads.")
        try:
            text_val = data.decode("utf-8")
            if ext == ".json":
                json.loads(text_val)
        except UnicodeDecodeError:
            if ext == ".json":
                raise HTTPException(status_code=400, detail="Uploaded .json file is not valid UTF-8 JSON.")
            try:
                data.decode("latin-1")
            except UnicodeDecodeError:
                raise HTTPException(status_code=400, detail=f"Uploaded {ext} file is not valid text.")
        except Exception:
            raise HTTPException(status_code=400, detail="Uploaded .json file is not valid JSON.")


async def read_and_validate_upload(
    file: UploadFile,
    allowed_exts: Iterable[str],
    max_bytes: int = MAX_UPLOAD_BYTES,
) -> tuple[str, bytes]:
    """Read uploaded file up to max_bytes, sanitize filename, and validate extension + magic bytes."""
    raw_name = file.filename or ""
    clean_name = sanitize_filename(raw_name)
    ext = Path(clean_name).suffix.lower()
    allowed_set = {e.lower() for e in allowed_exts}
    if ext not in allowed_set:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file extension '{ext}'. Allowed: {', '.join(sorted(allowed_set))}.",
        )

    chunks: List[bytes] = []
    total = 0
    chunk_size = 256 * 1024
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size ({max_bytes} bytes).",
            )
        chunks.append(chunk)

    data = b"".join(chunks)
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    _validate_file_signature(ext, data)
    return clean_name, data


def record_audit_event(
    conn,
    actor: str,
    action: str,
    entity_type: str,
    entity_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Append an immutable audit_log entry on an open DB connection."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO audit_log (actor, action, entity_type, entity_id, details)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (actor, action, entity_type, entity_id, json.dumps(details or {}, default=str)),
        )


def record_audit_event_standalone(
    actor: str,
    action: str,
    entity_type: str,
    entity_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Best-effort standalone audit log helper for auth/read/download events."""
    try:
        conn = get_db_conn()
    except Exception as exc:
        logger.debug("Audit DB connection skipped (%s): %s", action, exc)
        return
    try:
        record_audit_event(conn, actor, action, entity_type, entity_id=entity_id, details=details)
        conn.commit()
    except Exception as exc:
        logger.warning("Audit log write failed for %s: %s", action, exc)
    finally:
        conn.close()
