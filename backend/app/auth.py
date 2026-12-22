import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from dotenv import load_dotenv
from fastapi import Depends, Header, HTTPException
from pydantic import BaseModel

from backend.app.cache.redis_client import get_redis_client

load_dotenv(Path(__file__).resolve().parents[2] / ".env", encoding="utf-8-sig")

TOKEN_TTL_SECONDS = int(os.getenv("KAAVAL_TOKEN_TTL_SECONDS", "43200"))  # 12 hours
MIN_SECRET_LENGTH = 32
REVOKED_KEY_PREFIX = "kaaval:auth:revoked:"

_PH = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

_EPHEMERAL_DEV_SECRET: Optional[bytes] = None
_LOCK = threading.Lock()
_REVOKED_JTIS_MEMORY: Dict[str, int] = {}
_USER_CACHE: Dict[str, Dict[str, Any]] = {}
_USER_CACHE_SOURCE: Dict[str, str] = {}

ROLE_PERMISSIONS: Dict[str, List[str]] = {
    "admin": [
        "complaints:read",
        "complaints:delete",
        "investigations:read",
        "evidence:read",
        "evidence:verify",
        "exports:read",
        "monitoring:read",
        "monitoring:configure",
        "policy:configure",
    ],
    "analyst": [
        "complaints:read",
        "complaints:write",
        "investigations:read",
        "investigations:run",
        "evidence:read",
        "evidence:verify",
        "evidence:attach",
        "exports:read",
        "assessments:modify",
        "monitoring:read",
        "monitoring:configure",
    ],
    "investigating_officer": [
        "complaints:read",
        "complaints:write",
        "investigations:read",
        "investigations:run",
        "evidence:read",
        "evidence:verify",
        "evidence:attach",
        "exports:read",
        "assessments:modify",
        "notices:generate",
        "monitoring:read",
    ],
    "nodal_officer": [
        "complaints:read",
        "complaints:write",
        "complaints:delete",
        "investigations:read",
        "investigations:run",
        "evidence:read",
        "evidence:verify",
        "evidence:attach",
        "exports:read",
        "assessments:modify",
        "approvals:manage",
        "notices:generate",
        "monitoring:read",
        "monitoring:configure",
        "policy:configure",
    ],
}

ROLE_DEFINITIONS: List[Dict[str, str]] = [
    {
        "username": "admin_ccw",
        "role": "admin",
        "display_name": "System Administrator (CCW)",
        "officer_id": "Admin_CCW_TN01",
        "hash_env": "KAAVAL_ADMIN_PASSWORD_HASH",
        "plain_env": "KAAVAL_ADMIN_PASSWORD",
    },
    {
        "username": "analyst_ccw",
        "role": "analyst",
        "display_name": "Cyber Analyst (CCW Chennai)",
        "officer_id": "Analyst_CCW_TN01",
        "hash_env": "KAAVAL_ANALYST_PASSWORD_HASH",
        "plain_env": "KAAVAL_ANALYST_PASSWORD",
    },
    {
        "username": "io_chennai_01",
        "role": "investigating_officer",
        "display_name": "Investigating Officer (SI Cyber Crime)",
        "officer_id": "SI_CyberCrime_Chennai_01",
        "hash_env": "KAAVAL_IO_PASSWORD_HASH",
        "plain_env": "KAAVAL_IO_PASSWORD",
    },
    {
        "username": "dig_nodal_tn",
        "role": "nodal_officer",
        "display_name": "Nodal Officer (DIG Cyber Crime Wing)",
        "officer_id": "DIG_Nodal_CyberCrime_TN",
        "hash_env": "KAAVAL_NODAL_PASSWORD_HASH",
        "plain_env": "KAAVAL_NODAL_PASSWORD",
    },
]

ROLE_TO_USERNAME = {d["role"]: d["username"] for d in ROLE_DEFINITIONS}


class LoginRequest(BaseModel):
    username: str
    password: str


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if not password:
        raise ValueError("Password must not be empty.")
    return _PH.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    if not password or not stored_hash:
        return False
    try:
        return bool(_PH.verify(stored_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def get_auth_secret() -> bytes:
    """
    Load signing secret strictly from KAAVAL_AUTH_SECRET.
    Never falls back to a hardcoded string literal.
    """
    global _EPHEMERAL_DEV_SECRET
    raw = (os.getenv("KAAVAL_AUTH_SECRET") or "").strip()
    if raw:
        encoded = raw.encode("utf-8")
        if len(encoded) < MIN_SECRET_LENGTH:
            raise RuntimeError(
                f"KAAVAL_AUTH_SECRET must be at least {MIN_SECRET_LENGTH} bytes long."
            )
        return encoded

    if os.getenv("KAAVAL_ALLOW_EPHEMERAL_DEV_SECRET", "").strip().lower() in ("1", "true", "yes"):
        with _LOCK:
            if _EPHEMERAL_DEV_SECRET is None:
                _EPHEMERAL_DEV_SECRET = secrets.token_bytes(48)
            return _EPHEMERAL_DEV_SECRET

    raise RuntimeError(
        "KAAVAL_AUTH_SECRET environment variable is required and must not use a hardcoded default."
    )


def validate_security_configuration() -> None:
    """Fail-closed startup check ensuring signing secret is configured properly."""
    get_auth_secret()


def _resolve_user_record(defn: Dict[str, str]) -> Optional[Dict[str, Any]]:
    """
    Resolve configured credentials for a role from environment variables.
    If neither *_PASSWORD_HASH nor *_PASSWORD is configured, the account remains disabled.
    """
    uname = defn["username"]
    env_hash = (os.getenv(defn["hash_env"]) or "").strip()
    env_plain = os.getenv(defn["plain_env"]) or ""

    source_marker = f"hash:{env_hash}" if env_hash else (f"plain:{hashlib.sha256(env_plain.encode('utf-8')).hexdigest()}" if env_plain else "")
    if not source_marker:
        return None

    with _LOCK:
        if _USER_CACHE_SOURCE.get(uname) == source_marker and uname in _USER_CACHE:
            return _USER_CACHE[uname]

        pw_hash = env_hash if env_hash.startswith("$argon2id$") else (hash_password(env_plain) if env_plain else "")
        if not pw_hash:
            return None

        rec = {
            "username": uname,
            "role": defn["role"],
            "display_name": defn["display_name"],
            "officer_id": defn["officer_id"],
            "password_hash": pw_hash,
            "permissions": list(ROLE_PERMISSIONS[defn["role"]]),
        }
        _USER_CACHE[uname] = rec
        _USER_CACHE_SOURCE[uname] = source_marker
        return rec


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def authenticate_station_user(username: str, password: str) -> Dict[str, Any]:
    key = ROLE_TO_USERNAME.get(username.strip().lower(), username.strip().lower())
    defn = next((d for d in ROLE_DEFINITIONS if d["username"] == key), None)
    user = _resolve_user_record(defn) if defn else None
    if not user or not verify_password(password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid station username or passcode.")
    return {
        "username": user["username"],
        "role": user["role"],
        "display_name": user["display_name"],
        "officer_id": user["officer_id"],
        "permissions": list(user["permissions"]),
    }


def issue_access_token(user: Dict[str, Any]) -> str:
    secret = get_auth_secret()
    now = int(time.time())
    payload = {
        "sub": user["username"],
        "role": user["role"],
        "officer_id": user["officer_id"],
        "display_name": user["display_name"],
        "permissions": list(user.get("permissions") or ROLE_PERMISSIONS.get(user["role"], [])),
        "jti": uuid.uuid4().hex,
        "csrf": secrets.token_urlsafe(24),
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
    }
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def _is_jti_revoked(jti: Optional[str]) -> bool:
    if not jti:
        return True
    client = get_redis_client()
    if client is not None:
        try:
            if client.exists(f"{REVOKED_KEY_PREFIX}{jti}"):
                return True
        except Exception:
            pass
    now = int(time.time())
    with _LOCK:
        # Prune expired in-memory revocation entries
        expired = [k for k, exp_ts in _REVOKED_JTIS_MEMORY.items() if exp_ts < now]
        for k in expired:
            _REVOKED_JTIS_MEMORY.pop(k, None)
        return jti in _REVOKED_JTIS_MEMORY


def decode_access_token(token: str) -> Dict[str, Any]:
    secret = get_auth_secret()
    try:
        payload_b64, sig_b64 = token.split(".", 1)
    except ValueError:
        raise HTTPException(status_code=401, detail="Malformed Bearer token.")

    expected_sig = _b64url_encode(hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise HTTPException(status_code=401, detail="Invalid token signature.")

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token payload.")

    if int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=401, detail="Session token expired. Please sign in again.")

    if _is_jti_revoked(payload.get("jti")):
        raise HTTPException(status_code=401, detail="Session token has been logged out.")

    return payload


def revoke_token(token: str) -> None:
    payload = decode_access_token(token)
    jti = payload.get("jti")
    exp_ts = int(payload.get("exp", int(time.time()) + TOKEN_TTL_SECONDS))
    ttl = max(60, exp_ts - int(time.time()))
    if jti:
        with _LOCK:
            _REVOKED_JTIS_MEMORY[jti] = exp_ts
        client = get_redis_client()
        if client is not None:
            try:
                client.setex(f"{REVOKED_KEY_PREFIX}{jti}", ttl, "1")
            except Exception:
                pass


def get_current_user(authorization: str | None = Header(default=None)) -> Dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Sign in via /api/auth/login with an authorised role.",
        )
    token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Empty Bearer token.")
    return decode_access_token(token)


def require_roles(*allowed_roles: str):
    def _dep(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        if user.get("role") not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"RBAC Forbidden: role '{user.get('role')}' is not authorised for this action. "
                    f"Required role: {', '.join(allowed_roles)}."
                ),
            )
        return user

    return _dep


def require_permissions(*required_perms: str):
    """Enforce fine-grained RBAC permission checks on protected endpoints."""
    def _dep(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        role = user.get("role")
        effective_perms = set(user.get("permissions") or ROLE_PERMISSIONS.get(role, []))
        missing = [p for p in required_perms if p not in effective_perms]
        if missing:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"RBAC Forbidden: role '{role}' lacks required permission(s): {', '.join(missing)}."
                ),
            )
        return user

    return _dep


def list_public_roles() -> List[Dict[str, Any]]:
    return [
        {
            "username": d["username"],
            "role": d["role"],
            "display_name": d["display_name"],
            "officer_id": d["officer_id"],
            "permissions": list(ROLE_PERMISSIONS[d["role"]]),
            "configured": bool((os.getenv(d["hash_env"]) or "").strip() or (os.getenv(d["plain_env"]) or "").strip()),
        }
        for d in ROLE_DEFINITIONS
    ]
