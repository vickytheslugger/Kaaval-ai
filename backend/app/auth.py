import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from typing import Any, Dict, List

from fastapi import Depends, Header, HTTPException
from pydantic import BaseModel

AUTH_SECRET = os.getenv("KAAVAL_AUTH_SECRET", "kaaval-local-station-secret-2026").encode("utf-8")
TOKEN_TTL_SECONDS = int(os.getenv("KAAVAL_TOKEN_TTL_SECONDS", "43200"))  # 12 hours
_PBKDF2_SALT = b"kaaval-ai-station-rbac-v1"
_REVOKED_JTIS: set[str] = set()


def _hash_password(password: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), _PBKDF2_SALT, 100_000)


SEEDED_USERS: Dict[str, Dict[str, Any]] = {
    "analyst_ccw": {
        "username": "analyst_ccw",
        "role": "analyst",
        "display_name": "Cyber Analyst (CCW Chennai)",
        "officer_id": "Analyst_CCW_TN01",
        "password_hash": _hash_password(os.getenv("KAAVAL_ANALYST_PASSWORD", "kaaval-analyst-2026")),
        "permissions": ["ingest", "scan"],
    },
    "io_chennai_01": {
        "username": "io_chennai_01",
        "role": "investigating_officer",
        "display_name": "Investigating Officer (SI Cyber Crime)",
        "officer_id": "SI_CyberCrime_Chennai_01",
        "password_hash": _hash_password(os.getenv("KAAVAL_IO_PASSWORD", "kaaval-io-2026")),
        "permissions": ["ingest", "scan", "verify", "generate_drafts"],
    },
    "dig_nodal_tn": {
        "username": "dig_nodal_tn",
        "role": "nodal_officer",
        "display_name": "Nodal Officer (DIG Cyber Crime Wing)",
        "officer_id": "DIG_Nodal_CyberCrime_TN",
        "password_hash": _hash_password(os.getenv("KAAVAL_NODAL_PASSWORD", "kaaval-nodal-2026")),
        "permissions": ["ingest", "scan", "verify", "generate_drafts", "approve_takedown", "delete_complaint", "update_rules"],
    },
}

ROLE_TO_USERNAME = {u["role"]: uname for uname, u in SEEDED_USERS.items()}


class LoginRequest(BaseModel):
    username: str
    password: str


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def authenticate_station_user(username: str, password: str) -> Dict[str, Any]:
    key = ROLE_TO_USERNAME.get(username.strip().lower(), username.strip().lower())
    user = SEEDED_USERS.get(key)
    if not user or not hmac.compare_digest(_hash_password(password), user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid station username or passcode.")
    return {
        "username": user["username"],
        "role": user["role"],
        "display_name": user["display_name"],
        "officer_id": user["officer_id"],
        "permissions": list(user["permissions"]),
    }


def issue_access_token(user: Dict[str, Any]) -> str:
    now = int(time.time())
    payload = {
        "sub": user["username"],
        "role": user["role"],
        "officer_id": user["officer_id"],
        "display_name": user["display_name"],
        "permissions": user["permissions"],
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
    }
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(AUTH_SECRET, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> Dict[str, Any]:
    try:
        payload_b64, sig_b64 = token.split(".", 1)
    except ValueError:
        raise HTTPException(status_code=401, detail="Malformed Bearer token.")

    expected_sig = _b64url_encode(hmac.new(AUTH_SECRET, payload_b64.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise HTTPException(status_code=401, detail="Invalid token signature.")

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token payload.")

    if int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=401, detail="Session token expired. Please sign in again.")

    if payload.get("jti") in _REVOKED_JTIS:
        raise HTTPException(status_code=401, detail="Session token has been logged out.")

    return payload


def revoke_token(token: str) -> None:
    payload = decode_access_token(token)
    jti = payload.get("jti")
    if jti:
        _REVOKED_JTIS.add(jti)


def get_current_user(authorization: str | None = Header(default=None)) -> Dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Sign in via /api/auth/login with a station role.",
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


def list_public_roles() -> List[Dict[str, Any]]:
    return [
        {
            "username": u["username"],
            "role": u["role"],
            "display_name": u["display_name"],
            "officer_id": u["officer_id"],
            "permissions": list(u["permissions"]),
        }
        for u in SEEDED_USERS.values()
    ]
