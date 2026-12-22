import json
import hashlib
import logging
import os
from pathlib import Path
import uuid
from typing import Any, Dict, Optional

import redis
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[2] / ".env", encoding="utf-8-sig")

logger = logging.getLogger("kaaval.redis")

REDIS_HOST = os.getenv("REDIS_HOST", "127.0.0.1")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
REDIS_DB = int(os.getenv("REDIS_DB", "0"))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD") or None
REDIS_CACHE_TTL_SECONDS = int(os.getenv("REDIS_CACHE_TTL_SECONDS", "21600"))
REDIS_OFFLINE_CACHE_TTL_SECONDS = int(os.getenv("REDIS_OFFLINE_CACHE_TTL_SECONDS", "1800"))

ZONE_B_CACHE_PREFIX = "kaaval:zoneb:v1:"
MONITOR_LOCK_KEY = "kaaval:monitor:lock"
MONITOR_STATE_KEY = "kaaval:monitor:last_run"

_LOCK_RELEASE_LUA = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("del", KEYS[1])
else
    return 0
end
"""


def get_redis_client() -> Optional[redis.Redis]:
    """Return a configured Redis client if reachable, or None on connection failure."""
    try:
        client = redis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            db=REDIS_DB,
            password=REDIS_PASSWORD,
            decode_responses=True,
            socket_timeout=2.5,
            socket_connect_timeout=2.5,
        )
        client.ping()
        return client
    except Exception as exc:
        logger.warning("Redis unavailable (%s:%s): %s", REDIS_HOST, REDIS_PORT, exc)
        return None


def make_zone_b_cache_key(domain: str, url: str, mobile_emulation: bool = False) -> str:
    dom = (domain or "").lower().strip().removeprefix("www.")
    url_hash = hashlib.sha1((url or "").strip().encode("utf-8")).hexdigest()[:12]
    profile = "mob" if mobile_emulation else "desk"
    return f"{ZONE_B_CACHE_PREFIX}{dom}:{profile}:{url_hash}"


def get_cached_zone_b(domain: str, url: str, mobile_emulation: bool = False) -> Optional[Dict[str, Any]]:
    """Return cached Zone B payload + metadata if present and referenced disk artifacts still exist."""
    client = get_redis_client()
    if client is None:
        return None

    key = make_zone_b_cache_key(domain, url, mobile_emulation=mobile_emulation)
    try:
        raw = client.get(key)
        if not raw:
            return None
        payload = json.loads(raw)

        # Ensure referenced evidence artifacts still exist on disk before trusting cache HIT
        for path_key in ("screenshot_path", "html_path"):
            fp = payload.get(path_key)
            if fp and not os.path.exists(fp):
                client.delete(key)
                return None

        ttl_remaining = client.ttl(key)
        return {
            "key": key,
            "ttl_remaining": ttl_remaining if ttl_remaining and ttl_remaining > 0 else 0,
            "payload": payload,
        }
    except Exception as exc:
        logger.warning("Redis cache read error for %s: %s", key, exc)
        return None


def set_cached_zone_b(
    domain: str,
    url: str,
    payload: Dict[str, Any],
    mobile_emulation: bool = False,
    ttl_seconds: Optional[int] = None,
) -> Optional[str]:
    """Cache Zone B WHOIS/capture response in Redis with configurable TTL."""
    client = get_redis_client()
    if client is None:
        return None

    key = make_zone_b_cache_key(domain, url, mobile_emulation=mobile_emulation)
    if ttl_seconds is None:
        if payload.get("site_online"):
            ttl_seconds = REDIS_CACHE_TTL_SECONDS
        else:
            ttl_seconds = min(REDIS_CACHE_TTL_SECONDS, REDIS_OFFLINE_CACHE_TTL_SECONDS)

    if ttl_seconds <= 0:
        return None

    try:
        client.setex(key, ttl_seconds, json.dumps(payload, default=str))
        return key
    except Exception as exc:
        logger.warning("Redis cache write error for %s: %s", key, exc)
        return None


def invalidate_zone_b_cache(domain: str) -> int:
    """Invalidate cached Zone B entries for a domain across desktop and mobile profiles."""
    client = get_redis_client()
    if client is None:
        return 0
    dom = (domain or "").lower().strip().removeprefix("www.")
    pattern = f"{ZONE_B_CACHE_PREFIX}{dom}:*"
    try:
        keys = list(client.scan_iter(match=pattern, count=100))
        if keys:
            return int(client.delete(*keys))
        return 0
    except Exception as exc:
        logger.warning("Redis cache invalidation error for %s: %s", dom, exc)
        return 0


def acquire_monitor_lock(ttl_seconds: int = 300) -> Optional[str]:
    """Acquire distributed Redis lock for periodic domain monitoring; returns lock token or None."""
    client = get_redis_client()
    if client is None:
        # Allow local monitoring if Redis is temporarily down
        return "no-redis-fallback"
    token = uuid.uuid4().hex
    try:
        acquired = client.set(MONITOR_LOCK_KEY, token, nx=True, ex=ttl_seconds)
        return token if acquired else None
    except Exception as exc:
        logger.warning("Redis monitor lock error: %s", exc)
        return "no-redis-fallback"


def release_monitor_lock(token: Optional[str]) -> None:
    if not token or token == "no-redis-fallback":
        return
    client = get_redis_client()
    if client is None:
        return
    try:
        client.eval(_LOCK_RELEASE_LUA, 1, MONITOR_LOCK_KEY, token)
    except Exception as exc:
        logger.warning("Redis monitor unlock error: %s", exc)


def set_monitor_state(state: Dict[str, Any]) -> None:
    client = get_redis_client()
    if client is None:
        return
    try:
        client.set(MONITOR_STATE_KEY, json.dumps(state, default=str))
    except Exception as exc:
        logger.warning("Redis monitor state write error: %s", exc)


def get_monitor_state() -> Optional[Dict[str, Any]]:
    client = get_redis_client()
    if client is None:
        return None
    try:
        raw = client.get(MONITOR_STATE_KEY)
        return json.loads(raw) if raw else None
    except Exception as exc:
        logger.warning("Redis monitor state read error: %s", exc)
        return None


def get_redis_status() -> Dict[str, Any]:
    client = get_redis_client()
    if client is None:
        return {
            "connected": False,
            "host": REDIS_HOST,
            "port": REDIS_PORT,
            "dbsize": 0,
            "cached_zone_b_keys": 0,
            "ttl_seconds": REDIS_CACHE_TTL_SECONDS,
            "monitor_locked": False,
        }
    try:
        cached_keys = sum(1 for _ in client.scan_iter(match=f"{ZONE_B_CACHE_PREFIX}*", count=200))
        return {
            "connected": True,
            "host": REDIS_HOST,
            "port": REDIS_PORT,
            "dbsize": int(client.dbsize()),
            "cached_zone_b_keys": cached_keys,
            "ttl_seconds": REDIS_CACHE_TTL_SECONDS,
            "monitor_locked": bool(client.exists(MONITOR_LOCK_KEY)),
        }
    except Exception as exc:
        logger.warning("Redis status error: %s", exc)
        return {
            "connected": False,
            "host": REDIS_HOST,
            "port": REDIS_PORT,
            "dbsize": 0,
            "cached_zone_b_keys": 0,
            "ttl_seconds": REDIS_CACHE_TTL_SECONDS,
            "monitor_locked": False,
        }
