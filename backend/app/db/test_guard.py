"""Fail-closed guard preventing database/Redis/evidence resets outside the isolated test stack."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Iterable, Optional

PROTECTED_DB_NAMES = {"kaaval_db", "kaaval_intel", "kaaval", "postgres", "template0", "template1"}
PROTECTED_HOST_NAMES = {"kaaval_postgres", "kaaval_redis", "kaaval_zone_a_backend"}


def _is_test_db_name(db_name: str) -> bool:
    name = (db_name or "").strip().lower()
    if not name or name in PROTECTED_DB_NAMES:
        return False
    return name.startswith("kaaval_test") or name.endswith("_test") or "_test_" in name


def assert_isolated_test_environment(conn=None, *, check_redis_host: bool = False) -> str:
    """
    Verify multiple independent signals confirming we are running in the isolated test stack.
    Raises RuntimeError (failing closed) if ANY check indicates the default/user stack.
    """
    kaaval_env = (os.getenv("KAAVAL_ENV") or "").strip().lower()
    if kaaval_env != "test":
        raise RuntimeError(
            f"Refusing destructive reset: KAAVAL_ENV={kaaval_env!r} must be 'test'."
        )

    allow_reset = (os.getenv("KAAVAL_ALLOW_TEST_RESET") or "").strip().lower()
    if allow_reset != "true":
        raise RuntimeError(
            "Refusing destructive reset: KAAVAL_ALLOW_TEST_RESET must be 'true'."
        )

    env_db = (os.getenv("POSTGRES_DB") or "").strip()
    if not _is_test_db_name(env_db):
        raise RuntimeError(
            f"Refusing destructive reset: POSTGRES_DB={env_db!r} is not an isolated test database "
            "(expected name like 'kaaval_test_db')."
        )

    hostname = (os.getenv("HOSTNAME") or "").strip().lower()
    if hostname in PROTECTED_HOST_NAMES:
        raise RuntimeError(
            f"Refusing destructive reset: refusing to run inside protected container HOSTNAME={hostname!r}."
        )

    pg_host = (os.getenv("POSTGRES_HOST") or "").strip().lower()
    if pg_host == "kaaval_postgres":
        raise RuntimeError(
            "Refusing destructive reset: POSTGRES_HOST targets default container 'kaaval_postgres'."
        )

    if check_redis_host:
        redis_host = (os.getenv("REDIS_HOST") or "").strip().lower()
        if redis_host == "kaaval_redis":
            raise RuntimeError(
                "Refusing destructive reset: REDIS_HOST targets default container 'kaaval_redis'."
            )

    verified_db = env_db
    if conn is not None:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database() AS db_name")
            row = cur.fetchone()
        live_db = (row.get("db_name") if isinstance(row, dict) else (row[0] if row else "")) or ""
        if not _is_test_db_name(str(live_db)):
            raise RuntimeError(
                f"Refusing destructive reset: live Postgres current_database()={live_db!r} "
                "is not a dedicated test database."
            )
        if str(live_db).strip().lower() != env_db.lower():
            raise RuntimeError(
                f"Refusing destructive reset: POSTGRES_DB={env_db!r} does not match "
                f"live current_database()={live_db!r}."
            )
        verified_db = str(live_db)

    return verified_db


DEFAULT_TEST_TRUNCATE_TABLES = ("complaints", "transactions", "audit_log")


def safe_truncate_test_db(
    conn,
    tables: Iterable[str] = DEFAULT_TEST_TRUNCATE_TABLES,
    *,
    include_feeds: bool = False,
) -> str:
    """Truncate test tables ONLY after passing assert_isolated_test_environment(conn)."""
    db_name = assert_isolated_test_environment(conn)
    allowed = {
        "complaints",
        "indicators",
        "transactions",
        "evidence_vault",
        "risk_assessments",
        "officer_feedback",
        "audit_log",
        "domain_monitor_config",
        "domain_monitor_snapshots",
        "domain_monitor_alerts",
    }
    if include_feeds:
        allowed.update({"blacklist_entries", "threat_feed_status"})

    clean_tables = [t.strip() for t in tables if t and t.strip()]
    if not clean_tables or any(t not in allowed for t in clean_tables):
        raise ValueError(f"Invalid or disallowed table list for test truncate: {clean_tables}")

    quoted = ", ".join(f'"{t}"' for t in clean_tables)
    with conn.cursor() as cur:
        cur.execute(f"TRUNCATE TABLE {quoted} RESTART IDENTITY CASCADE")
    conn.commit()
    return db_name


def safe_flush_test_redis(redis_client) -> str:
    """Flush ONLY the active Redis DB (never FLUSHALL) inside the isolated test stack."""
    db_name = assert_isolated_test_environment(check_redis_host=True)
    redis_client.flushdb()
    return db_name


def safe_clear_test_evidence_dir(evidence_dir: Optional[Path] = None) -> int:
    """Clear stored artifacts ONLY inside the isolated test stack."""
    assert_isolated_test_environment()
    target = Path(evidence_dir) if evidence_dir is not None else Path(os.getenv("EVIDENCE_DIR", "/app/evidence_store"))
    if not target.exists():
        return 0
    removed = 0
    for child in target.iterdir():
        if child.name == ".gitkeep":
            continue
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()
        removed += 1
    return removed
