import os
import unittest
from unittest.mock import MagicMock, patch

from backend.app.db.test_guard import (
    assert_isolated_test_environment,
    safe_clear_test_evidence_dir,
    safe_flush_test_redis,
    safe_truncate_test_db,
)


class TestEnvironmentResetGuard(unittest.TestCase):
    def test_refuses_when_env_not_test_or_flag_missing(self) -> None:
        conn = MagicMock()
        for bad_env in (
            {"KAAVAL_ENV": "", "KAAVAL_ALLOW_TEST_RESET": "true", "POSTGRES_DB": "kaaval_test_db"},
            {"KAAVAL_ENV": "production", "KAAVAL_ALLOW_TEST_RESET": "true", "POSTGRES_DB": "kaaval_test_db"},
            {"KAAVAL_ENV": "test", "KAAVAL_ALLOW_TEST_RESET": "false", "POSTGRES_DB": "kaaval_test_db"},
            {"KAAVAL_ENV": "test", "KAAVAL_ALLOW_TEST_RESET": "", "POSTGRES_DB": "kaaval_test_db"},
        ):
            with patch.dict(os.environ, bad_env, clear=False):
                with self.assertRaises(RuntimeError):
                    safe_truncate_test_db(conn)
        conn.cursor.assert_not_called()

    def test_refuses_default_or_non_test_database_names_and_hosts(self) -> None:
        conn = MagicMock()
        for db_name in ("kaaval_db", "kaaval_intel", "kaaval", "postgres"):
            with patch.dict(
                os.environ,
                {"KAAVAL_ENV": "test", "KAAVAL_ALLOW_TEST_RESET": "true", "POSTGRES_DB": db_name},
                clear=False,
            ):
                with self.assertRaises(RuntimeError):
                    safe_truncate_test_db(conn)

        for protected_host in ("kaaval_postgres", "kaaval_zone_a_backend"):
            with patch.dict(
                os.environ,
                {
                    "KAAVAL_ENV": "test",
                    "KAAVAL_ALLOW_TEST_RESET": "true",
                    "POSTGRES_DB": "kaaval_test_db",
                    "HOSTNAME": protected_host,
                },
                clear=False,
            ):
                with self.assertRaises(RuntimeError):
                    assert_isolated_test_environment(conn)

    def test_refuses_if_live_current_database_is_default_db(self) -> None:
        cur = MagicMock()
        cur.fetchone.return_value = {"db_name": "kaaval_db"}
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur

        with patch.dict(
            os.environ,
            {
                "KAAVAL_ENV": "test",
                "KAAVAL_ALLOW_TEST_RESET": "true",
                "POSTGRES_DB": "kaaval_test_db",
                "POSTGRES_HOST": "postgres",
                "HOSTNAME": "kaaval_test_zone_a_backend",
            },
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                safe_truncate_test_db(conn)
        conn.commit.assert_not_called()

    def test_refuses_redis_and_evidence_reset_outside_test_env(self) -> None:
        r_client = MagicMock()
        with patch.dict(
            os.environ,
            {
                "KAAVAL_ENV": "test",
                "KAAVAL_ALLOW_TEST_RESET": "true",
                "POSTGRES_DB": "kaaval_test_db",
                "REDIS_HOST": "kaaval_redis",
            },
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                safe_flush_test_redis(r_client)
        r_client.flushdb.assert_not_called()

        with patch.dict(os.environ, {"KAAVAL_ENV": "dev", "KAAVAL_ALLOW_TEST_RESET": "true"}, clear=False):
            with self.assertRaises(RuntimeError):
                safe_clear_test_evidence_dir()

    def test_allows_truncate_and_flush_only_in_verified_test_stack(self) -> None:
        cur = MagicMock()
        cur.fetchone.return_value = {"db_name": "kaaval_test_db"}
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cur
        r_client = MagicMock()

        with patch.dict(
            os.environ,
            {
                "KAAVAL_ENV": "test",
                "KAAVAL_ALLOW_TEST_RESET": "true",
                "POSTGRES_DB": "kaaval_test_db",
                "POSTGRES_HOST": "postgres",
                "REDIS_HOST": "redis",
                "HOSTNAME": "kaaval_test_zone_a_backend",
            },
            clear=False,
        ):
            db_res = safe_truncate_test_db(conn)
            r_res = safe_flush_test_redis(r_client)

        self.assertEqual(db_res, "kaaval_test_db")
        self.assertEqual(r_res, "kaaval_test_db")
        conn.commit.assert_called_once()
        r_client.flushdb.assert_called_once()


if __name__ == "__main__":
    unittest.main()
