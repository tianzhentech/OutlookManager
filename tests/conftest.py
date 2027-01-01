import os
import tempfile
from pathlib import Path

_TEST_DIR = tempfile.mkdtemp(prefix="outlook-manager-tests-")
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_TEST_DIR) / 'outlook-manager.db'}"
os.environ["ADMIN_PASSWORD"] = "test-admin-password"
os.environ["REDIS_URL"] = ""
os.environ["TOKEN_REFRESH_SCHEDULER_CHECK_SECONDS"] = "3600"
os.environ["ADMIN_COOKIE_SECURE"] = "false"

import pytest

import main


@pytest.fixture(autouse=True)
def clean_state():
    main.init_account_db()
    main.access_token_cache.clear()
    main.access_token_refresh_locks.clear()
    main.access_token_background_tasks.clear()
    main.email_list_inflight.clear()
    main.email_list_inflight_guard = None
    with main.email_cache_lock:
        main.email_cache.clear()
        main.email_count_cache.clear()
    main.redis_client = None
    with main.get_db_connection() as conn:
        conn.execute("DELETE FROM accounts")
        conn.execute("DELETE FROM admin_sessions")
        conn.commit()
    yield


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    with TestClient(main.app) as test_client:
        yield test_client


def insert_account(
    email_id: str,
    mailbox_password: str = "mailbox-secret",
    refresh_token: str = "refresh-token-value",
    client_id: str = "12345678-1234-1234-1234-123456789abc",
    auth_mode: str = "imap",
    tags: str = "[]",
):
    with main.get_db_connection() as conn:
        conn.execute(
            """
            INSERT INTO accounts (
                email_id, mailbox_password, refresh_token, client_id, auth_mode, tags,
                refresh_token_expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                email_id,
                mailbox_password,
                refresh_token,
                client_id,
                auth_mode,
                tags,
                int(main.time.time()) + 86400,
            ),
        )
        conn.commit()


def login(client, password: str = "test-admin-password"):
    response = client.post("/admin/auth/login", data={"password": password}, follow_redirects=False)
    assert response.status_code == 303, response.text
    return response
