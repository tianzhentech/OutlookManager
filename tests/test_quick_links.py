import asyncio
import os
import re
import sqlite3
from urllib.parse import urlsplit

import psycopg
import pytest
from fastapi.testclient import TestClient

os.environ["DATABASE_URL"] = "sqlite:///./data/pytest-quick-links.db"
os.environ["REDIS_URL"] = ""
os.environ["ADMIN_PASSWORD"] = "test-admin-password"
os.environ["TOKEN_REFRESH_SCHEDULER_CHECK_SECONDS"] = "3600"

import main

QUICK_LINK_RE = re.compile(r"^https://nikomail\.xyz/key=([A-Za-z0-9]{32})\?MailPWD=(.+)$")
FORWARDED_HEADERS = {
    "X-Forwarded-Proto": "https",
    "X-Forwarded-Host": "nikomail.xyz",
}


def _postgres_admin_dsn() -> str:
    return os.getenv(
        "POSTGRES_ADMIN_URL",
        "postgresql://outlook:outlook@127.0.0.1:5432/postgres",
    )


def postgres_available() -> bool:
    try:
        with psycopg.connect(_postgres_admin_dsn(), connect_timeout=3) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:
        return False


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_url = f"sqlite:///{tmp_path / 'outlook.db'}"
    monkeypatch.setattr(main, "DATABASE_URL", db_url)
    monkeypatch.setattr(main, "redis_client", None)

    async def resolve_account_auth_mode(credentials):
        mode = main.normalize_auth_mode(credentials.auth_mode, default="imap")
        return "imap" if mode == "auto" else mode

    async def refresh_account_tokens_by_email(email_id, extend_refresh_expires_at=True, preferred_mode=None):
        return main.TokenRefreshAccountResponse(
            email_id=main.normalize_email(email_id),
            auth_mode=preferred_mode or "imap",
            message="skipped in test",
        )

    async def list_emails(credentials, folder, page, page_size, force_refresh=False):
        return main.EmailListResponse(
            email_id=str(credentials.email),
            folder_view=folder,
            page=page,
            page_size=page_size,
            total_emails=1,
            emails=[
                main.EmailItem(
                    message_id="INBOX-1",
                    folder="inbox",
                    subject=f"Hello {credentials.email}",
                    from_email="sender@example.com",
                    date="2024-01-01T00:00:00",
                    is_read=False,
                    has_attachments=False,
                    sender_initial="S",
                )
            ],
        )

    monkeypatch.setattr(main, "resolve_account_auth_mode", resolve_account_auth_mode)
    monkeypatch.setattr(main, "refresh_account_tokens_by_email", refresh_account_tokens_by_email)
    monkeypatch.setattr(main, "list_emails", list_emails)

    with TestClient(main.app) as test_client:
        login = test_client.post(
            "/admin/auth/login",
            data={"password": "test-admin-password"},
            follow_redirects=False,
        )
        assert login.status_code == 303
        yield test_client


def _import_text(client, text, auth_mode="imap"):
    response = client.post(
        "/accounts/import",
        json={"text": text, "auth_mode": auth_mode},
        headers=FORWARDED_HEADERS,
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_sqlite_migration_backfills_unique_keys_without_rotating(tmp_path, monkeypatch):
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE accounts (
            email_id TEXT PRIMARY KEY,
            mailbox_password TEXT NOT NULL DEFAULT '',
            refresh_token TEXT NOT NULL,
            client_id TEXT NOT NULL,
            auth_mode TEXT NOT NULL DEFAULT 'imap',
            tags TEXT NOT NULL DEFAULT '[]',
            access_token_expires_at INTEGER,
            refresh_token_expires_at INTEGER,
            token_last_refreshed_at INTEGER,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.executemany(
        """
        INSERT INTO accounts (email_id, mailbox_password, refresh_token, client_id)
        VALUES (?, ?, ?, ?)
        """,
        [
            ("old-one@outlook.com", "pw-1", "refresh-token-1", "client-1"),
            ("old-two@outlook.com", "pw-2", "refresh-token-2", "client-2"),
        ],
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(main, "DATABASE_URL", f"sqlite:///{db_path}")
    main.init_account_db()

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    rows = conn.execute('SELECT email_id, "key" AS access_key FROM accounts ORDER BY email_id').fetchall()
    keys = [row["access_key"] for row in rows]
    assert [row["email_id"] for row in rows] == ["old-one@outlook.com", "old-two@outlook.com"]
    assert all(re.fullmatch(r"[A-Za-z0-9]{32}", key) for key in keys)
    assert len(set(keys)) == 2

    main.init_account_db()
    rows_again = conn.execute('SELECT email_id, "key" AS access_key FROM accounts ORDER BY email_id').fetchall()
    assert [row["access_key"] for row in rows_again] == keys
    conn.close()


@pytest.mark.skipif(not postgres_available(), reason="PostgreSQL is not available")
def test_postgres_migration_backfills_and_preserves_keys(monkeypatch):
    database_name = "outlook_quicklink_test"
    admin_dsn = _postgres_admin_dsn()
    with psycopg.connect(admin_dsn, autocommit=True) as admin:
        admin.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
            (database_name,),
        )
        admin.execute(f'DROP DATABASE IF EXISTS "{database_name}"')
        admin.execute(f'CREATE DATABASE "{database_name}"')

    dsn = f"postgresql://outlook:outlook@127.0.0.1:5432/{database_name}"
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(
            """
            CREATE TABLE accounts (
                email_id TEXT PRIMARY KEY,
                mailbox_password TEXT NOT NULL DEFAULT '',
                refresh_token TEXT NOT NULL,
                client_id TEXT NOT NULL,
                auth_mode TEXT NOT NULL DEFAULT 'imap',
                tags TEXT NOT NULL DEFAULT '[]',
                access_token_expires_at INTEGER,
                refresh_token_expires_at INTEGER,
                token_last_refreshed_at INTEGER,
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            INSERT INTO accounts (email_id, mailbox_password, refresh_token, client_id)
            VALUES (%s, %s, %s, %s), (%s, %s, %s, %s)
            """,
            (
                "pg-old@outlook.com",
                "pg-pass",
                "refresh-token",
                "client-id",
                "pg-old-2@outlook.com",
                "other pass",
                "refresh-token-2",
                "client-id-2",
            ),
        )

    monkeypatch.setattr(main, "DATABASE_URL", dsn)
    main.init_account_db()

    with psycopg.connect(dsn) as conn:
        rows = conn.execute('SELECT email_id, "key" FROM accounts ORDER BY email_id').fetchall()
    keys = {row[0]: row[1] for row in rows}
    assert set(keys) == {"pg-old-2@outlook.com", "pg-old@outlook.com"}
    assert all(re.fullmatch(r"[A-Za-z0-9]{32}", value) for value in keys.values())
    assert len(set(keys.values())) == 2

    main.init_account_db()
    with psycopg.connect(dsn) as conn:
        rows_again = conn.execute('SELECT email_id, "key" FROM accounts ORDER BY email_id').fetchall()
    assert {row[0]: row[1] for row in rows_again} == keys

    asyncio.run(
        main.save_account_credentials(
            "pg-new@outlook.com",
            main.AccountCredentials(
                email="pg-new@outlook.com",
                mailbox_password="new-pass",
                refresh_token="refresh-token-new",
                client_id="client-new",
                auth_mode="imap",
            ),
        )
    )
    access_key, quick_link = main.get_stored_quick_link("pg-new@outlook.com", "https://nikomail.xyz")
    assert re.fullmatch(r"[A-Za-z0-9]{32}", access_key)
    assert quick_link == f"https://nikomail.xyz/key={access_key}?MailPWD=new-pass"

    asyncio.run(
        main.save_account_credentials(
            "pg-new@outlook.com",
            main.AccountCredentials(
                email="pg-new@outlook.com",
                mailbox_password="new-pass",
                refresh_token="refresh-token-new",
                client_id="client-new",
                auth_mode="imap",
            ),
        )
    )
    kept_key, _ = main.get_stored_quick_link("pg-new@outlook.com", "https://nikomail.xyz")
    assert kept_key == access_key


def test_postgres_sql_adapter_quotes_key_column():
    adapted = main.PostgresConnection._adapt_sql(
        """
        UPDATE accounts
        SET "key" = ?, updated_at = datetime('now')
        WHERE email_id = ? AND ("key" IS NULL OR TRIM("key") = '')
        """
    )
    assert '"key"' in adapted
    assert "?" not in adapted
    assert adapted.count("%s") == 2
    assert "CURRENT_TIMESTAMP" in adapted
    assert "datetime('now')" not in adapted


def test_single_and_batch_import_return_quick_links(client):
    single = client.post(
        "/accounts",
        json={
            "email": "single@outlook.com",
            "mailbox_password": "lizwldw5981&a=b c+d",
            "refresh_token": "refresh-token-single-value-long-enough",
            "client_id": "33333333-3333-3333-3333-333333333333",
            "auth_mode": "imap",
        },
        headers=FORWARDED_HEADERS,
    )
    assert single.status_code == 200, single.text
    single_body = single.json()
    match = QUICK_LINK_RE.fullmatch(single_body["quick_link"])
    assert match, single_body["quick_link"]
    assert match.group(2) == "lizwldw5981%26a%3Db%20c%2Bd"
    assert single_body["key"] == match.group(1)

    text = "\n".join(
        [
            "batch-one@outlook.com----plain-pass----refresh_token_value_that_is_definitely_long_enough----11111111-1111-1111-1111-111111111111",
            "batch-two@outlook.com----second-pass----22222222-2222-2222-2222-222222222222----M.refresh_token_value_here_long",
        ]
    )
    body = _import_text(client, text)
    assert body["success_count"] == 2
    assert body["failure_count"] == 0
    assert len(body["quick_links"]) == 2
    assert body["quick_links_text"] == "\n".join(body["quick_links"])
    by_email = {item["email_id"]: item for item in body["results"]}
    for email_id, password in (
        ("batch-one@outlook.com", "plain-pass"),
        ("batch-two@outlook.com", "second-pass"),
    ):
        item = by_email[email_id]
        assert item["ok"] is True
        item_match = QUICK_LINK_RE.fullmatch(item["quick_link"])
        assert item_match
        assert item_match.group(2) == password
        assert item["key"] == item_match.group(1)

    again = client.post(
        "/accounts",
        json={
            "email": "single@outlook.com",
            "mailbox_password": "lizwldw5981&a=b c+d",
            "refresh_token": "refresh-token-single-value-long-enough",
            "client_id": "33333333-3333-3333-3333-333333333333",
            "auth_mode": "imap",
        },
        headers=FORWARDED_HEADERS,
    )
    assert again.status_code == 200
    assert again.json()["key"] == single_body["key"]

    listed = client.get("/accounts", params={"page": 1, "page_size": 20}, headers=FORWARDED_HEADERS)
    assert listed.status_code == 200
    listed_by_email = {item["email_id"]: item for item in listed.json()["accounts"]}
    assert listed_by_email["single@outlook.com"]["quick_link"] == single_body["quick_link"]
    detail = client.get("/accounts/single@outlook.com", headers=FORWARDED_HEADERS)
    assert detail.status_code == 200
    assert detail.json()["quick_link"] == single_body["quick_link"]
    assert detail.json()["key"] == single_body["key"]


def test_quick_link_opens_mailbox_and_rejects_bad_credentials(client):
    body = _import_text(
        client,
        "reader@outlook.com----mailbox-secret----refresh_token_reader_value_long_enough----44444444-4444-4444-4444-444444444444",
    )
    link = body["results"][0]["quick_link"]
    parts = urlsplit(link)
    page = client.get(f"{parts.path}?{parts.query}")
    assert page.status_code == 200
    assert 'id="root"' in page.text

    messages = client.get(
        f"{parts.path}/messages",
        params={"MailPWD": "mailbox-secret", "folder": "all", "page": 1, "page_size": 20},
    )
    assert messages.status_code == 200, messages.text
    payload = messages.json()
    assert payload["email_id"] == "reader@outlook.com"
    assert payload["emails"][0]["subject"] == "Hello reader@outlook.com"

    legacy = client.get("/web/reader@outlook.com----mailbox-secret")
    assert legacy.status_code == 200
    assert 'id="root"' in legacy.text
    legacy_messages = client.get("/web/reader@outlook.com----mailbox-secret/messages")
    assert legacy_messages.status_code == 200
    assert legacy_messages.json()["email_id"] == "reader@outlook.com"

    wrong_password = client.get(parts.path, params={"MailPWD": "wrong-password"})
    assert wrong_password.status_code == 401
    assert "MailPWD" in wrong_password.text

    missing_password = client.get(parts.path)
    assert missing_password.status_code == 400
    assert "MailPWD" in missing_password.text

    unknown_key = client.get("/key=notarealkey0123456789ABCDEF", params={"MailPWD": "mailbox-secret"})
    assert unknown_key.status_code == 404
    assert "key" in unknown_key.text

    wrong_api = client.get(
        f"{parts.path}/messages",
        params={"MailPWD": "wrong-password"},
    )
    assert wrong_api.status_code == 401
    assert "MailPWD" in wrong_api.json()["detail"]
