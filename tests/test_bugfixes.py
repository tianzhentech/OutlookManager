import asyncio
import email
import json
import threading
import time
from pathlib import Path
from queue import Queue

import httpx
import pytest
from fastapi import HTTPException

import batch
import main
from tests.conftest import insert_account, login


class TokenHttpClient:
    posts = 0

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def post(self, url, data=None):
        type(self).posts += 1
        return httpx.Response(
            200,
            json={
                "access_token": f"access-{type(self).posts}",
                "refresh_token": f"rotated-{type(self).posts}",
                "expires_in": 3600,
            },
            request=httpx.Request("POST", url),
        )


class DeadConnection:
    def __init__(self):
        self.closed = False

    def noop(self):
        raise RuntimeError("connection dead")

    def logout(self):
        self.closed = True

    def shutdown(self):
        self.closed = True


class LiveConnection:
    def __init__(self):
        self.closed = False

    def noop(self):
        return None

    def logout(self):
        self.closed = True

    def shutdown(self):
        self.closed = True


def test_admin_login_accepts_unicode_and_rejects_wrong_length(client, monkeypatch):
    monkeypatch.setattr(main, "ADMIN_PASSWORD", "管理员密码")
    ok = client.post("/admin/auth/login", data={"password": "管理员密码"}, follow_redirects=False)
    assert ok.status_code == 303

    wrong = client.post("/admin/auth/login", data={"password": "错"}, follow_redirects=False)
    assert wrong.status_code == 401
    assert "Internal Server Error" not in wrong.text


def test_public_ui_pages_avoid_cdn_and_api_docs_nav(client):
    home = client.get("/")
    admin = client.get("/admin")
    assert home.status_code == 200
    assert admin.status_code == 200
    for html in (home.text, admin.text):
        assert "fonts.googleapis.com" not in html
        assert "viewport-fit=cover" in html
        assert "API 文档" not in html
        assert "API管理" not in html
        assert "Zect Mail" in html
        assert "Outlook Manager" not in html

    login(client)
    panel = client.get("/admin/panel")
    assert panel.status_code == 200
    assert "API 文档" not in panel.text
    assert "api-docs" not in panel.text


def test_protected_docs_and_public_health(client):
    assert client.get("/health").status_code == 200
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/accounts").status_code == 401
    assert client.get("/openapi.json").status_code == 401
    assert client.get("/docs").status_code == 401

    login(client)
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/accounts").status_code == 200


def test_logout_clears_secure_cookie_attributes(client):
    login(client)
    response = client.post("/admin/auth/logout", follow_redirects=False)
    assert response.status_code == 303
    cleared = response.headers.get_list("set-cookie")
    assert any("admin_access_token=" in item and "httponly" in item.lower() for item in cleared)
    assert client.get("/accounts").status_code == 401


def test_cors_does_not_reflect_credentials(client):
    response = client.get("/health", headers={"Origin": "https://evil.example"})
    assert response.headers.get("access-control-allow-credentials") is None


def test_register_persists_rotated_refresh_token_once(client, monkeypatch):
    TokenHttpClient.posts = 0
    monkeypatch.setattr(main.httpx, "AsyncClient", TokenHttpClient)
    login(client)
    response = client.post(
        "/accounts",
        json={
            "email": "owner@outlook.com",
            "mailbox_password": "box-pass",
            "refresh_token": "original-refresh-token",
            "client_id": "12345678-1234-1234-1234-123456789abc",
            "auth_mode": "auto",
        },
    )
    assert response.status_code == 200, response.text
    assert TokenHttpClient.posts == 1

    detail = client.get("/accounts/owner@outlook.com")
    assert detail.status_code == 200
    body = detail.json()
    assert body["refresh_token"] == "rotated-1"
    assert body["mailbox_password"] == "box-pass"
    assert body["auth_mode"] == "imap"


def test_reimport_keeps_password_and_edit_can_clear_it(client, monkeypatch):
    TokenHttpClient.posts = 0
    monkeypatch.setattr(main.httpx, "AsyncClient", TokenHttpClient)
    login(client)
    payload = {
        "email": "owner@outlook.com",
        "mailbox_password": "box-pass",
        "refresh_token": "original-refresh-token",
        "client_id": "12345678-1234-1234-1234-123456789abc",
        "auth_mode": "imap",
    }
    assert client.post("/accounts", json=payload).status_code == 200

    payload["mailbox_password"] = None
    payload["refresh_token"] = "rotated-1"
    assert client.post("/accounts", json=payload).status_code == 200
    assert client.get("/accounts/owner@outlook.com").json()["mailbox_password"] == "box-pass"

    updated = client.put(
        "/accounts/owner@outlook.com",
        json={
            "mailbox_password": "",
            "refresh_token": "rotated-2",
            "client_id": "12345678-1234-1234-1234-123456789abc",
            "auth_mode": "imap",
            "tags": [],
        },
    )
    assert updated.status_code == 200, updated.text
    assert client.get("/accounts/owner@outlook.com").json()["mailbox_password"] in (None, "")

    login_response = client.post(
        "/web-login/validate",
        json={"email": "owner@outlook.com", "mailbox_password": "box-pass"},
    )
    assert login_response.status_code == 404


def test_account_search_escapes_like_wildcards(client):
    login(client)
    insert_account("user_name@outlook.com")
    insert_account("userxname@outlook.com")
    response = client.get("/accounts", params={"email_search": "user_name", "page_size": 20})
    assert response.status_code == 200
    emails = [item["email_id"] for item in response.json()["accounts"]]
    assert emails == ["user_name@outlook.com"]


def test_web_login_plus_alias_and_password_with_separator(client):
    insert_account("user@outlook.com", mailbox_password="pass----word")
    alias = client.post(
        "/web-login/validate",
        json={"email": "user+news@outlook.com", "mailbox_password": "pass----word"},
    )
    assert alias.status_code == 200
    assert alias.json()["email_id"] == "user@outlook.com"

    empty_local = client.post(
        "/web-login/validate",
        json={"email": "+news@outlook.com", "mailbox_password": "pass----word"},
    )
    assert empty_local.status_code == 404

    page = client.get("/web/" + "user@outlook.com----pass----word")
    assert page.status_code == 200
    assert "未找到邮箱" not in page.text


def test_sensitive_web_path_is_redacted():
    redacted = main.redact_sensitive_text(
        "GET /web/user@outlook.com----pass----word/messages?MailPWD=secret&refresh_token=rt-value"
    )
    assert "pass----word" not in redacted
    assert "secret" not in redacted
    assert "rt-value" not in redacted
    assert "/web/<redacted>/messages" in redacted
    assert "MailPWD=<redacted>" in redacted


def test_tag_update_does_not_drop_cached_access_token():
    insert_account("user@outlook.com")
    main.set_cached_access_token("user@outlook.com", "imap", "cached-access", int(time.time()) + 3600)

    async def run():
        credentials = await main.get_account_credentials("user@outlook.com")
        credentials.tags = ["工作"]
        await main.save_account_credentials("user@outlook.com", credentials)

    asyncio.run(run())
    token, _expires = main.get_cached_access_token("user@outlook.com", "imap")
    assert token == "cached-access"


def test_concurrent_refresh_hits_token_endpoint_once(monkeypatch):
    TokenHttpClient.posts = 0
    monkeypatch.setattr(main.httpx, "AsyncClient", TokenHttpClient)
    insert_account("user@outlook.com", refresh_token="original-refresh-token")

    async def run():
        credentials = await main.get_account_credentials("user@outlook.com")
        first, second = await asyncio.gather(
            main.fetch_and_persist_access_token(credentials, "imap", False),
            main.fetch_and_persist_access_token(credentials, "imap", False),
        )
        return first, second

    first, second = asyncio.run(run())
    assert TokenHttpClient.posts == 1
    assert first[0] == second[0] == "access-1"
    stored = asyncio.run(main.get_account_credentials("user@outlook.com"))
    assert stored.refresh_token == "rotated-1"


def test_redis_outage_falls_back_to_memory():
    class BrokenRedis:
        def get(self, key):
            raise TimeoutError("redis timeout")

        def setex(self, *args, **kwargs):
            raise TimeoutError("redis timeout")

        def delete(self, *args, **kwargs):
            raise TimeoutError("redis timeout")

    main.redis_client = BrokenRedis()
    payload = main.EmailListResponse(
        email_id="user@outlook.com",
        folder_view="inbox",
        page=1,
        page_size=20,
        total_emails=0,
        emails=[],
    )
    main.set_cached_emails("user@outlook.com:imap:inbox:1:20", payload)
    cached = main.get_cached_emails("user@outlook.com:imap:inbox:1:20")
    assert cached.email_id == "user@outlook.com"
    main.clear_email_cache("user@outlook.com")
    assert main.get_cached_emails("user@outlook.com:imap:inbox:1:20") is None


def test_postgres_timestamp_columns_are_widened():
    class FakePostgres:
        backend = "postgresql"

        def __init__(self):
            self.statements = []

        def execute(self, sql, params=None):
            self.statements.append(sql)

    fake = FakePostgres()
    main.ensure_postgres_bigint_columns(fake)
    assert any("TYPE BIGINT" in statement for statement in fake.statements)

    saved = main.set_token_refresh_settings(True, 100000, "day")
    assert saved.next_run_at
    with main.get_db_connection() as conn:
        row = conn.execute("SELECT next_run_at FROM token_refresh_settings WHERE id = 1").fetchone()
    assert int(row["next_run_at"]) > 2_147_483_647


def test_imap_pool_close_and_return_do_not_deadlock():
    pool = main.IMAPConnectionPool(max_connections=1)
    dead = DeadConnection()
    pool.connections["user@outlook.com"] = Queue(maxsize=1)
    pool.connection_count["user@outlook.com"] = 1
    pool.connections["user@outlook.com"].put(dead)

    started = time.monotonic()
    pool.close_all_connections()
    assert time.monotonic() - started < 2
    assert dead.closed is True

    created = []

    def create_connection(email, access_token):
        connection = LiveConnection()
        created.append(connection)
        return connection

    pool._create_connection = create_connection
    held = pool.get_connection("user@outlook.com", "token")
    held.noop = lambda: (_ for _ in ()).throw(RuntimeError("dead"))

    result = {}

    def waiter():
        result["connection"] = pool.get_connection("user@outlook.com", "token")

    thread = threading.Thread(target=waiter)
    thread.start()
    time.sleep(0.2)
    pool.return_connection("user@outlook.com", held)
    thread.join(timeout=2)
    assert thread.is_alive() is False
    assert held.closed is True
    assert result["connection"] in created


def test_batch_pool_close_all_does_not_deadlock():
    pool = batch.IMAPConnectionPool(max_connections=1)
    connection = DeadConnection()
    pool.connections["user@outlook.com"] = Queue()
    pool.connection_count["user@outlook.com"] = 1
    pool.connections["user@outlook.com"].put(connection)

    async def run():
        await asyncio.wait_for(pool.close_all_connections(), timeout=2)

    asyncio.run(run())
    assert connection.closed is True


def test_message_id_rejects_imap_injection_and_parses_folders():
    assert main.parse_imap_message_id("INBOX-15") == ("INBOX", "15")
    assert main.parse_imap_message_id("Junk-3") == ("Junk", "3")
    with pytest.raises(HTTPException) as caught:
        main.parse_imap_message_id('INBOX"\r\nA001 LOGOUT')
    assert caught.value.status_code == 400


def test_merged_mailbox_page_is_global_date_order():
    class Item:
        def __init__(self, date):
            self.date = date

    inbox = [Item("5"), Item("4"), Item("3"), Item("2")]
    junk = [Item("4.5"), Item("0")]
    assert [item.date for item in main.page_from_newest_first_groups([inbox, junk], 1, 2)] == ["5", "4.5"]
    assert [item.date for item in main.page_from_newest_first_groups([inbox, junk], 2, 2)] == ["4", "3"]


def test_header_and_body_decoding_cover_empty_and_chinese_mail():
    assert main.decode_header_value("=?utf-8?B?5Lit5paH5Li76aKY?=") == "中文主题"
    assert (
        main.decode_header_value("Microsoft account team\r\n <account-security-noreply@accountprotection.microsoft.com>")
        == "Microsoft account team <account-security-noreply@accountprotection.microsoft.com>"
    )
    assert main.imap_meta_has_attachment(b'BODYSTRUCTURE ("ATTACHMENT" ("FILENAME" "a.txt"))') is True
    assert main.imap_meta_has_attachment(b'BODYSTRUCTURE ("TEXT" "PLAIN")') is False

    html_mail = email.message_from_bytes(
        b"Subject: hi\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>\xe4\xb8\xad\xe6\x96\x87</p>\r\n"
    )
    plain, html = main.extract_email_content(html_mail)
    assert plain == ""
    assert "中文" in html

    empty_mail = email.message_from_bytes(b"Subject: empty\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
    plain, html = main.extract_email_content(empty_mail)
    assert plain == ""
    assert html == ""


def test_deployment_health_and_port_contract():
    root = Path(__file__).resolve().parents[1]
    dockerfile = (root / "Dockerfile").read_text()
    compose = (root / "docker-compose.yml").read_text()
    start_script = (root / "start.sh").read_text()
    assert "chown 777" not in dockerfile
    assert "chmod 777 /app/data" in dockerfile
    assert "/health" in dockerfile
    assert 'PORT: "8000"' in compose
    assert 'HOST: "0.0.0.0"' in compose
    assert "${PORT:-8000}:8000" in compose
    assert "/health" in compose
    assert "tr -d '\\r'" in start_script


def test_admin_ui_does_not_treat_token_errors_as_logout():
    api_js = Path("frontend/src/api.js").read_text()
    core_js = Path("static/js/core.js").read_text()
    assert "Admin authentication required" in api_js
    assert "Admin authentication required" in core_js


def test_static_mail_renderer_escapes_html():
    emails_js = Path("static/js/emails.js").read_text()
    assert 'srcdoc="${escapeHtml(email.body_html)}"' in emails_js
    assert 'sandbox=""' in emails_js
    assert 'data-message-id="${escapeHtml(email.message_id)}"' in emails_js
    assert 'email-subject">${escapeHtml(email.subject' in emails_js
    assert "<pre>${escapeHtml(email.body_plain)}</pre>" in emails_js


def test_frontend_parser_and_csv(tmp_path):
    script = r"""
import { emailCsv, parseBatchAccountLine, parseCredentialPaste, parseQuickRetrievalTarget, parseSender, parseWebPathname, extractVerificationCodes } from './frontend/src/utils.js';

const parsed = parseBatchAccountLine('\uFEFFuser@outlook.com----p@ss word----M.' + 'x'.repeat(50) + '----12345678-1234-1234-1234-123456789abc');
if (!parsed.ok || parsed.email !== 'user@outlook.com' || parsed.password !== 'p@ss word') {
  throw new Error(JSON.stringify(parsed));
}

const route = parseWebPathname('/web/user@outlook.com----a%2Fb/detail/INBOX-1');
if (route.credentialPath !== 'user@outlook.com----a%2Fb' || route.messageId !== 'INBOX-1') {
  throw new Error(JSON.stringify(route));
}

const pasted = parseCredentialPaste('User@outlook.com----secret-pass');
if (!pasted || pasted.email !== 'User@outlook.com' || pasted.password !== 'secret-pass') {
  throw new Error(JSON.stringify(pasted));
}
if (parseQuickRetrievalTarget('https://ms.zectai.com/key=abc?MailPWD=pw') !== 'https://ms.zectai.com/key=abc?MailPWD=pw') {
  throw new Error('quick link parse failed');
}
if (extractVerificationCodes('您的验证码是 482193')[0] !== '482193') {
  throw new Error('otp parse failed');
}
if (extractVerificationCodes('New sign-in to your OpenAI account', 'OpenAI will never ask you to share a verification code with anyone. 3180 18th St San Francisco CA 94110').length) {
  throw new Error('address numbers should not be treated as OTP');
}

const senderCases = [
  ['Microsoft account team <account-security-noreply@accountprotection.microsoft.com>', 'Microsoft account team', 'account-security-noreply@accountprotection.microsoft.com'],
  ['"Microsoft account team" <account-security-noreply@accountprotection.microsoft.com>', 'Microsoft account team', 'account-security-noreply@accountprotection.microsoft.com'],
  ["'Microsoft account team' <account-security-noreply@accountprotection.microsoft.com>", 'Microsoft account team', 'account-security-noreply@accountprotection.microsoft.com'],
  ['Microsoft account team<account-security-noreply@accountprotection.microsoft.com>', 'Microsoft account team', 'account-security-noreply@accountprotection.microsoft.com'],
  ['Microsoft account team <account-security-noreply@accountprotection.microsoft.com', 'Microsoft account team', 'account-security-noreply@accountprotection.microsoft.com'],
      ['Microsoft account team\n <account-security-noreply@accountprotection.microsoft.com>', 'Microsoft account team', 'account-security-noreply@accountprotection.microsoft.com'],
  ['noreply@example.com', 'noreply@example.com', 'noreply@example.com'],
];
for (const [raw, name, address] of senderCases) {
  const parsed = parseSender(raw);
  if (parsed.name !== name || parsed.address !== address) {
    throw new Error(JSON.stringify({ raw, parsed, name, address }));
  }
}

const csv = emailCsv([{
  subject: '=1+1',
  from_email: 'alice@example.com',
  date: '2024-01-01',
  folder: 'INBOX',
  is_read: false,
  has_attachments: false,
}]);
if (!csv.includes(`"'=1+1"`)) {
  throw new Error(csv);
}
console.log('frontend-ok');
"""
    result = __import__("subprocess").run(
        ["node", "--input-type=module", "-e", script],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr
    assert "frontend-ok" in result.stdout
