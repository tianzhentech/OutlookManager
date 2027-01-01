import asyncio
import threading
import time
from pathlib import Path
from queue import Queue

import pytest

import main
from tests.conftest import insert_account, login


class LiveConnection:
    def __init__(self):
        self.closed = False

    def noop(self):
        return None

    def logout(self):
        self.closed = True

    def shutdown(self):
        self.closed = True


def _credentials(email_id="user@outlook.com", auth_mode="imap"):
    return main.AccountCredentials(
        email=email_id,
        mailbox_password="mailbox-secret",
        refresh_token="refresh-token-value",
        client_id="12345678-1234-1234-1234-123456789abc",
        auth_mode=auth_mode,
    )


def _list_response(email_id="user@outlook.com", folder="all"):
    return main.EmailListResponse(
        email_id=email_id,
        folder_view=folder,
        page=1,
        page_size=40,
        total_emails=1,
        emails=[
            main.EmailItem(
                message_id="INBOX-1",
                folder="INBOX",
                subject="Hello",
                from_email="sender@example.com",
                date="2024-01-01T00:00:00",
                is_read=False,
                has_attachments=False,
                sender_initial="S",
            )
        ],
    )


def test_concurrent_list_emails_share_one_imap_fetch(monkeypatch):
    calls = {"count": 0}

    async def slow_list(credentials, folder, page, page_size, force_refresh=False):
        calls["count"] += 1
        await asyncio.sleep(0.2)
        return _list_response(str(credentials.email), folder)

    monkeypatch.setattr(main, "list_emails_imap", slow_list)
    credentials = _credentials()

    async def run():
        return await asyncio.gather(
            main.list_emails(credentials, "all", 1, 40, True),
            main.list_emails(credentials, "all", 1, 40, True),
            main.list_emails(credentials, "all", 1, 40, False),
        )

    results = asyncio.run(run())
    assert calls["count"] == 1
    assert [item.emails[0].message_id for item in results] == ["INBOX-1", "INBOX-1", "INBOX-1"]
    assert main.email_list_inflight == {}


def test_concurrent_list_emails_share_one_graph_fetch(monkeypatch):
    calls = {"count": 0}

    async def slow_list(credentials, folder, page, page_size, force_refresh=False):
        calls["count"] += 1
        await asyncio.sleep(0.2)
        return _list_response(str(credentials.email), folder)

    monkeypatch.setattr(main, "list_emails_graph", slow_list)
    credentials = _credentials(auth_mode="graph")

    async def run():
        first, second = await asyncio.gather(
            main.list_emails(credentials, "inbox", 1, 40, True),
            main.list_emails(credentials, "inbox", 1, 40, True),
        )
        return first, second

    first, second = asyncio.run(run())
    assert calls["count"] == 1
    assert first.folder_view == second.folder_view == "inbox"


def test_failed_list_emails_clears_inflight_and_allows_retry(monkeypatch):
    calls = {"count": 0}

    async def flaky_list(credentials, folder, page, page_size, force_refresh=False):
        calls["count"] += 1
        if calls["count"] == 1:
            raise main.HTTPException(status_code=500, detail="Failed to retrieve emails")
        return _list_response(str(credentials.email), folder)

    monkeypatch.setattr(main, "list_emails_imap", flaky_list)
    credentials = _credentials()

    async def run():
        with pytest.raises(main.HTTPException):
            await main.list_emails(credentials, "all", 1, 40, True)
        assert main.email_list_inflight == {}
        return await main.list_emails(credentials, "all", 1, 40, True)

    result = asyncio.run(run())
    assert calls["count"] == 2
    assert result.emails[0].subject == "Hello"


def test_imap_pool_probe_does_not_block_other_mailboxes():
    pool = main.IMAPConnectionPool(max_connections=1)
    started = threading.Event()
    release = threading.Event()

    class SlowNoop(LiveConnection):
        def noop(self):
            started.set()
            release.wait(2)

    slow = SlowNoop()
    pool.connections["a@outlook.com"] = Queue(maxsize=1)
    pool.connection_count["a@outlook.com"] = 1
    pool.connections["a@outlook.com"].put(slow)
    pool._create_connection = lambda email, access_token: LiveConnection()

    holder = {}

    def take_slow():
        holder["slow"] = pool.get_connection("a@outlook.com", "token")

    thread = threading.Thread(target=take_slow)
    thread.start()
    assert started.wait(1)

    started_at = time.monotonic()
    other = pool.get_connection("b@outlook.com", "token")
    elapsed = time.monotonic() - started_at
    release.set()
    thread.join(timeout=2)

    assert elapsed < 0.5
    assert other is not None
    assert thread.is_alive() is False
    assert holder["slow"] is slow


def test_imap_pool_does_not_exceed_max_connections_during_slow_login():
    pool = main.IMAPConnectionPool(max_connections=2)
    created = []
    release = threading.Event()
    entered = threading.Event()

    def create_connection(email, access_token):
        entered.set()
        release.wait(2)
        connection = LiveConnection()
        created.append(connection)
        return connection

    pool._create_connection = create_connection
    results = []

    def worker():
        connection = pool.get_connection("user@outlook.com", "token")
        results.append(connection)
        pool.return_connection("user@outlook.com", connection)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    assert entered.wait(1)
    time.sleep(0.2)
    assert pool.connection_count["user@outlook.com"] == 2
    release.set()
    for thread in threads:
        thread.join(timeout=3)
        assert thread.is_alive() is False

    assert len(created) == 2
    assert len(results) == 4
    for connection in results:
        pool.return_connection("user@outlook.com", connection)


def test_quick_mailbox_source_avoids_overlapping_polls():
    source = Path("frontend/src/QuickMailbox.jsx").read_text()
    helpers = Path("frontend/src/mailboxLoad.js").read_text()
    assert "shouldSkipMailboxPoll" in source
    assert "inFlightRef" in source
    assert "MAILBOX_LIST_TIMEOUT_MS" in source
    assert "setInterval(tick" not in source
    assert "加载邮件超时，请重试。" in source
    assert "邮件加载较慢，请稍候…" in source
    assert "export function shouldSkipMailboxPoll" in helpers


def test_mailbox_load_helpers():
    script = r"""
import {
  MAILBOX_LIST_TIMEOUT_MS,
  createTimeoutController,
  isAbortError,
  shouldSkipMailboxPoll,
} from './frontend/src/mailboxLoad.js';

if (!shouldSkipMailboxPoll({ inFlight: true })) throw new Error('in-flight poll should skip');
if (!shouldSkipMailboxPoll({ hidden: true })) throw new Error('hidden poll should skip');
if (shouldSkipMailboxPoll({})) throw new Error('idle poll should run');
if (!isAbortError({ name: 'AbortError' })) throw new Error('abort detection failed');
if (MAILBOX_LIST_TIMEOUT_MS < 120000) throw new Error('timeout too short for slow IMAP login');

const timeout = createTimeoutController(20);
await new Promise((resolve) => setTimeout(resolve, 40));
if (!timeout.timedOut() || !timeout.controller.signal.aborted) {
  throw new Error('timeout controller did not abort');
}
timeout.cancel();
console.log('mailbox-load-ok');
"""
    result = __import__("subprocess").run(
        ["node", "--input-type=module", "-e", script],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr
    assert "mailbox-load-ok" in result.stdout


def test_quick_link_messages_still_use_key_and_password(client, monkeypatch):
    insert_account("user@outlook.com", mailbox_password="box-pass")
    with main.get_db_connection() as conn:
        access_key = main.allocate_unique_access_key(conn)
        conn.execute('UPDATE accounts SET "key" = ? WHERE email_id = ?', (access_key, "user@outlook.com"))
        conn.commit()

    async def fake_list(credentials, folder, page, page_size, force_refresh=False):
        return _list_response(str(credentials.email), folder)

    monkeypatch.setattr(main, "list_emails", fake_list)
    ok = client.get(f"/key={access_key}/messages", params={"MailPWD": "box-pass", "folder": "all"})
    assert ok.status_code == 200
    assert ok.json()["emails"][0]["subject"] == "Hello"

    denied = client.get(f"/key={access_key}/messages", params={"MailPWD": "wrong", "folder": "all"})
    assert denied.status_code == 401
