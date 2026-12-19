"""
Outlook邮件管理系统 - 主应用模块

基于FastAPI，支持IMAP和Microsoft Graph的高性能邮件管理系统
支持多账户管理、邮件查看、搜索过滤等功能

Author: Outlook Manager Team
Version: 1.0.0
"""

import asyncio
import base64
import email
import hmac
import imaplib
import json
import logging
import os
import re
import sqlite3
import string
import threading
import time
import hashlib
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from queue import Empty, Queue
from typing import Any, AsyncGenerator, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote

import httpx
import psycopg
import redis
from email.header import decode_header
from email.utils import parsedate_to_datetime
from fastapi import FastAPI, HTTPException, Query, Request, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, EmailStr, Field, ValidationError
from psycopg.rows import dict_row



# ============================================================================
# 配置常量
# ============================================================================

# 数据库和缓存配置
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./data/outlook-manager.db").strip()
REDIS_URL = os.getenv("REDIS_URL", "").strip()
REDIS_KEY_PREFIX = os.getenv("REDIS_KEY_PREFIX", "outlook-manager").strip() or "outlook-manager"
REDIS_SOCKET_TIMEOUT_SECONDS = float(os.getenv("REDIS_SOCKET_TIMEOUT_SECONDS", "3"))

# OAuth2配置
TOKEN_URL = "https://login.microsoftonline.com/consumers/oauth2/v2.0/token"
IMAP_OAUTH_SCOPE = "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"
GRAPH_OAUTH_SCOPE = "offline_access https://graph.microsoft.com/Mail.Read"
SUPPORTED_AUTH_MODES = {"auto", "imap", "graph"}

# Microsoft Graph配置
GRAPH_API_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_MESSAGES_URL = f"{GRAPH_API_BASE}/me/messages"

# 管理后台鉴权配置
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "change_me_admin_password").strip()
ADMIN_ACCESS_TOKEN_TTL_SECONDS = int(os.getenv("ADMIN_ACCESS_TOKEN_TTL_SECONDS", "1800"))
ADMIN_REFRESH_TOKEN_TTL_SECONDS = int(os.getenv("ADMIN_REFRESH_TOKEN_TTL_SECONDS", "604800"))
ADMIN_COOKIE_SECURE = os.getenv("ADMIN_COOKIE_SECURE", "false").strip().lower() == "true"
ADMIN_ACCESS_COOKIE_NAME = "admin_access_token"
ADMIN_REFRESH_COOKIE_NAME = "admin_refresh_token"
ADMIN_PROTECTED_API_PREFIXES = ("/accounts", "/emails", "/cache", "/token-refresh")
ADMIN_PROTECTED_HTML_PATHS = {
    "/admin/panel",
    "/admin/panel/",
    "/static/index.html",
    "/static/admin/index.html",
}
ADMIN_PROTECTED_EXACT_PATHS = {"/api", *ADMIN_PROTECTED_HTML_PATHS}

# 账户令牌配置
DEFAULT_ACCOUNT_RT_TTL_SECONDS = int(os.getenv("DEFAULT_ACCOUNT_RT_TTL_SECONDS", str(90 * 24 * 3600)))
DEFAULT_ACCESS_TOKEN_TTL_SECONDS = int(os.getenv("DEFAULT_ACCESS_TOKEN_TTL_SECONDS", "3600"))

# 自动刷新RT配置
TOKEN_REFRESH_DEFAULT_INTERVAL_VALUE = int(os.getenv("TOKEN_REFRESH_DEFAULT_INTERVAL_VALUE", "12"))
TOKEN_REFRESH_DEFAULT_INTERVAL_UNIT = os.getenv("TOKEN_REFRESH_DEFAULT_INTERVAL_UNIT", "hour").strip().lower()
TOKEN_REFRESH_SCHEDULER_CHECK_SECONDS = int(os.getenv("TOKEN_REFRESH_SCHEDULER_CHECK_SECONDS", "30"))
TOKEN_REFRESH_SUPPORTED_UNITS = {"minute", "hour", "day"}

# AT复用/刷新阈值配置
ACCESS_TOKEN_BACKGROUND_REFRESH_SECONDS = int(os.getenv("ACCESS_TOKEN_BACKGROUND_REFRESH_SECONDS", "300"))
ACCESS_TOKEN_FORCE_REFRESH_SECONDS = int(os.getenv("ACCESS_TOKEN_FORCE_REFRESH_SECONDS", "30"))

# IMAP服务器配置
IMAP_SERVER = "outlook.live.com"
IMAP_PORT = 993

# 连接池配置
MAX_CONNECTIONS = 5
CONNECTION_TIMEOUT = 30
SOCKET_TIMEOUT = 15

# 缓存配置
CACHE_EXPIRE_TIME = 60  # 缓存过期时间（秒）
WEB_MAILBOX_SSE_POLL_SECONDS = int(os.getenv("WEB_MAILBOX_SSE_POLL_SECONDS", "5"))
QUICK_LINK_KEY_LENGTH = 32
QUICK_LINK_KEY_ALPHABET = string.ascii_letters + string.digits

# 日志配置
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# 自动刷新任务运行状态
token_refresh_scheduler_task: Optional[asyncio.Task] = None
token_refresh_scheduler_stop_event: Optional[asyncio.Event] = None
token_refresh_run_lock: Optional[asyncio.Lock] = None

# AT缓存与后台续期状态（进程内）
access_token_cache: Dict[str, Dict[str, Any]] = {}
access_token_refresh_locks: Dict[str, asyncio.Lock] = {}
access_token_background_tasks: Dict[str, asyncio.Task] = {}

# Redis客户端（用于邮件缓存和AT缓存）
redis_client: Optional[redis.Redis] = None


# ============================================================================
# 数据模型 (Pydantic Models)
# ============================================================================

class AccountCredentials(BaseModel):
    """账户凭证模型"""
    email: EmailStr
    mailbox_password: Optional[str] = None
    refresh_token: str
    client_id: str
    auth_mode: str = Field(default="auto")
    tags: Optional[List[str]] = Field(default_factory=list)
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "email": "user@outlook.com",
                "mailbox_password": "mailbox-password",
                "refresh_token": "0.AXoA...",
                "client_id": "your-client-id",
                "auth_mode": "auto",
                "tags": ["工作", "个人"]
            }
        }
    )


class EmailItem(BaseModel):
    """邮件项目模型"""
    message_id: str
    folder: str
    subject: str
    from_email: str
    date: str
    is_read: bool = False
    has_attachments: bool = False
    sender_initial: str = "?"

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "message_id": "INBOX-123",
                "folder": "INBOX",
                "subject": "Welcome to Augment Code",
                "from_email": "noreply@augmentcode.com",
                "date": "2024-01-01T12:00:00",
                "is_read": False,
                "has_attachments": False,
                "sender_initial": "A"
            }
        }
    )


class EmailListResponse(BaseModel):
    """邮件列表响应模型"""
    email_id: str
    folder_view: str
    page: int
    page_size: int
    total_emails: int
    emails: List[EmailItem]


class WebMailboxListResponse(EmailListResponse):
    """Web收件页邮件列表响应模型"""
    source_type: str = "outlook"
    auth_mode: str = "imap"


class DualViewEmailResponse(BaseModel):
    """双栏视图邮件响应模型"""
    email_id: str
    inbox_emails: List[EmailItem]
    junk_emails: List[EmailItem]
    inbox_total: int
    junk_total: int


class EmailDetailsResponse(BaseModel):
    """邮件详情响应模型"""
    message_id: str
    subject: str
    from_email: str
    to_email: str
    date: str
    body_plain: Optional[str] = None
    body_html: Optional[str] = None


class AccountResponse(BaseModel):
    """账户操作响应模型"""
    email_id: str
    message: str
    key: Optional[str] = None
    quick_link: Optional[str] = None


class AccountInfo(BaseModel):
    """账户信息模型"""
    email_id: str
    client_id: str
    auth_mode: str = "imap"
    status: str = "active"
    tags: List[str] = Field(default_factory=list)
    access_token_expires_at: Optional[str] = None
    refresh_token_expires_at: Optional[str] = None
    key: Optional[str] = None
    quick_link: Optional[str] = None


class AccountListResponse(BaseModel):
    """账户列表响应模型"""
    total_accounts: int
    page: int
    page_size: int
    total_pages: int
    accounts: List[AccountInfo]


class AccountDetailResponse(BaseModel):
    """账户详情响应模型（可编辑字段）"""
    email_id: str
    mailbox_password: Optional[str] = None
    refresh_token: str
    access_token: Optional[str] = None
    client_id: str
    auth_mode: str = "imap"
    status: str = "active"
    tags: List[str] = Field(default_factory=list)
    access_token_expires_at: Optional[str] = None
    refresh_token_expires_at: Optional[str] = None
    key: Optional[str] = None
    quick_link: Optional[str] = None


class AccountUpdateRequest(BaseModel):
    """更新账户信息请求模型"""
    mailbox_password: Optional[str] = None
    refresh_token: str
    client_id: str
    auth_mode: str = Field(default="auto", pattern="^(auto|imap|graph)$")
    tags: List[str] = Field(default_factory=list)


class UpdateTagsRequest(BaseModel):
    """更新标签请求模型"""
    tags: List[str]


class WebLoginValidationRequest(BaseModel):
    """Web快速取件登录校验请求"""
    email: EmailStr
    mailbox_password: str


class TokenRefreshSettingsUpdateRequest(BaseModel):
    """更新定时刷新设置请求"""
    enabled: bool
    interval_value: int = Field(..., ge=1, le=100000)
    interval_unit: str = Field(..., pattern="^(minute|hour|day)$")


class TokenRefreshSettingsResponse(BaseModel):
    """定时刷新设置响应"""
    enabled: bool
    interval_value: int
    interval_unit: str
    next_run_at: Optional[str] = None
    last_run_at: Optional[str] = None


class TokenRefreshAccountResponse(BaseModel):
    """单账户令牌刷新响应"""
    email_id: str
    auth_mode: str
    access_token_expires_at: Optional[str] = None
    refresh_token_expires_at: Optional[str] = None
    message: str


class TokenRefreshAllResponse(BaseModel):
    """全账户令牌刷新响应"""
    total_accounts: int
    success_count: int
    failure_count: int
    message: str
    details: List[str] = Field(default_factory=list)


class AccountImportRequest(BaseModel):
    """单条或批量导入请求。text/lines 使用 邮箱----密码----令牌----客户端ID 格式。"""
    text: Optional[str] = None
    lines: Optional[List[str]] = None
    accounts: Optional[List[AccountCredentials]] = None
    auth_mode: str = Field(default="auto", pattern="^(auto|imap|graph)$")


class AccountImportResult(BaseModel):
    """单个账户导入结果"""
    email_id: str
    ok: bool
    message: str
    key: Optional[str] = None
    quick_link: Optional[str] = None


class AccountImportResponse(BaseModel):
    """导入结果，包含可批量复制的快捷链接"""
    total: int
    success_count: int
    failure_count: int
    results: List[AccountImportResult]
    quick_links: List[str] = Field(default_factory=list)
    quick_links_text: str = ""

# ============================================================================
# IMAP连接池管理
# ============================================================================

class IMAPConnectionPool:
    """
    IMAP连接池管理器

    提供连接复用、自动重连、连接状态监控等功能
    优化IMAP连接性能，减少连接建立开销
    """

    def __init__(self, max_connections: int = MAX_CONNECTIONS):
        """
        初始化连接池

        Args:
            max_connections: 每个邮箱的最大连接数
        """
        self.max_connections = max_connections
        self.connections = {}  # {email: Queue of connections}
        self.connection_count = {}  # {email: active connection count}
        self.lock = threading.Lock()
        logger.info(f"Initialized IMAP connection pool with max_connections={max_connections}")

    def _create_connection(self, email: str, access_token: str) -> imaplib.IMAP4_SSL:
        """
        创建新的IMAP连接

        Args:
            email: 邮箱地址
            access_token: OAuth2访问令牌

        Returns:
            IMAP4_SSL: 已认证的IMAP连接

        Raises:
            Exception: 连接创建失败
        """
        try:
            # 只给这一条 IMAP 连接设置超时，避免改全局 socket 超时影响数据库和 Redis。
            imap_client = imaplib.IMAP4_SSL(IMAP_SERVER, IMAP_PORT, timeout=SOCKET_TIMEOUT)
            if imap_client.sock:
                imap_client.sock.settimeout(CONNECTION_TIMEOUT)

            # XOAUTH2认证
            auth_string = f"user={email}\x01auth=Bearer {access_token}\x01\x01".encode('utf-8')
            imap_client.authenticate('XOAUTH2', lambda _: auth_string)

            logger.info(f"Successfully created IMAP connection for {email}")
            return imap_client

        except Exception as e:
            logger.error(f"Failed to create IMAP connection for {email}: {e}")
            raise

    def _discard_connection(self, connection: imaplib.IMAP4_SSL) -> None:
        """关闭无法复用的连接，避免套接字泄漏。"""
        try:
            connection.logout()
        except Exception:
            try:
                connection.shutdown()
            except Exception:
                pass

    def _ensure_bucket(self, email: str) -> Queue:
        if email not in self.connections:
            self.connections[email] = Queue(maxsize=self.max_connections)
            self.connection_count[email] = 0
        return self.connections[email]

    def _take_live_connection(self, email: str) -> Optional[imaplib.IMAP4_SSL]:
        """在持锁时取出一条仍可用的连接。失效连接会减计数并关闭。"""
        connection_queue = self.connections.get(email)
        if connection_queue is None:
            return None
        while True:
            try:
                connection = connection_queue.get_nowait()
            except Empty:
                return None
            try:
                connection.noop()
                return connection
            except Exception:
                self.connection_count[email] = max(0, self.connection_count.get(email, 1) - 1)
                self._discard_connection(connection)

    def get_connection(self, email: str, access_token: str) -> imaplib.IMAP4_SSL:
        """
        获取IMAP连接（从池中复用或创建新连接）

        锁只保护计数和队列。建立连接、探测和等待都在锁外进行，
        避免归还失效连接时再次抢锁造成死锁。
        """
        deadline = time.monotonic() + 30
        while True:
            with self.lock:
                connection_queue = self._ensure_bucket(email)
                reused = self._take_live_connection(email)
                if reused is not None:
                    logger.debug(f"Reused existing IMAP connection for {email}")
                    return reused
                create_new = self.connection_count[email] < self.max_connections
                if create_new:
                    self.connection_count[email] += 1

            if create_new:
                try:
                    return self._create_connection(email, access_token)
                except Exception:
                    with self.lock:
                        self.connection_count[email] = max(0, self.connection_count.get(email, 1) - 1)
                    raise

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                logger.error(f"Timeout waiting for connection for {email}")
                raise TimeoutError(f"Timeout waiting for IMAP connection for {email}")
            logger.warning(f"Max connections ({self.max_connections}) reached for {email}, waiting...")
            try:
                # 短轮询，这样失效连接被丢弃后空出来的名额能被及时发现。
                connection = connection_queue.get(timeout=min(0.2, remaining))
            except Empty:
                continue
            try:
                connection.noop()
                return connection
            except Exception:
                with self.lock:
                    self.connection_count[email] = max(0, self.connection_count.get(email, 1) - 1)
                self._discard_connection(connection)

    def return_connection(self, email: str, connection: imaplib.IMAP4_SSL) -> None:
        """
        归还连接到池中

        Args:
            email: 邮箱地址
            connection: 要归还的IMAP连接
        """
        if email not in self.connections:
            logger.warning(f"Attempting to return connection for unknown email: {email}")
            self._discard_connection(connection)
            return

        try:
            connection.noop()
            self.connections[email].put_nowait(connection)
            logger.debug(f"Successfully returned IMAP connection for {email}")
        except Exception as e:
            with self.lock:
                if email in self.connection_count:
                    self.connection_count[email] = max(0, self.connection_count[email] - 1)
            self._discard_connection(connection)
            logger.debug(f"Discarded invalid connection for {email}: {e}")

    def close_all_connections(self, email: str = None) -> None:
        """
        关闭池中空闲连接。

        不在持锁时递归调用自身。threading.Lock 不可重入，递归会导致关闭流程卡死。
        """
        with self.lock:
            emails = [email] if email else list(self.connections.keys())
            to_close = []
            for email_key in emails:
                connection_queue = self.connections.get(email_key)
                if connection_queue is None:
                    continue
                while True:
                    try:
                        to_close.append(connection_queue.get_nowait())
                    except Empty:
                        break
                self.connection_count[email_key] = 0

        for connection in to_close:
            self._discard_connection(connection)
        if to_close:
            logger.info(f"Closed {len(to_close)} pooled IMAP connections")

# ============================================================================
# 全局实例和缓存管理
# ============================================================================

# 全局连接池实例
imap_pool = IMAPConnectionPool()

# 内存缓存存储。IMAP 拉取在线程池里写缓存，必须加锁。
email_cache = {}  # 邮件列表缓存
email_count_cache = {}  # 邮件总数缓存，用于检测新邮件
email_cache_lock = threading.Lock()
_access_token_lock_guard = threading.Lock()


class SQLiteConnection:
    """SQLite连接包装器，用于本地调试。"""

    backend = "sqlite"

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA busy_timeout = 30000")
        if db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")

    def execute(self, sql: str, params: Optional[List[Any] | Tuple[Any, ...]] = None):
        if params is None:
            return self._conn.execute(sql)
        return self._conn.execute(sql, tuple(params))

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            try:
                self._conn.rollback()
            except Exception:
                pass
        self._conn.close()
        return False


class PostgresConnection:
    """PostgreSQL连接包装器，尽量保持原有调用风格。"""

    backend = "postgresql"

    def __init__(self, dsn: str):
        self._conn = psycopg.connect(dsn, row_factory=dict_row)

    @staticmethod
    def _adapt_sql(sql: str) -> str:
        adapted = sql.replace("datetime('now')", "CURRENT_TIMESTAMP")
        return adapted.replace("?", "%s")

    def execute(self, sql: str, params: Optional[List[Any] | Tuple[Any, ...]] = None):
        adapted_sql = self._adapt_sql(sql)
        if params is None:
            return self._conn.execute(adapted_sql)
        return self._conn.execute(adapted_sql, tuple(params))

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            try:
                self._conn.rollback()
            except Exception:
                pass
        self._conn.close()
        return False


def is_sqlite_database_url(database_url: str) -> bool:
    return database_url.startswith("sqlite:")


def sqlite_path_from_url(database_url: str) -> str:
    """解析文件型 SQLite URL，例如 sqlite:///./data/outlook-manager.db。"""
    prefix = "sqlite:///"
    if database_url.startswith(prefix):
        raw_path = database_url[len(prefix):]
    elif database_url.startswith("sqlite://"):
        raw_path = database_url[len("sqlite://"):]
    else:
        raise ValueError(f"Unsupported SQLite DATABASE_URL: {database_url}")

    db_path = unquote(raw_path.split("?", 1)[0])
    if not db_path or db_path == ":memory:":
        raise ValueError("Use a file-based SQLite DATABASE_URL, for example sqlite:///./data/outlook-manager.db")

    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


def get_db_connection() -> SQLiteConnection | PostgresConnection:
    """获取数据库连接，支持本地SQLite和生产PostgreSQL。"""
    if is_sqlite_database_url(DATABASE_URL):
        return SQLiteConnection(sqlite_path_from_url(DATABASE_URL))
    return PostgresConnection(DATABASE_URL)


def get_redis_key(suffix: str) -> str:
    return f"{REDIS_KEY_PREFIX}:{suffix}"


def get_redis_email_cache_key(cache_key: str) -> str:
    return get_redis_key(f"email-cache:{cache_key}")


def get_redis_access_token_key(email_id: str, auth_mode: str) -> str:
    return get_redis_key(f"access-token:{build_access_token_cache_key(email_id, auth_mode)}")


def init_redis_cache_client() -> None:
    global redis_client
    if not REDIS_URL:
        redis_client = None
        logger.warning("REDIS_URL is empty. Redis cache is disabled.")
        return

    try:
        redis_client = redis.Redis.from_url(
            REDIS_URL,
            decode_responses=True,
            socket_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
            socket_connect_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
        )
        redis_client.ping()
        logger.info("Redis cache connected.")
    except Exception as e:
        redis_client = None
        logger.warning(f"Redis unavailable, fallback to local memory cache: {e}")


def get_cache_key(email: str, auth_mode: str, folder: str, page: int, page_size: int) -> str:
    """
    生成缓存键

    Args:
        email: 邮箱地址
        auth_mode: 认证模式 (imap/graph)
        folder: 文件夹名称
        page: 页码
        page_size: 每页大小

    Returns:
        str: 缓存键
    """
    return f"{email}:{auth_mode}:{folder}:{page}:{page_size}"


def get_cached_emails(cache_key: str, force_refresh: bool = False):
    """
    获取缓存的邮件列表

    Args:
        cache_key: 缓存键
        force_refresh: 是否强制刷新缓存

    Returns:
        缓存的数据或None
    """
    redis_key = get_redis_email_cache_key(cache_key)

    if force_refresh:
        if redis_client:
            try:
                redis_client.delete(redis_key)
            except Exception as e:
                logger.warning(f"Failed to clear Redis email cache {cache_key}: {e}")

        with email_cache_lock:
            if cache_key in email_cache:
                del email_cache[cache_key]
                logger.debug(f"Force refresh: removed memory cache for {cache_key}")
        return None

    if redis_client:
        try:
            cached_raw = redis_client.get(redis_key)
            if cached_raw:
                payload = json.loads(cached_raw)
                return EmailListResponse(**payload)
        except Exception as e:
            logger.warning(f"Redis cache read failed for {cache_key}: {e}")

    with email_cache_lock:
        cached = email_cache.get(cache_key)
        if not cached:
            return None
        cached_data, timestamp = cached
        if time.time() - timestamp < CACHE_EXPIRE_TIME:
            logger.debug(f"Memory cache hit for {cache_key}")
            return cached_data
        del email_cache[cache_key]
        logger.debug(f"Memory cache expired for {cache_key}")

    return None


def set_cached_emails(cache_key: str, data) -> None:
    """
    设置邮件列表缓存

    Args:
        cache_key: 缓存键
        data: 要缓存的数据
    """
    with email_cache_lock:
        email_cache[cache_key] = (data, time.time())

    if redis_client:
        redis_key = get_redis_email_cache_key(cache_key)
        try:
            if hasattr(data, "model_dump"):
                payload = data.model_dump()
            else:
                payload = data
            redis_client.setex(redis_key, CACHE_EXPIRE_TIME, json.dumps(payload, ensure_ascii=False))
        except Exception as e:
            logger.warning(f"Redis cache write failed for {cache_key}: {e}")

    logger.debug(f"Cache set for {cache_key}")


def clear_email_cache(email: str = None) -> None:
    """
    清除邮件缓存

    Args:
        email: 指定邮箱地址，如果为None则清除所有缓存
    """
    if email:
        with email_cache_lock:
            keys_to_delete = [key for key in email_cache.keys() if key.startswith(f"{email}:")]
            for key in keys_to_delete:
                del email_cache[key]

        if redis_client:
            prefix = get_redis_email_cache_key(f"{email}:")
            try:
                matched_keys = list(redis_client.scan_iter(match=f"{prefix}*"))
                if matched_keys:
                    redis_client.delete(*matched_keys)
            except Exception as e:
                logger.warning(f"Failed to clear Redis cache for {email}: {e}")

        logger.info(f"Cleared cache for {email} ({len(keys_to_delete)} memory entries)")
        return

    with email_cache_lock:
        cache_count = len(email_cache)
        email_cache.clear()
        email_count_cache.clear()

    if redis_client:
        try:
            matched_keys = list(redis_client.scan_iter(match=f"{get_redis_key('email-cache:')}*"))
            if matched_keys:
                redis_client.delete(*matched_keys)
        except Exception as e:
            logger.warning(f"Failed to clear all Redis email cache: {e}")

    logger.info(f"Cleared all email cache ({cache_count} memory entries)")


def normalize_auth_mode(auth_mode: Optional[str], default: str = "imap") -> str:
    """标准化认证模式"""
    if not auth_mode:
        return default

    normalized = auth_mode.strip().lower()
    if normalized not in SUPPORTED_AUTH_MODES:
        return default
    return normalized


def encode_graph_message_id(raw_message_id: str) -> str:
    """将Graph原始消息ID编码为URL安全的内部message_id"""
    encoded = base64.urlsafe_b64encode(raw_message_id.encode("utf-8")).decode("ascii").rstrip("=")
    return f"GRAPH-{encoded}"


def decode_graph_message_id(encoded_message_id: str) -> str:
    """从内部message_id还原Graph原始消息ID"""
    if not encoded_message_id.startswith("GRAPH-"):
        raise HTTPException(status_code=400, detail="Invalid Graph message_id format")

    payload = encoded_message_id[len("GRAPH-"):]
    if not payload:
        raise HTTPException(status_code=400, detail="Invalid Graph message_id format")

    padding = "=" * ((4 - len(payload) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(payload + padding).decode("utf-8")
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid Graph message_id encoding")


def get_scope_for_auth_mode(auth_mode: str) -> str:
    """根据认证模式返回scope"""
    if auth_mode == "graph":
        return GRAPH_OAUTH_SCOPE
    return IMAP_OAUTH_SCOPE


def get_graph_folders_by_view(folder_view: str) -> List[tuple[str, str]]:
    """根据页面文件夹视图映射Graph文件夹"""
    if folder_view == "inbox":
        return [("inbox", "inbox")]
    if folder_view == "junk":
        return [("junk", "junkemail")]
    return [("inbox", "inbox"), ("junk", "junkemail")]


def normalize_email(email_id: str) -> str:
    return email_id.strip().lower()


def normalize_web_lookup_email(email_id: str) -> str:
    """
    Web快速取件邮箱匹配规则。

    Outlook 支持 plus addressing，例如 user+tag@outlook.com 会投递到 user@outlook.com。
    /web 登录和直连路径按主邮箱查找后台已保存账户。
    """
    normalized = normalize_email(email_id)
    local_part, separator, domain = normalized.partition("@")
    if not separator:
        return normalized

    if domain in {"outlook.com", "hotmail.com", "live.com", "msn.com"} and "+" in local_part:
        base_local, _, _alias = local_part.partition("+")
        if base_local:
            local_part = base_local
    return f"{local_part}@{domain}"


def constant_time_equals(left: str, right: str) -> bool:
    """比较字符串，兼容不同长度和非 ASCII。hmac.compare_digest 对这类输入会抛异常。"""
    left_bytes = (left or "").encode("utf-8")
    right_bytes = (right or "").encode("utf-8")
    if len(left_bytes) != len(right_bytes):
        secrets.compare_digest(left_bytes, left_bytes)
        return False
    return secrets.compare_digest(left_bytes, right_bytes)


def escape_like(value: str) -> str:
    """转义 LIKE 通配符，让搜索按字面量匹配。"""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def like_contains_clause(column_sql: str) -> str:
    return f"{column_sql} LIKE ? ESCAPE '\\'"


_WEB_PATH_RE = re.compile(r"(/web/)([^?\s]*)")
_SENSITIVE_QUERY_RE = re.compile(
    r"(?i)(MailPWD|mailbox_password|refresh_token|access_token|client_secret|password)=([^&\s]+)"
)


def redact_sensitive_text(value: str) -> str:
    """日志里去掉邮箱快捷路径中的密码和查询串里的令牌。"""
    if not value:
        return value

    def replace_web(match: re.Match) -> str:
        tail = match.group(2)
        if not tail:
            return match.group(0)
        segments = tail.split("/")
        segments[0] = "<redacted>"
        return match.group(1) + "/".join(segments)

    redacted = _WEB_PATH_RE.sub(replace_web, value)
    return _SENSITIVE_QUERY_RE.sub(r"\1=<redacted>", redacted)


class SecretRedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        redacted = redact_sensitive_text(message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


def install_log_redaction() -> None:
    redactor = SecretRedactionFilter()
    for logger_name in ("", "uvicorn.access", "uvicorn.error", logger.name):
        target = logging.getLogger(logger_name)
        if any(isinstance(existing, SecretRedactionFilter) for existing in target.filters):
            continue
        target.addFilter(redactor)


def format_email_datetime(date_str: Optional[str]) -> str:
    """把邮件日期统一成 UTC ISO，避免带时区和不带时区的字符串混排。"""
    if not date_str:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    try:
        parsed = parsedate_to_datetime(date_str)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        else:
            parsed = parsed.astimezone(timezone.utc)
        return parsed.isoformat().replace("+00:00", "Z")
    except Exception:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def page_from_newest_first_groups(groups: List[List[Any]], page: int, page_size: int) -> List[Any]:
    """
    合并多个“新到旧”列表后取全局页。

    全局前 end 条一定落在每个列表各自的前 end 条里，因此调用方只需提供这个窗口。
    列表元素需要有 date 属性或为带 date 键的字典。
    """
    safe_page = max(1, int(page))
    safe_page_size = max(1, int(page_size))
    end = safe_page * safe_page_size
    window: List[Any] = []
    for group in groups:
        window.extend(list(group)[:end])

    def sort_key(item: Any) -> str:
        if isinstance(item, dict):
            return str(item.get("date") or "")
        return str(getattr(item, "date", "") or "")

    window.sort(key=sort_key, reverse=True)
    start = (safe_page - 1) * safe_page_size
    return window[start:end]


IMAP_FOLDER_CANONICAL = {
    "INBOX": "INBOX",
    "inbox": "INBOX",
    "Junk": "Junk",
    "junk": "Junk",
    "JUNK": "Junk",
}


def parse_imap_message_id(message_id: str) -> Tuple[str, str]:
    """只接受 INBOX/Junk 加数字 UID，避免把 message_id 拼进 IMAP 命令。"""
    folder, separator, msg_id = (message_id or "").partition("-")
    canonical = IMAP_FOLDER_CANONICAL.get(folder)
    if not separator or canonical is None or not msg_id.isdigit():
        raise HTTPException(status_code=400, detail="Invalid message_id format")
    return canonical, msg_id


def imap_meta_has_attachment(meta: bytes) -> bool:
    """根据 FETCH 响应元数据判断附件。主题在另一段字节里，不会误伤。"""
    if not meta:
        return False
    upper = meta.upper()
    return b"ATTACHMENT" in upper or b"FILENAME" in upper


def parse_tags(tags_raw: Optional[str]) -> List[str]:
    if not tags_raw:
        return []
    try:
        parsed = json.loads(tags_raw)
        if isinstance(parsed, list):
            return [str(tag) for tag in parsed if str(tag).strip()]
    except Exception:
        pass
    return []


def serialize_tags(tags: Optional[List[str]]) -> str:
    clean_tags = []
    if tags:
        clean_tags = [str(tag).strip() for tag in tags if str(tag).strip()]
    return json.dumps(clean_tags, ensure_ascii=False)


def normalize_token_refresh_unit(unit: Optional[str], default: str = "hour") -> str:
    normalized = (unit or "").strip().lower()
    if normalized in TOKEN_REFRESH_SUPPORTED_UNITS:
        return normalized
    return default


def token_refresh_interval_to_seconds(interval_value: int, interval_unit: str) -> int:
    normalized_unit = normalize_token_refresh_unit(interval_unit)
    if normalized_unit == "day":
        return interval_value * 24 * 3600
    if normalized_unit == "hour":
        return interval_value * 3600
    return interval_value * 60


def datetime_to_utc_iso(timestamp: Optional[int]) -> Optional[str]:
    if timestamp is None:
        return None
    try:
        parsed = int(timestamp)
    except (TypeError, ValueError):
        return None
    if parsed <= 0:
        return None
    return datetime.fromtimestamp(parsed, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def safe_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def resolve_account_status(
    refresh_token: Optional[str],
    client_id: Optional[str],
    refresh_token_expires_at: Optional[int],
    now_ts: Optional[int] = None
) -> str:
    """根据凭证完整性和RT过期时间计算账户状态。"""
    token_value = str(refresh_token or "").strip()
    client_value = str(client_id or "").strip()
    current_ts = int(time.time()) if now_ts is None else int(now_ts)

    if not token_value or not client_value:
        return "invalid"

    if refresh_token_expires_at is not None and refresh_token_expires_at <= current_ts:
        return "expired"

    return "active"


def quote_identifier(identifier: str) -> str:
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", identifier):
        raise ValueError(f"Invalid SQL identifier: {identifier}")
    return f'"{identifier}"'


def generate_access_key() -> str:
    """生成 32 位大小写字母与数字组成的快捷取件 key。"""
    return "".join(secrets.choice(QUICK_LINK_KEY_ALPHABET) for _ in range(QUICK_LINK_KEY_LENGTH))


def allocate_unique_access_key(conn: SQLiteConnection | PostgresConnection) -> str:
    """分配当前库中尚未使用的快捷取件 key。"""
    for _ in range(10):
        candidate = generate_access_key()
        existing = conn.execute(
            """
            SELECT email_id
            FROM accounts
            WHERE "key" = ?
            LIMIT 1
            """,
            (candidate,)
        ).fetchone()
        if not existing:
            return candidate
    raise RuntimeError("Unable to allocate a unique account key")


def backfill_account_access_keys(conn: SQLiteConnection | PostgresConnection) -> None:
    """为缺少 key 的旧账号补齐唯一随机令牌，已有 key 保持不变。"""
    rows = conn.execute(
        """
        SELECT email_id
        FROM accounts
        WHERE "key" IS NULL OR TRIM("key") = ''
        """
    ).fetchall()
    for row in rows:
        access_key = allocate_unique_access_key(conn)
        conn.execute(
            """
            UPDATE accounts
            SET "key" = ?
            WHERE email_id = ? AND ("key" IS NULL OR TRIM("key") = '')
            """,
            (access_key, row["email_id"])
        )


def sanitize_forwarded_host(value: str) -> str:
    host = (value or "").strip()
    if not host or re.search(r"[\s/\\@]", host):
        return ""
    return host


def resolve_public_origin(request: Optional[Request]) -> str:
    """按反代头或当前请求生成站点 origin。"""
    if request is None:
        return ""

    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    forwarded_host = sanitize_forwarded_host((request.headers.get("x-forwarded-host") or "").split(",")[0])
    if forwarded_proto in {"http", "https"}:
        proto = forwarded_proto
    else:
        proto = request.url.scheme or "http"

    host = forwarded_host or sanitize_forwarded_host(request.headers.get("host") or "") or request.url.netloc
    if not host:
        return ""
    return f"{proto}://{host}".rstrip("/")


def build_quick_link(access_key: Optional[str], mailbox_password: Optional[str], origin: str = "") -> Optional[str]:
    """生成 /key=<key>?MailPWD=<url-encoded-password> 快捷链接。"""
    key = (access_key or "").strip()
    password = mailbox_password if mailbox_password is not None else ""
    if not key or not str(password).strip():
        return None

    path = f"/key={key}?MailPWD={quote(str(password), safe='')}"
    normalized_origin = (origin or "").rstrip("/")
    if normalized_origin:
        return f"{normalized_origin}{path}"
    return path


def get_stored_quick_link(email_id: str, origin: str = "") -> tuple[Optional[str], Optional[str]]:
    """读取账号已持久化的 key 和快捷链接。"""
    normalized_email = normalize_email(email_id)
    if not normalized_email:
        return None, None

    try:
        with get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT "key" AS access_key, mailbox_password
                FROM accounts
                WHERE email_id = ?
                LIMIT 1
                """,
                (normalized_email,)
            ).fetchone()
    except Exception as exc:
        logger.error(f"Failed to load quick link for {normalized_email}: {exc}")
        return None, None

    if not row:
        return None, None

    access_key = str(row["access_key"] or "").strip() or None
    return access_key, build_quick_link(access_key, row["mailbox_password"], origin)


def parse_import_account_line(line: str) -> Dict[str, Any]:
    """解析 邮箱----密码----刷新令牌----客户端ID，并兼容后两项互换。"""
    parts = [part.strip() for part in (line or "").split("----")]
    if len(parts) != 4 or any(not part for part in parts):
        return {
            "ok": False,
            "message": "格式错误：应为 邮箱----密码----刷新令牌----客户端ID 或 邮箱----密码----客户端ID----刷新令牌",
        }

    email_value, password, third, fourth = parts
    refresh_token = third
    client_id = fourth
    line_format = "refresh-client"
    guid_pattern = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )

    def looks_like_refresh_token(value: str) -> bool:
        return value.startswith("M.") or len(value) > 40

    third_is_guid = bool(guid_pattern.match(third))
    fourth_is_guid = bool(guid_pattern.match(fourth))
    if third_is_guid and not fourth_is_guid:
        client_id = third
        refresh_token = fourth
        line_format = "client-refresh"
    elif not third_is_guid and fourth_is_guid:
        refresh_token = third
        client_id = fourth
    elif not looks_like_refresh_token(third) and looks_like_refresh_token(fourth):
        client_id = third
        refresh_token = fourth
        line_format = "client-refresh"

    return {
        "ok": True,
        "email": email_value,
        "password": password,
        "refresh_token": refresh_token,
        "client_id": client_id,
        "format": line_format,
    }


def ensure_table_column(conn: SQLiteConnection | PostgresConnection, table_name: str, column_name: str, column_sql: str) -> None:
    table_identifier = quote_identifier(table_name)
    column_identifier = quote_identifier(column_name)

    if conn.backend == "sqlite":
        existing_columns = conn.execute(f"PRAGMA table_info({table_identifier})").fetchall()
        if any(row["name"] == column_name for row in existing_columns):
            return
        conn.execute(f"ALTER TABLE {table_identifier} ADD COLUMN {column_identifier} {column_sql}")
        return

    conn.execute(f"ALTER TABLE {table_identifier} ADD COLUMN IF NOT EXISTS {column_identifier} {column_sql}")


def build_access_token_cache_key(email_id: str, auth_mode: str) -> str:
    return f"{normalize_email(email_id)}::{normalize_auth_mode(auth_mode, default='imap')}"


def get_cached_access_token(email_id: str, auth_mode: str) -> Tuple[Optional[str], Optional[int]]:
    cache_key = build_access_token_cache_key(email_id, auth_mode)
    redis_key = get_redis_access_token_key(email_id, auth_mode)

    if redis_client:
        try:
            cached_raw = redis_client.get(redis_key)
            if cached_raw:
                payload = json.loads(cached_raw)
                token_value = str(payload.get("token") or "").strip()
                expires_at = safe_int(payload.get("expires_at"))
                if token_value and expires_at:
                    access_token_cache[cache_key] = {
                        "token": token_value,
                        "expires_at": expires_at,
                        "updated_at": int(time.time()),
                    }
                    return token_value, expires_at
        except Exception as e:
            logger.warning(f"Failed to read Redis access token cache {cache_key}: {e}")

    cached = access_token_cache.get(cache_key)
    if not cached:
        return None, None

    token_value = str(cached.get("token") or "").strip()
    expires_at = safe_int(cached.get("expires_at"))
    if not token_value or not expires_at:
        access_token_cache.pop(cache_key, None)
        return None, None

    if expires_at <= int(time.time()):
        access_token_cache.pop(cache_key, None)
        return None, None

    return token_value, expires_at


def set_cached_access_token(email_id: str, auth_mode: str, token: str, expires_at: int) -> None:
    cache_key = build_access_token_cache_key(email_id, auth_mode)
    now_ts = int(time.time())
    access_token_cache[cache_key] = {
        "token": token,
        "expires_at": int(expires_at),
        "updated_at": now_ts
    }

    if redis_client:
        redis_key = get_redis_access_token_key(email_id, auth_mode)
        ttl = max(1, int(expires_at) - now_ts)
        payload = {
            "token": token,
            "expires_at": int(expires_at),
            "updated_at": now_ts,
        }
        try:
            redis_client.setex(redis_key, ttl, json.dumps(payload, ensure_ascii=False))
        except Exception as e:
            logger.warning(f"Failed to write Redis access token cache {cache_key}: {e}")


def clear_cached_access_token(email_id: str, auth_mode: str) -> None:
    cache_key = build_access_token_cache_key(email_id, auth_mode)
    access_token_cache.pop(cache_key, None)
    if redis_client:
        redis_key = get_redis_access_token_key(email_id, auth_mode)
        try:
            redis_client.delete(redis_key)
        except Exception as e:
            logger.warning(f"Failed to clear Redis access token cache {cache_key}: {e}")
    task = access_token_background_tasks.pop(cache_key, None)
    if task and not task.done():
        task.cancel()


def get_access_token_refresh_lock(email_id: str, auth_mode: str = "") -> asyncio.Lock:
    """同一邮箱的 IMAP/Graph 刷新共用一把锁，避免并发轮换同一枚 Refresh Token。"""
    del auth_mode  # 锁按邮箱而不是协议区分
    cache_key = normalize_email(email_id) or str(email_id)
    with _access_token_lock_guard:
        existing = access_token_refresh_locks.get(cache_key)
        if existing:
            return existing
        new_lock = asyncio.Lock()
        access_token_refresh_locks[cache_key] = new_lock
        return new_lock


def should_background_refresh_access_token(expires_at: int, now_ts: int) -> bool:
    return (expires_at - now_ts) <= max(60, ACCESS_TOKEN_BACKGROUND_REFRESH_SECONDS)


def should_force_refresh_access_token(expires_at: int, now_ts: int) -> bool:
    return (expires_at - now_ts) <= max(5, ACCESS_TOKEN_FORCE_REFRESH_SECONDS)


def init_account_db() -> None:
    """初始化账户数据库"""
    try:
        with get_db_connection() as conn:
            now_ts = int(time.time())
            default_rt_expires_at = now_ts + DEFAULT_ACCOUNT_RT_TTL_SECONDS

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    email_id TEXT PRIMARY KEY,
                    mailbox_password TEXT NOT NULL DEFAULT '',
                    refresh_token TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    auth_mode TEXT NOT NULL DEFAULT 'imap',
                    tags TEXT NOT NULL DEFAULT '[]',
                    access_token_expires_at BIGINT,
                    refresh_token_expires_at BIGINT,
                    token_last_refreshed_at BIGINT,
                    "key" TEXT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            ensure_table_column(conn, "accounts", "access_token_expires_at", "BIGINT")
            ensure_table_column(conn, "accounts", "refresh_token_expires_at", "BIGINT")
            ensure_table_column(conn, "accounts", "token_last_refreshed_at", "BIGINT")
            ensure_table_column(conn, "accounts", "key", "TEXT")

            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_accounts_mailbox_password
                ON accounts (mailbox_password)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_accounts_updated_at
                ON accounts (updated_at)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_accounts_rt_expires
                ON accounts (refresh_token_expires_at)
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS token_refresh_settings (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    enabled INTEGER NOT NULL DEFAULT 0,
                    interval_value INTEGER NOT NULL DEFAULT 12,
                    interval_unit TEXT NOT NULL DEFAULT 'hour',
                    next_run_at BIGINT,
                    last_run_at BIGINT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            ensure_table_column(conn, "token_refresh_settings", "enabled", "INTEGER NOT NULL DEFAULT 0")
            ensure_table_column(conn, "token_refresh_settings", "interval_value", "INTEGER NOT NULL DEFAULT 12")
            ensure_table_column(conn, "token_refresh_settings", "interval_unit", "TEXT NOT NULL DEFAULT 'hour'")
            ensure_table_column(conn, "token_refresh_settings", "next_run_at", "BIGINT")
            ensure_table_column(conn, "token_refresh_settings", "last_run_at", "BIGINT")

            conn.execute(
                """
                INSERT INTO token_refresh_settings (
                    id, enabled, interval_value, interval_unit, next_run_at, last_run_at
                ) VALUES (?, ?, ?, ?, NULL, NULL)
                ON CONFLICT (id) DO NOTHING
                """,
                (
                    1,
                    0,
                    max(1, TOKEN_REFRESH_DEFAULT_INTERVAL_VALUE),
                    normalize_token_refresh_unit(TOKEN_REFRESH_DEFAULT_INTERVAL_UNIT)
                )
            )

            conn.execute(
                """
                UPDATE token_refresh_settings
                SET interval_unit = ?, updated_at = datetime('now')
                WHERE interval_unit NOT IN ('minute', 'hour', 'day')
                """,
                (normalize_token_refresh_unit(TOKEN_REFRESH_DEFAULT_INTERVAL_UNIT),)
            )
            conn.execute(
                """
                UPDATE token_refresh_settings
                SET interval_value = ?, updated_at = datetime('now')
                WHERE interval_value IS NULL OR interval_value < 1
                """,
                (max(1, TOKEN_REFRESH_DEFAULT_INTERVAL_VALUE),)
            )

            conn.execute(
                """
                UPDATE accounts
                SET refresh_token_expires_at = ?, updated_at = datetime('now')
                WHERE refresh_token_expires_at IS NULL OR refresh_token_expires_at <= 0
                """,
                (default_rt_expires_at,)
            )
            backfill_account_access_keys(conn)
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_quick_key
                ON accounts ("key")
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admin_sessions (
                    refresh_token_hash TEXT PRIMARY KEY,
                    access_token_hash TEXT NOT NULL,
                    access_expires_at BIGINT NOT NULL,
                    refresh_expires_at BIGINT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_admin_sessions_refresh_exp
                ON admin_sessions (refresh_expires_at)
                """
            )
            ensure_postgres_bigint_columns(conn)
            conn.commit()
    except Exception as e:
        logger.error(f"Failed to initialize database schema: {e}")
        raise


POSTGRES_BIGINT_COLUMNS = (
    ("accounts", "access_token_expires_at"),
    ("accounts", "refresh_token_expires_at"),
    ("accounts", "token_last_refreshed_at"),
    ("token_refresh_settings", "next_run_at"),
    ("token_refresh_settings", "last_run_at"),
    ("admin_sessions", "access_expires_at"),
    ("admin_sessions", "refresh_expires_at"),
)


def ensure_postgres_bigint_columns(conn: SQLiteConnection | PostgresConnection) -> None:
    """PostgreSQL INTEGER 是 32 位，放不下较长的刷新间隔时间戳。"""
    if conn.backend != "postgresql":
        return
    for table_name, column_name in POSTGRES_BIGINT_COLUMNS:
        conn.execute(
            f"ALTER TABLE {quote_identifier(table_name)} "
            f"ALTER COLUMN {quote_identifier(column_name)} TYPE BIGINT"
        )


def get_token_refresh_settings_row(conn: SQLiteConnection | PostgresConnection) -> Dict[str, Any]:
    row = conn.execute(
        """
        SELECT enabled, interval_value, interval_unit, next_run_at, last_run_at
        FROM token_refresh_settings
        WHERE id = 1
        LIMIT 1
        """
    ).fetchone()
    if row:
        return row

    conn.execute(
        """
        INSERT INTO token_refresh_settings (id, enabled, interval_value, interval_unit)
        VALUES (?, ?, ?, ?)
        ON CONFLICT (id) DO NOTHING
        """,
        (
            1,
            0,
            max(1, TOKEN_REFRESH_DEFAULT_INTERVAL_VALUE),
            normalize_token_refresh_unit(TOKEN_REFRESH_DEFAULT_INTERVAL_UNIT)
        )
    )
    conn.commit()
    return conn.execute(
        """
        SELECT enabled, interval_value, interval_unit, next_run_at, last_run_at
        FROM token_refresh_settings
        WHERE id = 1
        LIMIT 1
        """
    ).fetchone()


def build_token_refresh_settings_response(row: Dict[str, Any]) -> TokenRefreshSettingsResponse:
    return TokenRefreshSettingsResponse(
        enabled=bool(int(row["enabled"] or 0)),
        interval_value=max(1, int(row["interval_value"] or 1)),
        interval_unit=normalize_token_refresh_unit(row["interval_unit"]),
        next_run_at=datetime_to_utc_iso(safe_int(row["next_run_at"])),
        last_run_at=datetime_to_utc_iso(safe_int(row["last_run_at"]))
    )


def get_token_refresh_settings() -> TokenRefreshSettingsResponse:
    with get_db_connection() as conn:
        row = get_token_refresh_settings_row(conn)
        return build_token_refresh_settings_response(row)


def compute_next_token_refresh_at(interval_value: int, interval_unit: str, base_ts: Optional[int] = None) -> int:
    start_ts = base_ts if base_ts is not None else int(time.time())
    safe_interval = max(1, int(interval_value))
    interval_seconds = token_refresh_interval_to_seconds(safe_interval, interval_unit)
    return start_ts + interval_seconds


def set_token_refresh_settings(
    enabled: bool,
    interval_value: int,
    interval_unit: str
) -> TokenRefreshSettingsResponse:
    safe_interval = max(1, int(interval_value))
    safe_unit = normalize_token_refresh_unit(interval_unit)
    now_ts = int(time.time())
    next_run_at = compute_next_token_refresh_at(safe_interval, safe_unit, now_ts) if enabled else None

    with get_db_connection() as conn:
        get_token_refresh_settings_row(conn)
        conn.execute(
            """
            UPDATE token_refresh_settings
            SET enabled = ?, interval_value = ?, interval_unit = ?, next_run_at = ?, updated_at = datetime('now')
            WHERE id = 1
            """,
            (1 if enabled else 0, safe_interval, safe_unit, next_run_at)
        )
        conn.commit()
        row = get_token_refresh_settings_row(conn)
        return build_token_refresh_settings_response(row)


def mark_token_refresh_run_completed(interval_value: int, interval_unit: str, enabled: bool) -> None:
    now_ts = int(time.time())
    next_run_at = compute_next_token_refresh_at(interval_value, interval_unit, now_ts) if enabled else None
    with get_db_connection() as conn:
        get_token_refresh_settings_row(conn)
        conn.execute(
            """
            UPDATE token_refresh_settings
            SET last_run_at = ?, next_run_at = ?, updated_at = datetime('now')
            WHERE id = 1
            """,
            (now_ts, next_run_at)
        )
        conn.commit()


def hash_admin_token(token: str) -> str:
    """对管理员token做SHA-256哈希存储"""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_admin_password(password: str) -> bool:
    """校验管理员密码"""
    expected = ADMIN_PASSWORD or ""
    provided = (password or "").strip()
    if not expected:
        return False
    return constant_time_equals(provided, expected)


def create_admin_session_tokens() -> tuple[str, str]:
    """创建管理员会话并返回(access_token, refresh_token)"""
    now_ts = int(time.time())
    access_token = secrets.token_urlsafe(48)
    refresh_token = secrets.token_urlsafe(64)
    access_token_hash = hash_admin_token(access_token)
    refresh_token_hash = hash_admin_token(refresh_token)
    access_expires_at = now_ts + ADMIN_ACCESS_TOKEN_TTL_SECONDS
    refresh_expires_at = now_ts + ADMIN_REFRESH_TOKEN_TTL_SECONDS

    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT INTO admin_sessions (
                refresh_token_hash, access_token_hash, access_expires_at, refresh_expires_at, updated_at
            ) VALUES (?, ?, ?, ?, datetime('now'))
            ON CONFLICT (refresh_token_hash) DO UPDATE SET
                access_token_hash = EXCLUDED.access_token_hash,
                access_expires_at = EXCLUDED.access_expires_at,
                refresh_expires_at = EXCLUDED.refresh_expires_at,
                updated_at = CURRENT_TIMESTAMP
            """,
            (
                refresh_token_hash,
                access_token_hash,
                access_expires_at,
                refresh_expires_at,
            )
        )
        conn.commit()

    return access_token, refresh_token


def validate_admin_token_pair(access_token: str, refresh_token: str) -> tuple[bool, Optional[str]]:
    """
    验证管理员双token。
    返回 (是否有效, 新access_token[若触发续签])
    """
    now_ts = int(time.time())
    access_hash = hash_admin_token(access_token)
    refresh_hash = hash_admin_token(refresh_token)

    with get_db_connection() as conn:
        row = conn.execute(
            """
            SELECT access_token_hash, access_expires_at, refresh_expires_at
            FROM admin_sessions
            WHERE refresh_token_hash = ?
            LIMIT 1
            """,
            (refresh_hash,)
        ).fetchone()

        if not row:
            return False, None

        if int(row["refresh_expires_at"]) <= now_ts:
            conn.execute(
                "DELETE FROM admin_sessions WHERE refresh_token_hash = ?",
                (refresh_hash,)
            )
            conn.commit()
            return False, None

        if not secrets.compare_digest(row["access_token_hash"], access_hash):
            return False, None

        if int(row["access_expires_at"]) > now_ts:
            return True, None

        new_access_token = secrets.token_urlsafe(48)
        conn.execute(
            """
            UPDATE admin_sessions
            SET access_token_hash = ?, access_expires_at = ?, updated_at = datetime('now')
            WHERE refresh_token_hash = ?
            """,
            (
                hash_admin_token(new_access_token),
                now_ts + ADMIN_ACCESS_TOKEN_TTL_SECONDS,
                refresh_hash
            )
        )
        conn.commit()
        return True, new_access_token


def revoke_admin_session(refresh_token: Optional[str]) -> None:
    """按refresh_token撤销管理员会话"""
    if not refresh_token:
        return

    refresh_hash = hash_admin_token(refresh_token)
    with get_db_connection() as conn:
        conn.execute(
            "DELETE FROM admin_sessions WHERE refresh_token_hash = ?",
            (refresh_hash,)
        )
        conn.commit()


def set_admin_auth_cookies(response, access_token: str, refresh_token: str) -> None:
    """写入管理员access/refresh cookie"""
    response.set_cookie(
        key=ADMIN_ACCESS_COOKIE_NAME,
        value=access_token,
        httponly=True,
        secure=ADMIN_COOKIE_SECURE,
        samesite="lax",
        path="/",
        max_age=ADMIN_ACCESS_TOKEN_TTL_SECONDS
    )
    response.set_cookie(
        key=ADMIN_REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        secure=ADMIN_COOKIE_SECURE,
        samesite="lax",
        path="/",
        max_age=ADMIN_REFRESH_TOKEN_TTL_SECONDS
    )


def clear_admin_auth_cookies(response) -> None:
    """清空管理员鉴权cookie。删除参数必须和写入时一致，否则 Secure Cookie 清不掉。"""
    for cookie_name in (ADMIN_ACCESS_COOKIE_NAME, ADMIN_REFRESH_COOKIE_NAME):
        response.delete_cookie(
            cookie_name,
            path="/",
            secure=ADMIN_COOKIE_SECURE,
            httponly=True,
            samesite="lax",
        )


def is_admin_protected_path(path: str) -> bool:
    """判断路径是否需要管理员鉴权"""
    if path in ADMIN_PROTECTED_EXACT_PATHS or path == "/openapi.json":
        return True
    if path == "/docs" or path.startswith("/docs/") or path == "/redoc" or path.startswith("/redoc/"):
        return True
    return any(path == prefix or path.startswith(f"{prefix}/") for prefix in ADMIN_PROTECTED_API_PREFIXES)


def is_admin_html_path(path: str) -> bool:
    return path in ADMIN_PROTECTED_HTML_PATHS


def build_admin_unauthorized_response(path: str):
    """未认证时：HTML跳转登录页，API返回401"""
    if is_admin_html_path(path):
        return RedirectResponse(url="/admin", status_code=303)
    return JSONResponse(status_code=401, content={"detail": "Admin authentication required"})


def render_admin_login_page(error_message: Optional[str] = None) -> str:
    """管理员登录页"""
    error_html = ""
    if error_message:
        error_html = f"""
        <div class="auth-error" role="alert">
          <span class="auth-error-icon">!</span>
          <div>{escape(error_message)}</div>
        </div>
        """

    return f"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <meta name="theme-color" content="#eef2f6" />
  <title>后台登录</title>
  <script src="/static/theme.js"></script>
  <link rel="stylesheet" href="/static/auth-pages.css" />
</head>
<body class="auth-page auth-page-admin">
  <div class="auth-shell">
    <header class="auth-nav">
      <a class="auth-brand" href="/">
        <span class="auth-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="5.5" width="17" height="13" rx="2.2"/><path d="M4.2 7.2 12 12.4 19.8 7.2"/></svg>
        </span>
        <span>Outlook Manager</span>
      </a>
      <button class="theme-toggle" type="button" data-theme-toggle aria-label="外观">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"><circle cx="12" cy="12" r="3.4"/><path d="M12 3.8v1.6M12 18.6v1.6M3.8 12h1.6M18.6 12h1.6M6.1 6.1l1.1 1.1M16.8 16.8l1.1 1.1M17.9 6.1l-1.1 1.1M7.2 16.8l-1.1 1.1"/></svg>
      </button>
    </header>
    <main class="auth-main">
      <div class="auth-emblem" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="5.5" width="17" height="13" rx="2.2"/><path d="M4.2 7.2 12 12.4 19.8 7.2"/></svg>
      </div>
      <section class="auth-hero">
        <h1>登录以继续</h1>
        <p>使用管理员密码进入控制台。</p>
      </section>
      <section class="auth-card">
        {error_html}
        <form class="auth-form" method="post" action="/admin/auth/login">
          <div class="auth-stack">
            <div class="auth-stack-row">
              <input id="password" name="password" type="password" autocomplete="current-password" required autofocus placeholder="管理员密码" />
              <button class="auth-eye" type="button" id="togglePassword" aria-label="显示密码">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M3.6 12S6.8 6.8 12 6.8 20.4 12 20.4 12 17.2 17.2 12 17.2 3.6 12 3.6 12Z"/><circle cx="12" cy="12" r="2.3"/></svg>
              </button>
            </div>
          </div>
          <button class="auth-submit" type="submit">继续</button>
        </form>
      </section>
    </main>
  </div>
  <script>
    const passwordInput = document.getElementById("password");
    const togglePassword = document.getElementById("togglePassword");
    togglePassword.addEventListener("click", function () {{
      const hidden = passwordInput.type === "password";
      passwordInput.type = hidden ? "text" : "password";
      togglePassword.setAttribute("aria-label", hidden ? "隐藏密码" : "显示密码");
    }});
  </script>
</body>
</html>
"""


def row_to_credentials(row: Dict[str, Any]) -> AccountCredentials:
    """数据库行转换为凭证对象"""
    return AccountCredentials(
        email=row["email_id"],
        mailbox_password=(row["mailbox_password"] or None),
        refresh_token=row["refresh_token"],
        client_id=row["client_id"],
        auth_mode=normalize_auth_mode(row["auth_mode"], default="imap"),
        tags=parse_tags(row["tags"])
    )


def get_account_credentials_by_email_and_password(
    email_id: str,
    mailbox_password: str
) -> Optional[AccountCredentials]:
    """按邮箱+邮箱密码查询账户（用于 /web 路由）"""
    normalized_email = normalize_web_lookup_email(email_id)
    normalized_password = mailbox_password.strip()

    if not normalized_email or not normalized_password:
        return None

    try:
        with get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT email_id, mailbox_password, refresh_token, client_id, auth_mode, tags
                FROM accounts
                WHERE email_id = ? AND mailbox_password = ?
                LIMIT 1
                """,
                (normalized_email, normalized_password)
            ).fetchone()
    except Exception as e:
        logger.error(f"Failed to query account by email/password from database: {e}")
        return None

    if not row:
        return None
    return row_to_credentials(row)


def update_account_token_state(
    email_id: str,
    access_token_expires_at: Optional[int] = None,
    refresh_token_expires_at: Optional[int] = None,
    refresh_token: Optional[str] = None,
    auth_mode: Optional[str] = None,
    mark_refreshed: bool = True,
    match_refresh_tokens: Optional[List[str]] = None,
) -> bool:
    """更新账户令牌状态，返回是否实际更新到一行。

    match_refresh_tokens 用来避免过期的刷新结果覆盖期间被改写的 Refresh Token。
    """
    normalized_email = normalize_email(email_id)
    if not normalized_email:
        return False

    assignments: List[str] = []
    params: List[Any] = []

    if access_token_expires_at is not None:
        assignments.append("access_token_expires_at = ?")
        params.append(int(access_token_expires_at))

    if refresh_token_expires_at is not None:
        assignments.append("refresh_token_expires_at = ?")
        params.append(int(refresh_token_expires_at))

    if refresh_token:
        assignments.append("refresh_token = ?")
        params.append(refresh_token)

    if auth_mode:
        assignments.append("auth_mode = ?")
        params.append(normalize_auth_mode(auth_mode, default="imap"))

    if mark_refreshed:
        assignments.append("token_last_refreshed_at = ?")
        params.append(int(time.time()))

    assignments.append("updated_at = datetime('now')")

    where_sql = "email_id = ?"
    where_params: List[Any] = [normalized_email]
    if match_refresh_tokens:
        accepted = [token for token in match_refresh_tokens if token]
        if accepted:
            placeholders = ", ".join("?" for _ in accepted)
            where_sql += f" AND refresh_token IN ({placeholders})"
            where_params.extend(accepted)

    with get_db_connection() as conn:
        cursor = conn.execute(
            f"UPDATE accounts SET {', '.join(assignments)} WHERE {where_sql}",
            params + where_params
        )
        conn.commit()
        return cursor.rowcount > 0


def get_account_token_expiry(email_id: str) -> Tuple[Optional[int], Optional[int]]:
    normalized_email = normalize_email(email_id)
    if not normalized_email:
        return None, None
    with get_db_connection() as conn:
        row = conn.execute(
            """
            SELECT access_token_expires_at, refresh_token_expires_at
            FROM accounts
            WHERE email_id = ?
            LIMIT 1
            """,
            (normalized_email,)
        ).fetchone()
    if not row:
        return None, None
    return safe_int(row["access_token_expires_at"]), safe_int(row["refresh_token_expires_at"])

# ============================================================================
# 邮件处理辅助函数
# ============================================================================

def decode_header_value(header_value: str) -> str:
    """
    解码邮件头字段

    处理各种编码格式的邮件头部信息，如Subject、From等

    Args:
        header_value: 原始头部值

    Returns:
        str: 解码后的字符串
    """
    if not header_value:
        return ""

    try:
        decoded_parts = decode_header(str(header_value))
        decoded_string = ""

        for part, charset in decoded_parts:
            if isinstance(part, bytes):
                try:
                    # 使用指定编码或默认UTF-8解码
                    encoding = charset if charset else 'utf-8'
                    decoded_string += part.decode(encoding, errors='replace')
                except (LookupError, UnicodeDecodeError):
                    # 编码失败时使用UTF-8强制解码
                    decoded_string += part.decode('utf-8', errors='replace')
            else:
                decoded_string += str(part)

        return decoded_string.strip()
    except Exception as e:
        logger.warning(f"Failed to decode header value '{header_value}': {e}")
        return str(header_value) if header_value else ""


def decode_message_part(part: email.message.Message) -> str:
    """解码一个 MIME part。decode=True 拿不到正文时回退到原始字符串。"""
    payload = part.get_payload(decode=True)
    if isinstance(payload, bytes):
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except (LookupError, UnicodeDecodeError):
            return payload.decode("utf-8", errors="replace")

    raw_payload = part.get_payload(decode=False)
    if isinstance(raw_payload, str):
        return raw_payload
    return ""


def extract_email_content(email_message: email.message.EmailMessage) -> tuple[str, str]:
    """
    提取邮件的纯文本和HTML内容

    Args:
        email_message: 邮件消息对象

    Returns:
        tuple[str, str]: (纯文本内容, HTML内容)
    """
    body_plain = ""
    body_html = ""

    try:
        if email_message.is_multipart():
            # 处理多部分邮件
            for part in email_message.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition", ""))

                # 跳过附件
                if 'attachment' not in content_disposition.lower():
                    try:
                        decoded_content = decode_message_part(part)
                        if not decoded_content:
                            continue

                        if content_type == 'text/plain' and not body_plain:
                            body_plain = decoded_content
                        elif content_type == 'text/html' and not body_html:
                            body_html = decoded_content

                    except Exception as e:
                        logger.warning(f"Failed to decode email part ({content_type}): {e}")
        else:
            # 处理单部分邮件
            try:
                content = decode_message_part(email_message)
                content_type = email_message.get_content_type()

                if content:
                    if content_type == 'text/html':
                        body_html = content
                    else:
                        body_plain = content

            except Exception as e:
                logger.warning(f"Failed to decode single-part email body: {e}")

    except Exception as e:
        logger.error(f"Error extracting email content: {e}")

    return body_plain.strip(), body_html.strip()


# ============================================================================
# 账户凭证管理模块
# ============================================================================

async def get_account_credentials(email_id: str) -> AccountCredentials:
    """
    从数据库获取指定邮箱的账户凭证

    Args:
        email_id: 邮箱地址

    Returns:
        AccountCredentials: 账户凭证对象

    Raises:
        HTTPException: 账户不存在或读取失败
    """
    try:
        normalized_email = normalize_email(email_id)
        if not normalized_email:
            raise HTTPException(status_code=400, detail="Invalid email_id")

        with get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT email_id, mailbox_password, refresh_token, client_id, auth_mode, tags
                FROM accounts
                WHERE email_id = ?
                LIMIT 1
                """,
                (normalized_email,)
            ).fetchone()

        if not row:
            logger.warning(f"Account {normalized_email} not found in database")
            raise HTTPException(status_code=404, detail=f"Account {normalized_email} not found")

        return row_to_credentials(row)

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error getting account credentials for {email_id} from database: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


async def save_account_credentials(
    email_id: str,
    credentials: AccountCredentials,
    preserve_blank_password: bool = True,
) -> None:
    """保存账户凭证到数据库。

    批量导入省略密码时保留原密码；账户编辑显式提交空密码时清空。
    """
    try:
        normalized_email = normalize_email(email_id)
        if not normalized_email:
            raise HTTPException(status_code=400, detail="Invalid email_id")

        normalized_auth_mode = normalize_auth_mode(credentials.auth_mode, default="imap")
        mailbox_password = (credentials.mailbox_password or "").strip()
        tags_json = serialize_tags(credentials.tags if hasattr(credentials, "tags") else [])
        now_ts = int(time.time())
        default_rt_expires_at = now_ts + DEFAULT_ACCOUNT_RT_TTL_SECONDS

        with get_db_connection() as conn:
            existing = conn.execute(
                """
                SELECT mailbox_password, refresh_token, client_id, auth_mode,
                       access_token_expires_at, refresh_token_expires_at, token_last_refreshed_at,
                       "key" AS access_key
                FROM accounts
                WHERE email_id = ?
                LIMIT 1
                """,
                (normalized_email,)
            ).fetchone()

            if preserve_blank_password and not mailbox_password and existing and existing["mailbox_password"]:
                mailbox_password = existing["mailbox_password"]

            access_token_expires_at = safe_int(existing["access_token_expires_at"]) if existing else None
            token_last_refreshed_at = safe_int(existing["token_last_refreshed_at"]) if existing else None
            existing_rt_expires_at = safe_int(existing["refresh_token_expires_at"]) if existing else None
            existing_refresh_token = str(existing["refresh_token"]) if existing else None

            if existing_refresh_token and existing_refresh_token == credentials.refresh_token and existing_rt_expires_at:
                refresh_token_expires_at = existing_rt_expires_at
            else:
                refresh_token_expires_at = default_rt_expires_at

            access_key = str(existing["access_key"]).strip() if existing and existing["access_key"] else ""
            if not access_key:
                access_key = allocate_unique_access_key(conn)

            if existing:
                conn.execute(
                    """
                    UPDATE accounts
                    SET mailbox_password = ?, refresh_token = ?, client_id = ?, auth_mode = ?, tags = ?,
                        access_token_expires_at = ?, refresh_token_expires_at = ?, token_last_refreshed_at = ?,
                        "key" = ?,
                        updated_at = datetime('now')
                    WHERE email_id = ?
                    """,
                    (
                        mailbox_password,
                        credentials.refresh_token,
                        credentials.client_id,
                        normalized_auth_mode,
                        tags_json,
                        access_token_expires_at,
                        refresh_token_expires_at,
                        token_last_refreshed_at,
                        access_key,
                        normalized_email
                    )
                )
            else:
                conn.execute(
                    """
                    INSERT INTO accounts (
                        email_id, mailbox_password, refresh_token, client_id, auth_mode, tags,
                        access_token_expires_at, refresh_token_expires_at, token_last_refreshed_at, "key"
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        normalized_email,
                        mailbox_password,
                        credentials.refresh_token,
                        credentials.client_id,
                        normalized_auth_mode,
                        tags_json,
                        access_token_expires_at,
                        refresh_token_expires_at,
                        token_last_refreshed_at,
                        access_key
                    )
                )
            conn.commit()

        token_material_changed = True
        if existing:
            token_material_changed = (
                str(existing["refresh_token"] or "") != str(credentials.refresh_token or "")
                or str(existing["client_id"] or "") != str(credentials.client_id or "")
                or normalize_auth_mode(existing["auth_mode"], default="imap") != normalized_auth_mode
            )
        if token_material_changed:
            clear_cached_access_token(normalized_email, "imap")
            clear_cached_access_token(normalized_email, "graph")
        logger.info(f"Account credentials saved to database for {normalized_email}")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error saving account credentials to database: {e}")
        raise HTTPException(status_code=500, detail="Failed to save account")


async def get_all_accounts(
    page: int = 1, 
    page_size: int = 10, 
    email_search: Optional[str] = None,
    tag_search: Optional[str] = None,
    origin: str = ""
) -> AccountListResponse:
    """获取所有已加载的邮箱账户列表，支持分页和搜索"""
    try:
        where_conditions = ["1=1"]
        where_params: List[str] = []

        if email_search:
            where_conditions.append(like_contains_clause("email_id"))
            where_params.append(f"%{escape_like(email_search.strip().lower())}%")

        if tag_search:
            where_conditions.append(like_contains_clause("LOWER(tags)"))
            where_params.append(f"%{escape_like(tag_search.strip().lower())}%")

        where_sql = " AND ".join(where_conditions)
        offset = (page - 1) * page_size

        with get_db_connection() as conn:
            total_accounts = conn.execute(
                f"SELECT COUNT(*) AS total FROM accounts WHERE {where_sql}",
                where_params
            ).fetchone()["total"]

            rows = conn.execute(
                f"""
                SELECT email_id, mailbox_password, refresh_token, client_id, auth_mode, tags,
                       access_token_expires_at, refresh_token_expires_at, "key" AS access_key
                FROM accounts
                WHERE {where_sql}
                ORDER BY updated_at DESC
                LIMIT ? OFFSET ?
                """,
                where_params + [page_size, offset]
            ).fetchall()

        total_pages = (total_accounts + page_size - 1) // page_size if total_accounts > 0 else 0
        now_ts = int(time.time())

        paginated_accounts: List[AccountInfo] = []
        for row in rows:
            rt_expires_at = safe_int(row["refresh_token_expires_at"])
            status = resolve_account_status(
                refresh_token=row["refresh_token"],
                client_id=row["client_id"],
                refresh_token_expires_at=rt_expires_at,
                now_ts=now_ts
            )

            access_key = str(row["access_key"] or "").strip() or None
            paginated_accounts.append(
                AccountInfo(
                    email_id=row["email_id"],
                    client_id=row["client_id"],
                    auth_mode=normalize_auth_mode(row["auth_mode"], default="imap"),
                    status=status,
                    tags=parse_tags(row["tags"]),
                    access_token_expires_at=datetime_to_utc_iso(safe_int(row["access_token_expires_at"])),
                    refresh_token_expires_at=datetime_to_utc_iso(rt_expires_at),
                    key=access_key,
                    quick_link=build_quick_link(access_key, row["mailbox_password"], origin)
                )
            )

        return AccountListResponse(
            total_accounts=total_accounts,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
            accounts=paginated_accounts
        )

    except Exception as e:
        logger.error(f"Error getting accounts list from database: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


async def get_account_detail(email_id: str, origin: str = "") -> AccountDetailResponse:
    """获取单个账户的完整可编辑信息。"""
    normalized_email = normalize_email(email_id)
    if not normalized_email:
        raise HTTPException(status_code=400, detail="Invalid email_id")

    try:
        with get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT email_id, mailbox_password, refresh_token, client_id, auth_mode, tags,
                       access_token_expires_at, refresh_token_expires_at, "key" AS access_key
                FROM accounts
                WHERE email_id = ?
                LIMIT 1
                """,
                (normalized_email,)
            ).fetchone()
    except Exception as e:
        logger.error(f"Failed to get account detail from database for {normalized_email}: {e}")
        raise HTTPException(status_code=500, detail="Failed to get account detail")

    if not row:
        raise HTTPException(status_code=404, detail=f"Account {normalized_email} not found")

    rt_expires_at = safe_int(row["refresh_token_expires_at"])
    normalized_mode = normalize_auth_mode(row["auth_mode"], default="imap")
    status = resolve_account_status(
        refresh_token=row["refresh_token"],
        client_id=row["client_id"],
        refresh_token_expires_at=rt_expires_at
    )
    cached_access_token, _ = get_cached_access_token(normalized_email, normalized_mode)

    access_key = str(row["access_key"] or "").strip() or None
    return AccountDetailResponse(
        email_id=row["email_id"],
        mailbox_password=row["mailbox_password"] or None,
        refresh_token=row["refresh_token"],
        access_token=cached_access_token,
        client_id=row["client_id"],
        auth_mode=normalized_mode,
        status=status,
        tags=parse_tags(row["tags"]),
        access_token_expires_at=datetime_to_utc_iso(safe_int(row["access_token_expires_at"])),
        refresh_token_expires_at=datetime_to_utc_iso(rt_expires_at),
        key=access_key,
        quick_link=build_quick_link(access_key, row["mailbox_password"], origin)
    )


async def update_account_detail(email_id: str, request: AccountUpdateRequest) -> AccountResponse:
    """更新单个账户的可编辑信息。"""
    normalized_email = normalize_email(email_id)
    if not normalized_email:
        raise HTTPException(status_code=400, detail="Invalid email_id")

    # 先确认账户存在，避免误更新。
    await get_account_credentials(normalized_email)

    refresh_token = (request.refresh_token or "").strip()
    client_id = (request.client_id or "").strip()
    if not refresh_token:
        raise HTTPException(status_code=400, detail="refresh_token is required")
    if not client_id:
        raise HTTPException(status_code=400, detail="client_id is required")

    mailbox_password = (request.mailbox_password or "").strip() or None
    tags = [str(tag).strip() for tag in (request.tags or []) if str(tag).strip()]
    desired_mode = normalize_auth_mode(request.auth_mode, default="auto")

    updated_credentials = AccountCredentials(
        email=normalized_email,
        mailbox_password=mailbox_password,
        refresh_token=refresh_token,
        client_id=client_id,
        auth_mode=desired_mode,
        tags=tags
    )

    lock = get_access_token_refresh_lock(normalized_email)
    async with lock:
        _access_token, resolved_mode, token_payload = await acquire_access_token_with_mode(
            updated_credentials,
            desired_mode,
        )
        updated_credentials.auth_mode = resolved_mode
        await save_account_credentials(
            normalized_email,
            updated_credentials,
            preserve_blank_password=False,
        )
        persist_acquired_token(
            updated_credentials,
            resolved_mode,
            token_payload,
            extend_refresh_expires_at=True,
        )

    return AccountResponse(
        email_id=normalized_email,
        message=f"Account updated successfully. mode={resolved_mode}"
    )


# ============================================================================
# OAuth2令牌管理模块
# ============================================================================

def get_payload_positive_int(payload: Dict[str, Any], keys: List[str], default_value: int) -> int:
    for key in keys:
        value = safe_int(payload.get(key))
        if value and value > 0:
            return value
    return default_value


def get_access_token_ttl_seconds(token_payload: Dict[str, Any]) -> int:
    ttl = get_payload_positive_int(token_payload, ["expires_in", "ext_expires_in"], DEFAULT_ACCESS_TOKEN_TTL_SECONDS)
    return max(60, ttl)


def get_refresh_token_ttl_seconds(token_payload: Dict[str, Any]) -> int:
    ttl = get_payload_positive_int(
        token_payload,
        ["refresh_token_expires_in", "refresh_expires_in", "refresh_token_ttl"],
        DEFAULT_ACCOUNT_RT_TTL_SECONDS
    )
    return max(60, ttl)


async def request_access_token_payload(credentials: AccountCredentials, auth_mode: str = "imap") -> Dict[str, Any]:
    """向微软令牌端点请求token原始响应。"""
    normalized_mode = normalize_auth_mode(auth_mode, default="imap")
    oauth_scope = get_scope_for_auth_mode(normalized_mode)

    token_request_data = {
        'client_id': credentials.client_id,
        'grant_type': 'refresh_token',
        'refresh_token': credentials.refresh_token,
        'scope': oauth_scope
    }

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(TOKEN_URL, data=token_request_data)
            response.raise_for_status()

            token_data = dict(response.json())
            access_token = token_data.get('access_token')
            if not access_token:
                logger.error(f"No access token in response for {credentials.email} with mode={normalized_mode}")
                raise HTTPException(
                    status_code=401,
                    detail=f"Failed to obtain access token from response ({normalized_mode})"
                )

            sent_refresh_token = credentials.refresh_token
            rotated_refresh_token = token_data.get("refresh_token")
            if rotated_refresh_token:
                credentials.refresh_token = str(rotated_refresh_token)
            token_data["__sent_refresh_token"] = sent_refresh_token
            logger.info(f"Successfully obtained access token for {credentials.email} with mode={normalized_mode}")
            return token_data

    except httpx.HTTPStatusError as e:
        error_code = None
        error_description = None
        response_preview = redact_sensitive_text(e.response.text[:800])

        try:
            error_payload = e.response.json()
            error_code = error_payload.get('error')
            error_description = error_payload.get('error_description')
        except Exception:
            error_payload = None

        logger.error(
            "HTTP %s error getting access token for %s (mode=%s, scope=%s): error=%s description=%s response=%s",
            e.response.status_code,
            credentials.email,
            normalized_mode,
            oauth_scope,
            error_code,
            error_description,
            response_preview
        )

        if e.response.status_code == 400:
            detail = f"Microsoft token endpoint rejected the request ({normalized_mode})"
            if error_code:
                detail += f": {error_code}"
            if error_description:
                detail += f" ({error_description})"
            raise HTTPException(status_code=401, detail=detail)
        raise HTTPException(status_code=401, detail=f"Authentication failed ({normalized_mode})")
    except httpx.RequestError as e:
        logger.error(f"Request error getting access token for {credentials.email} with mode={normalized_mode}: {e}")
        raise HTTPException(status_code=500, detail="Network error during token acquisition")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error getting access token for {credentials.email} with mode={normalized_mode}: {e}")
        raise HTTPException(status_code=500, detail="Token acquisition failed")


async def acquire_access_token_with_mode(
    credentials: AccountCredentials,
    requested_mode: str = "auto"
) -> Tuple[str, str, Dict[str, Any]]:
    """获取(access_token, 实际认证模式, token响应)。"""
    normalized_mode = normalize_auth_mode(requested_mode, default="auto")

    if normalized_mode in {"imap", "graph"}:
        payload = await request_access_token_payload(credentials, normalized_mode)
        return str(payload["access_token"]), normalized_mode, payload

    imap_error: Optional[HTTPException] = None
    try:
        payload = await request_access_token_payload(credentials, "imap")
        return str(payload["access_token"]), "imap", payload
    except HTTPException as e:
        imap_error = e

    try:
        payload = await request_access_token_payload(credentials, "graph")
        return str(payload["access_token"]), "graph", payload
    except HTTPException as graph_error:
        imap_detail = imap_error.detail if imap_error else "unknown"
        raise HTTPException(
            status_code=401,
            detail=f"IMAP verification failed: {imap_detail}; Graph verification failed: {graph_error.detail}"
        )


def persist_acquired_token(
    credentials: AccountCredentials,
    used_mode: str,
    token_payload: Dict[str, Any],
    extend_refresh_expires_at: bool = False,
) -> Tuple[str, str, int]:
    """把已经拿到的 token 响应写入数据库和缓存，不再次请求微软。"""
    access_token = str(token_payload.get("access_token") or "").strip()
    if not access_token:
        raise HTTPException(status_code=500, detail="Failed to refresh token")

    now_ts = int(time.time())
    access_expires_at = now_ts + get_access_token_ttl_seconds(token_payload)
    refresh_token_value = token_payload.get("refresh_token")
    sent_refresh_token = str(token_payload.get("__sent_refresh_token") or "")
    refresh_expires_at: Optional[int] = None

    if extend_refresh_expires_at or refresh_token_value:
        refresh_expires_at = now_ts + get_refresh_token_ttl_seconds(token_payload)

    if refresh_token_value:
        credentials.refresh_token = str(refresh_token_value)
    credentials.auth_mode = normalize_auth_mode(used_mode, default="imap")

    match_tokens = [token for token in (sent_refresh_token, str(credentials.refresh_token or "")) if token]
    updated = update_account_token_state(
        credentials.email,
        access_token_expires_at=access_expires_at,
        refresh_token_expires_at=refresh_expires_at,
        refresh_token=str(refresh_token_value) if refresh_token_value else None,
        auth_mode=credentials.auth_mode,
        mark_refreshed=True,
        match_refresh_tokens=match_tokens or None,
    )
    if updated:
        set_cached_access_token(str(credentials.email), credentials.auth_mode, access_token, access_expires_at)
    else:
        logger.warning(
            "Skipped token cache update for %s because the stored refresh token changed",
            normalize_email(str(credentials.email)),
        )
    return access_token, credentials.auth_mode, access_expires_at


async def fetch_and_persist_access_token(
    credentials: AccountCredentials,
    requested_mode: str = "imap",
    extend_refresh_expires_at: bool = False,
    allow_cached: bool = True,
) -> Tuple[str, str, int]:
    """使用RT获取AT并写入数据库/缓存，返回(access_token, used_mode, access_expires_at)。"""
    lock = get_access_token_refresh_lock(str(credentials.email))
    async with lock:
        now_ts = int(time.time())
        normalized_mode = normalize_auth_mode(requested_mode, default="imap")
        if allow_cached and normalized_mode in {"imap", "graph"} and not extend_refresh_expires_at:
            cached_token, cached_expires_at = get_cached_access_token(str(credentials.email), normalized_mode)
            if cached_token and cached_expires_at and not should_force_refresh_access_token(cached_expires_at, now_ts):
                return cached_token, normalized_mode, cached_expires_at

        try:
            latest_credentials = await get_account_credentials(str(credentials.email))
        except HTTPException as exc:
            if exc.status_code != 404:
                raise
            latest_credentials = credentials
        else:
            # 调用方可能刚写入尚未落库的新 RT，不能用数据库里的旧值覆盖。
            if credentials.refresh_token and credentials.refresh_token != latest_credentials.refresh_token:
                latest_credentials = credentials

        access_token, used_mode, token_payload = await acquire_access_token_with_mode(
            latest_credentials,
            requested_mode,
        )
        credentials.refresh_token = latest_credentials.refresh_token
        credentials.auth_mode = used_mode
        return persist_acquired_token(
            latest_credentials,
            used_mode,
            token_payload,
            extend_refresh_expires_at=extend_refresh_expires_at,
        )


async def _background_refresh_access_token(email_id: str, auth_mode: str) -> None:
    normalized_mode = normalize_auth_mode(auth_mode, default="imap")
    cache_key = build_access_token_cache_key(email_id, normalized_mode)
    try:
        now_ts = int(time.time())
        cached_token, cached_expires_at = get_cached_access_token(email_id, normalized_mode)
        if cached_token and cached_expires_at and not should_background_refresh_access_token(cached_expires_at, now_ts):
            return

        latest_credentials = await get_account_credentials(email_id)
        await fetch_and_persist_access_token(
            latest_credentials,
            requested_mode=normalized_mode,
            extend_refresh_expires_at=False,
            allow_cached=False,
        )
        logger.info(f"Background access token refresh completed for {normalize_email(email_id)} mode={normalized_mode}")
    except Exception as e:
        logger.warning(f"Background access token refresh failed for {normalize_email(email_id)} mode={normalized_mode}: {e}")
    finally:
        access_token_background_tasks.pop(cache_key, None)


def schedule_background_access_token_refresh(email_id: str, auth_mode: str) -> None:
    normalized_mode = normalize_auth_mode(auth_mode, default="imap")
    if normalized_mode not in {"imap", "graph"}:
        return

    cache_key = build_access_token_cache_key(email_id, normalized_mode)
    running_task = access_token_background_tasks.get(cache_key)
    if running_task and not running_task.done():
        return
    access_token_background_tasks[cache_key] = asyncio.create_task(
        _background_refresh_access_token(email_id, normalized_mode)
    )


async def get_access_token(credentials: AccountCredentials, auth_mode: str = "imap") -> str:
    """
    优先复用缓存AT；仅在快过期/已过期时使用RT刷新AT。
    """
    requested_mode = normalize_auth_mode(auth_mode, default="imap")

    if requested_mode not in {"imap", "graph"}:
        access_token, _, _ = await fetch_and_persist_access_token(
            credentials,
            requested_mode=requested_mode,
            extend_refresh_expires_at=False
        )
        return access_token

    now_ts = int(time.time())
    cached_token, cached_expires_at = get_cached_access_token(str(credentials.email), requested_mode)
    if cached_token and cached_expires_at and not should_force_refresh_access_token(cached_expires_at, now_ts):
        if should_background_refresh_access_token(cached_expires_at, now_ts):
            schedule_background_access_token_refresh(str(credentials.email), requested_mode)
        return cached_token

    access_token, used_mode, _ = await fetch_and_persist_access_token(
        credentials,
        requested_mode=requested_mode,
        extend_refresh_expires_at=False,
    )
    credentials.auth_mode = used_mode
    return access_token


async def resolve_account_auth_mode(credentials: AccountCredentials) -> str:
    """
    自动解析账户认证模式。
    auto模式下优先尝试IMAP，失败后回退Graph。
    """
    _, used_mode, token_payload = await acquire_access_token_with_mode(credentials, credentials.auth_mode)
    object.__setattr__(credentials, "_token_payload", token_payload)
    return used_mode


async def refresh_account_tokens_by_email(
    email_id: str,
    extend_refresh_expires_at: bool = True,
    preferred_mode: Optional[str] = None
) -> TokenRefreshAccountResponse:
    """刷新指定账户AT，按需刷新RT过期时间。"""
    credentials = await get_account_credentials(email_id)
    requested_mode = preferred_mode if preferred_mode else credentials.auth_mode
    _, used_mode, _ = await fetch_and_persist_access_token(
        credentials,
        requested_mode=requested_mode,
        extend_refresh_expires_at=extend_refresh_expires_at
    )

    stored_access_expires_at, stored_refresh_expires_at = get_account_token_expiry(credentials.email)
    return TokenRefreshAccountResponse(
        email_id=normalize_email(email_id),
        auth_mode=used_mode,
        access_token_expires_at=datetime_to_utc_iso(stored_access_expires_at),
        refresh_token_expires_at=datetime_to_utc_iso(stored_refresh_expires_at),
        message="Token refreshed successfully."
    )


async def refresh_all_accounts_tokens(extend_refresh_expires_at: bool = True) -> TokenRefreshAllResponse:
    """刷新所有账户的令牌。"""
    with get_db_connection() as conn:
        rows = conn.execute(
            "SELECT email_id, auth_mode FROM accounts ORDER BY updated_at DESC"
        ).fetchall()

    total_accounts = len(rows)
    success_count = 0
    failure_count = 0
    details: List[str] = []

    for row in rows:
        email_id = row["email_id"]
        auth_mode = normalize_auth_mode(row["auth_mode"], default="auto")
        try:
            await refresh_account_tokens_by_email(
                email_id=email_id,
                extend_refresh_expires_at=extend_refresh_expires_at,
                preferred_mode=auth_mode
            )
            success_count += 1
        except HTTPException as e:
            failure_count += 1
            details.append(f"{email_id}: {e.detail}")
        except Exception as e:
            failure_count += 1
            details.append(f"{email_id}: {str(e)}")

    message = f"Refreshed {success_count}/{total_accounts} account tokens."
    return TokenRefreshAllResponse(
        total_accounts=total_accounts,
        success_count=success_count,
        failure_count=failure_count,
        message=message,
        details=details
    )


# ============================================================================
# 邮件核心服务 - IMAP / Graph
# ============================================================================

def fetch_imap_email_items(imap_client: imaplib.IMAP4_SSL, folder_name: str, message_ids: List[bytes]) -> List[EmailItem]:
    """批量读取邮件头，并依据 BODYSTRUCTURE 判断附件。"""
    items: List[EmailItem] = []
    for offset in range(0, len(message_ids), 50):
        chunk = message_ids[offset:offset + 50]
        if not chunk:
            continue
        status, msg_data = imap_client.fetch(
            b",".join(chunk),
            "(FLAGS BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (SUBJECT DATE FROM)])",
        )
        if status != "OK" or not msg_data:
            continue
        for part in msg_data:
            if not isinstance(part, tuple) or len(part) < 2:
                continue
            meta, header_data = part[0], part[1]
            if not isinstance(meta, (bytes, bytearray)) or not isinstance(header_data, (bytes, bytearray)):
                continue
            match = re.match(rb"(\d+)\s+\(", meta)
            if not match:
                continue
            msg = email.message_from_bytes(header_data)
            from_email = decode_header_value(msg.get("From", "(Unknown Sender)"))
            sender_initial = "?"
            if from_email:
                email_match = re.search(r"([a-zA-Z])", from_email)
                if email_match:
                    sender_initial = email_match.group(1).upper()
            items.append(
                EmailItem(
                    message_id=f"{folder_name}-{match.group(1).decode()}",
                    folder=folder_name,
                    subject=decode_header_value(msg.get("Subject", "(No Subject)")),
                    from_email=from_email,
                    date=format_email_datetime(msg.get("Date", "")),
                    is_read=b"\\Seen" in meta,
                    has_attachments=imap_meta_has_attachment(bytes(meta)),
                    sender_initial=sender_initial,
                )
            )
    return items


async def list_emails_imap(
    credentials: AccountCredentials,
    folder: str,
    page: int,
    page_size: int,
    force_refresh: bool = False
) -> EmailListResponse:
    """通过IMAP获取邮件列表"""
    cache_key = get_cache_key(credentials.email, "imap", folder, page, page_size)
    cached_result = get_cached_emails(cache_key, force_refresh)
    if cached_result:
        return cached_result

    access_token = await get_access_token(credentials, "imap")

    def _sync_list_emails():
        imap_client = None
        try:
            imap_client = imap_pool.get_connection(credentials.email, access_token)

            if folder == "inbox":
                folders_to_check = ["INBOX"]
            elif folder == "junk":
                folders_to_check = ["Junk"]
            else:
                folders_to_check = ["INBOX", "Junk"]

            folder_ids: List[Tuple[str, List[bytes]]] = []
            total_emails = 0
            for folder_name in folders_to_check:
                try:
                    imap_client.select(folder_name, readonly=True)
                    status, messages = imap_client.search(None, "ALL")
                    if status != "OK" or not messages or not messages[0]:
                        folder_ids.append((folder_name, []))
                        continue
                    message_ids = messages[0].split()
                    message_ids.reverse()
                    total_emails += len(message_ids)
                    folder_ids.append((folder_name, message_ids))
                except Exception as e:
                    logger.warning(f"Failed to access folder {folder_name}: {e}")
                    folder_ids.append((folder_name, []))

            window_end = max(1, page) * max(1, page_size)
            groups: List[List[EmailItem]] = []
            for folder_name, message_ids in folder_ids:
                if len(folders_to_check) == 1:
                    start_index = (page - 1) * page_size
                    selected_ids = message_ids[start_index:start_index + page_size]
                else:
                    selected_ids = message_ids[:window_end]
                if not selected_ids:
                    groups.append([])
                    continue
                try:
                    imap_client.select(folder_name, readonly=True)
                    groups.append(fetch_imap_email_items(imap_client, folder_name, selected_ids))
                except Exception as e:
                    logger.warning(f"Failed to fetch bulk emails from {folder_name}: {e}")
                    groups.append([])

            if len(folders_to_check) == 1:
                email_items = groups[0] if groups else []
                email_items.sort(key=lambda item: item.date, reverse=True)
            else:
                email_items = page_from_newest_first_groups(groups, page, page_size)

            result = EmailListResponse(
                email_id=credentials.email,
                folder_view=folder,
                page=page,
                page_size=page_size,
                total_emails=total_emails,
                emails=email_items
            )
            set_cached_emails(cache_key, result)
            return result
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Error listing IMAP emails: {e}")
            raise HTTPException(status_code=500, detail="Failed to retrieve emails")
        finally:
            if imap_client is not None:
                imap_pool.return_connection(credentials.email, imap_client)

    return await asyncio.to_thread(_sync_list_emails)


def graph_message_to_email_item(message: Dict[str, Any], folder_label: str) -> Optional[EmailItem]:
    raw_message_id = message.get("id")
    if not raw_message_id:
        return None
    from_email = (
        (message.get("from") or {})
        .get("emailAddress", {})
        .get("address", "(Unknown Sender)")
    )
    sender_initial = "?"
    email_match = re.search(r"([a-zA-Z])", from_email or "")
    if email_match:
        sender_initial = email_match.group(1).upper()
    received_at = message.get("receivedDateTime") or format_email_datetime(None)
    return EmailItem(
        message_id=encode_graph_message_id(str(raw_message_id)),
        folder="INBOX" if folder_label == "inbox" else "Junk",
        subject=message.get("subject") or "(No Subject)",
        from_email=from_email,
        date=received_at,
        is_read=bool(message.get("isRead", False)),
        has_attachments=bool(message.get("hasAttachments", False)),
        sender_initial=sender_initial,
    )


async def fetch_graph_folder_messages(
    client: httpx.AsyncClient,
    headers: Dict[str, str],
    folder_id: str,
    limit: int,
    skip: int = 0,
) -> List[Dict[str, Any]]:
    """按 Graph 的 $top 上限分页，直到拿够窗口或文件夹读完。"""
    messages: List[Dict[str, Any]] = []
    next_skip = max(0, int(skip))
    remaining = max(0, int(limit))
    while remaining > 0:
        top = min(999, remaining)
        response = await client.get(
            f"{GRAPH_API_BASE}/me/mailFolders/{folder_id}/messages",
            headers=headers,
            params={
                "$top": str(top),
                "$skip": str(next_skip),
                "$orderby": "receivedDateTime desc",
                "$select": "id,subject,from,receivedDateTime,isRead,hasAttachments",
            },
        )
        if response.status_code == 404:
            return messages
        response.raise_for_status()
        values = response.json().get("value", [])
        if not values:
            break
        messages.extend(values)
        remaining -= len(values)
        next_skip += len(values)
        if len(values) < top:
            break
    return messages


async def list_emails_graph(
    credentials: AccountCredentials,
    folder: str,
    page: int,
    page_size: int,
    force_refresh: bool = False
) -> EmailListResponse:
    """通过Graph API获取邮件列表"""
    cache_key = get_cache_key(credentials.email, "graph", folder, page, page_size)
    cached_result = get_cached_emails(cache_key, force_refresh)
    if cached_result:
        return cached_result

    access_token = await get_access_token(credentials, "graph")
    headers = {"Authorization": f"Bearer {access_token}"}
    folders = get_graph_folders_by_view(folder)
    total_emails = 0
    merged_view = len(folders) > 1

    try:
        groups: List[List[EmailItem]] = []
        async with httpx.AsyncClient(timeout=30.0) as client:
            for folder_label, folder_id in folders:
                folder_info_resp = await client.get(
                    f"{GRAPH_API_BASE}/me/mailFolders/{folder_id}",
                    headers=headers,
                    params={"$select": "totalItemCount"},
                )
                if folder_info_resp.status_code == 404:
                    groups.append([])
                    continue
                folder_info_resp.raise_for_status()
                total_emails += int(folder_info_resp.json().get("totalItemCount", 0))

                if merged_view:
                    raw_messages = await fetch_graph_folder_messages(
                        client,
                        headers,
                        folder_id,
                        limit=max(1, page) * max(1, page_size),
                        skip=0,
                    )
                else:
                    raw_messages = await fetch_graph_folder_messages(
                        client,
                        headers,
                        folder_id,
                        limit=page_size,
                        skip=max((page - 1) * page_size, 0),
                    )
                groups.append(
                    [
                        item
                        for item in (graph_message_to_email_item(message, folder_label) for message in raw_messages)
                        if item is not None
                    ]
                )

        if merged_view:
            email_items = page_from_newest_first_groups(groups, page, page_size)
        else:
            email_items = groups[0] if groups else []

        result = EmailListResponse(
            email_id=credentials.email,
            folder_view=folder,
            page=page,
            page_size=page_size,
            total_emails=total_emails,
            emails=email_items
        )
        set_cached_emails(cache_key, result)
        return result
    except httpx.HTTPStatusError as e:
        logger.error(
            "Graph API error listing emails for %s: %s %s",
            credentials.email,
            e.response.status_code,
            redact_sensitive_text(e.response.text[:800]),
        )
        if e.response.status_code in {401, 403}:
            raise HTTPException(status_code=401, detail="Graph authorization failed while retrieving emails")
        raise HTTPException(status_code=500, detail="Graph API request failed while retrieving emails")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected Graph error listing emails for {credentials.email}: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve emails")


async def list_emails(
    credentials: AccountCredentials,
    folder: str,
    page: int,
    page_size: int,
    force_refresh: bool = False
) -> EmailListResponse:
    """按账户认证模式获取邮件列表"""
    auth_mode = normalize_auth_mode(credentials.auth_mode, default="imap")
    if auth_mode == "graph":
        return await list_emails_graph(credentials, folder, page, page_size, force_refresh)
    return await list_emails_imap(credentials, folder, page, page_size, force_refresh)


async def get_email_details_imap(credentials: AccountCredentials, message_id: str) -> EmailDetailsResponse:
    """通过IMAP获取邮件详情"""
    folder_name, msg_id = parse_imap_message_id(message_id)
    access_token = await get_access_token(credentials, "imap")

    def _sync_get_email_details():
        imap_client = None
        try:
            imap_client = imap_pool.get_connection(credentials.email, access_token)
            imap_client.select(folder_name)
            status, msg_data = imap_client.fetch(msg_id, "(RFC822)")

            raw_email = None
            if status == "OK" and msg_data:
                for part in msg_data:
                    if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                        raw_email = part[1]
                        break
            if raw_email is None:
                raise HTTPException(status_code=404, detail="Email not found")

            msg = email.message_from_bytes(raw_email)

            subject = decode_header_value(msg.get('Subject', '(No Subject)'))
            from_email = decode_header_value(msg.get('From', '(Unknown Sender)'))
            to_email = decode_header_value(msg.get('To', '(Unknown Recipient)'))
            formatted_date = format_email_datetime(msg.get("Date", ""))

            body_plain, body_html = extract_email_content(msg)
            try:
                imap_client.store(msg_id, "+FLAGS", "\\Seen")
                clear_email_cache(str(credentials.email))
            except Exception as e:
                logger.warning(f"Failed to mark IMAP email as read for {credentials.email}: {e}")

            return EmailDetailsResponse(
                message_id=message_id,
                subject=subject,
                from_email=from_email,
                to_email=to_email,
                date=formatted_date,
                body_plain=body_plain if body_plain else None,
                body_html=body_html if body_html else None
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Error getting IMAP email details: {e}")
            raise HTTPException(status_code=500, detail="Failed to retrieve email details")
        finally:
            if imap_client is not None:
                imap_pool.return_connection(credentials.email, imap_client)

    return await asyncio.to_thread(_sync_get_email_details)


async def get_email_details_graph(credentials: AccountCredentials, message_id: str) -> EmailDetailsResponse:
    """通过Graph API获取邮件详情"""
    raw_message_id = decode_graph_message_id(message_id)
    access_token = await get_access_token(credentials, "graph")
    headers = {"Authorization": f"Bearer {access_token}"}

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(
                f"{GRAPH_MESSAGES_URL}/{quote(raw_message_id, safe='')}",
                headers=headers,
                params={
                    "$select": "id,subject,from,toRecipients,receivedDateTime,body"
                }
            )
            if response.status_code == 404:
                raise HTTPException(status_code=404, detail="Email not found")
            response.raise_for_status()
            data = response.json()

            from_email = (
                data.get("from", {})
                .get("emailAddress", {})
                .get("address", "(Unknown Sender)")
            )
            recipients = data.get("toRecipients") or []
            to_email = ", ".join(
                item.get("emailAddress", {}).get("address", "")
                for item in recipients
                if item.get("emailAddress", {}).get("address")
            ) or "(Unknown Recipient)"

            received_at = data.get("receivedDateTime") or datetime.now().isoformat()
            body_obj = data.get("body") or {}
            body_content = body_obj.get("content") or ""
            body_type = str(body_obj.get("contentType", "")).lower()

            if body_type == "html":
                body_html = body_content
                body_plain = None
            else:
                body_plain = body_content
                body_html = None

            return EmailDetailsResponse(
                message_id=message_id,
                subject=data.get("subject") or "(No Subject)",
                from_email=from_email,
                to_email=to_email,
                date=received_at,
                body_plain=body_plain,
                body_html=body_html
            )
    except httpx.HTTPStatusError as e:
        logger.error(
            "Graph API error getting email details for %s: %s %s",
            credentials.email,
            e.response.status_code,
            redact_sensitive_text(e.response.text[:800]),
        )
        if e.response.status_code in {401, 403}:
            raise HTTPException(status_code=401, detail="Graph authorization failed while retrieving email detail")
        raise HTTPException(status_code=500, detail="Graph API request failed while retrieving email details")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected Graph error getting email details for {credentials.email}: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve email details")


async def get_email_details(credentials: AccountCredentials, message_id: str) -> EmailDetailsResponse:
    """按账户认证模式获取邮件详情"""
    auth_mode = normalize_auth_mode(credentials.auth_mode, default="imap")
    if auth_mode == "graph" or message_id.startswith("GRAPH-"):
        return await get_email_details_graph(credentials, message_id)
    return await get_email_details_imap(credentials, message_id)


async def run_refresh_all_accounts_with_lock(extend_refresh_expires_at: bool = True) -> TokenRefreshAllResponse:
    global token_refresh_run_lock
    if token_refresh_run_lock is None:
        token_refresh_run_lock = asyncio.Lock()
    async with token_refresh_run_lock:
        return await refresh_all_accounts_tokens(extend_refresh_expires_at=extend_refresh_expires_at)


async def maybe_run_scheduled_token_refresh() -> Optional[TokenRefreshAllResponse]:
    now_ts = int(time.time())
    with get_db_connection() as conn:
        row = get_token_refresh_settings_row(conn)
        enabled = bool(int(row["enabled"] or 0))
        if not enabled:
            return None

        interval_value = max(1, int(row["interval_value"] or 1))
        interval_unit = normalize_token_refresh_unit(row["interval_unit"])
        next_run_at = safe_int(row["next_run_at"])
        if next_run_at and next_run_at > now_ts:
            return None

    refresh_result = await run_refresh_all_accounts_with_lock(extend_refresh_expires_at=True)
    mark_token_refresh_run_completed(interval_value, interval_unit, enabled=True)
    return refresh_result


async def token_refresh_scheduler_loop(stop_event: asyncio.Event) -> None:
    """后台定时任务：到点自动刷新全部账户RT。"""
    logger.info("Token refresh scheduler started.")
    try:
        while not stop_event.is_set():
            try:
                await maybe_run_scheduled_token_refresh()
            except Exception as e:
                logger.error(f"Token refresh scheduler error: {e}")

            try:
                await asyncio.wait_for(stop_event.wait(), timeout=max(5, TOKEN_REFRESH_SCHEDULER_CHECK_SECONDS))
            except asyncio.TimeoutError:
                continue
    finally:
        logger.info("Token refresh scheduler stopped.")


# ============================================================================
# FastAPI应用和API端点
# ============================================================================

@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """
    FastAPI应用生命周期管理

    处理应用启动和关闭时的资源管理
    """
    # 应用启动
    logger.info("Starting Outlook Email Management System...")
    init_account_db()
    logger.info("Database schema initialization completed")
    install_log_redaction()
    init_redis_cache_client()
    if ADMIN_PASSWORD == "change_me_admin_password":
        logger.warning("ADMIN_PASSWORD is using default value. Please set ADMIN_PASSWORD in environment.")
    logger.info(f"IMAP connection pool initialized with max_connections={MAX_CONNECTIONS}")
    global token_refresh_scheduler_task, token_refresh_scheduler_stop_event, token_refresh_run_lock
    token_refresh_run_lock = asyncio.Lock()
    token_refresh_scheduler_stop_event = asyncio.Event()
    token_refresh_scheduler_task = asyncio.create_task(token_refresh_scheduler_loop(token_refresh_scheduler_stop_event))

    yield

    # 应用关闭
    logger.info("Shutting down Outlook Email Management System...")
    if token_refresh_scheduler_stop_event:
        token_refresh_scheduler_stop_event.set()
    if token_refresh_scheduler_task:
        try:
            await token_refresh_scheduler_task
        except Exception:
            pass
    for background_task in list(access_token_background_tasks.values()):
        if background_task and not background_task.done():
            background_task.cancel()
    access_token_background_tasks.clear()
    access_token_cache.clear()
    access_token_refresh_locks.clear()
    if redis_client:
        try:
            redis_client.close()
        except Exception:
            pass
    logger.info("Closing IMAP connection pool...")
    imap_pool.close_all_connections()
    logger.info("Application shutdown complete.")


app = FastAPI(
    title="Outlook邮件API服务",
    description="基于FastAPI，支持IMAP和Microsoft Graph的高性能邮件管理系统",
    version="1.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 挂载静态文件服务
app.mount("/static", StaticFiles(directory="static"), name="static")

@app.middleware("http")
async def admin_auth_middleware(request: Request, call_next):
    """管理员鉴权中间件：使用 refresh_token + access_token 双token校验"""
    if request.method.upper() == "OPTIONS":
        return await call_next(request)

    path = request.url.path
    if not is_admin_protected_path(path):
        return await call_next(request)

    access_token = request.cookies.get(ADMIN_ACCESS_COOKIE_NAME, "")
    refresh_token = request.cookies.get(ADMIN_REFRESH_COOKIE_NAME, "")

    if not access_token or not refresh_token:
        response = build_admin_unauthorized_response(path)
        clear_admin_auth_cookies(response)
        return response

    try:
        is_valid, rotated_access_token = validate_admin_token_pair(access_token, refresh_token)
    except Exception as e:
        logger.error(f"Failed to validate admin session: {e}")
        if is_admin_html_path(path):
            return RedirectResponse(url="/admin", status_code=303)
        return JSONResponse(status_code=500, content={"detail": "Admin authentication error"})

    if not is_valid:
        response = build_admin_unauthorized_response(path)
        clear_admin_auth_cookies(response)
        return response

    response = await call_next(request)
    if rotated_access_token:
        set_admin_auth_cookies(response, rotated_access_token, refresh_token)
    return response

@app.get("/accounts", response_model=AccountListResponse)
async def get_accounts(
    http_request: Request,
    page: int = Query(1, ge=1, description="页码，从1开始"),
    page_size: int = Query(10, ge=1, le=100, description="每页数量，范围1-100"),
    email_search: Optional[str] = Query(None, description="邮箱账号模糊搜索"),
    tag_search: Optional[str] = Query(None, description="标签模糊搜索")
):
    """获取所有已加载的邮箱账户列表，支持分页和搜索"""
    return await get_all_accounts(
        page,
        page_size,
        email_search,
        tag_search,
        origin=resolve_public_origin(http_request)
    )


@app.get("/accounts/{email_id}", response_model=AccountDetailResponse)
async def get_account(email_id: str, http_request: Request):
    """获取单个账户完整信息。"""
    return await get_account_detail(email_id, origin=resolve_public_origin(http_request))


@app.put("/accounts/{email_id}", response_model=AccountResponse)
async def update_account(email_id: str, request: AccountUpdateRequest):
    """更新单个账户信息。"""
    try:
        return await update_account_detail(email_id, request)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error updating account {email_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to update account")


@app.get("/token-refresh/settings", response_model=TokenRefreshSettingsResponse)
async def get_rt_refresh_settings():
    """获取RT定时刷新配置。"""
    return get_token_refresh_settings()


@app.put("/token-refresh/settings", response_model=TokenRefreshSettingsResponse)
async def update_rt_refresh_settings(request: TokenRefreshSettingsUpdateRequest):
    """更新RT定时刷新配置。"""
    return set_token_refresh_settings(
        enabled=request.enabled,
        interval_value=request.interval_value,
        interval_unit=request.interval_unit
    )


@app.post("/token-refresh/refresh-all", response_model=TokenRefreshAllResponse)
async def refresh_all_rt_tokens():
    """立即刷新所有账户RT/AT。"""
    result = await run_refresh_all_accounts_with_lock(extend_refresh_expires_at=True)

    settings = get_token_refresh_settings()
    if settings.enabled:
        mark_token_refresh_run_completed(
            interval_value=settings.interval_value,
            interval_unit=settings.interval_unit,
            enabled=True
        )
    return result


async def register_account_record(credentials: AccountCredentials, origin: str = "") -> AccountImportResult:
    """校验并保存一个账户，返回持久化后的快捷链接。"""
    normalized_email = normalize_email(str(credentials.email))
    resolved_mode = await resolve_account_auth_mode(credentials)
    credentials.auth_mode = resolved_mode
    await save_account_credentials(normalized_email, credentials)

    token_payload = getattr(credentials, "_token_payload", None)
    if isinstance(token_payload, dict) and token_payload.get("access_token"):
        persist_acquired_token(
            credentials,
            resolved_mode,
            token_payload,
            extend_refresh_expires_at=True,
        )
    else:
        try:
            await refresh_account_tokens_by_email(
                email_id=normalized_email,
                extend_refresh_expires_at=True,
                preferred_mode=resolved_mode
            )
        except Exception as refresh_error:
            logger.warning(f"Account token metadata initialization failed for {normalized_email}: {refresh_error}")

    access_key, quick_link = get_stored_quick_link(normalized_email, origin)
    message = f"Account verified and saved successfully. mode={resolved_mode}"
    if not quick_link:
        message += " 未设置邮箱密码，未生成快捷链接。"
    return AccountImportResult(
        email_id=normalized_email,
        ok=True,
        message=message,
        key=access_key,
        quick_link=quick_link
    )


def account_import_result_to_response(result: AccountImportResult) -> AccountResponse:
    return AccountResponse(
        email_id=result.email_id,
        message=result.message,
        key=result.key,
        quick_link=result.quick_link
    )


def iter_import_credentials(payload: AccountImportRequest) -> List[tuple[str, Optional[AccountCredentials], str]]:
    """展开单条或批量导入请求。每项为 (email_hint, credentials_or_none, error_message)。"""
    prepared: List[tuple[str, Optional[AccountCredentials], str]] = []
    if payload.accounts:
        for item in payload.accounts:
            prepared.append((str(item.email), item, ""))
        return prepared

    raw_lines = payload.lines if payload.lines is not None else (payload.text or "").splitlines()
    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line:
            continue
        parsed = parse_import_account_line(line)
        if not parsed["ok"]:
            prepared.append(("", None, parsed["message"]))
            continue
        try:
            credentials = AccountCredentials(
                email=parsed["email"],
                mailbox_password=parsed["password"],
                refresh_token=parsed["refresh_token"],
                client_id=parsed["client_id"],
                auth_mode=normalize_auth_mode(payload.auth_mode, default="auto")
            )
        except ValidationError:
            prepared.append((parsed["email"], None, f"邮箱格式无效：{parsed['email']}"))
            continue
        prepared.append((str(credentials.email), credentials, ""))
    return prepared


@app.post("/accounts/import", response_model=AccountImportResponse)
async def import_accounts(payload: AccountImportRequest, http_request: Request):
    """单条或批量导入账户，并在结果中直接返回每个成功账号的快捷链接。"""
    prepared = iter_import_credentials(payload)
    if not prepared:
        raise HTTPException(status_code=400, detail="请提供要导入的账户")

    origin = resolve_public_origin(http_request)
    results: List[AccountImportResult] = []
    for email_hint, credentials, error_message in prepared:
        if credentials is None:
            results.append(
                AccountImportResult(
                    email_id=email_hint or "格式错误",
                    ok=False,
                    message=error_message or "账户格式无效"
                )
            )
            continue
        try:
            results.append(await register_account_record(credentials, origin))
        except HTTPException as exc:
            results.append(
                AccountImportResult(
                    email_id=normalize_email(str(credentials.email)) or str(credentials.email),
                    ok=False,
                    message=str(exc.detail)
                )
            )
        except Exception as exc:
            logger.error(f"Error importing account {credentials.email}: {exc}")
            results.append(
                AccountImportResult(
                    email_id=normalize_email(str(credentials.email)) or str(credentials.email),
                    ok=False,
                    message="Account registration failed"
                )
            )

    quick_links = [item.quick_link for item in results if item.ok and item.quick_link]
    success_count = sum(1 for item in results if item.ok)
    return AccountImportResponse(
        total=len(results),
        success_count=success_count,
        failure_count=len(results) - success_count,
        results=results,
        quick_links=quick_links,
        quick_links_text="\n".join(quick_links)
    )


@app.post("/accounts", response_model=AccountResponse)
async def register_account(credentials: AccountCredentials, http_request: Request):
    """注册或更新邮箱账户"""
    try:
        result = await register_account_record(credentials, resolve_public_origin(http_request))
        return account_import_result_to_response(result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error registering account: {e}")
        raise HTTPException(status_code=500, detail="Account registration failed")


@app.get("/emails/{email_id}", response_model=EmailListResponse)
async def get_emails(
    email_id: str,
    folder: str = Query("all", pattern="^(inbox|junk|all)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=500),
    refresh: bool = Query(False, description="强制刷新缓存")
):
    """获取邮件列表"""
    credentials = await get_account_credentials(email_id)
    return await list_emails(credentials, folder, page, page_size, refresh)


@app.get("/emails/{email_id}/dual-view")
async def get_dual_view_emails(
    email_id: str,
    inbox_page: int = Query(1, ge=1),
    junk_page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100)
):
    """获取双栏视图邮件（收件箱和垃圾箱）"""
    credentials = await get_account_credentials(email_id)
    
    # 并行获取收件箱和垃圾箱邮件
    inbox_response = await list_emails(credentials, "inbox", inbox_page, page_size)
    junk_response = await list_emails(credentials, "junk", junk_page, page_size)
    
    return DualViewEmailResponse(
        email_id=email_id,
        inbox_emails=inbox_response.emails,
        junk_emails=junk_response.emails,
        inbox_total=inbox_response.total_emails,
        junk_total=junk_response.total_emails
    )


@app.put("/accounts/{email_id}/tags", response_model=AccountResponse)
async def update_account_tags(email_id: str, request: UpdateTagsRequest):
    """更新账户标签"""
    try:
        # 检查账户是否存在
        credentials = await get_account_credentials(email_id)
        
        # 更新标签
        credentials.tags = request.tags
        
        # 保存更新后的凭证
        await save_account_credentials(email_id, credentials)
        
        return AccountResponse(
            email_id=email_id,
            message="Account tags updated successfully."
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error updating account tags: {e}")
        raise HTTPException(status_code=500, detail="Failed to update account tags")


@app.post("/accounts/{email_id}/refresh-token", response_model=TokenRefreshAccountResponse)
async def refresh_single_account_token(email_id: str):
    """刷新单个账户RT/AT。"""
    try:
        normalized_email = normalize_email(email_id)
        return await refresh_account_tokens_by_email(
            email_id=normalized_email,
            extend_refresh_expires_at=True
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error refreshing token for {email_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to refresh account token")


@app.get("/emails/{email_id}/{message_id}", response_model=EmailDetailsResponse)
async def get_email_detail(email_id: str, message_id: str):
    """获取邮件详细内容"""
    credentials = await get_account_credentials(email_id)
    return await get_email_details(credentials, message_id)

@app.delete("/accounts/{email_id}", response_model=AccountResponse)
async def delete_account(email_id: str):
    """删除邮箱账户"""
    try:
        normalized_email = normalize_email(email_id)
        with get_db_connection() as conn:
            cursor = conn.execute(
                "DELETE FROM accounts WHERE email_id = ?",
                (normalized_email,)
            )
            conn.commit()

        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Account not found")

        clear_cached_access_token(normalized_email, "imap")
        clear_cached_access_token(normalized_email, "graph")
        return AccountResponse(
            email_id=normalized_email,
            message="Account deleted successfully."
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error deleting account from database: {e}")
        raise HTTPException(status_code=500, detail="Failed to delete account")


def parse_web_credential_path(credential_path: str) -> tuple[str, str]:
    """解析 /web/{邮箱----密码} 路径参数"""
    parts = credential_path.split("----", 1)
    if len(parts) != 2:
        raise HTTPException(
            status_code=400,
            detail="Invalid web path format. Use /web/{email}----{mailbox_password}"
        )

    email_id = parts[0].strip()
    mailbox_password = parts[1].strip()
    if not email_id or not mailbox_password:
        raise HTTPException(
            status_code=400,
            detail="Invalid web path format. Email and mailbox password are required"
        )

    return email_id, mailbox_password


async def get_web_account_credentials(credential_path: str) -> AccountCredentials:
    """按 /web/{邮箱----密码} 从数据库获取账户凭证"""
    email_id, mailbox_password = parse_web_credential_path(credential_path)
    credentials = get_account_credentials_by_email_and_password(email_id, mailbox_password)
    if not credentials:
        lookup_email = normalize_web_lookup_email(email_id)
        raise HTTPException(
            status_code=404,
            detail=f"未找到邮箱 {lookup_email}，或邮箱密码不匹配。"
        )
    return credentials


async def resolve_web_mailbox_source(
    credential_path: str
) -> tuple[str, str, Optional[AccountCredentials], str]:
    """
    解析 /web 路径来源。

    Returns:
        source_type: outlook
        mailbox_email: 邮箱地址
        credentials: Outlook凭证
        normalized_path_for_links: 生成链接时使用的路径字符串
    """
    normalized_path = (credential_path or "").strip()
    if not normalized_path:
        raise HTTPException(
            status_code=400,
            detail="Invalid web path format. Credential path is required"
        )

    credentials = await get_web_account_credentials(normalized_path)
    return "outlook", str(credentials.email), credentials, normalized_path


async def fetch_web_mailbox_email_response(
    source_type: str,
    mailbox_email: str,
    credentials: Optional[AccountCredentials],
    folder: str,
    page: int,
    page_size: int,
    force_refresh: bool = False
) -> EmailListResponse:
    """按 /web 来源获取邮件列表。"""
    if not credentials:
        raise HTTPException(status_code=500, detail="Web mailbox credentials resolve failed")

    return await list_emails(credentials, folder, page, page_size, force_refresh)


def build_web_mailbox_signature(source_type: str, email_response: EmailListResponse) -> str:
    """构建网页邮箱轮询签名，用于判断是否有新邮件。"""
    top_message_ids = "|".join(item.message_id for item in email_response.emails[:5])
    base = f"{source_type}|{email_response.folder_view}|{email_response.total_emails}|{top_message_ids}"
    return hashlib.sha256(base.encode("utf-8")).hexdigest()


def serve_react_frontend_index() -> FileResponse:
    """返回React前端入口。"""
    react_admin_index = "static/admin/index.html"
    if Path(react_admin_index).exists():
        return FileResponse(react_admin_index)
    raise HTTPException(status_code=500, detail="React frontend build not found. Run npm run frontend:build first.")


def render_web_mailbox_not_found_page(
    email_id: str,
    detail: str,
    status_code: int = 404,
    title: str = "未找到邮箱",
    headline: str = "没有匹配到可以打开的邮箱账户。",
) -> HTMLResponse:
    """Web快速取件账户未找到或快捷链接校验失败页面。"""
    lookup_email = normalize_web_lookup_email(email_id) if email_id else ""
    safe_email = escape(lookup_email) if lookup_email else ""
    safe_detail = escape(detail or "未找到对应的邮箱账户，或邮箱密码不匹配。")
    safe_title = escape(title or "未找到邮箱")
    safe_headline = escape(headline or "没有匹配到可以打开的邮箱账户。")
    email_block = f'<div class="auth-tip">匹配邮箱：{safe_email}</div>' if safe_email else ""

    html_content = f"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <meta name="theme-color" content="#eef2f6" />
  <title>{safe_title}</title>
  <script src="/static/theme.js"></script>
  <link rel="stylesheet" href="/static/auth-pages.css" />
</head>
<body class="auth-page auth-page-web">
  <div class="auth-shell">
    <header class="auth-nav">
      <a class="auth-brand" href="/">
        <span class="auth-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="5.5" width="17" height="13" rx="2.2"/><path d="M4.2 7.2 12 12.4 19.8 7.2"/></svg>
        </span>
        <span>Outlook Manager</span>
      </a>
      <button class="theme-toggle" type="button" data-theme-toggle aria-label="外观">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"><circle cx="12" cy="12" r="3.4"/><path d="M12 3.8v1.6M12 18.6v1.6M3.8 12h1.6M18.6 12h1.6M6.1 6.1l1.1 1.1M16.8 16.8l1.1 1.1M17.9 6.1l-1.1 1.1M7.2 16.8l-1.1 1.1"/></svg>
      </button>
    </header>
    <main class="auth-main">
      <div class="auth-emblem" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="5.5" width="17" height="13" rx="2.2"/><path d="M4.2 7.2 12 12.4 19.8 7.2"/></svg>
      </div>
      <section class="auth-hero">
        <h1>{safe_title}</h1>
        <p>{safe_headline}</p>
      </section>
      <section class="auth-card">
        <div class="auth-error" role="alert">
          <div>{safe_detail}</div>
        </div>
        {email_block}
        <a class="auth-link-button" href="/">返回邮箱登录</a>
      </section>
    </main>
  </div>
</body>
</html>
"""
    return HTMLResponse(content=html_content, status_code=status_code)


@app.post("/web-login/validate")
async def validate_web_login(payload: WebLoginValidationRequest, http_request: Request):
    """邮箱快速取件登录前校验。"""
    credentials = get_account_credentials_by_email_and_password(
        str(payload.email),
        payload.mailbox_password
    )
    lookup_email = normalize_web_lookup_email(str(payload.email))

    if not credentials:
        return JSONResponse(
            status_code=404,
            content={
                "ok": False,
                "email_id": lookup_email,
                "detail": f"未找到邮箱 {lookup_email}，或邮箱密码不匹配。"
            }
        )

    access_key, quick_link = get_stored_quick_link(str(credentials.email), resolve_public_origin(http_request))
    return {
        "ok": True,
        "email_id": str(credentials.email),
        "key": access_key,
        "quick_link": quick_link,
        "detail": "邮箱匹配成功。"
    }


@app.get("/web/{credential_path}", response_class=HTMLResponse)
async def web_mailbox(
    credential_path: str
):
    """
    Web快速查看邮箱React入口。
    访问路径示例：
    - /web/user@outlook.com----mailbox_password
    """
    try:
        await resolve_web_mailbox_source(credential_path)
    except HTTPException as e:
        email_id = ""
        try:
            email_id, _ = parse_web_credential_path(credential_path)
        except HTTPException:
            pass
        return render_web_mailbox_not_found_page(
            email_id=email_id,
            detail=str(e.detail),
            status_code=e.status_code if e.status_code in {400, 404} else 404
        )
    return serve_react_frontend_index()


@app.get("/web/{credential_path}/messages", response_model=WebMailboxListResponse)
async def web_mailbox_messages(
    credential_path: str,
    folder: str = Query("all", pattern="^(inbox|junk|all)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    refresh: bool = Query(False)
):
    """Web快速查看邮箱邮件列表数据。"""
    source_type, mailbox_email, credentials, _ = await resolve_web_mailbox_source(credential_path)
    email_response = await fetch_web_mailbox_email_response(
        source_type=source_type,
        mailbox_email=mailbox_email,
        credentials=credentials,
        folder=folder,
        page=page,
        page_size=page_size,
        force_refresh=refresh
    )
    return WebMailboxListResponse(
        **email_response.model_dump(),
        source_type=source_type,
        auth_mode=normalize_auth_mode(credentials.auth_mode if credentials else "imap")
    )


def build_mailbox_event_response(
    request: Request,
    source_type: str,
    mailbox_email: str,
    credentials: AccountCredentials,
    folder: str,
    page_size: int,
) -> StreamingResponse:
    """Web邮箱实时事件流：每5秒轮询一次，仅在发现新邮件时推送事件。"""
    probe_page_size = max(1, min(20, page_size))
    poll_interval_seconds = max(1, WEB_MAILBOX_SSE_POLL_SECONDS)

    async def event_stream() -> AsyncGenerator[str, None]:
        try:
            initial_response = await fetch_web_mailbox_email_response(
                source_type=source_type,
                mailbox_email=mailbox_email,
                credentials=credentials,
                folder=folder,
                page=1,
                page_size=probe_page_size,
                force_refresh=True
            )
        except HTTPException as e:
            payload = json.dumps({"detail": str(e.detail)}, ensure_ascii=False)
            yield f"event: error\ndata: {payload}\n\n"
            return
        except Exception as e:
            logger.error(f"Failed to initialize web mailbox SSE for {mailbox_email}: {e}")
            payload = json.dumps({"detail": "Failed to initialize realtime mailbox stream"}, ensure_ascii=False)
            yield f"event: error\ndata: {payload}\n\n"
            return

        previous_signature = build_web_mailbox_signature(source_type, initial_response)
        ready_payload = {
            "email_id": mailbox_email,
            "total_emails": initial_response.total_emails,
            "folder": folder
        }
        yield f"event: ready\ndata: {json.dumps(ready_payload, ensure_ascii=False)}\n\n"

        while True:
            if await request.is_disconnected():
                break

            await asyncio.sleep(poll_interval_seconds)

            if await request.is_disconnected():
                break

            try:
                latest_response = await fetch_web_mailbox_email_response(
                    source_type=source_type,
                    mailbox_email=mailbox_email,
                    credentials=credentials,
                    folder=folder,
                    page=1,
                    page_size=probe_page_size,
                    force_refresh=True
                )
                latest_signature = build_web_mailbox_signature(source_type, latest_response)
            except HTTPException as e:
                payload = json.dumps({"detail": str(e.detail)}, ensure_ascii=False)
                yield f"event: error\ndata: {payload}\n\n"
                continue
            except Exception as e:
                logger.error(f"Web mailbox SSE polling failed for {mailbox_email}: {e}")
                payload = json.dumps({"detail": "Realtime mailbox polling failed"}, ensure_ascii=False)
                yield f"event: error\ndata: {payload}\n\n"
                continue

            if latest_signature != previous_signature:
                latest_message_id = latest_response.emails[0].message_id if latest_response.emails else None
                latest_date = latest_response.emails[0].date if latest_response.emails else None
                payload = json.dumps(
                    {
                        "email_id": mailbox_email,
                        "folder": folder,
                        "total_emails": latest_response.total_emails,
                        "latest_message_id": latest_message_id,
                        "latest_date": latest_date
                    },
                    ensure_ascii=False
                )
                yield f"event: new_mail\ndata: {payload}\n\n"
                previous_signature = latest_signature
            else:
                yield ": ping\n\n"

        logger.info(f"Web mailbox SSE disconnected for {mailbox_email}")

    headers = {
        "Cache-Control": "no-cache",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no"
    }
    return StreamingResponse(event_stream(), media_type="text/event-stream", headers=headers)


@app.get("/web/{credential_path}/events")
async def web_mailbox_events(
    request: Request,
    credential_path: str,
    folder: str = Query("all", pattern="^(inbox|junk|all)$"),
    page_size: int = Query(20, ge=1, le=100)
):
    """Web邮箱实时事件流。"""
    source_type, mailbox_email, credentials, _ = await resolve_web_mailbox_source(credential_path)
    return build_mailbox_event_response(
        request,
        source_type,
        mailbox_email,
        credentials,
        folder,
        page_size
    )


@app.get("/web/{credential_path}/message/{message_id:path}", response_model=EmailDetailsResponse)
async def web_mailbox_message_detail(credential_path: str, message_id: str):
    """Web快速查看邮件详情数据。"""
    _, _, credentials, _ = await resolve_web_mailbox_source(credential_path)
    if not credentials:
        raise HTTPException(status_code=500, detail="Web mailbox credentials resolve failed")
    return await get_email_details(credentials, message_id)


@app.get("/web/{credential_path}/detail/{message_id:path}", response_class=HTMLResponse)
async def web_mailbox_detail(credential_path: str, message_id: str):
    """Web快速查看邮件详情React入口。"""
    try:
        await resolve_web_mailbox_source(credential_path)
    except HTTPException as e:
        email_id = ""
        try:
            email_id, _ = parse_web_credential_path(credential_path)
        except HTTPException:
            pass
        return render_web_mailbox_not_found_page(
            email_id=email_id,
            detail=str(e.detail),
            status_code=e.status_code if e.status_code in {400, 404} else 404
        )
    return serve_react_frontend_index()


def resolve_quick_link_account(access_key: str, mailbox_password: Optional[str]) -> AccountCredentials:
    """按 /key=<key>?MailPWD=<邮箱密码> 校验并返回账户凭证。"""
    normalized_key = (access_key or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9]{8,128}", normalized_key):
        raise HTTPException(status_code=400, detail="快捷链接无效：key 格式不正确。")

    if mailbox_password is None or not str(mailbox_password).strip():
        raise HTTPException(status_code=400, detail="缺少邮箱密码参数 MailPWD。")

    try:
        with get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT email_id, mailbox_password, refresh_token, client_id, auth_mode, tags
                FROM accounts
                WHERE "key" = ?
                LIMIT 1
                """,
                (normalized_key,)
            ).fetchone()
    except HTTPException:
        raise
    except Exception as exc:
        logger.error(f"Failed to query account by quick link key: {exc}")
        raise HTTPException(status_code=500, detail="快捷链接校验失败。")

    if not row:
        raise HTTPException(status_code=404, detail="快捷链接无效：未找到对应的取件 key。")

    stored_password = str(row["mailbox_password"] or "")
    if not stored_password.strip():
        raise HTTPException(status_code=401, detail="该账号未设置邮箱密码，无法使用快捷链接。")

    provided_password = str(mailbox_password).strip()
    if not hmac.compare_digest(stored_password.strip().encode("utf-8"), provided_password.encode("utf-8")):
        raise HTTPException(status_code=401, detail="邮箱密码不正确：MailPWD 与该账号不匹配。")

    return row_to_credentials(row)


def quick_link_error_response(exc: HTTPException) -> HTMLResponse:
    status_code = exc.status_code if exc.status_code in {400, 401, 404} else 400
    if status_code == 401:
        title = "邮箱密码不匹配"
    elif status_code == 404:
        title = "未找到取件账号"
    else:
        title = "快捷链接参数有误"
    return render_web_mailbox_not_found_page(
        email_id="",
        detail=str(exc.detail),
        status_code=status_code,
        title=title,
        headline="请确认快捷链接中的 key 与 MailPWD 是否与后台账号一致。旧版 /web/{邮箱----邮箱密码} 链接仍然可用。"
    )


def web_mailbox_list_response(credentials: AccountCredentials, email_response: EmailListResponse) -> WebMailboxListResponse:
    return WebMailboxListResponse(
        **email_response.model_dump(),
        source_type="outlook",
        auth_mode=normalize_auth_mode(credentials.auth_mode)
    )


@app.get("/key={access_key}", response_class=HTMLResponse)
async def quick_link_mailbox(access_key: str, request: Request):
    """
    快捷取件页面。
    访问路径示例：/key=<随机key>?MailPWD=<邮箱密码>
    """
    try:
        resolve_quick_link_account(access_key, request.query_params.get("MailPWD"))
    except HTTPException as exc:
        return quick_link_error_response(exc)
    return serve_react_frontend_index()


@app.get("/key={access_key}/messages", response_model=WebMailboxListResponse)
async def quick_link_mailbox_messages(
    access_key: str,
    request: Request,
    folder: str = Query("all", pattern="^(inbox|junk|all)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    refresh: bool = Query(False)
):
    """快捷链接邮件列表。"""
    credentials = resolve_quick_link_account(access_key, request.query_params.get("MailPWD"))
    email_response = await fetch_web_mailbox_email_response(
        source_type="outlook",
        mailbox_email=str(credentials.email),
        credentials=credentials,
        folder=folder,
        page=page,
        page_size=page_size,
        force_refresh=refresh
    )
    return web_mailbox_list_response(credentials, email_response)


@app.get("/key={access_key}/events")
async def quick_link_mailbox_events(
    request: Request,
    access_key: str,
    folder: str = Query("all", pattern="^(inbox|junk|all)$"),
    page_size: int = Query(20, ge=1, le=100)
):
    """快捷链接邮件实时事件流。"""
    credentials = resolve_quick_link_account(access_key, request.query_params.get("MailPWD"))
    return build_mailbox_event_response(
        request,
        "outlook",
        str(credentials.email),
        credentials,
        folder,
        page_size
    )


@app.get("/key={access_key}/message/{message_id:path}", response_model=EmailDetailsResponse)
async def quick_link_message_detail(access_key: str, message_id: str, request: Request):
    """快捷链接邮件详情。"""
    credentials = resolve_quick_link_account(access_key, request.query_params.get("MailPWD"))
    return await get_email_details(credentials, message_id)


@app.get("/key={access_key}/detail/{message_id:path}", response_class=HTMLResponse)
async def quick_link_detail_page(access_key: str, message_id: str, request: Request):
    """快捷链接邮件详情页。message_id 由前端路由使用。"""
    try:
        resolve_quick_link_account(access_key, request.query_params.get("MailPWD"))
    except HTTPException as exc:
        return quick_link_error_response(exc)
    return serve_react_frontend_index()


@app.get("/", response_class=HTMLResponse)
async def root():
    """根路径 - 邮箱密码登录并跳转到快捷取件链接"""
    html_content = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <meta name="theme-color" content="#eef2f6" />
  <title>邮箱登录</title>
  <script src="/static/theme.js"></script>
  <link rel="stylesheet" href="/static/auth-pages.css" />
</head>
<body class="auth-page auth-page-web">
  <div class="auth-shell">
    <header class="auth-nav">
      <a class="auth-brand" href="/">
        <span class="auth-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="5.5" width="17" height="13" rx="2.2"/><path d="M4.2 7.2 12 12.4 19.8 7.2"/></svg>
        </span>
        <span>Outlook Manager</span>
      </a>
      <button class="theme-toggle" type="button" data-theme-toggle aria-label="外观">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"><circle cx="12" cy="12" r="3.4"/><path d="M12 3.8v1.6M12 18.6v1.6M3.8 12h1.6M18.6 12h1.6M6.1 6.1l1.1 1.1M16.8 16.8l1.1 1.1M17.9 6.1l-1.1 1.1M7.2 16.8l-1.1 1.1"/></svg>
      </button>
    </header>
    <main class="auth-main">
      <div class="auth-emblem" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="5.5" width="17" height="13" rx="2.2"/><path d="M4.2 7.2 12 12.4 19.8 7.2"/></svg>
      </div>
      <section class="auth-hero">
        <h1>查看邮件</h1>
        <p>输入已添加的 Outlook 邮箱和密码。</p>
      </section>
      <section class="auth-card">
        <div class="auth-error" id="webLoginError" role="alert" hidden style="display: none;">
          <div id="webLoginErrorText"></div>
        </div>
        <form class="auth-form" id="webLoginForm">
          <div class="auth-stack">
            <div class="auth-stack-row">
              <input id="email" type="email" required placeholder="邮箱地址" autocomplete="email" />
            </div>
            <div class="auth-stack-row">
              <input id="password" type="password" required placeholder="邮箱密码" autocomplete="current-password" />
              <button class="auth-eye" type="button" id="togglePassword" aria-label="显示密码">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M3.6 12S6.8 6.8 12 6.8 20.4 12 20.4 12 17.2 17.2 12 17.2 3.6 12 3.6 12Z"/><circle cx="12" cy="12" r="2.3"/></svg>
              </button>
            </div>
          </div>
          <button class="auth-submit" id="webLoginSubmit" type="submit">
            <span id="webLoginSubmitText">继续</span>
          </button>
        </form>
        <details class="auth-help">
          <summary>需要帮助？</summary>
          <p>也可以直接打开管理员提供的快捷取件链接。</p>
        </details>
        <div class="auth-tip" id="tip" hidden></div>
      </section>
    </main>
  </div>

  <script>
    const form = document.getElementById("webLoginForm");
    const tip = document.getElementById("tip");
    const errorBox = document.getElementById("webLoginError");
    const errorText = document.getElementById("webLoginErrorText");
    const submitButton = document.getElementById("webLoginSubmit");
    const submitText = document.getElementById("webLoginSubmitText");

    function normalizeWebLookupEmail(value) {
      const normalized = String(value || "").trim().toLowerCase();
      const parts = normalized.split("@");
      if (parts.length !== 2) {
        return normalized;
      }

      const outlookDomains = new Set(["outlook.com", "hotmail.com", "live.com", "msn.com"]);
      let localPart = parts[0];
      const domain = parts[1];
      if (outlookDomains.has(domain) && localPart.includes("+")) {
        const baseLocal = localPart.split("+")[0];
        if (baseLocal) {
          localPart = baseLocal;
        }
      }
      return `${localPart}@${domain}`;
    }

    function showLoginError(message) {
      errorText.textContent = message || "未找到邮箱账户，或邮箱密码不匹配。";
      errorBox.hidden = false;
      errorBox.style.display = "flex";
    }

    function hideLoginError() {
      errorText.textContent = "";
      errorBox.hidden = true;
      errorBox.style.display = "none";
    }

    form.addEventListener("submit", async function (e) {
      e.preventDefault();
      hideLoginError();
      const email = normalizeWebLookupEmail(document.getElementById("email").value);
      const password = document.getElementById("password").value.trim();
      if (!email || !password) {
        return;
      }

      submitButton.disabled = true;
      submitText.textContent = "正在打开…";

      try {
        const response = await fetch("/web-login/validate", {
          method: "POST",
          headers: {
            "Accept": "application/json",
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            email,
            mailbox_password: password
          })
        });
        const payload = await response.json().catch(() => ({}));

        if (!response.ok || !payload.ok) {
          const detail = typeof payload.detail === "string" ? payload.detail : "请输入正确的邮箱地址和邮箱密码。";
          showLoginError(detail);
          return;
        }

        if (payload.quick_link) {
          if (tip) tip.textContent = "";
          window.location.href = payload.quick_link;
          return;
        }

        const credential = `${payload.email_id || email}----${password}`;
        window.location.href = `/web/${encodeURIComponent(credential)}`;
      } catch (_) {
        showLoginError("无法连接服务器，请稍后重试。");
      } finally {
        submitButton.disabled = false;
        submitText.textContent = "继续";
      }
    });

    const passwordInput = document.getElementById("password");
    const togglePassword = document.getElementById("togglePassword");
    togglePassword.addEventListener("click", function () {
      const hidden = passwordInput.type === "password";
      passwordInput.type = hidden ? "text" : "password";
      togglePassword.setAttribute("aria-label", hidden ? "隐藏密码" : "显示密码");
    });
  </script>
</body>
</html>
"""
    return HTMLResponse(content=html_content)


@app.get("/admin")
@app.get("/admin/")
async def admin_login():
    """后台管理登录页"""
    return HTMLResponse(content=render_admin_login_page())


@app.post("/admin/auth/login")
async def admin_login_submit(password: str = Form(...)):
    """管理员密码登录，签发双token"""
    if not verify_admin_password(password):
        return HTMLResponse(content=render_admin_login_page("管理员密码错误"), status_code=401)

    access_token, refresh_token = create_admin_session_tokens()
    response = RedirectResponse(url="/admin/panel", status_code=303)
    set_admin_auth_cookies(response, access_token, refresh_token)
    return response


@app.get("/admin/auth/logout")
@app.post("/admin/auth/logout")
async def admin_logout(request: Request):
    """管理员登出"""
    refresh_token = request.cookies.get(ADMIN_REFRESH_COOKIE_NAME)
    revoke_admin_session(refresh_token)
    response = RedirectResponse(url="/admin", status_code=303)
    clear_admin_auth_cookies(response)
    return response


@app.get("/admin/panel")
@app.get("/admin/panel/")
async def admin_panel():
    """后台管理系统入口（需鉴权）"""
    react_admin_index = "static/admin/index.html"
    if os.path.exists(react_admin_index):
        return FileResponse(react_admin_index)
    return FileResponse("static/index.html")

@app.delete("/cache/{email_id}")
async def clear_cache(email_id: str):
    """清除指定邮箱的缓存"""
    clear_email_cache(email_id)
    return {"message": f"Cache cleared for {email_id}"}

@app.delete("/cache")
async def clear_all_cache():
    """清除所有缓存"""
    clear_email_cache()
    return {"message": "All cache cleared"}

@app.get("/health")
async def health():
    """给容器健康检查用的公开端点，不返回账户或令牌信息。"""
    return {"status": "ok"}


@app.get("/api")
async def api_status():
    """API状态检查"""
    return {
        "message": "Outlook邮件API服务正在运行（IMAP + Graph）",
        "version": "1.0.0",
        "endpoints": {
            "get_accounts": "GET /accounts",
            "register_account": "POST /accounts",
            "import_accounts": "POST /accounts/import",
            "quick_link": "GET /key={key}?MailPWD={mailbox_password}",
            "get_account": "GET /accounts/{email_id}",
            "update_account": "PUT /accounts/{email_id}",
            "get_token_refresh_settings": "GET /token-refresh/settings",
            "update_token_refresh_settings": "PUT /token-refresh/settings",
            "refresh_all_tokens": "POST /token-refresh/refresh-all",
            "refresh_single_account_token": "POST /accounts/{email_id}/refresh-token",
            "get_emails": "GET /emails/{email_id}?refresh=true",
            "get_dual_view_emails": "GET /emails/{email_id}/dual-view",
            "get_email_detail": "GET /emails/{email_id}/{message_id}",
            "clear_cache": "DELETE /cache/{email_id}",
            "clear_all_cache": "DELETE /cache"
        }
    }


# ============================================================================
# 启动配置
# ============================================================================

if __name__ == "__main__":
    import uvicorn

    # 启动配置
    HOST = os.getenv("HOST", "0.0.0.0")
    PORT = int(os.getenv("PORT", "8000"))

    logger.info(f"Starting Outlook Email Management System on {HOST}:{PORT}")
    logger.info(f"Access the web interface at: http://localhost:{PORT}")
    logger.info(f"Access the API documentation at: http://localhost:{PORT}/docs")

    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        log_level="info",
        access_log=True
    )
