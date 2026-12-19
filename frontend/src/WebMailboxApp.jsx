import { useCallback, useEffect, useMemo, useState } from 'react';
import { CopyOutlined, MailOutlined, SearchOutlined } from '@ant-design/icons';
import { Alert, App, Button, Drawer, Empty, Input, Pagination, Segmented } from 'antd';
import { apiRequest } from './api.js';
import { useIsMobile } from './hooks.js';
import { copyText, extractVerificationCodes, formatEmailDate, parseWebPathname } from './utils.js';

const folderOptions = [
  { label: '全部', value: 'all' },
  { label: '收件箱', value: 'inbox' },
  { label: '垃圾箱', value: 'junk' },
];

function parseMailboxRoute() {
  const pathname = window.location.pathname;
  const params = new URLSearchParams(window.location.search);

  if (pathname.startsWith('/web/')) {
    const parsed = parseWebPathname(pathname);
    return {
      mode: 'legacy',
      credentialPath: parsed.credentialPath,
      accessKey: '',
      mailPwd: '',
      messageId: parsed.messageId,
    };
  }

  const keyMatch = pathname.match(/^\/key=([^/]+)/);
  if (keyMatch) {
    const rest = pathname.slice(`/key=${keyMatch[1]}`.length);
    return {
      mode: 'key',
      credentialPath: '',
      accessKey: keyMatch[1],
      mailPwd: params.get('MailPWD') || '',
      messageId: rest.startsWith('/detail/') ? rest.slice('/detail/'.length) : '',
    };
  }

  return {
    mode: 'legacy',
    credentialPath: '',
    accessKey: '',
    mailPwd: '',
    messageId: '',
  };
}

function buildMailboxApi(route, suffix, extraParams = {}) {
  const params = new URLSearchParams();
  Object.entries(extraParams).forEach(([key, value]) => {
    if (value !== undefined && value !== null && String(value) !== '') {
      params.set(key, String(value));
    }
  });
  if (route.mode === 'key') {
    params.set('MailPWD', route.mailPwd || '');
    const query = params.toString();
    return `/key=${encodeURIComponent(route.accessKey)}${suffix}${query ? `?${query}` : ''}`;
  }
  const query = params.toString();
  return `/web/${encodeURIComponent(route.credentialPath)}${suffix}${query ? `?${query}` : ''}`;
}

function buildPageUrl(route, queryState, messageId = '') {
  const params = new URLSearchParams({
    folder: queryState.folder,
    page: String(queryState.page),
    page_size: String(queryState.pageSize),
  });
  if (route.mode === 'key' && route.mailPwd) {
    params.set('MailPWD', route.mailPwd);
  }
  const suffix = messageId ? `/detail/${encodeURIComponent(messageId)}` : '';
  if (route.mode === 'key') {
    return `/key=${encodeURIComponent(route.accessKey)}${suffix}?${params.toString()}`;
  }
  return `/web/${encodeURIComponent(route.credentialPath)}${suffix}?${params.toString()}`;
}

function boundedInt(value, fallback, min, max) {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(Math.max(parsed, min), max);
}

function parseQueryState() {
  const params = new URLSearchParams(window.location.search);
  const folder = folderOptions.some((item) => item.value === params.get('folder')) ? params.get('folder') : 'all';
  const page = boundedInt(params.get('page'), 1, 1, Number.MAX_SAFE_INTEGER);
  const pageSize = boundedInt(params.get('page_size'), 20, 1, 100);
  return { folder, page, pageSize };
}

function mailboxFromCredential(credentialPath) {
  return String(credentialPath || '').split('----')[0] || 'Outlook 邮箱';
}

function filterEmails(emails, search) {
  const keyword = search.trim().toLowerCase();
  if (!keyword) return emails;

  return emails.filter((email) => {
    const haystack = `${email.subject || ''} ${email.from_email || ''} ${email.folder || ''}`.toLowerCase();
    return haystack.includes(keyword);
  });
}

function CodeChips({ codes, onCopy }) {
  if (!codes.length) return null;
  return (
    <div className="code-chip-row">
      {codes.map((code) => (
        <button key={code} type="button" className="code-chip" onClick={() => onCopy(code)}>
          <span>{code}</span>
          <CopyOutlined />
        </button>
      ))}
    </div>
  );
}

function WebMailboxDetailDrawer({ detailUrl, messageId, open, onClose, onRead }) {
  const { message } = App.useApp();
  const isMobile = useIsMobile();
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);
  const [tab, setTab] = useState('html');

  useEffect(() => {
    if (!open || !detailUrl || !messageId) return;

    setDetail(null);
    setLoading(true);
    apiRequest(detailUrl, {
      redirectOnUnauthorized: false,
    })
      .then((data) => {
        setDetail(data);
        setTab(data.body_html ? 'html' : 'plain');
        onRead?.(messageId);
      })
      .catch((error) => message.error(`加载邮件详情失败：${error.message}`))
      .finally(() => setLoading(false));
  }, [detailUrl, messageId, open, message, onRead]);

  const codes = extractVerificationCodes(detail?.subject, detail?.body_plain, detail?.body_html);

  const handleCopy = async (value, label) => {
    const ok = await copyText(value);
    if (ok) message.success(label);
    else message.error('复制失败');
  };

  return (
    <Drawer
      width={isMobile ? '100%' : 'min(860px, 92vw)'}
      height={isMobile ? '100%' : undefined}
      placement={isMobile ? 'bottom' : 'right'}
      open={open}
      title={detail?.subject || '邮件详情'}
      onClose={onClose}
      destroyOnClose
      className="mail-drawer"
    >
      {loading ? (
        <p className="muted-line">正在加载邮件详情...</p>
      ) : detail ? (
        <div className="stack-md">
          <div className="detail-meta">
            <div>
              <span>发件人</span>
              <strong>{detail.from_email || '-'}</strong>
            </div>
            <div>
              <span>收件人</span>
              <strong>{detail.to_email || '-'}</strong>
            </div>
            <div>
              <span>日期</span>
              <strong>{formatEmailDate(detail.date)}</strong>
            </div>
          </div>
          {codes.length ? (
            <div className="code-banner">
              <span>验证码</span>
              <CodeChips codes={codes} onCopy={(code) => handleCopy(code, '验证码已复制')} />
            </div>
          ) : null}
          <Segmented
            value={tab}
            onChange={setTab}
            options={[
              detail.body_html ? { label: 'HTML', value: 'html' } : null,
              detail.body_plain ? { label: '纯文本', value: 'plain' } : null,
              detail.body_html ? { label: '源码', value: 'source' } : null,
            ].filter(Boolean)}
          />
          {tab === 'html' && detail.body_html ? (
            <iframe title="webmail-html" className="email-html-frame" sandbox="" srcDoc={detail.body_html} />
          ) : null}
          {tab === 'plain' && detail.body_plain ? <pre className="plain-email">{detail.body_plain}</pre> : null}
          {tab === 'source' && detail.body_html ? <pre className="plain-email dark">{detail.body_html}</pre> : null}
        </div>
      ) : (
        <Empty description="暂无邮件内容" />
      )}
    </Drawer>
  );
}

export function WebMailboxApp() {
  const { message } = App.useApp();
  const routeInfo = useMemo(() => parseMailboxRoute(), []);
  const initialQuery = useMemo(() => parseQueryState(), []);
  const [route] = useState(routeInfo);
  const [detailMessageId, setDetailMessageId] = useState(routeInfo.messageId);
  const [folder, setFolder] = useState(initialQuery.folder);
  const [page, setPage] = useState(initialQuery.page);
  const [pageSize, setPageSize] = useState(initialQuery.pageSize);
  const [emails, setEmails] = useState([]);
  const [total, setTotal] = useState(0);
  const [mailboxEmail, setMailboxEmail] = useState(
    routeInfo.mode === 'key' ? '快捷取件' : mailboxFromCredential(routeInfo.credentialPath),
  );
  const [authMode, setAuthMode] = useState('');
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [lastUpdate, setLastUpdate] = useState('');
  const [search, setSearch] = useState('');
  const [hasNewMail, setHasNewMail] = useState(false);
  const [realtime, setRealtime] = useState({ status: 'default', text: '实时监听准备中' });

  const queryState = useMemo(() => ({ folder, page, pageSize }), [folder, page, pageSize]);

  const pushListUrl = useCallback(
    (nextState) => {
      window.history.pushState(null, '', buildPageUrl(route, nextState));
    },
    [route],
  );

  const loadEmails = useCallback(
    async (forceRefresh = false) => {
      const ready = route.mode === 'key' ? route.accessKey : route.credentialPath;
      if (!ready) return;

      setLoading(true);
      setLoadError('');
      try {
        const data = await apiRequest(
          buildMailboxApi(route, '/messages', {
            folder,
            page,
            page_size: pageSize,
            refresh: forceRefresh ? 'true' : '',
          }),
          { redirectOnUnauthorized: false },
        );
        setEmails(data.emails || []);
        setTotal(Number(data.total_emails || 0));
        setMailboxEmail(data.email_id || (route.mode === 'key' ? '快捷取件' : mailboxFromCredential(route.credentialPath)));
        setAuthMode(String(data.auth_mode || 'imap').toUpperCase());
        setLastUpdate(new Date().toLocaleString());
        setHasNewMail(false);
        if (forceRefresh) message.success('邮件列表已刷新');
      } catch (error) {
        setLoadError(error.message);
        message.error(`加载邮件失败：${error.message}`);
      } finally {
        setLoading(false);
      }
    },
    [route, folder, page, pageSize, message],
  );

  useEffect(() => {
    document.title = `${mailboxEmail} - 邮箱快速查看`;
  }, [mailboxEmail]);

  useEffect(() => {
    loadEmails(false);
  }, [loadEmails]);

  useEffect(() => {
    const syncFromBrowser = () => {
      const nextRoute = parseMailboxRoute();
      const nextQuery = parseQueryState();
      setDetailMessageId(nextRoute.messageId);
      setFolder(nextQuery.folder);
      setPage(nextQuery.page);
      setPageSize(nextQuery.pageSize);
    };

    window.addEventListener('popstate', syncFromBrowser);
    return () => window.removeEventListener('popstate', syncFromBrowser);
  }, []);

  useEffect(() => {
    const ready = route.mode === 'key' ? route.accessKey : route.credentialPath;
    if (!ready) return undefined;
    if (typeof EventSource === 'undefined') {
      setRealtime({ status: 'warning', text: '浏览器不支持实时监听' });
      return undefined;
    }

    const eventSource = new EventSource(buildMailboxApi(route, '/events', { folder, page_size: pageSize }));
    let streamReady = false;
    setRealtime({ status: 'processing', text: '实时监听连接中' });

    eventSource.addEventListener('ready', (event) => {
      streamReady = true;
      try {
        const payload = JSON.parse(event.data || '{}');
        setRealtime({ status: 'success', text: `实时监听中（当前 ${Number(payload.total_emails || 0)} 封）` });
      } catch (_error) {
        setRealtime({ status: 'success', text: '实时监听中' });
      }
    });

    eventSource.addEventListener('new_mail', () => {
      setHasNewMail(true);
      setRealtime({ status: 'warning', text: '检测到新邮件' });
    });

    eventSource.addEventListener('error', (event) => {
      if (event?.data) {
        setRealtime({ status: 'error', text: '实时监听出错' });
        return;
      }
      if (!streamReady) {
        eventSource.close();
        setRealtime({ status: 'error', text: '实时监听失败' });
        return;
      }
      setRealtime((state) => (state.status === 'warning' ? state : { status: 'processing', text: '实时监听重连中' }));
    });

    return () => eventSource.close();
  }, [route, folder, pageSize]);

  const filteredEmails = useMemo(() => filterEmails(emails, search), [emails, search]);

  const markEmailRead = useCallback((messageId) => {
    setEmails((items) =>
      items.map((email) => (email.message_id === messageId ? { ...email, is_read: true } : email)),
    );
  }, []);

  const openDetail = (messageId) => {
    setDetailMessageId(messageId);
    window.history.pushState(null, '', buildPageUrl(route, queryState, messageId));
  };

  const closeDetail = () => {
    setDetailMessageId('');
    pushListUrl(queryState);
  };

  const handleFolderChange = (nextFolder) => {
    const nextState = { folder: nextFolder, page: 1, pageSize };
    setFolder(nextFolder);
    setPage(1);
    pushListUrl(nextState);
  };

  const handlePageChange = (nextPage, nextPageSize) => {
    const nextState = { folder, page: nextPage, pageSize: nextPageSize };
    setPage(nextPage);
    setPageSize(nextPageSize);
    pushListUrl(nextState);
  };

  const handleCopy = async (value, label) => {
    const ok = await copyText(value);
    if (ok) message.success(label);
    else message.error('复制失败');
  };

  return (
    <div className="app-shell mailbox-shell">
      <header className="app-nav">
        <div className="app-nav-inner">
          <div className="brand-button as-static">
            <span className="brand-mark">
              <MailOutlined />
            </span>
            <span className="brand-text">快速取件</span>
          </div>
          <a className="nav-logout" href="/">
            切换邮箱
          </a>
        </div>
      </header>

      <main className="app-main">
        <div className="page-heading">
          <h1>{mailboxEmail}</h1>
          <p>
            {authMode ? `${authMode} · ` : ''}
            {realtime.text}
            {lastUpdate ? ` · 更新于 ${lastUpdate}` : ''}
          </p>
        </div>

        <div className="stack-lg">
          <section className="surface-card">
            <div className="mail-hero">
              <Segmented value={folder} onChange={handleFolderChange} options={folderOptions} />
              <Button type={hasNewMail ? 'primary' : 'default'} loading={loading} onClick={() => loadEmails(true)}>
                {hasNewMail ? '查看新邮件' : '刷新'}
              </Button>
            </div>
            <div className="stat-grid">
              <div><strong>{total}</strong><span>总邮件</span></div>
              <div><strong>{emails.length}</strong><span>本页</span></div>
              <div><strong>{emails.filter((email) => !email.is_read).length}</strong><span>未读</span></div>
              <div><strong>{emails.filter((email) => email.has_attachments).length}</strong><span>附件</span></div>
            </div>
          </section>

          {loadError ? <Alert showIcon type="error" message="加载失败" description={loadError} /> : null}

          <section className="surface-card">
            <Input
              allowClear
              prefix={<SearchOutlined />}
              placeholder="搜索主题、发件人或文件夹"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
            {loading ? <p className="muted-line">正在加载邮件...</p> : null}
            {!loading && !filteredEmails.length ? (
              <div className="empty-state">
                <Empty description="暂无邮件" />
              </div>
            ) : (
              <div className="mail-list">
                {filteredEmails.map((row) => {
                  const codes = extractVerificationCodes(row.subject);
                  return (
                    <article key={row.message_id} className={`mail-row ${row.is_read ? '' : 'is-unread'}`}>
                      <button type="button" className="mail-row-main" onClick={() => openDetail(row.message_id)}>
                        <div className="mail-row-top">
                          <strong>{row.from_email || '未知发件人'}</strong>
                          <time>{formatEmailDate(row.date)}</time>
                        </div>
                        <div className="mail-row-subject">
                          {!row.is_read ? <span className="unread-dot" /> : null}
                          <span>{row.subject || '(无主题)'}</span>
                        </div>
                        <div className="pill-row">
                          <span className="status-pill">{String(row.folder || '-').toUpperCase()}</span>
                          {row.has_attachments ? <span className="status-pill tone-muted">附件</span> : null}
                        </div>
                      </button>
                      <CodeChips codes={codes} onCopy={(code) => handleCopy(code, '验证码已复制')} />
                    </article>
                  );
                })}
              </div>
            )}
            <div className="pager-row">
              <Pagination
                current={page}
                pageSize={pageSize}
                total={total}
                showSizeChanger
                pageSizeOptions={[10, 20, 50, 100]}
                showTotal={(value) => `共 ${value} 封`}
                onChange={handlePageChange}
              />
            </div>
          </section>
        </div>

        <WebMailboxDetailDrawer
          detailUrl={
            detailMessageId ? buildMailboxApi(route, `/message/${encodeURIComponent(detailMessageId)}`) : ''
          }
          messageId={detailMessageId}
          open={Boolean(detailMessageId)}
          onClose={closeDetail}
          onRead={markEmailRead}
        />
      </main>
    </div>
  );
}
