import { useCallback, useEffect, useMemo, useState } from 'react';
import { App, Drawer, Empty, Segmented } from 'antd';
import { apiRequest } from './api.js';
import { useIsMobile } from './hooks.js';
import { CodeBanner, MailPane, friendlyMailError } from './MailPane.jsx';
import { PillPager } from './PillPager.jsx';
import { ThemeToggle } from './ThemeToggle.jsx';
import { EnvelopeIcon, RefreshIcon, SearchIcon } from './icons.jsx';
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

export function WebMailboxApp() {
  const { message } = App.useApp();
  const isMobile = useIsMobile();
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
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [search, setSearch] = useState('');
  const [hasNewMail, setHasNewMail] = useState(false);
  const [realtime, setRealtime] = useState('实时监听准备中');
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);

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
        setHasNewMail(false);
        if (forceRefresh) message.success('邮件列表已刷新');
      } catch (error) {
        const friendly = friendlyMailError(error);
        setLoadError(friendly);
        if (forceRefresh) message.error(friendly);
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
      setRealtime('浏览器不支持实时监听');
      return undefined;
    }

    const eventSource = new EventSource(buildMailboxApi(route, '/events', { folder, page_size: pageSize }));
    let streamReady = false;
    setRealtime('实时监听连接中');

    eventSource.addEventListener('ready', (event) => {
      streamReady = true;
      try {
        const payload = JSON.parse(event.data || '{}');
        setRealtime(`实时监听中 · ${Number(payload.total_emails || 0)} 封`);
      } catch (_error) {
        setRealtime('实时监听中');
      }
    });

    eventSource.addEventListener('new_mail', () => {
      setHasNewMail(true);
      setRealtime('检测到新邮件');
    });

    eventSource.addEventListener('error', (event) => {
      if (event?.data) {
        setRealtime('实时监听出错');
        return;
      }
      if (!streamReady) {
        eventSource.close();
        setRealtime('实时监听失败');
        return;
      }
      setRealtime((state) => (state === '检测到新邮件' ? state : '实时监听重连中'));
    });

    return () => eventSource.close();
  }, [route, folder, pageSize]);

  useEffect(() => {
    if (!detailMessageId) {
      setDetail(null);
      return;
    }
    setDetail(null);
    setDetailLoading(true);
    apiRequest(buildMailboxApi(route, `/message/${encodeURIComponent(detailMessageId)}`), {
      redirectOnUnauthorized: false,
    })
      .then((data) => {
        setDetail(data);
        setEmails((items) => items.map((email) => (email.message_id === detailMessageId ? { ...email, is_read: true } : email)));
      })
      .catch((error) => message.error(friendlyMailError(error)))
      .finally(() => setDetailLoading(false));
  }, [detailMessageId, route, message]);

  const filteredEmails = useMemo(() => filterEmails(emails, search), [emails, search]);

  const openDetail = (messageId) => {
    setDetailMessageId(messageId);
    window.history.pushState(null, '', buildPageUrl(route, queryState, messageId));
  };

  const closeDetail = () => {
    setDetailMessageId('');
    setDetail(null);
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

  const handleCopy = async (value) => {
    const ok = await copyText(value);
    if (ok) message.success('验证码已复制');
    else message.error('复制失败');
  };

  const list = (
    <>
      {loading ? <p className="muted-line" style={{ padding: 16 }}>正在加载邮件…</p> : null}
      {!loading && !filteredEmails.length ? (
        <div className="empty-state">
          <Empty description="暂无邮件" />
        </div>
      ) : (
        <div className="mail-list">
          {filteredEmails.map((row) => {
            const codes = extractVerificationCodes(row.subject);
            return (
              <article
                key={row.message_id}
                className={`mail-row ${row.is_read ? '' : 'is-unread'} ${detailMessageId === row.message_id ? 'is-active' : ''}`}
              >
                <button type="button" className="mail-row-main" onClick={() => openDetail(row.message_id)}>
                  <div className="mail-row-top">
                    <strong>{row.from_email || '未知发件人'}</strong>
                    <time>{formatEmailDate(row.date)}</time>
                  </div>
                  <div className="mail-row-subject">
                    {!row.is_read ? <span className="unread-dot" /> : null}
                    <span>{row.subject || '(无主题)'}</span>
                  </div>
                </button>
                <CodeBanner codes={codes} onCopy={handleCopy} />
              </article>
            );
          })}
        </div>
      )}
    </>
  );

  return (
    <div className={`app-shell mailbox-shell ${isMobile ? 'is-mobile' : 'is-desktop'}`}>
      <header className="app-nav">
        <div className="app-nav-inner">
          <div className="brand-button as-static">
            <span className="brand-mark">
              <EnvelopeIcon size={16} />
            </span>
            <span className="brand-text">快速取件</span>
          </div>
          <div className="nav-tools">
            <ThemeToggle />
            <a className="quiet-btn" href="/">
              切换邮箱
            </a>
          </div>
        </div>
      </header>

      <main className="app-main">
        <div className="page-heading">
          <h1>{mailboxEmail}</h1>
          <p>{realtime}</p>
        </div>

        <div className="stack-lg">
          <div className="mail-toolbar">
            <Segmented value={folder} onChange={handleFolderChange} options={folderOptions} />
            <label className="search-pill">
              <SearchIcon size={16} />
              <input value={search} placeholder="搜索" onChange={(event) => setSearch(event.target.value)} />
            </label>
            <button
              className={hasNewMail ? 'primary-capsule' : 'icon-btn'}
              type="button"
              aria-label="刷新"
              onClick={() => loadEmails(true)}
            >
              {hasNewMail ? '查看新邮件' : <RefreshIcon />}
            </button>
            <div className="stat-strip">
              <div>
                <strong>{total}</strong>全部
              </div>
              <div>
                <strong>{emails.filter((email) => !email.is_read).length}</strong>未读
              </div>
            </div>
          </div>

          {loadError ? <div className="quiet-alert">{loadError}</div> : null}

          <section className="inset-group mail-split">
            <div className="mail-split-list">{list}</div>
            {!isMobile ? (
              <div className="mail-split-read">
                <MailPane detail={detail} loading={detailLoading} />
              </div>
            ) : null}
          </section>

          <PillPager page={page} pageSize={pageSize} total={total} unit="封" onChange={handlePageChange} />
        </div>

        {isMobile ? (
          <Drawer placement="bottom" height="100%" open={Boolean(detailMessageId)} onClose={closeDetail} title={detail?.subject || '邮件'}>
            <MailPane detail={detail} loading={detailLoading} emptyText="暂无邮件内容" />
          </Drawer>
        ) : null}
      </main>
    </div>
  );
}
