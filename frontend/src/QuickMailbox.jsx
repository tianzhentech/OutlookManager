import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { App, Empty } from 'antd';
import { apiRequest } from './api.js';
import { CloseButton } from './CloseButton.jsx';
import { MailPane, friendlyMailError } from './MailPane.jsx';
import { usePresence } from './hooks.js';
import { BackIcon, CheckIcon, CopyIcon, LinkIcon, RefreshIcon, SearchIcon } from './icons.jsx';
import {
  MAILBOX_LIST_TIMEOUT_MS,
  MAILBOX_POLL_MS,
  MAILBOX_SLOW_LOAD_MS,
  createTimeoutController,
  isAbortError,
  shouldSkipMailboxPoll,
} from './mailboxLoad.js';
import { showToast } from './toast.js';
import {
  copyText,
  extractVerificationCodes,
  formatRelativeTime,
  formatUpdatedAgo,
  isCredentialMailError,
  parseSender,
  pickLatestAction,
  snippetFromDetail,
} from './utils.js';

const PAGE_SIZE = 40;
const INSPECT_COUNT = 5;

function filterEmails(emails, search) {
  const keyword = search.trim().toLowerCase();
  if (!keyword) return emails;
  return emails.filter((email) => {
    const haystack = `${email.subject || ''} ${email.from_email || ''} ${email.folder || ''}`.toLowerCase();
    return haystack.includes(keyword);
  });
}

export function QuickMailbox({
  isMobile,
  listRequest,
  detailRequest,
  titleFallback = '快捷取件',
  compact = false,
  drawer = false,
  onClose,
}) {
  const { message } = App.useApp();
  const [folder, setFolder] = useState('all');
  const [emails, setEmails] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [mailboxEmail, setMailboxEmail] = useState(titleFallback);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [slowLoad, setSlowLoad] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [authFailed, setAuthFailed] = useState(false);
  const [search, setSearch] = useState('');
  const [detailMessageId, setDetailMessageId] = useState('');
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailsById, setDetailsById] = useState({});
  const [updatedAt, setUpdatedAt] = useState(0);
  const [nowTick, setNowTick] = useState(Date.now());
  const [copiedValue, setCopiedValue] = useState('');
  const [mobileOpen, setMobileOpen] = useState(false);
  const mobileSheet = usePresence(isMobile && mobileOpen, 220);
  const userPickedRef = useRef(false);
  const pollStoppedRef = useRef(false);
  const inspectedSignatureRef = useRef('');
  const inFlightRef = useRef(false);
  const requestSeqRef = useRef(0);
  const abortRef = useRef(null);
  const folderRef = useRef(folder);
  folderRef.current = folder;

  const loadEmails = useCallback(
    async ({ forceRefresh = false, silent = false, nextPage = 1, append = false } = {}) => {
      if (inFlightRef.current) {
        if (silent || append) return [];
        abortRef.current?.abort();
      }

      const seq = ++requestSeqRef.current;
      const timeout = createTimeoutController(MAILBOX_LIST_TIMEOUT_MS);
      abortRef.current = timeout.controller;
      inFlightRef.current = true;
      const requestFolder = folderRef.current;

      if (!silent) setLoading(!append);
      if (append) setLoadingMore(true);
      if (!silent) setLoadError('');
      try {
        const data = await apiRequest(listRequest({ folder: requestFolder, page: nextPage, pageSize: PAGE_SIZE, refresh: forceRefresh }), {
          redirectOnUnauthorized: false,
          signal: timeout.controller.signal,
        });
        if (seq !== requestSeqRef.current) return [];
        const nextEmails = data.emails || [];
        setEmails((current) => (append ? [...current, ...nextEmails] : nextEmails));
        setTotal(Number(data.total_emails || 0));
        setPage(nextPage);
        setMailboxEmail(data.email_id || titleFallback);
        setUpdatedAt(Date.now());
        setAuthFailed(false);
        setLoadError('');
        pollStoppedRef.current = false;
        return nextEmails;
      } catch (error) {
        if (seq !== requestSeqRef.current) return [];
        if (isAbortError(error) && !timeout.timedOut()) return [];
        const friendly = timeout.timedOut()
          ? '加载邮件超时，请重试。'
          : friendlyMailError(error);
        setLoadError(friendly);
        if (isCredentialMailError(error)) {
          setAuthFailed(true);
          pollStoppedRef.current = true;
        }
        if (!silent) message.error(friendly);
        return [];
      } finally {
        timeout.cancel();
        if (seq === requestSeqRef.current) {
          inFlightRef.current = false;
          abortRef.current = null;
          setLoading(false);
          setLoadingMore(false);
          setSlowLoad(false);
        }
      }
    },
    [listRequest, message, titleFallback],
  );

  const inspectRecent = useCallback(
    async (list) => {
      const recent = (list || []).slice(0, INSPECT_COUNT);
      if (!recent.length) return;
      const signature = recent.map((email) => email.message_id).join('|');
      if (signature && signature === inspectedSignatureRef.current) return;
      inspectedSignatureRef.current = signature;
      const entries = [];
      for (const email of recent) {
        try {
          const data = await apiRequest(detailRequest(email.message_id), { redirectOnUnauthorized: false });
          entries.push([email.message_id, data]);
        } catch (_error) {
          entries.push([email.message_id, null]);
        }
      }
      setDetailsById((current) => {
        const next = { ...current };
        entries.forEach(([id, data]) => {
          if (data) next[id] = data;
        });
        return next;
      });
    },
    [detailRequest],
  );

  useEffect(() => {
    userPickedRef.current = false;
    inspectedSignatureRef.current = '';
    setDetailMessageId('');
    setDetail(null);
    setMobileOpen(false);
    setDetailsById({});
    setEmails([]);
    setTotal(0);
    setPage(1);
    setUpdatedAt(0);
    setLoadError('');
    loadEmails({ forceRefresh: false, nextPage: 1 }).then((list) => inspectRecent(list));
    return () => {
      requestSeqRef.current += 1;
      abortRef.current?.abort();
      inFlightRef.current = false;
    };
  }, [folder, loadEmails, inspectRecent]);

  useEffect(() => {
    if (!loading || emails.length) {
      setSlowLoad(false);
      return undefined;
    }
    const timer = window.setTimeout(() => setSlowLoad(true), MAILBOX_SLOW_LOAD_MS);
    return () => window.clearTimeout(timer);
  }, [emails.length, loading]);

  useEffect(() => {
    const timer = window.setInterval(() => setNowTick(Date.now()), 4000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!isMobile || !mobileOpen) return undefined;
    const onKey = (event) => {
      if (event.key === 'Escape') {
        setMobileOpen(false);
        setDetailMessageId('');
        setDetail(null);
      }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [isMobile, mobileOpen]);

  useEffect(() => {
    let timer = 0;
    let cancelled = false;
    let ticking = false;
    const schedule = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(tick, MAILBOX_POLL_MS);
    };
    const tick = async () => {
      if (cancelled || ticking) return;
      ticking = true;
      try {
        if (
          shouldSkipMailboxPoll({
            hidden: document.hidden,
            pollStopped: pollStoppedRef.current,
            authFailed,
            inFlight: inFlightRef.current,
          })
        ) {
          return;
        }
        const list = await loadEmails({ forceRefresh: true, silent: true, nextPage: 1 });
        if (!cancelled && list.length) inspectRecent(list);
      } finally {
        ticking = false;
        if (!cancelled && !document.hidden) schedule();
      }
    };
    const onVisibility = () => {
      window.clearTimeout(timer);
      if (document.hidden) return;
      tick();
    };
    schedule();
    document.addEventListener('visibilitychange', onVisibility);
    window.addEventListener('focus', onVisibility);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('focus', onVisibility);
    };
  }, [authFailed, inspectRecent, loadEmails]);

  const filteredEmails = useMemo(() => filterEmails(emails, search), [emails, search]);
  const latestAction = useMemo(() => pickLatestAction(emails, detailsById), [emails, detailsById]);

  const openDetail = useCallback(
    async (messageId, { userPicked = false, openMobile = false } = {}) => {
      if (!messageId) return;
      if (userPicked) userPickedRef.current = true;
      setDetailMessageId(messageId);
      if (openMobile) setMobileOpen(true);
      if (detailsById[messageId]) {
        setDetail(detailsById[messageId]);
        setEmails((items) => items.map((email) => (email.message_id === messageId ? { ...email, is_read: true } : email)));
        return;
      }
      setDetail(null);
      setDetailLoading(true);
      try {
        const data = await apiRequest(detailRequest(messageId), { redirectOnUnauthorized: false });
        setDetail(data);
        setDetailsById((current) => ({ ...current, [messageId]: data }));
        setEmails((items) => items.map((email) => (email.message_id === messageId ? { ...email, is_read: true } : email)));
      } catch (error) {
        message.error(friendlyMailError(error));
      } finally {
        setDetailLoading(false);
      }
    },
    [detailRequest, detailsById, message],
  );

  useEffect(() => {
    if (isMobile || !filteredEmails.length) return;
    const latestId = filteredEmails[0].message_id;
    if (!userPickedRef.current || !detailMessageId) {
      if (detailMessageId !== latestId) {
        openDetail(latestId);
      }
    }
  }, [detailMessageId, filteredEmails, isMobile, openDetail]);

  const handleCopy = async (value) => {
    const ok = await copyText(value);
    if (ok) {
      setCopiedValue(value);
      showToast('已复制');
      window.setTimeout(() => setCopiedValue(''), 1600);
    } else {
      message.error('复制失败');
    }
  };

  const retry = () => {
    pollStoppedRef.current = false;
    setAuthFailed(false);
    loadEmails({ forceRefresh: true }).then((list) => inspectRecent(list));
  };

  const statusText = authFailed
    ? '自动刷新已暂停'
    : `自动刷新中 · ${formatUpdatedAgo(updatedAt)}`;

  const list = (
    <>
      {loading && !emails.length ? (
        <p className="muted-line" style={{ padding: 16 }}>
          {slowLoad ? '邮件加载较慢，请稍候…' : '正在加载邮件…'}
        </p>
      ) : null}
      {!loading && !filteredEmails.length && !loadError ? (
        <div className="empty-state">
          <Empty description="暂无邮件" />
        </div>
      ) : (
        <div className={isMobile ? 'mail-card-list' : 'mail-list'}>
          {filteredEmails.map((row) => {
            const cached = detailsById[row.message_id];
            const codes = extractVerificationCodes(row.subject, cached?.body_plain, cached?.body_html);
            const snippet = snippetFromDetail(cached, row.subject);
            if (isMobile) {
              const sender = parseSender(row.from_email);
              return (
                <article key={row.message_id} className="mail-card">
                  <button type="button" className="mail-card-main" onClick={() => openDetail(row.message_id, { userPicked: true, openMobile: true })}>
                    <div className="mail-row-top">
                      <strong>{sender.name}</strong>
                      <time>{formatRelativeTime(row.date)}</time>
                    </div>
                    <div className="mail-row-subject">
                      {!row.is_read ? <span className="unread-dot" /> : null}
                      <span>{row.subject || '(无主题)'}</span>
                    </div>
                    {snippet ? <p className="mail-snippet">{snippet}</p> : null}
                  </button>
                  {codes[0] ? (
                    <button
                      type="button"
                      className={`copy-pill inline-copy ${copiedValue === codes[0] ? 'is-copied' : ''}`}
                      onClick={() => handleCopy(codes[0])}
                    >
                      {copiedValue === codes[0] ? <CheckIcon size={16} /> : <CopyIcon size={16} />}
                      {copiedValue === codes[0] ? '已复制' : `复制 ${codes[0]}`}
                    </button>
                  ) : null}
                </article>
              );
            }
            const sender = parseSender(row.from_email);
            return (
              <article
                key={row.message_id}
                className={`mail-row ${row.is_read ? '' : 'is-unread'} ${detailMessageId === row.message_id ? 'is-active' : ''}`}
              >
                <button type="button" className="mail-row-main" onClick={() => openDetail(row.message_id, { userPicked: true })}>
                  <div className="mail-row-top">
                    <strong>{sender.name}</strong>
                    <time>{formatRelativeTime(row.date)}</time>
                  </div>
                  <div className="mail-row-subject">
                    {!row.is_read ? <span className="unread-dot" /> : null}
                    <span>{row.subject || '(无主题)'}</span>
                  </div>
                </button>
              </article>
            );
          })}
        </div>
      )}
      {emails.length < total ? (
        <button
          className="quiet-btn load-more-btn"
          type="button"
          disabled={loadingMore}
          onClick={() => loadEmails({ nextPage: page + 1, append: true })}
        >
          {loadingMore ? '正在加载…' : '加载更早邮件'}
        </button>
      ) : null}
    </>
  );

  return (
    <div className={`quick-mailbox ${compact ? 'is-compact' : ''} ${isMobile ? 'is-mobile' : 'is-desktop'}`}>
      {drawer ? (
        <header className="sheet-header mailbox-sheet-header">
          <div>
            <h2>{mailboxEmail}</h2>
            <p className={`live-status ${authFailed ? 'is-paused' : ''}`}>
              <span className="live-dot" />
              {statusText}
              <span className="sr-only">{nowTick}</span>
            </p>
          </div>
          <div className="sheet-header-actions">
            <button
              className="icon-btn"
              type="button"
              aria-label="刷新"
              onClick={() => loadEmails({ forceRefresh: true }).then((list) => inspectRecent(list))}
            >
              <RefreshIcon />
            </button>
            <CloseButton onClick={onClose} />
          </div>
        </header>
      ) : (
        <div className="mailbox-heading">
          <div>
            <div className="mailbox-title-row">
              <h1>{mailboxEmail}</h1>
              <p className={`live-status ${authFailed ? 'is-paused' : ''}`}>
                <span className="live-dot" />
                {statusText}
                <span className="sr-only">{nowTick}</span>
              </p>
            </div>
          </div>
          <button className="icon-btn" type="button" aria-label="刷新" onClick={() => loadEmails({ forceRefresh: true }).then((list) => inspectRecent(list))}>
            <RefreshIcon />
          </button>
        </div>
      )}

      {latestAction ? (
        <section className="latest-code-banner">
          <div>
            <span>{latestAction.kind === 'code' ? '最新验证码' : '最新验证链接'}</span>
            {latestAction.kind === 'code' ? (
              <strong className="latest-code-digits">{latestAction.value}</strong>
            ) : (
              <strong className="latest-code-link">{latestAction.value}</strong>
            )}
            <p>
              {parseSender(latestAction.email.from_email).name} · {formatRelativeTime(latestAction.email.date)}
            </p>
          </div>
          {latestAction.kind === 'code' ? (
            <button
              type="button"
              className={`copy-pill latest-copy ${copiedValue === latestAction.value ? 'is-copied' : ''}`}
              onClick={() => handleCopy(latestAction.value)}
            >
              {copiedValue === latestAction.value ? <CheckIcon size={16} /> : <CopyIcon size={16} />}
              {copiedValue === latestAction.value ? '已复制' : '复制验证码'}
            </button>
          ) : (
            <a className="copy-pill latest-copy" href={latestAction.value} target="_blank" rel="noreferrer">
              <LinkIcon size={16} />
              打开链接
            </a>
          )}
        </section>
      ) : null}

      <div className="mail-toolbar">
        <div className="folder-toggle" role="tablist" aria-label="邮件范围">
          <button
            type="button"
            className={folder === 'all' ? 'is-active' : ''}
            title="包含收件箱和垃圾箱"
            aria-label="全部，包含收件箱和垃圾箱"
            onClick={() => setFolder('all')}
          >
            全部
          </button>
          <button type="button" className={folder === 'inbox' ? 'is-active' : ''} onClick={() => setFolder('inbox')}>
            收件箱
          </button>
        </div>
        <label className="search-pill">
          <SearchIcon size={16} />
          <input value={search} placeholder="搜索" onChange={(event) => setSearch(event.target.value)} />
          {search ? (
            <button className="search-clear" type="button" aria-label="清除搜索" onClick={() => setSearch('')}>
              ×
            </button>
          ) : null}
        </label>
      </div>

      {loadError ? (
        <div className="quiet-alert retry-alert">
          <span>{loadError}</span>
          <button className="quiet-btn" type="button" onClick={retry}>
            重试
          </button>
        </div>
      ) : null}

      <section className="inset-group mail-split">
        <div className="mail-split-list">{list}</div>
        {!isMobile ? (
          <div className="mail-split-read">
            <MailPane
              detail={detail}
              loading={detailLoading}
              emptyText={loading && !emails.length ? (slowLoad ? '邮件加载较慢，请稍候…' : '正在加载邮件…') : emails.length ? '正在打开最新邮件…' : '暂无邮件'}
              pinnedCode={latestAction?.kind === 'code' ? latestAction.value : ''}
              pinnedLink={latestAction?.kind === 'link' ? latestAction.value : ''}
            />
          </div>
        ) : null}
      </section>

      {mobileSheet.mounted ? (
        <div className={`mail-sheet ${mobileSheet.leaving ? 'is-leaving' : ''}`} role="dialog" aria-modal="true">
          <header className="mail-sheet-nav">
            <button
              className="quiet-btn"
              type="button"
              onClick={() => {
                setMobileOpen(false);
                setDetailMessageId('');
                setDetail(null);
              }}
            >
              <BackIcon size={16} />
              返回
            </button>
            <strong>邮件</strong>
          </header>
          <div className="mail-sheet-body">
            <MailPane
              detail={detail}
              loading={detailLoading}
              emptyText="暂无邮件内容"
              pinnedCode={latestAction?.kind === 'code' ? latestAction.value : ''}
              pinnedLink={latestAction?.kind === 'link' ? latestAction.value : ''}
            />
          </div>
        </div>
      ) : null}
    </div>
  );
}
