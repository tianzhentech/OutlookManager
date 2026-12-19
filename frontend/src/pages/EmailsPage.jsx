import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { App, Drawer, Empty, Segmented, Select } from 'antd';
import { apiRequest } from '../api.js';
import { useIsMobile } from '../hooks.js';
import { CodeBanner, MailPane, friendlyMailError } from '../MailPane.jsx';
import { PillPager } from '../PillPager.jsx';
import { RefreshIcon, SearchIcon } from '../icons.jsx';
import { copyText, downloadText, emailCsv, extractVerificationCodes, formatEmailDate } from '../utils.js';

function filterEmails(emails, filters) {
  return emails.filter((email) => {
    const searchText = `${email.subject || ''} ${email.from_email || ''}`.toLowerCase();
    if (filters.search && !searchText.includes(filters.search.toLowerCase())) return false;
    if (filters.status === 'read' && !email.is_read) return false;
    if (filters.status === 'unread' && email.is_read) return false;
    if (filters.attachment === 'with' && !email.has_attachments) return false;
    if (filters.attachment === 'without' && email.has_attachments) return false;
    if (filters.time !== 'all') {
      const date = new Date(email.date);
      const now = new Date();
      if (Number.isNaN(date.getTime())) return false;
      if (filters.time === 'today' && date.toDateString() !== now.toDateString()) return false;
      if (filters.time === 'week' && date < new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000)) return false;
      if (filters.time === 'month' && date < new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000)) return false;
    }
    return true;
  });
}

export function EmailsPage({ emailId, onPickAccount }) {
  const { message } = App.useApp();
  const isMobile = useIsMobile();
  const messageRef = useRef(message);
  messageRef.current = message;
  const [folder, setFolder] = useState('all');
  const [emails, setEmails] = useState([]);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(20);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [accountChoices, setAccountChoices] = useState([]);
  const scopeRef = useRef({ emailId, folder });
  const [filters, setFilters] = useState({ search: '', status: 'all', time: 'all', attachment: 'all' });
  const [detailMessageId, setDetailMessageId] = useState('');
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const loadEmails = useCallback(
    async (forceRefresh = false) => {
      if (!emailId) return;
      setLoading(true);
      setLoadError('');
      try {
        const refresh = forceRefresh ? '&refresh=true' : '';
        const data = await apiRequest(
          `/emails/${encodeURIComponent(emailId)}?folder=${folder}&page=${page}&page_size=${pageSize}${refresh}`,
        );
        setEmails(data.emails || []);
        setTotal(Number(data.total_emails || 0));
        if (forceRefresh) messageRef.current.success('邮件列表已刷新');
      } catch (error) {
        const friendly = friendlyMailError(error);
        setLoadError(friendly);
        if (forceRefresh) messageRef.current.error(friendly);
      } finally {
        setLoading(false);
      }
    },
    [emailId, folder, page, pageSize],
  );

  useEffect(() => {
    const scopeChanged = scopeRef.current.emailId !== emailId || scopeRef.current.folder !== folder;
    scopeRef.current = { emailId, folder };
    if (scopeChanged) {
      setDetailMessageId('');
      setDetail(null);
      if (page !== 1) {
        setPage(1);
        return;
      }
    }
    loadEmails(false);
  }, [emailId, folder, page, pageSize, loadEmails]);

  useEffect(() => {
    if (emailId) return;
    apiRequest('/accounts?page=1&page_size=100')
      .then((data) => setAccountChoices(data.accounts || []))
      .catch(() => setAccountChoices([]));
  }, [emailId]);

  useEffect(() => {
    if (!emailId || !detailMessageId) return;
    setDetail(null);
    setDetailLoading(true);
    apiRequest(`/emails/${encodeURIComponent(emailId)}/${encodeURIComponent(detailMessageId)}`)
      .then((data) => {
        setDetail(data);
        setEmails((items) => items.map((email) => (email.message_id === detailMessageId ? { ...email, is_read: true } : email)));
      })
      .catch((error) => messageRef.current.error(friendlyMailError(error)))
      .finally(() => setDetailLoading(false));
  }, [emailId, detailMessageId]);

  const filteredEmails = useMemo(() => filterEmails(emails, filters), [emails, filters]);
  const stats = useMemo(
    () => ({
      unread: emails.filter((email) => !email.is_read).length,
      today: emails.filter((email) => new Date(email.date).toDateString() === new Date().toDateString()).length,
    }),
    [emails],
  );

  const handleCopy = async (value) => {
    const ok = await copyText(value);
    if (ok) message.success('验证码已复制');
    else message.error('复制失败');
  };

  if (!emailId) {
    return (
      <section className="surface-card empty-state">
        <Empty description="选择一个账户查看邮件" />
        <div className="account-pick-list">
          {accountChoices.map((account) => (
            <button key={account.email_id} type="button" className="account-pick" onClick={() => onPickAccount(account.email_id)}>
              {account.email_id}
            </button>
          ))}
        </div>
      </section>
    );
  }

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
                <button type="button" className="mail-row-main" onClick={() => setDetailMessageId(row.message_id)}>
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
    <div className="stack-lg">
      <div className="mail-toolbar">
        <Segmented
          value={folder}
          onChange={(value) => {
            setFolder(value);
            setPage(1);
          }}
          options={[
            { label: '全部', value: 'all' },
            { label: '收件箱', value: 'inbox' },
            { label: '垃圾箱', value: 'junk' },
          ]}
        />
        <label className="search-pill">
          <SearchIcon size={16} />
          <input
            value={filters.search}
            placeholder="搜索"
            onChange={(event) => setFilters((value) => ({ ...value, search: event.target.value }))}
          />
        </label>
        <button className="icon-btn" type="button" aria-label="刷新" onClick={() => loadEmails(true)}>
          <RefreshIcon />
        </button>
        <button
          className="quiet-btn"
          type="button"
          onClick={async () => {
            await apiRequest(`/cache/${encodeURIComponent(emailId)}`, { method: 'DELETE' });
            message.success('缓存已清除');
            await loadEmails(true);
          }}
        >
          清缓存
        </button>
        <button
          className="quiet-btn"
          type="button"
          onClick={() => {
            if (!filteredEmails.length) {
              message.warning('没有邮件可导出');
              return;
            }
            downloadText(
              `emails_${emailId}_${new Date().toISOString().slice(0, 10)}.csv`,
              `\uFEFF${emailCsv(filteredEmails)}`,
              'text/csv;charset=utf-8',
            );
            message.success(`已导出 ${filteredEmails.length} 封邮件`);
          }}
        >
          导出
        </button>
      </div>

      <div className="mail-toolbar">
        <Select
          value={filters.status}
          onChange={(value) => setFilters((state) => ({ ...state, status: value }))}
          options={[
            { label: '全部状态', value: 'all' },
            { label: '未读', value: 'unread' },
            { label: '已读', value: 'read' },
          ]}
          style={{ width: 120 }}
        />
        <Select
          value={filters.time}
          onChange={(value) => setFilters((state) => ({ ...state, time: value }))}
          options={[
            { label: '全部时间', value: 'all' },
            { label: '今天', value: 'today' },
            { label: '近7天', value: 'week' },
            { label: '近30天', value: 'month' },
          ]}
          style={{ width: 120 }}
        />
        <Select
          value={filters.attachment}
          onChange={(value) => setFilters((state) => ({ ...state, attachment: value }))}
          options={[
            { label: '全部附件', value: 'all' },
            { label: '有附件', value: 'with' },
            { label: '无附件', value: 'without' },
          ]}
          style={{ width: 120 }}
        />
        <div className="stat-strip">
          <div>
            <strong>{total}</strong>全部
          </div>
          <div>
            <strong>{stats.unread}</strong>未读
          </div>
          <div>
            <strong>{stats.today}</strong>今日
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

      <PillPager page={page} pageSize={pageSize} total={total} unit="封" onChange={(next) => setPage(next)} />

      {isMobile ? (
        <Drawer
          placement="bottom"
          height="100%"
          open={Boolean(detailMessageId)}
          onClose={() => {
            setDetailMessageId('');
            setDetail(null);
          }}
          title={detail?.subject || '邮件'}
        >
          <MailPane detail={detail} loading={detailLoading} emptyText="暂无邮件内容" />
        </Drawer>
      ) : null}
    </div>
  );
}
