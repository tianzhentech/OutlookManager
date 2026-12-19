import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { CopyOutlined, SearchOutlined } from '@ant-design/icons';
import { App, Button, Drawer, Empty, Input, Pagination, Segmented, Select } from 'antd';
import { apiRequest } from '../api.js';
import { useIsMobile } from '../hooks.js';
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

function EmailDetailDrawer({ account, messageId, open, onClose, onRead }) {
  const { message } = App.useApp();
  const isMobile = useIsMobile();
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);
  const [tab, setTab] = useState('html');

  useEffect(() => {
    if (!open || !account || !messageId) return;
    setDetail(null);
    setLoading(true);
    apiRequest(`/emails/${encodeURIComponent(account)}/${encodeURIComponent(messageId)}`)
      .then((data) => {
        setDetail(data);
        setTab(data.body_html ? 'html' : 'plain');
        onRead?.(messageId);
      })
      .catch((error) => message.error(`加载邮件详情失败：${error.message}`))
      .finally(() => setLoading(false));
  }, [open, account, messageId, onRead, message]);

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
            <iframe title="email-html" className="email-html-frame" sandbox="" srcDoc={detail.body_html} />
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

export function EmailsPage({ emailId, onPickAccount }) {
  const { message } = App.useApp();
  const messageRef = useRef(message);
  messageRef.current = message;
  const [folder, setFolder] = useState('all');
  const [emails, setEmails] = useState([]);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [lastUpdate, setLastUpdate] = useState('');
  const [accountChoices, setAccountChoices] = useState([]);
  const scopeRef = useRef({ emailId, folder });
  const [filters, setFilters] = useState({
    search: '',
    status: 'all',
    time: 'all',
    attachment: 'all',
  });
  const [detailMessageId, setDetailMessageId] = useState('');

  const loadEmails = useCallback(
    async (forceRefresh = false) => {
      if (!emailId) return;
      setLoading(true);
      try {
        const refresh = forceRefresh ? '&refresh=true' : '';
        const data = await apiRequest(
          `/emails/${encodeURIComponent(emailId)}?folder=${folder}&page=${page}&page_size=${pageSize}${refresh}`,
        );
        setEmails(data.emails || []);
        setTotal(Number(data.total_emails || 0));
        setLastUpdate(new Date().toLocaleString());
        if (forceRefresh) messageRef.current.success('邮件列表已刷新');
      } catch (error) {
        messageRef.current.error(`加载邮件失败：${error.message}`);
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

  const filteredEmails = useMemo(() => filterEmails(emails, filters), [emails, filters]);
  const markEmailRead = useCallback((messageId) => {
    setEmails((items) =>
      items.map((email) => (email.message_id === messageId ? { ...email, is_read: true } : email)),
    );
  }, []);
  const stats = useMemo(
    () => ({
      total: emails.length,
      unread: emails.filter((email) => !email.is_read).length,
      today: emails.filter((email) => new Date(email.date).toDateString() === new Date().toDateString()).length,
      attachments: emails.filter((email) => email.has_attachments).length,
    }),
    [emails],
  );

  const handleCopy = async (value, label) => {
    const ok = await copyText(value);
    if (ok) message.success(label);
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

  return (
    <div className="stack-lg">
      <section className="surface-card">
        <div className="mail-hero">
          <div>
            <button type="button" className="copy-inline" onClick={() => handleCopy(emailId, '邮箱地址已复制')}>
              {emailId}
            </button>
            <p className="muted-line">最后更新：{lastUpdate || '-'}</p>
          </div>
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
        </div>
        <div className="stat-grid">
          <div><strong>{total}</strong><span>邮件总数</span></div>
          <div><strong>{stats.total}</strong><span>本页邮件</span></div>
          <div><strong>{stats.unread}</strong><span>未读</span></div>
          <div><strong>{stats.today}</strong><span>今日</span></div>
          <div><strong>{stats.attachments}</strong><span>附件</span></div>
        </div>
      </section>

      <section className="surface-card">
        <div className="toolbar-row">
          <Input
            allowClear
            prefix={<SearchOutlined />}
            placeholder="搜索主题或发件人"
            value={filters.search}
            onChange={(event) => setFilters((value) => ({ ...value, search: event.target.value }))}
          />
          <Select
            value={filters.status}
            onChange={(value) => setFilters((state) => ({ ...state, status: value }))}
            options={[
              { label: '全部状态', value: 'all' },
              { label: '未读', value: 'unread' },
              { label: '已读', value: 'read' },
            ]}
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
          />
          <Select
            value={filters.attachment}
            onChange={(value) => setFilters((state) => ({ ...state, attachment: value }))}
            options={[
              { label: '全部附件', value: 'all' },
              { label: '有附件', value: 'with' },
              { label: '无附件', value: 'without' },
            ]}
          />
        </div>
        <div className="card-actions wrap">
          <Button onClick={() => loadEmails(true)}>刷新</Button>
          <Button
            onClick={async () => {
              await apiRequest(`/cache/${encodeURIComponent(emailId)}`, { method: 'DELETE' });
              message.success('缓存已清除');
              await loadEmails(true);
            }}
          >
            清缓存
          </Button>
          <Button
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
          </Button>
        </div>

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
                  <button type="button" className="mail-row-main" onClick={() => setDetailMessageId(row.message_id)}>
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
            onChange={(nextPage, nextPageSize) => {
              setPage(nextPageSize === pageSize ? nextPage : 1);
              setPageSize(nextPageSize);
            }}
          />
        </div>
      </section>

      <EmailDetailDrawer
        account={emailId}
        messageId={detailMessageId}
        open={Boolean(detailMessageId)}
        onClose={() => setDetailMessageId('')}
        onRead={markEmailRead}
      />
    </div>
  );
}
