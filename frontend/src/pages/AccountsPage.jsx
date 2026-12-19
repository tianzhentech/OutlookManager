import { useEffect, useState } from 'react';
import { App, Empty, Form, Input, InputNumber, Modal, Select, Switch } from 'antd';
import { apiRequest, buildQuery } from '../api.js';
import { PillPager } from '../PillPager.jsx';
import { CheckIcon, CopyIcon, EditIcon, RefreshIcon, SearchIcon, TrashIcon } from '../icons.jsx';
import { copyText, formatDateTime, normalizeTags } from '../utils.js';

const authModeOptions = [
  { label: 'auto（自动识别）', value: 'auto' },
  { label: 'imap', value: 'imap' },
  { label: 'graph', value: 'graph' },
];

function statusLabel(status) {
  if (status === 'active') return { text: '正常', tone: 'success' };
  if (status === 'expired') return { text: 'RT过期', tone: 'warning' };
  return { text: '异常', tone: 'danger' };
}

function TokenRefreshPanel({ onRefreshAccounts }) {
  const { message, modal } = App.useApp();
  const [settings, setSettings] = useState(null);
  const [saving, setSaving] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const loadSettings = async () => {
    try {
      setSettings(await apiRequest('/token-refresh/settings'));
    } catch (error) {
      message.error(`加载定时刷新设置失败：${error.message}`);
    }
  };

  useEffect(() => {
    loadSettings();
  }, []);

  const updateSettings = async () => {
    if (!settings) return;
    setSaving(true);
    try {
      const updated = await apiRequest('/token-refresh/settings', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: Boolean(settings.enabled),
          interval_value: Number(settings.interval_value || 1),
          interval_unit: settings.interval_unit || 'hour',
        }),
      });
      setSettings(updated);
      message.success('定时刷新设置已保存');
    } catch (error) {
      message.error(`保存失败：${error.message}`);
    } finally {
      setSaving(false);
    }
  };

  const refreshAll = () => {
    modal.confirm({
      title: '立即刷新全部账户 RT/AT？',
      content: '该操作会依次请求所有账户的 Microsoft token endpoint，账户较多时可能需要一些时间。',
      okText: '开始刷新',
      cancelText: '取消',
      onOk: async () => {
        setRefreshing(true);
        try {
          const result = await apiRequest('/token-refresh/refresh-all', { method: 'POST' });
          if ((result.failure_count || 0) > 0) {
            message.warning(`完成：成功 ${result.success_count}，失败 ${result.failure_count}`);
          } else {
            message.success(`完成：成功 ${result.success_count}`);
          }
          await loadSettings();
          onRefreshAccounts?.();
        } catch (error) {
          message.error(`刷新失败：${error.message}`);
        } finally {
          setRefreshing(false);
        }
      },
    });
  };

  return (
    <section className="inset-group">
      <div className="inset-row">
        <div>
          <strong>定时刷新 RT</strong>
          <p>
            {settings?.enabled
              ? `下次 ${formatDateTime(settings.next_run_at, '未计划')}`
              : `已关闭 · 上次 ${formatDateTime(settings?.last_run_at, '暂无')}`}
          </p>
        </div>
        <Switch
          checked={Boolean(settings?.enabled)}
          onChange={(checked) => setSettings((value) => ({ ...(value || {}), enabled: checked }))}
        />
      </div>
      <div className="inset-row">
        <div className="settings-inline">
          <span>每</span>
          <InputNumber
            min={1}
            max={100000}
            value={settings?.interval_value || 12}
            onChange={(value) => setSettings((state) => ({ ...(state || {}), interval_value: value || 1 }))}
          />
          <Select
            value={settings?.interval_unit || 'hour'}
            onChange={(value) => setSettings((state) => ({ ...(state || {}), interval_unit: value }))}
            options={[
              { label: '分钟', value: 'minute' },
              { label: '小时', value: 'hour' },
              { label: '天', value: 'day' },
            ]}
          />
        </div>
        <div className="settings-inline">
          <button className="quiet-btn" type="button" onClick={updateSettings} disabled={saving}>
            保存
          </button>
          <button className="quiet-btn" type="button" onClick={refreshAll} disabled={refreshing}>
            全部刷新
          </button>
        </div>
      </div>
    </section>
  );
}

function AccountEditModal({ emailId, open, onClose, onSaved }) {
  const { message } = App.useApp();
  const [form] = Form.useForm();
  const [detail, setDetail] = useState(null);
  const [saving, setSaving] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open || !emailId) return;
    setDetail(null);
    setCopied(false);
    form.resetFields();
    apiRequest(`/accounts/${encodeURIComponent(emailId)}`)
      .then((data) => {
        setDetail(data);
        form.setFieldsValue({
          mailbox_password: data.mailbox_password || '',
          refresh_token: data.refresh_token || '',
          client_id: data.client_id || '',
          auth_mode: data.auth_mode || 'auto',
          tags: (data.tags || []).join(','),
        });
      })
      .catch((error) => {
        message.error(`加载账户信息失败：${error.message}`);
        onClose();
      });
  }, [open, emailId, form, message, onClose]);

  const handleCopy = async (value) => {
    const ok = await copyText(value);
    if (ok) {
      setCopied(true);
      message.success('快捷链接已复制');
      setTimeout(() => setCopied(false), 1600);
    } else {
      message.error('复制失败，请手动选择链接');
    }
  };

  return (
    <Modal title="账户信息" open={open} onCancel={onClose} destroyOnClose width={560} footer={null}>
      <p className="muted-line">{emailId}</p>
      <Form
        form={form}
        layout="vertical"
        onFinish={async (values) => {
          setSaving(true);
          try {
            await apiRequest(`/accounts/${encodeURIComponent(emailId)}`, {
              method: 'PUT',
              body: JSON.stringify({
                mailbox_password: values.mailbox_password || null,
                refresh_token: values.refresh_token,
                client_id: values.client_id,
                auth_mode: values.auth_mode || 'auto',
                tags: normalizeTags(values.tags),
              }),
            });
            message.success('账户信息已更新');
            onSaved?.();
            onClose();
          } catch (error) {
            message.error(`保存失败：${error.message}`);
          } finally {
            setSaving(false);
          }
        }}
      >
        <Form.Item name="mailbox_password" label="邮箱密码">
          <Input placeholder="用于生成快捷取件链接" />
        </Form.Item>
        {detail?.quick_link ? (
          <button className={`copy-pill ${copied ? 'is-copied' : ''}`} type="button" onClick={() => handleCopy(detail.quick_link)}>
            {copied ? <CheckIcon size={16} /> : <CopyIcon size={16} />}
            {copied ? '已复制' : '复制快捷链接'}
          </button>
        ) : (
          <p className="muted-line">未设置邮箱密码，暂无快捷链接。</p>
        )}
        <Form.Item name="refresh_token" label="Refresh Token" rules={[{ required: true, message: '请输入 refresh_token' }]}>
          <Input.TextArea rows={4} />
        </Form.Item>
        <Form.Item name="client_id" label="Client ID" rules={[{ required: true, message: '请输入 client_id' }]}>
          <Input />
        </Form.Item>
        <Form.Item name="auth_mode" label="认证模式">
          <Select options={authModeOptions} />
        </Form.Item>
        <Form.Item name="tags" label="标签">
          <Input placeholder="工作,个人,重要" />
        </Form.Item>
        <div className="card-actions">
          <button className="quiet-btn" type="button" onClick={onClose}>
            取消
          </button>
          <button className="primary-capsule" type="submit" disabled={saving}>
            保存账户
          </button>
        </div>
      </Form>
    </Modal>
  );
}

export function AccountsPage({ refreshKey, onOpenEmails, onRefresh }) {
  const { message, modal } = App.useApp();
  const [accounts, setAccounts] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(10);
  const [emailSearch, setEmailSearch] = useState('');
  const [tagSearch, setTagSearch] = useState('');
  const [appliedEmail, setAppliedEmail] = useState('');
  const [appliedTag, setAppliedTag] = useState('');
  const [loading, setLoading] = useState(false);
  const [editingEmail, setEditingEmail] = useState('');
  const [editOpen, setEditOpen] = useState(false);
  const [copiedId, setCopiedId] = useState('');

  const loadAccounts = async () => {
    setLoading(true);
    try {
      const query = buildQuery({
        page,
        page_size: pageSize,
        email_search: appliedEmail,
        tag_search: appliedTag,
      });
      const data = await apiRequest(`/accounts?${query}`);
      setAccounts(data.accounts || []);
      setTotal(data.total_accounts || 0);
    } catch (error) {
      message.error(`加载账户失败：${error.message}`);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAccounts();
  }, [refreshKey, page, pageSize, appliedEmail, appliedTag]);

  const applySearch = () => {
    setPage(1);
    setAppliedEmail(emailSearch.trim());
    setAppliedTag(tagSearch.trim());
  };

  const refreshAccount = async (emailId) => {
    try {
      await apiRequest(`/accounts/${encodeURIComponent(emailId)}/refresh-token`, { method: 'POST' });
      message.success('令牌已刷新');
      loadAccounts();
    } catch (error) {
      message.error(`刷新失败：${error.message}`);
    }
  };

  const deleteAccount = (emailId) => {
    modal.confirm({
      title: `删除账户 ${emailId}？`,
      content: '删除后会移除该账户凭证和缓存令牌。',
      okText: '删除',
      okButtonProps: { danger: true },
      cancelText: '取消',
      onOk: async () => {
        await apiRequest(`/accounts/${encodeURIComponent(emailId)}`, { method: 'DELETE' });
        message.success('账户已删除');
        loadAccounts();
      },
    });
  };

  const handleCopy = async (account) => {
    const ok = await copyText(account.quick_link);
    if (ok) {
      setCopiedId(account.email_id);
      message.success('快捷链接已复制');
      setTimeout(() => setCopiedId(''), 1600);
    } else {
      message.error('复制失败，请手动选择链接');
    }
  };

  return (
    <div className="stack-lg">
      <TokenRefreshPanel
        onRefreshAccounts={() => {
          loadAccounts();
          onRefresh?.();
        }}
      />

      <div className="search-pills">
        <label className="search-pill">
          <SearchIcon size={16} />
          <input
            value={emailSearch}
            placeholder="搜索邮箱"
            onChange={(event) => setEmailSearch(event.target.value)}
            onKeyDown={(event) => event.key === 'Enter' && applySearch()}
          />
        </label>
        <label className="search-pill">
          <SearchIcon size={16} />
          <input
            value={tagSearch}
            placeholder="搜索标签"
            onChange={(event) => setTagSearch(event.target.value)}
            onKeyDown={(event) => event.key === 'Enter' && applySearch()}
          />
        </label>
        <button className="quiet-btn" type="button" onClick={applySearch}>
          搜索
        </button>
        <button
          className="icon-btn"
          type="button"
          aria-label="刷新列表"
          onClick={() => {
            loadAccounts();
            onRefresh?.();
          }}
        >
          <RefreshIcon />
        </button>
      </div>

      <section className="inset-group">
        {loading ? <div className="empty-state muted-line">正在加载账户…</div> : null}
        {!loading && !accounts.length ? (
          <div className="empty-state">
            <Empty description="还没有邮箱账户" />
          </div>
        ) : (
          <div className="account-list">
            {accounts.map((account) => {
              const status = statusLabel(account.status);
              const copied = copiedId === account.email_id;
              return (
                <article key={account.email_id} className="account-item">
                  <div className="account-item-top">
                    <div className="account-identity">
                      <span className="avatar">{(account.email_id || '?').slice(0, 1).toUpperCase()}</span>
                      <div>
                        <h3>{account.email_id}</h3>
                        <div className="pill-row">
                          <span className={`status-pill tone-${status.tone}`}>{status.text}</span>
                          <span className="status-pill">{(account.auth_mode || 'imap').toUpperCase()}</span>
                          {(account.tags || []).map((tag) => (
                            <span key={tag} className="status-pill">
                              {tag}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>
                  </div>
                  <div className="account-meta">
                    <div>
                      <span>AT 过期</span>
                      {formatDateTime(account.access_token_expires_at)}
                    </div>
                    <div>
                      <span>RT 过期</span>
                      {formatDateTime(account.refresh_token_expires_at)}
                    </div>
                  </div>
                  {account.quick_link ? (
                    <button
                      className={`copy-pill ${copied ? 'is-copied' : ''}`}
                      type="button"
                      onClick={() => handleCopy(account)}
                    >
                      {copied ? <CheckIcon size={16} /> : <CopyIcon size={16} />}
                      {copied ? '已复制快捷链接' : '复制快捷链接'}
                    </button>
                  ) : (
                    <p className="muted-line">未设置密码，暂无快捷链接</p>
                  )}
                  <div className="account-actions">
                    <button className="primary-capsule" type="button" onClick={() => onOpenEmails(account.email_id)}>
                      查看邮件
                    </button>
                    <button
                      className="icon-btn"
                      type="button"
                      aria-label="编辑账户"
                      onClick={() => {
                        setEditingEmail(account.email_id);
                        setEditOpen(true);
                      }}
                    >
                      <EditIcon />
                    </button>
                    <button className="icon-btn" type="button" aria-label="刷新令牌" onClick={() => refreshAccount(account.email_id)}>
                      <RefreshIcon />
                    </button>
                    <button className="danger-btn" type="button" aria-label="删除账户" onClick={() => deleteAccount(account.email_id)}>
                      <TrashIcon />
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      <PillPager page={page} pageSize={pageSize} total={total} unit="个账户" onChange={(next) => setPage(next)} />

      <AccountEditModal
        emailId={editingEmail}
        open={editOpen}
        onClose={() => setEditOpen(false)}
        onSaved={loadAccounts}
      />
    </div>
  );
}
