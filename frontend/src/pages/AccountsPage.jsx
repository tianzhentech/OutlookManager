import { useEffect, useMemo, useState } from 'react';
import {
  CopyOutlined,
  DeleteOutlined,
  EditOutlined,
  InboxOutlined,
  ReloadOutlined,
  SearchOutlined,
} from '@ant-design/icons';
import {
  App,
  Button,
  Empty,
  Form,
  Input,
  InputNumber,
  Modal,
  Pagination,
  Select,
  Switch,
} from 'antd';
import { apiRequest, buildQuery } from '../api.js';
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

function unitLabel(unit) {
  if (unit === 'day') return '天';
  if (unit === 'hour') return '小时';
  return '分钟';
}

function TokenRefreshPanel({ onRefreshAccounts }) {
  const { message, modal } = App.useApp();
  const [settings, setSettings] = useState(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const loadSettings = async () => {
    setLoading(true);
    try {
      setSettings(await apiRequest('/token-refresh/settings'));
    } catch (error) {
      message.error(`加载定时刷新设置失败：${error.message}`);
    } finally {
      setLoading(false);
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
    <section className="surface-card settings-card">
      <div className="settings-row">
        <div>
          <strong>定时刷新 RT</strong>
          <p>
            {settings?.enabled
              ? `下次 ${formatDateTime(settings.next_run_at, '未计划')}，上次 ${formatDateTime(settings.last_run_at, '暂无')}`
              : `已关闭，上次 ${formatDateTime(settings?.last_run_at, '暂无')}`}
          </p>
        </div>
        <Switch
          checked={Boolean(settings?.enabled)}
          loading={loading}
          onChange={(checked) => setSettings((value) => ({ ...(value || {}), enabled: checked }))}
        />
      </div>
      <div className="settings-interval">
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
        <span>刷新一次</span>
      </div>
      {settings?.enabled ? (
        <p className="muted-line">
          当前周期：每 {settings.interval_value}
          {unitLabel(settings.interval_unit)} 自动刷新。
        </p>
      ) : null}
      <div className="card-actions">
        <Button onClick={updateSettings} loading={saving}>
          保存设置
        </Button>
        <Button type="primary" onClick={refreshAll} loading={refreshing}>
          全部刷新 RT
        </Button>
      </div>
    </section>
  );
}

function AccountEditModal({ emailId, open, onClose, onSaved }) {
  const { message } = App.useApp();
  const [form] = Form.useForm();
  const [detail, setDetail] = useState(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open || !emailId) return;
    setDetail(null);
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

  const handleCopy = async (value, successText) => {
    const ok = await copyText(value);
    if (ok) message.success(successText);
    else message.error('复制失败，请手动选择链接');
  };

  return (
    <Modal
      title={`账户信息`}
      open={open}
      onCancel={onClose}
      destroyOnClose
      width={640}
      footer={[
        <Button key="cancel" onClick={onClose}>
          取消
        </Button>,
        <Button
          key="save"
          type="primary"
          loading={saving}
          onClick={() => form.submit()}
        >
          保存账户
        </Button>,
      ]}
    >
      <div className="detail-meta">
        <div>
          <span>邮箱</span>
          <strong>{emailId}</strong>
        </div>
        <div>
          <span>状态</span>
          <strong>{statusLabel(detail?.status).text}</strong>
        </div>
        <div>
          <span>AT 过期</span>
          <strong>{formatDateTime(detail?.access_token_expires_at)}</strong>
        </div>
        <div>
          <span>RT 过期</span>
          <strong>{formatDateTime(detail?.refresh_token_expires_at)}</strong>
        </div>
      </div>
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
          <Input placeholder="用于生成 /key=<key>?MailPWD=<邮箱密码>" />
        </Form.Item>
        {detail?.quick_link ? (
          <div className="quick-link-panel">
            <span>快捷取件链接</span>
            <code>{detail.quick_link}</code>
            <Button icon={<CopyOutlined />} onClick={() => handleCopy(detail.quick_link, '快捷链接已复制')}>
              复制快捷链接
            </Button>
          </div>
        ) : (
          <p className="muted-line">未设置邮箱密码，暂无快捷链接。旧版 /web/邮箱----密码 仍可使用。</p>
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
        <Form.Item label="当前缓存 Access Token">
          <Input.TextArea rows={3} readOnly value={detail?.access_token || '未缓存 AT（取件或刷新后显示）'} />
        </Form.Item>
      </Form>
    </Modal>
  );
}

export function AccountsPage({ refreshKey, onOpenEmails, onRefresh }) {
  const { message, modal } = App.useApp();
  const [accounts, setAccounts] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [emailSearch, setEmailSearch] = useState('');
  const [tagSearch, setTagSearch] = useState('');
  const [appliedEmail, setAppliedEmail] = useState('');
  const [appliedTag, setAppliedTag] = useState('');
  const [loading, setLoading] = useState(false);
  const [editingEmail, setEditingEmail] = useState('');
  const [editOpen, setEditOpen] = useState(false);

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

  const reload = () => {
    loadAccounts();
    onRefresh?.();
  };

  const refreshAccount = async (emailId) => {
    try {
      await apiRequest(`/accounts/${encodeURIComponent(emailId)}/refresh-token`, { method: 'POST' });
      message.success(`${emailId} 的 RT/AT 已刷新`);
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

  const handleCopy = async (value) => {
    const ok = await copyText(value);
    if (ok) message.success('快捷链接已复制');
    else message.error('复制失败，请手动选择链接');
  };

  const empty = useMemo(() => !loading && accounts.length === 0, [loading, accounts.length]);

  return (
    <div className="stack-lg">
      <TokenRefreshPanel onRefreshAccounts={reload} />

      <section className="surface-card">
        <div className="toolbar-row">
          <Input
            allowClear
            prefix={<SearchOutlined />}
            placeholder="按邮箱搜索"
            value={emailSearch}
            onChange={(event) => setEmailSearch(event.target.value)}
            onPressEnter={() => {
              setPage(1);
              setAppliedEmail(emailSearch.trim());
              setAppliedTag(tagSearch.trim());
            }}
          />
          <Input
            allowClear
            prefix={<SearchOutlined />}
            placeholder="按标签搜索"
            value={tagSearch}
            onChange={(event) => setTagSearch(event.target.value)}
            onPressEnter={() => {
              setPage(1);
              setAppliedEmail(emailSearch.trim());
              setAppliedTag(tagSearch.trim());
            }}
          />
          <Button
            type="primary"
            onClick={() => {
              setPage(1);
              setAppliedEmail(emailSearch.trim());
              setAppliedTag(tagSearch.trim());
            }}
          >
            搜索
          </Button>
          <Button
            onClick={() => {
              setEmailSearch('');
              setTagSearch('');
              setAppliedEmail('');
              setAppliedTag('');
              setPage(1);
            }}
          >
            清除
          </Button>
          <Button icon={<ReloadOutlined />} onClick={reload}>
            刷新
          </Button>
        </div>

        {empty ? (
          <div className="empty-state">
            <Empty description="还没有邮箱账户，先去添加一个。" />
          </div>
        ) : (
          <div className={`account-grid ${loading ? 'is-loading' : ''}`}>
            {accounts.map((account) => {
              const status = statusLabel(account.status);
              return (
                <article key={account.email_id} className="account-card">
                  <div className="account-card-top">
                    <div>
                      <h3>{account.email_id}</h3>
                      <div className="pill-row">
                        <span className={`status-pill tone-${status.tone}`}>{status.text}</span>
                        <span className="status-pill">{(account.auth_mode || 'imap').toUpperCase()}</span>
                        {(account.tags || []).map((tag) => (
                          <span key={tag} className="status-pill tone-muted">
                            {tag}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                  <dl className="account-meta">
                    <div>
                      <dt>AT 过期</dt>
                      <dd>{formatDateTime(account.access_token_expires_at)}</dd>
                    </div>
                    <div>
                      <dt>RT 过期</dt>
                      <dd>{formatDateTime(account.refresh_token_expires_at)}</dd>
                    </div>
                  </dl>
                  {account.quick_link ? (
                    <div className="quick-link-inline">
                      <code>{account.quick_link}</code>
                      <Button icon={<CopyOutlined />} onClick={() => handleCopy(account.quick_link)}>
                        复制链接
                      </Button>
                    </div>
                  ) : (
                    <p className="muted-line">未设置密码，暂无快捷链接</p>
                  )}
                  <div className="account-actions">
                    <Button type="primary" icon={<InboxOutlined />} onClick={() => onOpenEmails(account.email_id)}>
                      邮件
                    </Button>
                    <Button
                      icon={<EditOutlined />}
                      onClick={() => {
                        setEditingEmail(account.email_id);
                        setEditOpen(true);
                      }}
                    >
                      编辑
                    </Button>
                    <Button icon={<ReloadOutlined />} onClick={() => refreshAccount(account.email_id)}>
                      刷新 RT
                    </Button>
                    <Button danger icon={<DeleteOutlined />} onClick={() => deleteAccount(account.email_id)}>
                      删除
                    </Button>
                  </div>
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
            showTotal={(value) => `共 ${value} 个账户`}
            onChange={(nextPage, nextSize) => {
              setPage(nextSize === pageSize ? nextPage : 1);
              setPageSize(nextSize);
            }}
          />
        </div>
      </section>

      <AccountEditModal
        emailId={editingEmail}
        open={editOpen}
        onClose={() => setEditOpen(false)}
        onSaved={loadAccounts}
      />
    </div>
  );
}
