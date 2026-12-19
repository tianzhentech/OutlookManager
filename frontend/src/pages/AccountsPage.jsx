import { useEffect, useMemo, useState } from 'react';
import { App, Empty, Form, Input, Modal, Select } from 'antd';
import { apiRequest, buildQuery } from '../api.js';
import { PillPager } from '../PillPager.jsx';
import { CheckIcon, CopyIcon, EditIcon, MoreIcon, RefreshIcon, SearchIcon, TrashIcon } from '../icons.jsx';
import { copyText, normalizeTags } from '../utils.js';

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

export function AccountsPage({ refreshKey, isMobile, onOpenEmails, onRefresh }) {
  const { message, modal } = App.useApp();
  const [accounts, setAccounts] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(20);
  const [emailSearch, setEmailSearch] = useState('');
  const [appliedEmail, setAppliedEmail] = useState('');
  const [loading, setLoading] = useState(false);
  const [editingEmail, setEditingEmail] = useState('');
  const [editOpen, setEditOpen] = useState(false);
  const [copiedId, setCopiedId] = useState('');
  const [selected, setSelected] = useState([]);
  const [menuEmail, setMenuEmail] = useState('');
  const [batchBusy, setBatchBusy] = useState(false);

  const selectedSet = useMemo(() => new Set(selected), [selected]);

  const loadAccounts = async () => {
    setLoading(true);
    try {
      const query = buildQuery({
        page,
        page_size: pageSize,
        email_search: appliedEmail,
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
  }, [refreshKey, page, pageSize, appliedEmail]);

  const applySearch = () => {
    setPage(1);
    setAppliedEmail(emailSearch.trim());
  };

  const toggleOne = (emailId) => {
    setSelected((current) => (current.includes(emailId) ? current.filter((item) => item !== emailId) : [...current, emailId]));
  };

  const toggleAll = () => {
    if (selected.length === accounts.length) setSelected([]);
    else setSelected(accounts.map((account) => account.email_id));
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
        setSelected((current) => current.filter((item) => item !== emailId));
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

  const selectedAccounts = accounts.filter((account) => selectedSet.has(account.email_id));

  const copySelectedLinks = async () => {
    const links = selectedAccounts.map((account) => account.quick_link).filter(Boolean);
    if (!links.length) {
      message.warning('所选账户没有快捷链接');
      return;
    }
    const ok = await copyText(links.join('\n'));
    if (ok) message.success(`已复制 ${links.length} 条快捷链接`);
    else message.error('复制失败');
  };

  const refreshSelected = async () => {
    setBatchBusy(true);
    let success = 0;
    let failure = 0;
    for (const emailId of selected) {
      try {
        await apiRequest(`/accounts/${encodeURIComponent(emailId)}/refresh-token`, { method: 'POST' });
        success += 1;
      } catch (_error) {
        failure += 1;
      }
    }
    setBatchBusy(false);
    if (failure) message.warning(`刷新完成：成功 ${success}，失败 ${failure}`);
    else message.success(`已刷新 ${success} 个账户`);
    loadAccounts();
    onRefresh?.();
  };

  const deleteSelected = () => {
    modal.confirm({
      title: `删除选中的 ${selected.length} 个账户？`,
      content: '删除后会移除这些账户的凭证和缓存令牌。',
      okText: '批量删除',
      okButtonProps: { danger: true },
      cancelText: '取消',
      onOk: async () => {
        setBatchBusy(true);
        for (const emailId of selected) {
          await apiRequest(`/accounts/${encodeURIComponent(emailId)}`, { method: 'DELETE' });
        }
        setBatchBusy(false);
        setSelected([]);
        message.success('已删除所选账户');
        loadAccounts();
      },
    });
  };

  return (
    <div className="stack-lg">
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
          <div className={`account-table ${isMobile ? 'is-mobile' : 'is-desktop'}`}>
            <div className={`account-table-head ${isMobile ? 'mobile-head' : ''}`}>
              <label className="check-cell">
                <input
                  type="checkbox"
                  checked={accounts.length > 0 && selected.length === accounts.length}
                  onChange={toggleAll}
                  aria-label="全选"
                />
              </label>
              <div className="account-head-copy">
                <span>全选</span>
                <em>共 {total} 个账户</em>
              </div>
              {!isMobile ? <span className="account-head-actions">操作</span> : null}
            </div>
            {accounts.map((account) => {
              const status = statusLabel(account.status);
              const copied = copiedId === account.email_id;
              const checked = selectedSet.has(account.email_id);
              return (
                <article key={account.email_id} className={`account-row ${checked ? 'is-checked' : ''}`}>
                  <label className="check-cell">
                    <input type="checkbox" checked={checked} onChange={() => toggleOne(account.email_id)} />
                  </label>
                  <div className="account-row-main">
                    <div className="account-row-id">
                      <span className={`status-dot tone-${status.tone}`} />
                      <strong>{account.email_id}</strong>
                      {isMobile ? <span className={`status-pill tone-${status.tone}`}>{status.text}</span> : null}
                    </div>
                    <div className="pill-row">
                      {!isMobile ? <span className={`status-pill tone-${status.tone}`}>{status.text}</span> : null}
                      {(account.tags || []).map((tag) => (
                        <span key={tag} className="status-pill">
                          {tag}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div className="account-row-actions">
                    {account.quick_link ? (
                      <button className={`copy-pill ${copied ? 'is-copied' : ''}`} type="button" onClick={() => handleCopy(account)}>
                        {copied ? <CheckIcon size={16} /> : <CopyIcon size={16} />}
                        {copied ? '已复制' : isMobile ? '复制链接' : '复制'}
                      </button>
                    ) : (
                      <span className="muted-line">无链接</span>
                    )}
                    <button className="primary-capsule compact-capsule" type="button" onClick={() => onOpenEmails(account.email_id)}>
                      看邮件
                    </button>
                    <div className="row-menu">
                      <button
                        className="icon-btn"
                        type="button"
                        aria-label="更多操作"
                        onClick={() => setMenuEmail((current) => (current === account.email_id ? '' : account.email_id))}
                      >
                        <MoreIcon />
                      </button>
                      {menuEmail === account.email_id ? (
                        <div className="row-menu-pop">
                          <button
                            type="button"
                            onClick={() => {
                              setEditingEmail(account.email_id);
                              setEditOpen(true);
                              setMenuEmail('');
                            }}
                          >
                            <EditIcon size={15} />
                            编辑
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              refreshAccount(account.email_id);
                              setMenuEmail('');
                            }}
                          >
                            <RefreshIcon size={15} />
                            刷新 RT
                          </button>
                          <button
                            type="button"
                            className="is-danger"
                            onClick={() => {
                              deleteAccount(account.email_id);
                              setMenuEmail('');
                            }}
                          >
                            <TrashIcon size={15} />
                            删除
                          </button>
                        </div>
                      ) : null}
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      <PillPager page={page} pageSize={pageSize} total={total} unit="个账户" onChange={(next) => setPage(next)} />

      {selected.length ? (
        <div className="batch-bar" role="toolbar" aria-label="批量操作">
          <div className="batch-bar-head">
            <span>已选 {selected.length} 个</span>
            <button className="batch-cancel" type="button" onClick={() => setSelected([])}>
              取消选择
            </button>
          </div>
          <div className="batch-bar-actions">
            <button className="quiet-btn" type="button" disabled={batchBusy} onClick={copySelectedLinks}>
              复制链接
            </button>
            <button className="quiet-btn" type="button" disabled={batchBusy} onClick={refreshSelected}>
              刷新 RT
            </button>
            <button className="danger-btn" type="button" disabled={batchBusy} onClick={deleteSelected}>
              删除
            </button>
          </div>
        </div>
      ) : null}

      <AccountEditModal emailId={editingEmail} open={editOpen} onClose={() => setEditOpen(false)} onSaved={loadAccounts} />
    </div>
  );
}
