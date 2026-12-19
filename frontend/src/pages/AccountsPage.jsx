import { useEffect, useMemo, useRef, useState } from 'react';
import { App, Empty, Form, Input, Modal, Select } from 'antd';
import { apiRequest, buildQuery } from '../api.js';
import { PillPager } from '../PillPager.jsx';
import { CheckIcon, CopyIcon, EditIcon, MoreIcon, RefreshIcon, SearchIcon, TrashIcon } from '../icons.jsx';
import { useDebouncedValue, usePresence } from '../hooks.js';
import { showToast } from '../toast.js';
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
      showToast('已复制');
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

function RowMenu({ emailId, open, onToggle, onEdit, onRefresh, onDelete }) {
  const { mounted, leaving } = usePresence(open, 160);
  const buttonRef = useRef(null);
  const [dropUp, setDropUp] = useState(false);

  useEffect(() => {
    if (!open) return;
    const rect = buttonRef.current?.getBoundingClientRect();
    setDropUp(Boolean(rect && window.innerHeight - rect.bottom < 168));
  }, [open]);

  return (
    <div className="row-menu">
      <button ref={buttonRef} className="icon-btn" type="button" aria-label="更多操作" onClick={onToggle}>
        <MoreIcon />
      </button>
      {mounted ? (
        <div className={`row-menu-pop ${dropUp ? 'is-drop-up' : ''} ${leaving ? 'is-leaving' : ''}`}>
          <button
            type="button"
            onClick={() => {
              onEdit(emailId);
            }}
          >
            <EditIcon size={15} />
            编辑
          </button>
          <button
            type="button"
            onClick={() => {
              onRefresh(emailId);
            }}
          >
            <RefreshIcon size={15} />
            刷新 RT
          </button>
          <button
            type="button"
            className="is-danger"
            onClick={() => {
              onDelete(emailId);
            }}
          >
            <TrashIcon size={15} />
            删除
          </button>
        </div>
      ) : null}
    </div>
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
  const debouncedSearch = useDebouncedValue(emailSearch, 150);
  const [loading, setLoading] = useState(false);
  const [editingEmail, setEditingEmail] = useState('');
  const [editOpen, setEditOpen] = useState(false);
  const [copiedId, setCopiedId] = useState('');
  const [selected, setSelected] = useState([]);
  const [menuEmail, setMenuEmail] = useState('');
  const [batchBusy, setBatchBusy] = useState(false);
  const batchPresence = usePresence(selected.length > 0, 200);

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

  useEffect(() => {
    if (!menuEmail) return undefined;
    const onPointer = (event) => {
      if (!event.target.closest('.row-menu')) setMenuEmail('');
    };
    document.addEventListener('mousedown', onPointer);
    return () => document.removeEventListener('mousedown', onPointer);
  }, [menuEmail]);

  useEffect(() => {
    const next = debouncedSearch.trim();
    if (next === appliedEmail) return;
    setPage(1);
    setAppliedEmail(next);
  }, [debouncedSearch, appliedEmail]);

  const applySearchNow = () => {
    setPage(1);
    setAppliedEmail(emailSearch.trim());
  };

  const clearSearch = () => {
    setEmailSearch('');
    setPage(1);
    setAppliedEmail('');
  };

  const toggleOne = (emailId) => {
    setSelected((current) => (current.includes(emailId) ? current.filter((item) => item !== emailId) : [...current, emailId]));
  };

  const toggleAll = () => {
    if (selected.length === accounts.length) setSelected([]);
    else setSelected(accounts.map((account) => account.email_id));
  };

  const refreshAccount = async (emailId) => {
    setMenuEmail('');
    try {
      await apiRequest(`/accounts/${encodeURIComponent(emailId)}/refresh-token`, { method: 'POST' });
      message.success('令牌已刷新');
      loadAccounts();
    } catch (error) {
      message.error(`刷新失败：${error.message}`);
    }
  };

  const deleteAccount = (emailId) => {
    setMenuEmail('');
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
      showToast('已复制');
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
    if (ok) showToast(`已复制 ${links.length} 条链接`);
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
      <div className="page-heading">
        <h1>账户</h1>
        <span className="count-badge">{total}</span>
      </div>

      <div className="search-pills">
        <label className="search-pill">
          <SearchIcon size={16} />
          <input
            value={emailSearch}
            placeholder="搜索邮箱"
            onChange={(event) => setEmailSearch(event.target.value)}
            onKeyDown={(event) => event.key === 'Enter' && applySearchNow()}
          />
          {emailSearch ? (
            <button className="search-clear" type="button" aria-label="清除搜索" onClick={clearSearch}>
              ×
            </button>
          ) : null}
        </label>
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

      <section className="inset-group account-panel">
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
              </div>
            </div>
            {accounts.map((account) => {
              const status = statusLabel(account.status);
              const copied = copiedId === account.email_id;
              const checked = selectedSet.has(account.email_id);
              const abnormal = account.status !== 'active';
              return (
                <article key={account.email_id} className={`account-row ${checked ? 'is-checked' : ''}`}>
                  <label className="check-cell">
                    <input type="checkbox" checked={checked} onChange={() => toggleOne(account.email_id)} />
                  </label>
                  <div className="account-row-main">
                    <div className="account-row-id">
                      <span className={`status-dot tone-${status.tone}`} title={status.text} />
                      <strong>{account.email_id}</strong>
                      {abnormal ? <span className={`status-pill tone-${status.tone}`}>{status.text}</span> : null}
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
                        {copied ? '已复制' : '复制'}
                      </button>
                    ) : (
                      <span className="muted-line">无链接</span>
                    )}
                    <button className="ghost-btn" type="button" onClick={() => onOpenEmails(account.email_id)}>
                      看邮件
                    </button>
                    <RowMenu
                      emailId={account.email_id}
                      open={menuEmail === account.email_id}
                      onToggle={() => setMenuEmail((current) => (current === account.email_id ? '' : account.email_id))}
                      onEdit={(emailId) => {
                        setEditingEmail(emailId);
                        setEditOpen(true);
                        setMenuEmail('');
                      }}
                      onRefresh={refreshAccount}
                      onDelete={deleteAccount}
                    />
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      <PillPager page={page} pageSize={pageSize} total={total} unit="个账户" onChange={(next) => setPage(next)} />

      {batchPresence.mounted ? (
        <div className={`batch-bar ${batchPresence.leaving ? 'is-leaving' : ''}`} role="toolbar" aria-label="批量操作">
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
