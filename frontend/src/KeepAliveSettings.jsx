import { useEffect, useRef, useState } from 'react';
import { App, InputNumber, Select, Switch } from 'antd';
import { apiRequest } from './api.js';
import { usePresence } from './hooks.js';
import { ClockIcon } from './icons.jsx';
import { formatDateTime } from './utils.js';

export function KeepAliveSettings({ onRefreshAccounts }) {
  const { message, modal } = App.useApp();
  const wrapRef = useRef(null);
  const [open, setOpen] = useState(false);
  const popover = usePresence(open, 160);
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

  useEffect(() => {
    if (!open) return undefined;
    const onPointer = (event) => {
      if (!wrapRef.current?.contains(event.target)) setOpen(false);
    };
    const onKey = (event) => {
      if (event.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onPointer);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onPointer);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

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
      message.success('自动保活设置已保存');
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

  const enabled = Boolean(settings?.enabled);

  return (
    <div className="keepalive-wrap" ref={wrapRef}>
      <button
        className={`keepalive-pill ${enabled ? 'is-on' : ''}`}
        type="button"
        aria-label={enabled ? '自动保活：已开启' : '自动保活：已关闭'}
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
      >
        <ClockIcon size={16} />
        <span>保活</span>
        <i className={`keepalive-dot ${enabled ? 'is-on' : ''}`} />
      </button>
      {popover.mounted ? (
        <div className={`keepalive-popover ${popover.leaving ? 'is-leaving' : ''}`} role="dialog" aria-label="自动保活设置">
          <div className="inset-row">
            <div>
              <strong>定时刷新 RT</strong>
              <p>
                {enabled
                  ? `下次 ${formatDateTime(settings.next_run_at, '未计划')}`
                  : `已关闭 · 上次 ${formatDateTime(settings?.last_run_at, '暂无')}`}
              </p>
            </div>
            <Switch
              checked={enabled}
              onChange={(checked) => setSettings((value) => ({ ...(value || {}), enabled: checked }))}
            />
          </div>
          <div className="settings-inline keepalive-interval">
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
          <div className="card-actions">
            <button className="quiet-btn" type="button" onClick={updateSettings} disabled={saving}>
              保存
            </button>
            <button className="quiet-btn" type="button" onClick={refreshAll} disabled={refreshing}>
              全部刷新 RT
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
