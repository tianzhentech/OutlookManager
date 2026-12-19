import { useEffect, useMemo, useState } from 'react';
import { App, Input, Progress, Select } from 'antd';
import { apiRequest } from './api.js';
import { CloseButton } from './CloseButton.jsx';
import { usePresence } from './hooks.js';
import { CheckIcon, CopyIcon } from './icons.jsx';
import { showToast } from './toast.js';
import { copyText, parseBatchAccountLine } from './utils.js';

const sampleData = `example1@outlook.com----password1----refresh_token_here_1----client_id_here_1
example2@outlook.com----password2----client_id_here_2----refresh_token_here_2
example3@outlook.com----password3----refresh_token_here_3----client_id_here_3`;

const authModeOptions = [
  { label: 'auto（自动识别）', value: 'auto' },
  { label: 'imap', value: 'imap' },
  { label: 'graph', value: 'graph' },
];

export function ImportModal({ open, onClose, onImported }) {
  const { message } = App.useApp();
  const [text, setText] = useState('');
  const [authMode, setAuthMode] = useState('auto');
  const [running, setRunning] = useState(false);
  const [results, setResults] = useState([]);
  const [quickLinksText, setQuickLinksText] = useState('');
  const [copiedAll, setCopiedAll] = useState(false);
  const [copiedLine, setCopiedLine] = useState('');
  const presence = usePresence(open, 220);

  const lines = useMemo(() => text.split('\n').map((line) => line.trim()).filter(Boolean), [text]);

  const resetAndClose = () => {
    if (running) return;
    onClose();
  };

  const handleCopy = async (value, successText) => {
    const next = String(value || '').trim();
    if (!next) {
      message.warning('没有可复制的快捷链接');
      return false;
    }
    const ok = await copyText(next);
    if (ok) showToast(successText || '已复制');
    else message.error('复制失败，请手动选择链接');
    return ok;
  };

  const runBatch = async () => {
    if (!lines.length) {
      message.warning('请输入账户信息');
      return;
    }
    const parsed = lines.map((line, index) => ({ index: index + 1, ...parseBatchAccountLine(line) }));
    const invalid = parsed.filter((item) => !item.ok);
    if (invalid.length) {
      message.error(`发现 ${invalid.length} 行格式错误：第 ${invalid.map((item) => item.index).join(', ')} 行`);
      return;
    }

    setRunning(true);
    setResults([]);
    setQuickLinksText('');
    try {
      const payload = await apiRequest('/accounts/import', {
        method: 'POST',
        body: JSON.stringify({ text, auth_mode: authMode }),
      });
      const nextResults = (payload.results || []).map((item, index) => ({
        key: `${item.email_id || 'row'}-${index}`,
        email: item.email_id,
        status: item.ok ? 'success' : 'error',
        message: item.message,
        quickLink: item.quick_link || '',
      }));
      setResults(nextResults);
      setQuickLinksText(payload.quick_links_text || nextResults.map((item) => item.quickLink).filter(Boolean).join('\n'));
      const successCount = payload.success_count ?? nextResults.filter((item) => item.status === 'success').length;
      const failCount = payload.failure_count ?? nextResults.length - successCount;
      if (successCount) {
        message.success(`导入完成：成功 ${successCount}，失败 ${failCount}`);
        onImported?.();
      } else {
        message.error('所有账户添加失败，请检查凭证');
      }
    } catch (error) {
      message.error(`导入失败：${error.message}`);
    } finally {
      setRunning(false);
    }
  };

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (event) => {
      if (event.key === 'Escape' && !running) onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, running, onClose]);

  if (!presence.mounted) return null;

  return (
    <div className={`sheet-backdrop ${presence.leaving ? 'is-leaving' : ''}`} onClick={resetAndClose}>
      <section className={`import-sheet ${presence.leaving ? 'is-leaving' : ''}`} role="dialog" aria-modal="true" aria-label="导入账户" onClick={(event) => event.stopPropagation()}>
        <header className="sheet-header">
          <div>
            <h2>导入账户</h2>
          </div>
          <CloseButton onClick={resetAndClose} />
        </header>

        {!results.length ? (
          <div className="stack-md">
            <label className="field-label">认证模式</label>
            <Select value={authMode} options={authModeOptions} onChange={setAuthMode} className="auth-mode-select" />
            <label className="field-label">账户数据</label>
            <Input.TextArea
              rows={10}
              value={text}
              onChange={(event) => setText(event.target.value)}
              placeholder={'邮箱----密码----刷新令牌----客户端ID\n或 邮箱----密码----客户端ID----刷新令牌'}
            />
            <div className="card-actions">
              <button className="quiet-btn" type="button" onClick={() => setText(sampleData)}>
                填入示例
              </button>
              <button className="primary-capsule" type="button" disabled={running} onClick={runBatch}>
                {running ? '正在导入…' : '开始导入'}
              </button>
            </div>
            {running ? <Progress percent={70} status="active" showInfo={false} /> : null}
          </div>
        ) : (
          <div className="stack-md">
            {quickLinksText ? (
              <button
                className={`primary-capsule copy-all-btn ${copiedAll ? 'is-copied' : ''}`}
                type="button"
                onClick={async () => {
                  const ok = await handleCopy(quickLinksText, '已复制全部快捷链接');
                  if (ok) {
                    setCopiedAll(true);
                    window.setTimeout(() => setCopiedAll(false), 1600);
                  }
                }}
              >
                {copiedAll ? '已复制全部链接' : '一键复制全部链接'}
              </button>
            ) : null}
            <div className="result-list inset-group">
              {results.map((row) => (
                <article key={row.key} className="result-card compact-result">
                  <div className="result-card-top">
                    <strong>{row.email || '未知邮箱'}</strong>
                    <span className={`status-pill ${row.status === 'success' ? 'tone-success' : 'tone-danger'}`}>
                      {row.status === 'success' ? '成功' : '失败'}
                    </span>
                  </div>
                  {row.quickLink ? (
                    <>
                      <code className="quick-link-line">{row.quickLink}</code>
                      <button
                        className={`copy-pill ${copiedLine === row.quickLink ? 'is-copied' : ''}`}
                        type="button"
                        onClick={async () => {
                          const ok = await handleCopy(row.quickLink, '快捷链接已复制');
                          if (ok) {
                            setCopiedLine(row.quickLink);
                            window.setTimeout(() => setCopiedLine(''), 1600);
                          }
                        }}
                      >
                        {copiedLine === row.quickLink ? <CheckIcon size={16} /> : <CopyIcon size={16} />}
                        {copiedLine === row.quickLink ? '已复制' : '复制此链接'}
                      </button>
                    </>
                  ) : (
                    <p className="muted-line">{row.message}</p>
                  )}
                </article>
              ))}
            </div>
            <div className="card-actions">
              <button
                className="quiet-btn"
                type="button"
                onClick={() => {
                  setResults([]);
                  setQuickLinksText('');
                  setText('');
                }}
              >
                继续导入
              </button>
              <button className="primary-capsule" type="button" onClick={resetAndClose}>
                完成
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
