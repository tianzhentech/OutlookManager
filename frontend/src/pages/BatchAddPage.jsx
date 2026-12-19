import { useMemo, useState } from 'react';
import { CopyOutlined } from '@ant-design/icons';
import { App, Button, Input, Progress, Select } from 'antd';
import { apiRequest } from '../api.js';
import { copyText, parseBatchAccountLine } from '../utils.js';

const sampleData = `example1@outlook.com----password1----refresh_token_here_1----client_id_here_1
example2@outlook.com----password2----client_id_here_2----refresh_token_here_2
example3@outlook.com----password3----refresh_token_here_3----client_id_here_3`;

const authModeOptions = [
  { label: 'auto（自动识别）', value: 'auto' },
  { label: 'imap', value: 'imap' },
  { label: 'graph', value: 'graph' },
];

export function BatchAddPage({ onDone }) {
  const { message } = App.useApp();
  const [text, setText] = useState('');
  const [authMode, setAuthMode] = useState('auto');
  const [running, setRunning] = useState(false);
  const [current, setCurrent] = useState(0);
  const [results, setResults] = useState([]);
  const [quickLinksText, setQuickLinksText] = useState('');

  const lines = useMemo(() => text.split('\n').map((line) => line.trim()).filter(Boolean), [text]);
  const percent = lines.length ? Math.round((current / lines.length) * 100) : 0;

  const validate = () => {
    if (!lines.length) {
      message.warning('请先输入账户信息');
      return;
    }

    const parsed = lines.map((line, index) => ({ index: index + 1, ...parseBatchAccountLine(line) }));
    const invalid = parsed.filter((item) => !item.ok);
    if (!invalid.length) {
      const clientRefreshCount = parsed.filter((item) => item.format === 'client-refresh').length;
      message.success(`格式验证通过：${parsed.length} 个账户，客户端ID在前 ${clientRefreshCount} 个`);
    } else {
      message.error(`发现 ${invalid.length} 行格式错误：第 ${invalid.map((item) => item.index).join(', ')} 行`);
    }
  };

  const handleCopy = async (value, successText) => {
    const next = String(value || '').trim();
    if (!next) {
      message.warning('没有可复制的快捷链接');
      return;
    }
    const ok = await copyText(next);
    if (ok) message.success(successText || '快捷链接已复制');
    else message.error('复制失败，请手动选择链接');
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
    setCurrent(0);
    setResults([]);
    setQuickLinksText('');
    try {
      const payload = await apiRequest('/accounts/import', {
        method: 'POST',
        body: JSON.stringify({
          text,
          auth_mode: authMode,
        }),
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
      setCurrent(lines.length);
      const successCount = payload.success_count ?? nextResults.filter((item) => item.status === 'success').length;
      const failCount = payload.failure_count ?? nextResults.length - successCount;
      if (successCount) {
        message.success(`添加完成：成功 ${successCount}，失败 ${failCount}`);
      } else {
        message.error('所有账户添加失败，请检查凭证');
      }
    } catch (error) {
      message.error(`导入失败：${error.message}`);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="stack-lg">
      <section className="surface-card form-card">
        <p className="lead-copy">
          每行一个账户，单行和多行都可以。支持两种格式：邮箱----密码----刷新令牌----客户端ID，或
          邮箱----密码----客户端ID----刷新令牌。导入成功后会直接给出 /key=&lt;key&gt;?MailPWD=&lt;邮箱密码&gt; 快捷链接。
        </p>
        <label className="field-label">认证模式</label>
        <Select
          value={authMode}
          options={authModeOptions}
          onChange={setAuthMode}
          className="auth-mode-select"
          popupMatchSelectWidth
        />
        <label className="field-label">账户数据</label>
        <Input.TextArea rows={12} value={text} onChange={(event) => setText(event.target.value)} placeholder={sampleData} />
        <div className="card-actions wrap">
          <Button onClick={() => setText(sampleData)}>填入示例</Button>
          <Button onClick={validate}>验证格式</Button>
          <Button type="primary" loading={running} onClick={runBatch}>
            开始添加
          </Button>
          <Button onClick={onDone}>返回列表</Button>
        </div>
      </section>

      {running || results.length ? (
        <section className="surface-card">
          <Progress percent={percent} status={running ? 'active' : 'normal'} />
          <p className="muted-line">
            已处理 {current} / {lines.length}
          </p>
          {quickLinksText ? (
            <div className="quick-link-panel">
              <div className="quick-link-panel-head">
                <strong>快捷链接</strong>
                <Button icon={<CopyOutlined />} onClick={() => handleCopy(quickLinksText, '已复制全部快捷链接')}>
                  一键复制全部
                </Button>
              </div>
              <Input.TextArea readOnly value={quickLinksText} autoSize={{ minRows: 3, maxRows: 8 }} />
            </div>
          ) : null}
          <div className="result-list">
            {results.map((row) => (
              <article key={row.key} className="result-card">
                <div className="result-card-top">
                  <strong>{row.email || '未知邮箱'}</strong>
                  <span className={`status-pill ${row.status === 'success' ? 'tone-success' : 'tone-danger'}`}>
                    {row.status === 'success' ? '成功' : '失败'}
                  </span>
                </div>
                <p>{row.message}</p>
                {row.quickLink ? (
                  <div className="quick-link-inline">
                    <code>{row.quickLink}</code>
                    <Button icon={<CopyOutlined />} onClick={() => handleCopy(row.quickLink, '快捷链接已复制')}>
                      复制
                    </Button>
                  </div>
                ) : null}
              </article>
            ))}
          </div>
        </section>
      ) : null}
    </div>
  );
}
