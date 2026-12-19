import { useEffect, useState } from 'react';
import { App, Empty, Segmented } from 'antd';
import { CopyIcon } from './icons.jsx';
import { copyText, extractVerificationCodes, extractVerificationLinks, formatEmailDate } from './utils.js';

export function friendlyMailError(error) {
  const text = String(error?.message || error || '');
  if (/401|invalid_grant|unauthorized|MailPWD|密码/i.test(text)) {
    return '无法读取这个邮箱，请检查账户凭证后重试。';
  }
  return '暂时无法加载邮件，请稍后重试。';
}

export function CodeBanner({ codes, onCopy }) {
  if (!codes.length) return null;
  return (
    <div className="code-banner">
      <span>验证码</span>
      <div className="code-chip-row">
        {codes.map((code) => (
          <button key={code} type="button" className="code-chip" onClick={() => onCopy(code)}>
            <strong>{code}</strong>
            <CopyIcon size={16} />
          </button>
        ))}
      </div>
    </div>
  );
}

export function MailPane({ detail, loading, emptyText = '正在打开最新邮件…' }) {
  const { message } = App.useApp();
  const [tab, setTab] = useState('html');

  useEffect(() => {
    setTab(detail?.body_html ? 'html' : 'plain');
  }, [detail]);

  const codes = extractVerificationCodes(detail?.subject, detail?.body_plain, detail?.body_html);
  const links = extractVerificationLinks(detail?.body_html, detail?.body_plain);

  const handleCopy = async (value) => {
    const ok = await copyText(value);
    if (ok) message.success('已复制');
    else message.error('复制失败');
  };

  if (loading) {
    return <div className="mail-pane-empty">正在打开邮件…</div>;
  }

  if (!detail) {
    return (
      <div className="mail-pane-empty">
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={emptyText} />
      </div>
    );
  }

  return (
    <div className="mail-pane">
      <h2>{detail.subject || '(无主题)'}</h2>
      <div className="mail-pane-meta">
        <div>
          <span>发件人</span>
          <strong>{detail.from_email || '-'}</strong>
        </div>
        <div>
          <span>时间</span>
          <strong>{formatEmailDate(detail.date)}</strong>
        </div>
      </div>
      <CodeBanner codes={codes} onCopy={handleCopy} />
      {links.length ? (
        <div className="verify-link-row">
          {links.map((link) => (
            <a key={link} className="quiet-btn" href={link} target="_blank" rel="noreferrer">
              打开验证链接
            </a>
          ))}
        </div>
      ) : null}
      <Segmented
        value={tab}
        onChange={setTab}
        options={[
          detail.body_html ? { label: '邮件', value: 'html' } : null,
          detail.body_plain ? { label: '纯文本', value: 'plain' } : null,
        ].filter(Boolean)}
      />
      {tab === 'html' && detail.body_html ? (
        <iframe title="email-html" className="email-html-frame" sandbox="" srcDoc={detail.body_html} />
      ) : null}
      {tab === 'plain' && detail.body_plain ? <pre className="plain-email">{detail.body_plain}</pre> : null}
      {!detail.body_html && !detail.body_plain ? <p className="muted-line">这封邮件没有可显示的正文。</p> : null}
    </div>
  );
}
