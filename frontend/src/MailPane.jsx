import { useEffect, useMemo, useState } from 'react';
import { App, Empty } from 'antd';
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

function parseSender(fromEmail) {
  const raw = String(fromEmail || '').trim();
  if (!raw) return { name: '未知发件人', address: '', initial: '?' };
  const angled = raw.match(/^(.*)<([^>]+)>$/);
  if (angled) {
    const name = angled[1].replace(/["']/g, '').trim() || angled[2];
    return { name, address: angled[2].trim(), initial: name.slice(0, 1).toUpperCase() };
  }
  return { name: raw, address: raw.includes('@') ? raw : '', initial: raw.slice(0, 1).toUpperCase() };
}

function wrapEmailHtml(html) {
  const source = String(html || '');
  if (/<html[\s>]/i.test(source)) return source;
  return `<!doctype html><html><head><meta charset="utf-8"><style>
    html,body{margin:0;padding:0;background:#fff;color:#1d1d1f;font:15px/1.55 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;}
    img{max-width:100%;height:auto;}
    a{color:#007aff;}
  </style></head><body>${source}</body></html>`;
}

export function MailPane({
  detail,
  loading,
  emptyText = '正在打开最新邮件…',
  pinnedCode = '',
  pinnedLink = '',
}) {
  const { message } = App.useApp();
  const [tab, setTab] = useState('html');

  useEffect(() => {
    setTab(detail?.body_html ? 'html' : 'plain');
  }, [detail]);

  const codes = extractVerificationCodes(detail?.subject, detail?.body_plain, detail?.body_html);
  const links = extractVerificationLinks(detail?.body_html, detail?.body_plain);
  const sender = useMemo(() => parseSender(detail?.from_email), [detail?.from_email]);
  const distinctCodes = codes.filter((code) => code !== pinnedCode);
  const distinctLinks = links.filter((link) => link !== pinnedLink);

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
        <span className="sender-avatar" aria-hidden="true">
          {sender.initial}
        </span>
        <div className="sender-copy">
          <strong>{sender.name}</strong>
          {sender.address && sender.address !== sender.name ? <span>{sender.address}</span> : null}
        </div>
        <time>{formatEmailDate(detail.date)}</time>
      </div>
      {distinctCodes.length ? (
        <div className="inline-code-row">
          {distinctCodes.map((code) => (
            <button key={code} type="button" className="copy-pill inline-copy" onClick={() => handleCopy(code)}>
              <CopyIcon size={15} />
              复制 {code}
            </button>
          ))}
        </div>
      ) : null}
      {distinctLinks.length ? (
        <div className="verify-link-row">
          {distinctLinks.map((link) => (
            <a key={link} className="quiet-btn" href={link} target="_blank" rel="noreferrer">
              打开验证链接
            </a>
          ))}
        </div>
      ) : null}
      <div className="mail-view-toggle" role="tablist" aria-label="邮件显示方式">
        {detail.body_html ? (
          <button type="button" className={tab === 'html' ? 'is-active' : ''} onClick={() => setTab('html')}>
            邮件
          </button>
        ) : null}
        {detail.body_plain ? (
          <button type="button" className={tab === 'plain' ? 'is-active' : ''} onClick={() => setTab('plain')}>
            纯文本
          </button>
        ) : null}
      </div>
      {tab === 'html' && detail.body_html ? (
        <iframe title="email-html" className="email-html-frame" sandbox="" srcDoc={wrapEmailHtml(detail.body_html)} />
      ) : null}
      {tab === 'plain' && detail.body_plain ? <pre className="plain-email">{detail.body_plain}</pre> : null}
      {!detail.body_html && !detail.body_plain ? <p className="muted-line">这封邮件没有可显示的正文。</p> : null}
    </div>
  );
}
