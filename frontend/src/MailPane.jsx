import { useEffect, useMemo, useRef, useState } from 'react';
import { App, Empty } from 'antd';
import { CopyIcon } from './icons.jsx';
import { showToast } from './toast.js';
import { copyText, extractVerificationCodes, extractVerificationLinks, formatEmailDate, parseSender } from './utils.js';

export function friendlyMailError(error) {
  const text = String(error?.message || error || '');
  if (/401|invalid_grant|unauthorized|MailPWD|密码/i.test(text)) {
    return '无法读取这个邮箱，请检查账户凭证后重试。';
  }
  if (/timed out|timeout|超时|504|AbortError|aborted/i.test(text) || error?.name === 'AbortError') {
    return '加载邮件超时，请重试。';
  }
  return '暂时无法加载邮件，请稍后重试。';
}

const EMAIL_FRAME_CSS = `
  html,body{margin:0;padding:0;height:auto!important;min-height:0!important;background:#fff;color:#1d1d1f;font:15px/1.55 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;overflow-x:hidden;}
  body{padding:20px 24px;box-sizing:border-box;}
  img{max-width:100%;height:auto;}
  a{color:#007aff;}
  html{scrollbar-width:thin;scrollbar-color:transparent transparent;}
  html:hover,html:focus-within{scrollbar-color:rgba(0,0,0,.16) transparent;}
  ::-webkit-scrollbar{width:6px;height:6px;}
  ::-webkit-scrollbar-track,::-webkit-scrollbar-corner{background:transparent;}
  ::-webkit-scrollbar-thumb{background:transparent;border-radius:999px;}
  html:hover::-webkit-scrollbar-thumb,html:focus-within::-webkit-scrollbar-thumb{background:rgba(0,0,0,.16);}
  ::-webkit-scrollbar-thumb:hover{background:rgba(0,0,0,.28);}
`;

function injectFrameStyle(html) {
  const style = `<style data-zect-frame>${EMAIL_FRAME_CSS}</style>`;
  if (/<head[\s>]/i.test(html)) return html.replace(/<head([^>]*)>/i, `<head$1>${style}`);
  if (/<html[\s>]/i.test(html)) return html.replace(/<html([^>]*)>/i, `<html$1><head>${style}</head>`);
  return `<!doctype html><html><head><meta charset="utf-8">${style}</head><body>${html}</body></html>`;
}

export function wrapEmailHtml(html) {
  return injectFrameStyle(String(html || ''));
}

function measureFrameHeight(iframe) {
  const doc = iframe?.contentDocument;
  if (!doc?.body) return 0;
  const html = doc.documentElement;
  const body = doc.body;
  const previous = iframe.style.height;
  iframe.style.height = '0px';
  const next = Math.max(
    body.scrollHeight || 0,
    body.offsetHeight || 0,
    html?.scrollHeight || 0,
    html?.offsetHeight || 0,
  );
  iframe.style.height = previous;
  return next;
}

function EmailHtmlFrame({ html }) {
  const iframeRef = useRef(null);
  const [height, setHeight] = useState(420);

  useEffect(() => {
    const iframe = iframeRef.current;
    if (!iframe) return undefined;

    let observer;
    let cancelled = false;
    const imageCleanups = [];

    const resize = () => {
      if (cancelled) return;
      const next = measureFrameHeight(iframe);
      if (next > 0) setHeight(Math.max(next, 160));
    };

    const bindDocument = () => {
      observer?.disconnect();
      imageCleanups.splice(0).forEach((stop) => stop());
      const doc = iframe.contentDocument;
      if (!doc) return;
      resize();
      observer = new ResizeObserver(resize);
      if (doc.documentElement) observer.observe(doc.documentElement);
      if (doc.body) observer.observe(doc.body);
      Array.from(doc.images || []).forEach((img) => {
        if (img.complete) return;
        const onReady = () => resize();
        img.addEventListener('load', onReady);
        img.addEventListener('error', onReady);
        imageCleanups.push(() => {
          img.removeEventListener('load', onReady);
          img.removeEventListener('error', onReady);
        });
      });
    };

    iframe.addEventListener('load', bindDocument);
    if (iframe.contentDocument?.readyState === 'complete') bindDocument();

    return () => {
      cancelled = true;
      iframe.removeEventListener('load', bindDocument);
      observer?.disconnect();
      imageCleanups.splice(0).forEach((stop) => stop());
    };
  }, [html]);

  return (
    <iframe
      ref={iframeRef}
      title="email-html"
      className="email-html-frame"
      sandbox="allow-same-origin"
      srcDoc={wrapEmailHtml(html)}
      style={{ height: `${height}px` }}
    />
  );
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
  const canToggle = Boolean(detail?.body_html && detail?.body_plain);

  const handleCopy = async (value) => {
    const ok = await copyText(value);
    if (ok) showToast('已复制');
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
    <div className="mail-pane" key={detail.message_id || detail.subject}>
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
        {canToggle ? (
          <button
            type="button"
            className="mail-format-toggle"
            onClick={() => setTab((current) => (current === 'html' ? 'plain' : 'html'))}
          >
            {tab === 'html' ? '纯文本' : '富文本'}
          </button>
        ) : null}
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
      {tab === 'html' && detail.body_html ? <EmailHtmlFrame html={detail.body_html} /> : null}
      {tab === 'plain' && detail.body_plain ? <pre className="plain-email">{detail.body_plain}</pre> : null}
      {!detail.body_html && !detail.body_plain ? <p className="muted-line">这封邮件没有可显示的正文。</p> : null}
    </div>
  );
}
