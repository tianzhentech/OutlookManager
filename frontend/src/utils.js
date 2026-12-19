import dayjs from 'dayjs';

export function formatDateTime(value, fallback = '未获取') {
  if (!value) return fallback;
  const parsed = dayjs(value);
  return parsed.isValid() ? parsed.format('YYYY-MM-DD HH:mm:ss') : '时间无效';
}

export function formatEmailDate(value) {
  if (!value) return '未知时间';
  const parsed = dayjs(value);
  if (!parsed.isValid()) return '时间无效';

  const now = dayjs();
  if (parsed.isSame(now, 'day')) return parsed.format('HH:mm');
  if (parsed.isSame(now.subtract(1, 'day'), 'day')) return `昨天 ${parsed.format('HH:mm')}`;
  if (now.diff(parsed, 'day') < 7) return `${now.diff(parsed, 'day')}天前`;
  return parsed.format(parsed.isSame(now, 'year') ? 'MM月DD日' : 'YYYY年MM月DD日');
}

export function formatRelativeTime(value) {
  if (!value) return '未知时间';
  const parsed = dayjs(value);
  if (!parsed.isValid()) return '时间无效';
  const seconds = Math.max(0, dayjs().diff(parsed, 'second'));
  if (seconds < 20) return '刚刚';
  if (seconds < 60) return `${seconds}秒前`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}分钟前`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24 && parsed.isSame(dayjs(), 'day')) return `${hours}小时前`;
  return formatEmailDate(value);
}

function senderInitial(value) {
  const text = String(value || '').trim();
  const match = text.match(/[A-Za-z0-9\u4e00-\u9fff]/);
  return (match ? match[0] : text.slice(0, 1) || '?').toUpperCase();
}

function cleanSenderName(value) {
  return String(value || '')
    .replace(/^["']+|["']+$/g, '')
    .replace(/["']/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export function parseSender(fromEmail) {
  const raw = String(fromEmail || '')
    .replace(/\s+/g, ' ')
    .trim();
  if (!raw) return { name: '未知发件人', address: '', initial: '?' };

  const angled = raw.match(/^(.*)<([^>]+)>\s*$/);
  if (angled) {
    const address = angled[2].trim();
    const name = cleanSenderName(angled[1]) || address;
    return { name, address, initial: senderInitial(name) };
  }

  const truncated = raw.match(/^(.*)<([^>]*)$/);
  if (truncated) {
    const address = truncated[2].replace(/[>\s]+$/g, '').trim();
    const name = cleanSenderName(truncated[1]) || address || raw;
    return { name, address, initial: senderInitial(name) };
  }

  if (raw.includes('@')) {
    return { name: raw, address: raw, initial: senderInitial(raw) };
  }
  return { name: raw, address: '', initial: senderInitial(raw) };
}

export function formatUpdatedAgo(timestamp) {
  if (!timestamp) return '尚未更新';
  const seconds = Math.max(0, Math.round((Date.now() - timestamp) / 1000));
  if (seconds < 8) return '刚刚更新';
  if (seconds < 60) return `${seconds}秒前更新`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}分钟前更新`;
  return '较早更新';
}

export function normalizeTags(tags) {
  if (Array.isArray(tags)) {
    return tags.map((tag) => String(tag).trim()).filter(Boolean);
  }
  return String(tags || '')
    .split(',')
    .map((tag) => tag.trim())
    .filter(Boolean);
}

export function isGuid(value) {
  return /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(
    value,
  );
}

export function looksLikeRefreshToken(value) {
  if (!value) return false;
  return value.startsWith('M.') || value.length > 40;
}

export function parseWebPathname(pathname) {
  const rawPath = String(pathname || '').replace(/^\/web\//, '');
  const detailMarker = '/detail/';
  const detailIndex = rawPath.indexOf(detailMarker);
  const credentialPath = detailIndex >= 0 ? rawPath.slice(0, detailIndex) : rawPath;
  const messageId = detailIndex >= 0 ? rawPath.slice(detailIndex + detailMarker.length) : '';
  return {
    credentialPath,
    messageId,
  };
}

export function parseBatchAccountLine(line) {
  const normalized = String(line || '').replace(/^\uFEFF/, '');
  const parts = normalized.split('----').map((part) => part.trim());
  if (parts.length !== 4 || parts.some((part) => !part)) {
    return {
      ok: false,
      message: '格式错误：应为 邮箱----密码----刷新令牌----客户端ID 或 邮箱----密码----客户端ID----刷新令牌',
    };
  }

  const [email, password, third, fourth] = parts;
  let refreshToken = third;
  let clientId = fourth;
  let format = 'refresh-client';

  const thirdIsGuid = isGuid(third);
  const fourthIsGuid = isGuid(fourth);

  if (thirdIsGuid && !fourthIsGuid) {
    clientId = third;
    refreshToken = fourth;
    format = 'client-refresh';
  } else if (!thirdIsGuid && fourthIsGuid) {
    refreshToken = third;
    clientId = fourth;
  } else if (!looksLikeRefreshToken(third) && looksLikeRefreshToken(fourth)) {
    clientId = third;
    refreshToken = fourth;
    format = 'client-refresh';
  }

  return {
    ok: true,
    email,
    password,
    refreshToken,
    clientId,
    format,
  };
}

export function parseQuickRetrievalTarget(raw) {
  const text = String(raw || '').trim();
  if (!text) return null;

  const asPath = (value) => {
    const next = String(value || '').trim();
    if (next.startsWith('/key=') || next.startsWith('/web/')) return next;
    if (next.startsWith('key=')) return `/${next}`;
    return null;
  };

  try {
    if (/^https?:\/\//i.test(text)) {
      const url = new URL(text);
      if (url.pathname.startsWith('/key=') || url.pathname.startsWith('/web/')) {
        return url.href;
      }
    }
  } catch (_error) {
    // Fall through to relative path parsing.
  }

  return asPath(text);
}

export function parseCredentialPaste(raw) {
  const text = String(raw || '').trim();
  if (!text) return null;

  const emailMatch = text.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
  if (!emailMatch) return null;
  const email = emailMatch[0];
  const rest = text.slice(emailMatch.index + email.length).trim();
  if (!rest) return null;

  const separators = ['----', '|', ':', ' '];
  for (const separator of separators) {
    if (rest.startsWith(separator)) {
      const password = rest.slice(separator.length).trim();
      if (password) return { email, password };
    }
  }

  if (text.startsWith(email) && rest) {
    return { email, password: rest.replace(/^[:|\s-]+/, '').trim() };
  }
  return null;
}

export async function copyText(value) {
  const text = String(value || '');
  if (!text) return false;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_error) {
      // Fall through to the legacy path used by some mobile browsers.
    }
  }

  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.style.position = 'fixed';
  area.style.left = '-9999px';
  document.body.appendChild(area);
  area.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch (_error) {
    ok = false;
  }
  document.body.removeChild(area);
  return ok;
}

function stripHtml(value) {
  return String(value || '')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

function looksLikeOtp(code) {
  const value = String(code || '');
  if (!/^[A-Z0-9]{4,8}$/i.test(value)) return false;
  if (/^\d{4}$/.test(value) && Number(value) >= 1900 && Number(value) <= 2100) return false;
  if (/^\d+$/.test(value)) return value.length >= 4 && value.length <= 8;
  return /\d/.test(value);
}

export function extractVerificationCodes(...sources) {
  const text = sources
    .filter(Boolean)
    .map((item) => stripHtml(item))
    .join('\n');
  if (!text.trim()) return [];

  const found = [];
  const seen = new Set();
  const push = (code) => {
    const next = String(code || '').trim();
    if (!looksLikeOtp(next) || seen.has(next.toUpperCase())) return;
    seen.add(next.toUpperCase());
    found.push(next);
  };

  const labeled =
    /(?:验证码|校验码|动态码|确认码|安全码|verification code|one[-\s]?time(?:\s+password)?|\botp\b|\bcode\b)[^\dA-Za-z]{0,18}([A-Z0-9]{4,8})/gi;

  let match = labeled.exec(text);
  while (match) {
    push(match[1]);
    match = labeled.exec(text);
  }

  if (!found.length) {
    const subjectLike = stripHtml(sources[0] || '');
    const labeledSubject = subjectLike.match(/\b([A-Z0-9]{4,8})\b/i);
    const sixDigit = subjectLike.match(/\b(\d{6})\b/);
    if (sixDigit) push(sixDigit[1]);
    else if (labeledSubject && /验证|verif|code|otp|确认/i.test(subjectLike)) {
      push(labeledSubject[1]);
    }
  }

  if (!found.length) {
    const matcher = /\b(\d{4,8})\b/g;
    let standalone = matcher.exec(text);
    while (standalone) {
      const code = standalone[1];
      const yearLike = code.length === 4 && Number(code) >= 1900 && Number(code) <= 2100;
      const window = text.slice(Math.max(0, standalone.index - 28), standalone.index);
      if (!yearLike && /(?:验证码|校验码|动态码|确认码|安全码|verification code|one[-\s]?time(?:\s+password)?|\botp\b|\bcode\b)\s*(?:is|为|:|：)?\s*$/i.test(window)) {
        push(code);
      }
      standalone = matcher.exec(text);
    }
  }

  return found.slice(0, 3);
}

export function extractVerificationLinks(...sources) {
  const html = sources.filter(Boolean).map((item) => String(item)).join('\n');
  const text = stripHtml(html);
  const found = [];
  const seen = new Set();
  const pattern = /https?:\/\/[^\s"'<>]+/gi;
  const candidates = [...(html.match(pattern) || []), ...(text.match(pattern) || [])];

  candidates.forEach((raw) => {
    const url = raw.replace(/[),.;]+$/, '');
    if (seen.has(url)) return;
    if (!/(verify|confirm|activate|validation|magic|otp|auth\/|email-verification|confirm-email)/i.test(url)) {
      return;
    }
    seen.add(url);
    found.push(url);
  });

  return found.slice(0, 3);
}

export function snippetFromDetail(detail, fallback = '') {
  const plain = stripHtml(detail?.body_plain || '');
  const html = stripHtml(detail?.body_html || '');
  const text = plain || html || String(fallback || '');
  return text.slice(0, 96);
}

export function pickLatestAction(emails, detailsById = {}) {
  for (const email of emails || []) {
    const detail = detailsById[email.message_id] || {};
    const codes = extractVerificationCodes(email.subject, detail.body_plain, detail.body_html);
    if (codes.length) {
      return {
        kind: 'code',
        value: codes[0],
        email,
      };
    }
    const links = extractVerificationLinks(detail.body_html, detail.body_plain, email.subject);
    if (links.length) {
      return {
        kind: 'link',
        value: links[0],
        email,
      };
    }
  }
  return null;
}

export function isCredentialMailError(error) {
  const text = String(error?.message || error || '');
  return /HTTP 401|HTTP 404|MailPWD|密码|凭证|unauthorized|未找到|invalid_grant/i.test(text);
}

export function downloadText(filename, content, type = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function csvCell(value) {
  let text = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  return `"${text.replace(/"/g, '""')}"`;
}

export function emailCsv(emails) {
  const headers = ['主题', '发件人', '日期', '文件夹', '是否已读', '是否有附件'];
  const rows = emails.map((email) => [
    email.subject || '',
    email.from_email || '',
    email.date || '',
    email.folder || '',
    email.is_read ? '已读' : '未读',
    email.has_attachments ? '有附件' : '无附件',
  ]);

  return [headers, ...rows].map((row) => row.map((cell) => csvCell(cell)).join(',')).join('\n');
}
