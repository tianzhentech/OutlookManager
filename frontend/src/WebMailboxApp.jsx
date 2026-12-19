import { useEffect, useMemo } from 'react';
import { BrandMark } from './BrandMark.jsx';
import { QuickMailbox } from './QuickMailbox.jsx';
import { ThemeToggle } from './ThemeToggle.jsx';
import { useIsMobile } from './hooks.js';
import { parseWebPathname } from './utils.js';

function parseMailboxRoute() {
  const pathname = window.location.pathname;
  const params = new URLSearchParams(window.location.search);

  if (pathname.startsWith('/web/')) {
    const parsed = parseWebPathname(pathname);
    return {
      mode: 'legacy',
      credentialPath: parsed.credentialPath,
      accessKey: '',
      mailPwd: '',
    };
  }

  const keyMatch = pathname.match(/^\/key=([^/]+)/);
  if (keyMatch) {
    return {
      mode: 'key',
      credentialPath: '',
      accessKey: keyMatch[1],
      mailPwd: params.get('MailPWD') || '',
    };
  }

  return {
    mode: 'legacy',
    credentialPath: '',
    accessKey: '',
    mailPwd: '',
  };
}

function buildMailboxApi(route, suffix, extraParams = {}) {
  const params = new URLSearchParams();
  Object.entries(extraParams).forEach(([key, value]) => {
    if (value !== undefined && value !== null && String(value) !== '') {
      params.set(key, String(value));
    }
  });
  if (route.mode === 'key') {
    params.set('MailPWD', route.mailPwd || '');
    const query = params.toString();
    return `/key=${encodeURIComponent(route.accessKey)}${suffix}${query ? `?${query}` : ''}`;
  }
  const query = params.toString();
  return `/web/${encodeURIComponent(route.credentialPath)}${suffix}${query ? `?${query}` : ''}`;
}

export function WebMailboxApp() {
  const isMobile = useIsMobile();
  const route = useMemo(() => parseMailboxRoute(), []);

  const listRequest = useMemo(
    () =>
      ({ folder, page, pageSize, refresh }) =>
        buildMailboxApi(route, '/messages', {
          folder,
          page,
          page_size: pageSize,
          refresh: refresh ? 'true' : '',
        }),
    [route],
  );

  const detailRequest = useMemo(
    () => (messageId) => buildMailboxApi(route, `/message/${encodeURIComponent(messageId)}`),
    [route],
  );

  useEffect(() => {
    document.title = 'Zect Mail · 快捷取件';
  }, []);

  return (
    <div className={`app-shell mailbox-shell ${isMobile ? 'is-mobile' : 'is-desktop'}`}>
      <header className="app-nav">
        <div className="app-nav-inner">
          <a className="brand-button" href="/" aria-label="Zect Mail">
            <BrandMark size={isMobile ? 28 : 30} />
            <span className="brand-text">Zect Mail</span>
          </a>
          <div className="nav-tools">
            <ThemeToggle />
            <a className="quiet-btn" href="/">
              切换邮箱
            </a>
          </div>
        </div>
      </header>

      <main className="app-main mailbox-main">
        <QuickMailbox
          isMobile={isMobile}
          listRequest={listRequest}
          detailRequest={detailRequest}
          titleFallback={route.mode === 'key' ? '快捷取件' : '邮箱'}
        />
      </main>
    </div>
  );
}
