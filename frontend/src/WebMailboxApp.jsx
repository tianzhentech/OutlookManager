import { useMemo } from 'react';
import { QuickMailbox } from './QuickMailbox.jsx';
import { ThemeToggle } from './ThemeToggle.jsx';
import { useIsMobile } from './hooks.js';
import { EnvelopeIcon } from './icons.jsx';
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

  return (
    <div className={`app-shell mailbox-shell ${isMobile ? 'is-mobile' : 'is-desktop'}`}>
      <header className="app-nav">
        <div className="app-nav-inner">
          <div className="brand-button as-static">
            <span className="brand-mark">
              <EnvelopeIcon size={16} />
            </span>
            <span className="brand-text">快捷取件</span>
          </div>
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
          titleFallback={route.mode === 'key' ? '快捷取件' : 'Outlook 邮箱'}
        />
      </main>
    </div>
  );
}
