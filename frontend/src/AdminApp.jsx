import { useEffect, useState } from 'react';
import { AccountsPage } from './pages/AccountsPage.jsx';
import { BrandMark } from './BrandMark.jsx';
import { ImportModal } from './ImportModal.jsx';
import { KeepAliveSettings } from './KeepAliveSettings.jsx';
import { MailDrawer } from './MailDrawer.jsx';
import { ThemeToggle } from './ThemeToggle.jsx';
import { useIsMobile } from './hooks.js';
import { LogoutIcon, PlusIcon } from './icons.jsx';

export function AdminApp() {
  const isMobile = useIsMobile();
  const [refreshKey, setRefreshKey] = useState(0);
  const [importOpen, setImportOpen] = useState(false);
  const [mailEmail, setMailEmail] = useState('');

  useEffect(() => {
    document.title = 'Zect Mail · 管理后台';
  }, []);

  return (
    <div className={`app-shell admin-shell ${isMobile ? 'is-mobile' : 'is-desktop'}`}>
      <header className="app-nav">
        <div className="app-nav-inner">
          <div className="brand-button as-static" aria-label="Zect Mail">
            <BrandMark size={isMobile ? 28 : 30} />
            <span className="brand-text">Zect Mail</span>
          </div>
          <div className="nav-tools">
            <KeepAliveSettings onRefreshAccounts={() => setRefreshKey((value) => value + 1)} />
            <button className="primary-capsule compact-capsule" type="button" onClick={() => setImportOpen(true)}>
              <PlusIcon size={15} />
              {isMobile ? '导入' : '导入账户'}
            </button>
            <ThemeToggle />
            <a className="icon-btn" href="/admin/auth/logout" aria-label="退出">
              <LogoutIcon />
            </a>
          </div>
        </div>
      </header>

      <main className="app-main admin-main">
        <div className="page-heading">
          <h1>账户</h1>
          <p>导入、复制快捷链接，并直接查看验证码邮件。</p>
        </div>
        <AccountsPage
          refreshKey={refreshKey}
          isMobile={isMobile}
          onOpenEmails={(emailId) => setMailEmail(emailId)}
          onRefresh={() => setRefreshKey((value) => value + 1)}
        />
      </main>

      <ImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImported={() => setRefreshKey((value) => value + 1)}
      />
      <MailDrawer emailId={mailEmail} open={Boolean(mailEmail)} onClose={() => setMailEmail('')} />
    </div>
  );
}
