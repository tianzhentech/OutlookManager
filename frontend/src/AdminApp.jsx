import { useEffect, useMemo, useState } from 'react';
import {
  InboxOutlined,
  LogoutOutlined,
  MailOutlined,
  PlusOutlined,
  UnorderedListOutlined,
} from '@ant-design/icons';
import { AccountsPage } from './pages/AccountsPage.jsx';
import { BatchAddPage } from './pages/BatchAddPage.jsx';
import { EmailsPage } from './pages/EmailsPage.jsx';
import { useIsMobile } from './hooks.js';

const NAV_ITEMS = [
  { path: '/accounts', name: '账户', icon: <UnorderedListOutlined /> },
  { path: '/add-account', name: '添加', icon: <PlusOutlined /> },
  { path: '/emails', name: '邮件', icon: <InboxOutlined /> },
];

function parseHash() {
  const hash = window.location.hash.replace(/^#/, '') || '/accounts';
  if (hash.startsWith('/emails/')) {
    return {
      pathname: '/emails',
      emailId: decodeURIComponent(hash.replace('/emails/', '')),
    };
  }
  if (hash === '/api-docs') {
    return { pathname: '/accounts', emailId: '' };
  }
  return {
    pathname: hash,
    emailId: '',
  };
}

function scrollAppToTop() {
  window.scrollTo(0, 0);
  document.documentElement.scrollTop = 0;
  document.body.scrollTop = 0;
}

function titleForRoute(pathname) {
  if (pathname === '/add-account') return '添加账户';
  if (pathname === '/emails') return '邮件';
  return '账户';
}

function subtitleForRoute(pathname) {
  if (pathname === '/add-account') return '按行导入一个或多个 Outlook 邮箱。';
  if (pathname === '/emails') return '查看、筛选并导出当前账户的邮件。';
  return '管理凭证、快捷链接和令牌刷新。';
}

export function AdminApp() {
  const isMobile = useIsMobile();
  const [route, setRouteState] = useState(parseHash);
  const [refreshKey, setRefreshKey] = useState(0);

  useEffect(() => {
    const syncRoute = () => {
      const next = parseHash();
      if ((window.location.hash.replace(/^#/, '') || '') === '/api-docs') {
        window.location.hash = '/accounts';
      }
      setRouteState(next);
    };
    const onHashChange = () => {
      syncRoute();
      scrollAppToTop();
    };
    window.addEventListener('hashchange', onHashChange);
    if ((window.location.hash.replace(/^#/, '') || '') === '/api-docs') {
      window.location.hash = '/accounts';
    }
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const navigate = (pathname, emailId = '') => {
    if (pathname === '/emails' && emailId) {
      window.location.hash = `/emails/${encodeURIComponent(emailId)}`;
    } else {
      window.location.hash = pathname;
    }
    scrollAppToTop();
  };

  const content = useMemo(() => {
    if (route.pathname === '/add-account') {
      return <BatchAddPage onDone={() => navigate('/accounts')} />;
    }
    if (route.pathname === '/emails') {
      return <EmailsPage emailId={route.emailId} onPickAccount={(emailId) => navigate('/emails', emailId)} />;
    }
    return (
      <AccountsPage
        refreshKey={refreshKey}
        onOpenEmails={(emailId) => navigate('/emails', emailId)}
        onRefresh={() => setRefreshKey((value) => value + 1)}
      />
    );
  }, [route, refreshKey]);

  return (
    <div className={`app-shell ${isMobile ? 'is-mobile' : 'is-desktop'}`}>
      <header className="app-nav">
        <div className="app-nav-inner">
          <button className="brand-button" type="button" onClick={() => navigate('/accounts')}>
            <span className="brand-mark">
              <MailOutlined />
            </span>
            <span className="brand-text">Outlook Manager</span>
          </button>
          {!isMobile ? (
            <nav className="desktop-nav" aria-label="后台导航">
              {NAV_ITEMS.map((item) => (
                <button
                  key={item.path}
                  type="button"
                  className={`desktop-nav-item ${route.pathname === item.path ? 'is-active' : ''}`}
                  onClick={() => navigate(item.path)}
                >
                  {item.icon}
                  <span>{item.name === '添加' ? '添加账户' : item.name === '账户' ? '邮箱账户' : '邮件查看'}</span>
                </button>
              ))}
            </nav>
          ) : null}
          <a className="nav-logout" href="/admin/auth/logout">
            <LogoutOutlined />
            <span>退出</span>
          </a>
        </div>
      </header>

      <main className="app-main">
        <div className="page-heading">
          <h1>{titleForRoute(route.pathname)}</h1>
          <p>{subtitleForRoute(route.pathname)}</p>
        </div>
        {content}
      </main>

      {isMobile ? (
        <nav className="tab-bar" aria-label="后台导航">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.path}
              type="button"
              className={`tab-bar-item ${route.pathname === item.path ? 'is-active' : ''}`}
              onClick={() => navigate(item.path)}
            >
              {item.icon}
              <span>{item.name}</span>
            </button>
          ))}
        </nav>
      ) : null}
    </div>
  );
}
