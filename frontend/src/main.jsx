import React, { useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { App as AntApp, ConfigProvider, theme as antTheme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import dayjs from 'dayjs';
import 'dayjs/locale/zh-cn';
import 'antd/dist/reset.css';
import './styles.css';
import { AdminApp } from './AdminApp.jsx';
import { ToastHost } from './ToastHost.jsx';
import { WebMailboxApp } from './WebMailboxApp.jsx';
import { applyTheme, getStoredTheme, resolveTheme } from './theme.js';

dayjs.locale('zh-cn');

const mailboxPath = window.location.pathname;
const RootApp = mailboxPath.startsWith('/web/') || mailboxPath.startsWith('/key=') ? WebMailboxApp : AdminApp;

function ThemedRoot() {
  const [resolved, setResolved] = useState(() => resolveTheme());

  useEffect(() => {
    applyTheme(getStoredTheme());
    const sync = () => setResolved(resolveTheme());
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    window.addEventListener('storage', sync);
    media.addEventListener('change', sync);
    const observer = new MutationObserver(sync);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    return () => {
      window.removeEventListener('storage', sync);
      media.removeEventListener('change', sync);
      observer.disconnect();
    };
  }, []);

  const isDark = resolved === 'dark';
  const themeConfig = useMemo(
    () => ({
      algorithm: isDark ? antTheme.darkAlgorithm : antTheme.defaultAlgorithm,
      token: {
        colorPrimary: isDark ? '#0A84FF' : '#007AFF',
        colorInfo: isDark ? '#0A84FF' : '#007AFF',
        colorSuccess: isDark ? '#30D158' : '#34C759',
        colorWarning: isDark ? '#FF9F0A' : '#FF9500',
        colorError: isDark ? '#FF453A' : '#FF3B30',
        colorText: isDark ? '#F5F5F7' : '#1D1D1F',
        colorTextSecondary: isDark ? '#C7C7CC' : '#515154',
        colorBgLayout: isDark ? '#09090B' : '#F5F5F7',
        colorBgContainer: isDark ? '#141416' : '#FFFFFF',
        colorBorder: isDark ? 'rgba(255,255,255,0.08)' : 'rgba(0,0,0,0.06)',
        borderRadius: 10,
        borderRadiusLG: 16,
        controlHeight: 40,
        fontSize: 16,
        fontFamily:
          '-apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "PingFang SC", "Hiragino Sans GB", sans-serif',
        motionDurationMid: '0.18s',
        motionEaseOut: 'cubic-bezier(0.22, 1, 0.36, 1)',
      },
    }),
    [isDark],
  );

  return (
    <ConfigProvider locale={zhCN} theme={themeConfig}>
      <AntApp message={{ top: 72, maxCount: 1 }}>
        <RootApp />
        <ToastHost />
      </AntApp>
    </ConfigProvider>
  );
}

createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <ThemedRoot />
  </React.StrictMode>,
);
