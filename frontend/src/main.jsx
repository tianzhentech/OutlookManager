import React from 'react';
import { createRoot } from 'react-dom/client';
import { App as AntApp, ConfigProvider } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import dayjs from 'dayjs';
import 'dayjs/locale/zh-cn';
import 'antd/dist/reset.css';
import './styles.css';
import { AdminApp } from './AdminApp.jsx';
import { WebMailboxApp } from './WebMailboxApp.jsx';

dayjs.locale('zh-cn');

const mailboxPath = window.location.pathname;
const RootApp = mailboxPath.startsWith('/web/') || mailboxPath.startsWith('/key=') ? WebMailboxApp : AdminApp;

createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <ConfigProvider
      locale={zhCN}
      theme={{
        token: {
          colorPrimary: '#007AFF',
          colorInfo: '#007AFF',
          colorSuccess: '#34C759',
          colorWarning: '#FF9500',
          colorError: '#FF3B30',
          colorText: '#1D1D1F',
          colorTextSecondary: '#6E6E73',
          colorBgLayout: '#F5F5F7',
          colorBgContainer: '#FFFFFF',
          colorBorder: 'rgba(60, 60, 67, 0.18)',
          colorSplit: 'rgba(60, 60, 67, 0.12)',
          borderRadius: 12,
          borderRadiusLG: 18,
          controlHeight: 44,
          fontSize: 16,
          fontFamily:
            '-apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "PingFang SC", "Hiragino Sans GB", sans-serif',
        },
        components: {
          Button: {
            controlHeight: 44,
            borderRadius: 12,
            fontWeight: 600,
          },
          Input: {
            controlHeight: 44,
            borderRadius: 12,
          },
          Select: {
            controlHeight: 44,
            borderRadius: 12,
          },
          Segmented: {
            borderRadius: 10,
            itemSelectedBg: '#FFFFFF',
          },
          Modal: {
            borderRadiusLG: 18,
          },
          Drawer: {
            paddingLG: 20,
          },
        },
      }}
    >
      <AntApp>
        <RootApp />
      </AntApp>
    </ConfigProvider>
  </React.StrictMode>,
);
