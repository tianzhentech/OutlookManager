import { useMemo } from 'react';
import { QuickMailbox } from './QuickMailbox.jsx';
import { useIsMobile } from './hooks.js';

export function MailDrawer({ emailId, open, onClose }) {
  const isMobile = useIsMobile();

  const listRequest = useMemo(
    () =>
      ({ folder, page, pageSize, refresh }) => {
        const params = new URLSearchParams({
          folder,
          page: String(page),
          page_size: String(pageSize),
        });
        if (refresh) params.set('refresh', 'true');
        return `/emails/${encodeURIComponent(emailId)}?${params.toString()}`;
      },
    [emailId],
  );

  const detailRequest = useMemo(
    () => (messageId) => `/emails/${encodeURIComponent(emailId)}/${encodeURIComponent(messageId)}`,
    [emailId],
  );

  if (!open || !emailId) return null;

  return (
    <div className={`drawer-backdrop ${isMobile ? 'is-mobile' : ''}`} onClick={onClose}>
      <aside
        className={`mail-drawer ${isMobile ? 'is-mobile' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-label="查看邮件"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="sheet-header">
          <div>
            <h2>查看邮件</h2>
            <p>{emailId}</p>
          </div>
          <button className="quiet-btn" type="button" onClick={onClose}>
            关闭
          </button>
        </header>
        <QuickMailbox
          isMobile={isMobile}
          compact
          listRequest={listRequest}
          detailRequest={detailRequest}
          titleFallback={emailId}
        />
      </aside>
    </div>
  );
}
