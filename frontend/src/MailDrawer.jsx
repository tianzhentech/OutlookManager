import { useEffect, useMemo } from 'react';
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

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (event) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open || !emailId) return null;

  return (
    <div className={`drawer-backdrop ${isMobile ? 'is-mobile' : ''}`} onClick={onClose}>
      <aside
        className={`mail-drawer ${isMobile ? 'is-mobile' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-label={emailId}
        onClick={(event) => event.stopPropagation()}
      >
        <QuickMailbox
          isMobile={isMobile}
          compact
          drawer
          onClose={onClose}
          listRequest={listRequest}
          detailRequest={detailRequest}
          titleFallback={emailId}
        />
      </aside>
    </div>
  );
}
