import { useEffect, useMemo, useRef } from 'react';
import { QuickMailbox } from './QuickMailbox.jsx';
import { useIsMobile, usePresence } from './hooks.js';

export function MailDrawer({ emailId, open, onClose }) {
  const isMobile = useIsMobile();
  const { mounted, leaving } = usePresence(open, 240);
  const lastEmailRef = useRef(emailId);
  if (emailId) lastEmailRef.current = emailId;
  const activeEmail = emailId || lastEmailRef.current;

  const listRequest = useMemo(
    () =>
      ({ folder, page, pageSize, refresh }) => {
        const params = new URLSearchParams({
          folder,
          page: String(page),
          page_size: String(pageSize),
        });
        if (refresh) params.set('refresh', 'true');
        return `/emails/${encodeURIComponent(activeEmail)}?${params.toString()}`;
      },
    [activeEmail],
  );

  const detailRequest = useMemo(
    () => (messageId) => `/emails/${encodeURIComponent(activeEmail)}/${encodeURIComponent(messageId)}`,
    [activeEmail],
  );

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (event) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!mounted || !activeEmail) return null;

  return (
    <div className={`drawer-backdrop ${isMobile ? 'is-mobile' : ''} ${leaving ? 'is-leaving' : ''}`} onClick={onClose}>
      <aside
        className={`mail-drawer ${isMobile ? 'is-mobile' : ''} ${leaving ? 'is-leaving' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-label={activeEmail}
        onClick={(event) => event.stopPropagation()}
      >
        <QuickMailbox
          isMobile={isMobile}
          compact
          drawer
          onClose={onClose}
          listRequest={listRequest}
          detailRequest={detailRequest}
          titleFallback={activeEmail}
        />
      </aside>
    </div>
  );
}
