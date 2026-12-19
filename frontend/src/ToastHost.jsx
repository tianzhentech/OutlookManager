import { useEffect, useState } from 'react';
import { motionMs } from './hooks.js';
import { subscribeToast } from './toast.js';

export function ToastHost() {
  const [toast, setToast] = useState(null);

  useEffect(() => subscribeToast((text) => {
    setToast({ id: Date.now(), text, leaving: false });
  }), []);

  useEffect(() => {
    if (!toast || toast.leaving) return undefined;
    const hide = window.setTimeout(() => {
      setToast((current) => (current ? { ...current, leaving: true } : current));
    }, 1400);
    return () => window.clearTimeout(hide);
  }, [toast]);

  useEffect(() => {
    if (!toast?.leaving) return undefined;
    const timer = window.setTimeout(() => setToast(null), motionMs(180));
    return () => window.clearTimeout(timer);
  }, [toast]);

  if (!toast) return null;

  return (
    <div className={`copy-toast ${toast.leaving ? 'is-leaving' : ''}`} role="status" aria-live="polite">
      {toast.text}
    </div>
  );
}
