const listeners = new Set();

export function showToast(text) {
  const message = String(text || '').trim();
  if (!message) return;
  listeners.forEach((listener) => listener(message));
}

export function subscribeToast(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
