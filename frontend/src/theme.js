const THEME_KEY = 'om-theme';

export function getStoredTheme() {
  try {
    return localStorage.getItem(THEME_KEY) || 'system';
  } catch (_error) {
    return 'system';
  }
}

export function resolveTheme(mode = getStoredTheme()) {
  if (mode === 'light' || mode === 'dark') return mode;
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function applyTheme(mode = getStoredTheme()) {
  const resolved = resolveTheme(mode);
  document.documentElement.setAttribute('data-theme', resolved);
  document.documentElement.setAttribute('data-theme-mode', mode);
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', resolved === 'dark' ? '#09090b' : '#f5f5f7');
  return resolved;
}

export function setThemeMode(mode) {
  try {
    localStorage.setItem(THEME_KEY, mode);
  } catch (_error) {
    // Ignore storage failures in private browsing.
  }
  return applyTheme(mode);
}

export function cycleThemeMode() {
  const order = ['system', 'light', 'dark'];
  const current = getStoredTheme();
  return setThemeMode(order[(order.indexOf(current) + 1) % order.length]);
}
