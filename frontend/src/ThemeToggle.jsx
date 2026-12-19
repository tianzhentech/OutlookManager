import { useEffect, useState } from 'react';
import { ThemeIcon } from './icons.jsx';
import { applyTheme, cycleThemeMode, getStoredTheme } from './theme.js';

export function ThemeToggle() {
  const [mode, setMode] = useState(getStoredTheme);

  useEffect(() => {
    applyTheme(mode);
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = () => {
      if (getStoredTheme() === 'system') applyTheme('system');
    };
    media.addEventListener('change', onChange);
    return () => media.removeEventListener('change', onChange);
  }, [mode]);

  const label = mode === 'dark' ? '深色' : mode === 'light' ? '浅色' : '系统';

  return (
    <button
      className="icon-btn"
      type="button"
      aria-label={`外观：${label}`}
      title={`外观：${label}`}
      onClick={() => setMode(cycleThemeMode())}
    >
      <ThemeIcon />
    </button>
  );
}
