import { useEffect, useState } from 'react';
import { MoonIcon, SunIcon } from './icons.jsx';
import { applyTheme, cycleThemeMode, getStoredTheme, resolveTheme } from './theme.js';

export function ThemeToggle() {
  const [mode, setMode] = useState(getStoredTheme);
  const [resolved, setResolved] = useState(() => resolveTheme());

  useEffect(() => {
    applyTheme(mode);
    setResolved(resolveTheme(mode));
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = () => {
      if (getStoredTheme() === 'system') {
        applyTheme('system');
        setResolved(resolveTheme('system'));
      }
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
      {resolved === 'dark' ? <SunIcon /> : <MoonIcon />}
    </button>
  );
}
