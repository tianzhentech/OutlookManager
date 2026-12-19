import { useId } from 'react';

export function BrandMark({ size = 30, className = '' }) {
  const uid = useId().replace(/:/g, '');
  const fillId = `zm-fill-${uid}`;
  const shineId = `zm-shine-${uid}`;
  const rimId = `zm-rim-${uid}`;

  return (
    <span className={`brand-mark ${className}`.trim()} style={{ width: size, height: size }} aria-hidden="true">
      <svg viewBox="0 0 64 64" width={size} height={size} focusable="false">
        <defs>
          <linearGradient id={fillId} x1="18" y1="2" x2="48" y2="62" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor="#7cbcff" />
            <stop offset="0.38" stopColor="#2b93ff" />
            <stop offset="0.72" stopColor="#007aff" />
            <stop offset="1" stopColor="#0057d6" />
          </linearGradient>
          <linearGradient id={shineId} x1="32" y1="0" x2="32" y2="34" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor="#ffffff" stopOpacity="0.58" />
            <stop offset="0.42" stopColor="#ffffff" stopOpacity="0.16" />
            <stop offset="1" stopColor="#ffffff" stopOpacity="0" />
          </linearGradient>
          <linearGradient id={rimId} x1="32" y1="0" x2="32" y2="64" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor="#ffffff" stopOpacity="0.55" />
            <stop offset="0.22" stopColor="#ffffff" stopOpacity="0.08" />
            <stop offset="1" stopColor="#003eaa" stopOpacity="0.28" />
          </linearGradient>
        </defs>
        <rect x="1.5" y="1.5" width="61" height="61" rx="15.2" fill={`url(#${fillId})`} />
        <rect x="1.5" y="1.5" width="61" height="61" rx="15.2" fill={`url(#${shineId})`} />
        <rect x="2.15" y="2.15" width="59.7" height="59.7" rx="14.6" fill="none" stroke={`url(#${rimId})`} strokeWidth="1.3" />
        <rect x="16.2" y="20.4" width="31.6" height="23.2" rx="4.4" fill="none" stroke="#fff" strokeWidth="2.35" />
        <path
          d="M18.1 23.6 32 33.15 45.9 23.6"
          fill="none"
          stroke="#fff"
          strokeWidth="2.35"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </span>
  );
}
