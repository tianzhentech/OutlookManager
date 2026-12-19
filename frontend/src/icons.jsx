function Icon({ children, size = 18 }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {children}
    </svg>
  );
}

export function EnvelopeIcon(props) {
  return (
    <Icon {...props}>
      <rect x="3.5" y="5.5" width="17" height="13" rx="2.2" />
      <path d="M4.2 7.2 12 12.4 19.8 7.2" />
    </Icon>
  );
}

export function AccountsIcon(props) {
  return (
    <Icon {...props}>
      <circle cx="9" cy="8.2" r="2.6" />
      <path d="M4.4 17.6c.5-2.5 2.3-3.8 4.6-3.8s4.1 1.3 4.6 3.8" />
      <circle cx="16.4" cy="9" r="2.1" />
      <path d="M15.2 13.9c1.8.2 3.2 1.3 3.7 3.3" />
    </Icon>
  );
}

export function PlusIcon(props) {
  return (
    <Icon {...props}>
      <path d="M12 5.5v13M5.5 12h13" />
    </Icon>
  );
}

export function InboxIcon(props) {
  return (
    <Icon {...props}>
      <path d="M4.5 13.2 6.4 6.8A2 2 0 0 1 8.3 5.5h7.4a2 2 0 0 1 1.9 1.3l1.9 6.4" />
      <path d="M4.5 13.2h4.1l1.2 2.2h4.4l1.2-2.2h4.1V17a2 2 0 0 1-2 2H6.5a2 2 0 0 1-2-2v-3.8Z" />
    </Icon>
  );
}

export function SearchIcon(props) {
  return (
    <Icon {...props}>
      <circle cx="11" cy="11" r="5.5" />
      <path d="m15.4 15.4 3.6 3.6" />
    </Icon>
  );
}

export function CopyIcon(props) {
  return (
    <Icon {...props}>
      <rect x="8.2" y="8.2" width="10.3" height="10.3" rx="2" />
      <path d="M6.2 15.2H5.8A1.8 1.8 0 0 1 4 13.4V5.8A1.8 1.8 0 0 1 5.8 4h7.6A1.8 1.8 0 0 1 15.2 5.8v.4" />
    </Icon>
  );
}

export function CheckIcon(props) {
  return (
    <Icon {...props}>
      <path d="m5.5 12.2 4.1 4.1 8.9-9.2" />
    </Icon>
  );
}

export function RefreshIcon(props) {
  return (
    <Icon {...props}>
      <path d="M19.2 12a7.2 7.2 0 1 1-2.1-5.1" />
      <path d="M19.2 5.6v4.2h-4.2" />
    </Icon>
  );
}

export function EditIcon(props) {
  return (
    <Icon {...props}>
      <path d="M4.8 19.2h3.1L18.6 8.5a1.8 1.8 0 0 0 0-2.5l-.6-.6a1.8 1.8 0 0 0-2.5 0L4.8 16.1v3.1Z" />
    </Icon>
  );
}

export function TrashIcon(props) {
  return (
    <Icon {...props}>
      <path d="M5.5 7.5h13M9.2 7.5V5.8A1.3 1.3 0 0 1 10.5 4.5h3a1.3 1.3 0 0 1 1.3 1.3v1.7M8 7.5l.6 11.1a1.4 1.4 0 0 0 1.4 1.3h4a1.4 1.4 0 0 0 1.4-1.3L16 7.5" />
    </Icon>
  );
}

export function LogoutIcon(props) {
  return (
    <Icon {...props}>
      <path d="M10 5.5H7.2A1.7 1.7 0 0 0 5.5 7.2v9.6A1.7 1.7 0 0 0 7.2 18.5H10" />
      <path d="M10.5 12H19M16.2 8.8 19.4 12l-3.2 3.2" />
    </Icon>
  );
}

export function ThemeIcon(props) {
  return <SunIcon {...props} />;
}

export function SunIcon(props) {
  return (
    <Icon {...props}>
      <circle cx="12" cy="12" r="3.35" />
      <path d="M12 3.6v1.7M12 18.7v1.7M3.6 12h1.7M18.7 12h1.7M6.05 6.05l1.2 1.2M16.75 16.75l1.2 1.2M17.95 6.05l-1.2 1.2M7.25 16.75l-1.2 1.2" />
    </Icon>
  );
}

export function MoonIcon(props) {
  return (
    <Icon {...props}>
      <path d="M15.4 4.6A7.6 7.6 0 1 0 19.4 15 6.15 6.15 0 0 1 15.4 4.6Z" />
    </Icon>
  );
}

export function ClockIcon(props) {
  return (
    <Icon {...props}>
      <circle cx="12" cy="12" r="7.4" />
      <path d="M12 8.1v4.15l2.7 1.55" />
    </Icon>
  );
}

export function CloseIcon(props) {
  return (
    <Icon {...props}>
      <path d="M7.2 7.2 16.8 16.8M16.8 7.2 7.2 16.8" />
    </Icon>
  );
}

export function GearIcon(props) {
  return <ClockIcon {...props} />;
}

export function MoreIcon(props) {
  return (
    <Icon {...props}>
      <circle cx="6.5" cy="12" r="1.15" fill="currentColor" stroke="none" />
      <circle cx="12" cy="12" r="1.15" fill="currentColor" stroke="none" />
      <circle cx="17.5" cy="12" r="1.15" fill="currentColor" stroke="none" />
    </Icon>
  );
}

export function BackIcon(props) {
  return (
    <Icon {...props}>
      <path d="M14.5 6.5 9 12l5.5 5.5" />
    </Icon>
  );
}

export function LinkIcon(props) {
  return (
    <Icon {...props}>
      <path d="M10 13.5 8.4 15a3.2 3.2 0 0 1-4.5-4.5L6.2 8.2" />
      <path d="M14 10.5 15.6 9a3.2 3.2 0 0 1 4.5 4.5L17.8 15.8" />
      <path d="m9.2 14.8 5.6-5.6" />
    </Icon>
  );
}

export function EyeIcon({ off = false, ...props }) {
  return (
    <Icon {...props}>
      <path d="M3.6 12S6.8 6.8 12 6.8 20.4 12 20.4 12 17.2 17.2 12 17.2 3.6 12 3.6 12Z" />
      <circle cx="12" cy="12" r="2.3" />
      {off ? <path d="m5 19 14-14" /> : null}
    </Icon>
  );
}
