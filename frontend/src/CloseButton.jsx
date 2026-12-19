import { CloseIcon } from './icons.jsx';

export function CloseButton({ onClick, label = '关闭' }) {
  return (
    <button className="icon-btn close-btn" type="button" aria-label={label} onClick={onClick}>
      <CloseIcon size={16} />
    </button>
  );
}
