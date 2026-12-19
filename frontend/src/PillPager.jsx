export function PillPager({ page, pageSize, total, onChange, unit = '项' }) {
  const pages = Math.max(1, Math.ceil((total || 0) / pageSize) || 1);
  if (pages <= 1) return null;
  return (
    <div className="pill-pager">
      <button type="button" disabled={page <= 1} onClick={() => onChange(page - 1, pageSize)}>
        上一页
      </button>
      <span>
        {page} / {pages}
        <em>
          {total} {unit}
        </em>
      </span>
      <button type="button" disabled={page >= pages} onClick={() => onChange(page + 1, pageSize)}>
        下一页
      </button>
    </div>
  );
}
