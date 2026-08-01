export function SeverityBadge({ value }) {
  if (!value) return <span className="muted">—</span>
  return <span className={`badge ${value}`}>{value}</span>
}

export function StatusBadge({ value }) {
  if (!value) return <span className="muted">—</span>
  return <span className={`badge ${value}`}>{value}</span>
}
