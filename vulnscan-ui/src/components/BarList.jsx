export function BarList({ data = {}, empty = 'No data' }) {
  const entries = Object.entries(data)
  if (!entries.length) return <div className="empty">{empty}</div>
  const max = Math.max(...entries.map(([, v]) => Number(v) || 0), 1)
  return (
    <div className="bar-list">
      {entries.map(([label, value]) => (
        <div className="bar-row" key={label}>
          <span className="mono">{label}</span>
          <div className="bar-track">
            <div className="bar-fill" style={{ width: `${(Number(value) / max) * 100}%` }} />
          </div>
          <span className="mono">{value}</span>
        </div>
      ))}
    </div>
  )
}
