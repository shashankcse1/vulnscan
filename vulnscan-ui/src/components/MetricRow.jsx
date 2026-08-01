export function MetricRow({ items }) {
  return (
    <div className="metric-row">
      {items.map((item) => (
        <div className="metric" key={item.label}>
          <div className="label">{item.label}</div>
          <div className={`value ${item.tone || ''}`}>{item.value ?? '—'}</div>
        </div>
      ))}
    </div>
  )
}
