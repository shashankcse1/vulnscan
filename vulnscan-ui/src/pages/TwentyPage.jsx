import { useState } from 'react'
import { CnappApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'

/**
 * Wave 24 — Twenty Pack catalog UI.
 */
export function TwentyPage() {
  const brief = useAsync(() => CnappApi.twentyBrief(), [])
  const [selected, setSelected] = useState(null)
  const detail = useAsync(
    () => (selected?.path ? CnappApi.twentyCapability(selected.path, 25) : Promise.resolve(null)),
    [selected?.path],
  )

  const b = brief.data || {}
  const caps = b.capabilities || []
  const byGroup = caps.reduce((acc, c) => {
    const g = c.group || 'other'
    ;(acc[g] = acc[g] || []).push(c)
    return acc
  }, {})

  const d = detail.data || {}
  const rows = d.items || []

  return (
    <>
      <PageHeader
        title="Twenty Pack"
        subtitle="20 control-plane capabilities (Wave 24) over inventory, findings, EDR, ASM, and program data — not Wiz/Falcon SaaS"
        actions={
          <button className="btn" type="button" onClick={() => { brief.reload(); detail.reload() }}>
            Refresh
          </button>
        }
      />
      <ErrorBanner error={brief.error || detail.error} />
      <MetricRow
        items={[
          { label: 'Capabilities', value: b.capabilityCount ?? caps.length },
          { label: 'Signal sum', value: b.signalSum ?? '—', tone: 'high' },
          { label: 'Recommendations', value: (b.recommendations || []).length },
        ]}
      />

      {(b.recommendations || []).length > 0 && (
        <section className="panel">
          <div className="panel-head">
            <h2>Recommendations</h2>
            <p>{b.cue}</p>
          </div>
          <ol>
            {(b.recommendations || []).map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ol>
        </section>
      )}

      {Object.entries(byGroup).map(([group, list]) => (
        <section className="panel" key={group}>
          <div className="panel-head">
            <h2>{group}</h2>
            <p>{list.length} capabilities</p>
          </div>
          <DataTable
            rows={list}
            empty="No capabilities"
            columns={[
              { key: 'id', label: '#', render: (row) => <span className="mono">{row.id}</span> },
              {
                key: 'code',
                label: 'Capability',
                render: (row) => (
                  <button
                    type="button"
                    className="btn"
                    style={{ padding: '0.15rem 0.5rem' }}
                    onClick={() => setSelected(row)}
                  >
                    {row.code}
                  </button>
                ),
              },
              { key: 'metric', label: 'Signals', render: (row) => <span className="mono">{row.metric ?? 0}</span> },
              { key: 'path', label: 'API', render: (row) => <span className="mono">/twenty{row.path}</span> },
            ]}
          />
        </section>
      ))}

      {selected && (
        <section className="panel">
          <div className="panel-head">
            <h2>{selected.code}</h2>
            <p>{d.cue || selected.path}</p>
          </div>
          <DataTable
            rows={rows}
            empty="No signals for this capability in current inventory"
            columns={[
              { key: 'severity', label: 'Sev', render: (row) => row.severity || row.priority || '—' },
              { key: 'name', label: 'Name', render: (row) => row.name || row.title || row.hostname || row.language || row.code || '—' },
              { key: 'reason', label: 'Reason', render: (row) => row.reason || row.detail || row.kind || '—' },
              { key: 'type', label: 'Type', render: (row) => row.type || row.category || row.group || '—' },
            ]}
          />
        </section>
      )}
    </>
  )
}
