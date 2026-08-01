import { useState } from 'react'
import { IastApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge } from '../components/SeverityBadge'

const SAMPLE = `[
  {"agentId":"demo","appName":"payments","language":"node","eventType":"SQL_INJECTION","severity":"CRITICAL",
   "title":"SQLi","location":"routes/users.js:42","evidence":"OR 1=1"}
]`

export function IastPage() {
  const { data, error, reload } = useAsync(() => IastApi.list(), [])
  const [payload, setPayload] = useState(SAMPLE)
  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)
  const [msg, setMsg] = useState(null)

  async function ingest(e) {
    e.preventDefault()
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      const events = JSON.parse(payload)
      const res = await IastApi.ingest(events)
      setMsg(`Ingested ${res.ingested ?? (Array.isArray(events) ? events.length : 0)} events`)
      reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="IAST / RASP"
        subtitle="Runtime events from vulnscan-iast-agent or any client POSTing the shared /iast/events contract (language optional)."
        actions={<button className="btn" type="button" onClick={reload}>Refresh</button>}
      />
      <ErrorBanner error={error || actionErr} />
      {msg ? <p className="muted">{msg}</p> : null}
      <section className="panel">
        <div className="panel-head">
          <h2>Ingest events</h2>
          <p>POST /api/v1/iast/events — see samples/iast/README.md</p>
        </div>
        <form onSubmit={ingest}>
          <div className="field">
            <label htmlFor="iast-json">JSON array</label>
            <textarea id="iast-json" className="mono" value={payload} onChange={(e) => setPayload(e.target.value)} rows={8} />
          </div>
          <button className="btn btn-primary" type="submit" disabled={busy} style={{ marginTop: '0.75rem' }}>
            Ingest
          </button>
        </form>
      </section>
      <DataTable
        rows={data || []}
        columns={[
          { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
          { key: 'language', label: 'Lang', render: (r) => <span className="mono">{r.language || '—'}</span> },
          { key: 'eventType', label: 'Type' },
          { key: 'title', label: 'Title' },
          { key: 'appName', label: 'App' },
          { key: 'location', label: 'Location', render: (r) => <span className="mono">{r.location || '—'}</span> },
          { key: 'agentId', label: 'Agent', render: (r) => <span className="mono">{r.agentId || '—'}</span> },
          { key: 'createdAt', label: 'When', render: (r) => <span className="mono">{fmt(r.createdAt)}</span> },
        ]}
      />
    </>
  )
}

function fmt(v) {
  if (!v) return '—'
  try { return new Date(v).toLocaleString() } catch { return String(v) }
}
