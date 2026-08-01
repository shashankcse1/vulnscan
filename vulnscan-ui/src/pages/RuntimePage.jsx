import { useState } from 'react'
import { CnappApi, RuntimeApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { StatusBadge } from '../components/SeverityBadge'

const FALCO_SAMPLE = `{
  "events": [
    {
      "rule": "Write below binary dir",
      "priority": "Critical",
      "hostname": "api-host",
      "output": "File below a binary directory opened for writing",
      "uuid": "demo-falco-1"
    }
  ]
}`

const OSQUERY_SAMPLE = `{
  "rows": [
    {
      "name": "listening_ports",
      "columns": { "hostname": "api-host", "port": "8080", "name": "java" }
    }
  ]
}`

export function RuntimePage() {
  const summary = useAsync(() => RuntimeApi.summary(), [])
  const joins = useAsync(() => CnappApi.runtimePathJoins(20).catch(() => null), [])
  const mitre = useAsync(() => CnappApi.runtimeMitre(40).catch(() => null), [])
  const [falcoJson, setFalcoJson] = useState(FALCO_SAMPLE)
  const [osqueryJson, setOsqueryJson] = useState(OSQUERY_SAMPLE)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState(null)
  const [err, setErr] = useState(null)
  const s = summary.data || {}
  const j = joins.data || {}
  const mt = mitre.data || {}

  async function wrap(fn) {
    setBusy(true)
    setErr(null)
    setMsg(null)
    try {
      return await fn()
    } catch (e) {
      setErr(e)
    } finally {
      setBusy(false)
    }
  }

  async function loadSample(url, setter, label) {
    setBusy(true)
    setErr(null)
    setMsg(null)
    try {
      const res = await fetch(url)
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const body = await res.json()
      setter(JSON.stringify(body, null, 2))
      setMsg(`Loaded ${label} from ${url}`)
    } catch {
      setErr(new Error(`Could not fetch ${url} — using the built-in sample above instead.`))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Runtime"
        subtitle="Open-source Falco + osquery feeds — Falcon-like cues, not CrowdStrike sensors."
        actions={<button className="btn" type="button" onClick={() => summary.reload()}>Refresh</button>}
      />
      <ErrorBanner error={summary.error || err} />
      {msg ? <p className="muted">{msg}</p> : null}
      <MetricRow
        items={[
          { label: 'Falco events', value: s.falcoEvents ?? 0 },
          { label: 'Falco crit/high', value: s.falcoCriticalOrHigh ?? 0, tone: 'crit' },
          { label: 'osquery rows', value: s.osqueryRows ?? 0 },
          { label: 'Sensitive listeners', value: s.osquerySensitiveListeners ?? 0, tone: 'crit' },
        ]}
      />
      <section className="panel">
        <div className="panel-head">
          <h2>Recent Falco alerts</h2>
          <p>Ingested via POST /runtime/falco/ingest</p>
        </div>
        <DataTable
          rows={s.recentFalco || []}
          empty="No Falco events yet — paste JSON below or use samples/runtime/falco-events.json"
          columns={[
            { key: 'status', label: 'Status', render: (r) => <StatusBadge value={r.status || 'info'} /> },
            { key: 'name', label: 'Alert' },
            { key: 'externalId', label: 'Id', render: (r) => <span className="mono">{(r.externalId || '').slice(0, 36)}</span> },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>osquery posture</h2>
          <p>Listening ports and host rows from operator exports</p>
        </div>
        <DataTable
          rows={s.recentOsquery || []}
          empty="No osquery rows — paste JSON below or use samples/runtime/osquery-results.json"
          columns={[
            { key: 'status', label: 'Status', render: (r) => <StatusBadge value={r.status || 'ok'} /> },
            { key: 'name', label: 'Host / port' },
            { key: 'externalId', label: 'Id', render: (r) => <span className="mono">{(r.externalId || '').slice(0, 36)}</span> },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Public compute × Falco cues</h2>
          <p>Correlated Issues-style rows when hostname matches inventory</p>
        </div>
        <DataTable
          rows={s.issueCues || []}
          empty="No correlated Falco cues — ingest Falco after inventory fixture"
          columns={[
            { key: 'severity', label: 'Severity' },
            { key: 'title', label: 'Issue' },
            { key: 'mitreTactic', label: 'MITRE', render: (r) => r.mitreTactic || '—' },
            { key: 'type', label: 'Type' },
            { key: 'assignee', label: 'Assignee', render: (r) => r.assignee || '—' },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Runtime ↔ path joins (Wave 12)</h2>
          <p>{j.cue || 'Falco/osquery cues joined to attack/toxic paths'}</p>
        </div>
        <MetricRow
          items={[
            { label: 'Joins', value: j.count ?? 0 },
            { label: 'Cues', value: j.cueCount ?? 0 },
            { label: 'Paths', value: j.pathCount ?? 0 },
            { label: 'MITRE tagged', value: mt.count ?? 0 },
          ]}
        />
        <DataTable
          rows={j.joins || []}
          empty="No runtime↔path joins yet — ingest Falco + enrich inventory"
          columns={[
            { key: 'joinKind', label: 'Join' },
            { key: 'title', label: 'Cue', render: (r) => String(r.title || '').slice(0, 40) },
            { key: 'mitreTactic', label: 'Tactic' },
            {
              key: 'path',
              label: 'Path',
              render: (r) => (Array.isArray(r.path) ? r.path.slice(0, 5).join(' → ') : '—'),
            },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Ingest Falco JSON</h2>
          <p>Operator-exported events (not a live Falco tap)</p>
        </div>
        <textarea
          className="mono"
          rows={8}
          style={{ width: '100%' }}
          value={falcoJson}
          onChange={(e) => setFalcoJson(e.target.value)}
        />
        <div className="toolbar">
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={() => wrap(async () => {
              const body = JSON.parse(falcoJson)
              const res = await RuntimeApi.falcoIngest(body)
              setMsg(`Falco ingested ${res.ingested ?? 0} (crit/high ${res.criticalOrHigh ?? 0})`)
              summary.reload()
            })}
          >
            Ingest Falco
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={() => loadSample('/samples/runtime/falco-events.json', setFalcoJson, 'Falco sample')}
          >
            Load Falco sample
          </button>
        </div>
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Ingest osquery JSON</h2>
          <p>Scheduled query pack / listening_ports export</p>
        </div>
        <textarea
          className="mono"
          rows={8}
          style={{ width: '100%' }}
          value={osqueryJson}
          onChange={(e) => setOsqueryJson(e.target.value)}
        />
        <div className="toolbar">
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={() => wrap(async () => {
              const body = JSON.parse(osqueryJson)
              const res = await RuntimeApi.osqueryIngest(body)
              setMsg(`osquery ingested ${res.ingested ?? 0} (sensitive listeners ${res.sensitiveListeners ?? 0})`)
              summary.reload()
            })}
          >
            Ingest osquery
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={() => loadSample('/samples/runtime/osquery-results.json', setOsqueryJson, 'osquery sample')}
          >
            Load osquery sample
          </button>
        </div>
      </section>
    </>
  )
}
