import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ScansApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { NewScanForm } from '../components/NewScanForm'
import { StatusBadge } from '../components/SeverityBadge'

const STATUSES = ['PENDING', 'QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED']
const TARGET_TYPES = [
  'CODE', 'SECRETS', 'CONTAINER', 'REGISTRY', 'IAC', 'KUBERNETES', 'WEB_APP', 'API',
  'NETWORK', 'LICENSE', 'AGENT_GAP', 'ZERO_TRUST', 'CLOUD_ZT', 'REPOSITORY', 'SBOM',
  'PROVENANCE', 'IMPORT', 'CLOUD_INVENTORY', 'CIEM', 'AGENTLESS', 'IMAGE_AGENTLESS',
  'SNAPSHOT_AGENTLESS', 'DSPM', 'FIRMWARE', 'MOBILE', 'IAST',
]

export function ScansPage() {
  const nav = useNavigate()
  const [status, setStatus] = useState('')
  const [targetType, setTargetType] = useState('')
  const [includeDeleted, setIncludeDeleted] = useState(false)
  const { data, error, reload } = useAsync(
    () => ScansApi.list({ status, targetType, includeDeleted }),
    [status, targetType, includeDeleted],
  )
  const [cancelBusy, setCancelBusy] = useState(null)
  const [cancelErr, setCancelErr] = useState(null)
  // status/targetType/includeDeleted are all enforced server-side (ScanService#list /
  // #filterJobs) — soft-deleted jobs (DELETE on an already-terminal scan, errorMessage="deleted")
  // are hidden by default and only returned when includeDeleted=true.
  const rows = (data || [])
    .slice()
    .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')))

  async function cancelRow(r) {
    setCancelBusy(r.id)
    setCancelErr(null)
    try {
      await ScansApi.cancel(r.id)
      reload()
    } catch (err) {
      setCancelErr(err)
    } finally {
      setCancelBusy(null)
    }
  }

  return (
    <>
      <PageHeader
        title="Scans"
        subtitle="Launch every scanner type and monitor job status for the team."
        actions={<button className="btn" type="button" onClick={reload}>Refresh</button>}
      />
      <ErrorBanner error={error || cancelErr} />
      <section className="panel">
        <div className="panel-head">
          <h2>Start a scan</h2>
          <p>Uses the live orchestrator — external tools when present, builtins otherwise</p>
        </div>
        <NewScanForm onCreated={(job) => { reload(); nav(`/scans/${job.id}`) }} />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>All jobs</h2>
          <p>{rows.length} total</p>
        </div>
        <div className="form-grid" style={{ marginBottom: '0.75rem' }}>
          <div className="field">
            <label htmlFor="scans-status">Status</label>
            <select id="scans-status" value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">All</option>
              {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="scans-type">Target type</label>
            <select id="scans-type" value={targetType} onChange={(e) => setTargetType(e.target.value)}>
              <option value="">All</option>
              {TARGET_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
          </div>
          <div className="field">
            <label>
              <input type="checkbox" checked={includeDeleted} onChange={(e) => setIncludeDeleted(e.target.checked)} /> Show deleted
            </label>
          </div>
        </div>
        <DataTable
          rows={rows}
          onRowClick={(r) => nav(`/scans/${r.id}`)}
          columns={[
            { key: 'id', label: 'Id', render: (r) => <span className="mono">{String(r.id).slice(0, 8)}</span> },
            { key: 'targetType', label: 'Type' },
            { key: 'target', label: 'Target', render: (r) => <span className="mono">{r.target}</span> },
            { key: 'status', label: 'Status', render: (r) => <StatusBadge value={r.status} /> },
            { key: 'tenantId', label: 'Tenant', render: (r) => <span className="mono">{r.tenantId ? String(r.tenantId).slice(0, 8) : '—'}</span> },
            { key: 'enginesUsed', label: 'Engines', render: (r) => <span className="mono">{r.enginesUsed || '—'}</span> },
            { key: 'findingCount', label: 'Findings' },
            { key: 'createdAt', label: 'Created', render: (r) => <span className="mono">{fmt(r.createdAt)}</span> },
            {
              key: 'actions',
              label: '',
              render: (r) => (
                <button
                  className="btn"
                  type="button"
                  disabled={cancelBusy === r.id}
                  onClick={(e) => { e.stopPropagation(); cancelRow(r) }}
                >
                  {cancelBusy === r.id ? '…' : 'Cancel'}
                </button>
              ),
            },
          ]}
        />
      </section>
    </>
  )
}

function fmt(v) {
  if (!v) return '—'
  try { return new Date(v).toLocaleString() } catch { return String(v) }
}
