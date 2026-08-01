import { OpsApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { useState } from 'react'

export function AuditPage() {
  const { data, error, reload } = useAsync(() => OpsApi.audit(), [])
  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)

  async function exportNdjson() {
    setBusy(true)
    setActionErr(null)
    try {
      const text = await OpsApi.auditExport({ limit: 2000 })
      const blob = new Blob([text], { type: 'application/x-ndjson' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = 'vulnscan-audit.ndjson'
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      setActionErr(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Audit"
        subtitle="Recent control-plane actions — export NDJSON for SIEM (respects X-Tenant-Id)."
        actions={(
          <>
            <button className="btn" type="button" onClick={reload}>Refresh</button>
            <button className="btn btn-primary" type="button" disabled={busy} onClick={exportNdjson}>
              Export NDJSON
            </button>
          </>
        )}
      />
      <ErrorBanner error={error || actionErr} />
      <DataTable
        rows={data || []}
        columns={[
          { key: 'createdAt', label: 'When', render: (r) => <span className="mono">{fmt(r.createdAt)}</span> },
          { key: 'action', label: 'Action' },
          { key: 'actor', label: 'Actor', render: (r) => <span className="mono">{r.actor || '—'}</span> },
          { key: 'tenantId', label: 'Tenant', render: (r) => <span className="mono">{r.tenantId ? String(r.tenantId).slice(0, 8) : '—'}</span> },
          { key: 'resourceType', label: 'Entity' },
          { key: 'resourceId', label: 'Id', render: (r) => <span className="mono">{r.resourceId ? String(r.resourceId).slice(0, 8) : '—'}</span> },
          { key: 'details', label: 'Detail' },
        ]}
      />
    </>
  )
}

function fmt(v) {
  if (!v) return '—'
  try { return new Date(v).toLocaleString() } catch { return String(v) }
}
