import { useState } from 'react'
import { Link } from 'react-router-dom'
import { CnappApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge } from '../components/SeverityBadge'
import { BarList } from '../components/BarList'

/**
 * Wave 10 — Attack Surface Management depth UI (+ Wave 18 history, Wave 23 analytics).
 */
export function AsmPage() {
  const [histDays, setHistDays] = useState(90)
  const [warehouseMsg, setWarehouseMsg] = useState('')
  const ranked = useAsync(() => CnappApi.asmRanked(25), [])
  const taxonomy = useAsync(() => CnappApi.asmPortTaxonomy(), [])
  const feed = useAsync(() => CnappApi.asmExposureFeed(14, 40), [])
  const history = useAsync(() => CnappApi.asmHistory(histDays, 40), [histDays])
  const timeline = useAsync(() => CnappApi.asmTimeline(histDays), [histDays])
  const warehouse = useAsync(() => CnappApi.asmWarehouseSummary(), [])
  const whAssets = useAsync(() => CnappApi.asmWarehouseAssets({ limit: 25 }), [])
  const whRollups = useAsync(() => CnappApi.asmWarehouseRollups({ by: 'provider', days: histDays }), [histDays])

  const r = ranked.data || {}
  const t = taxonomy.data || {}
  const f = feed.data || {}
  const h = history.data || {}
  const tl = timeline.data || {}
  const wh = warehouse.data || {}
  const whItems = whAssets.data?.items || []
  const rollupItems = whRollups.data?.items || []

  const surfaces = r.surfaces || []
  const events = f.events || []
  const delta = [...(h.appeared || []), ...(h.disappeared || []), ...(h.changed || [])]

  function reloadAll() {
    ranked.reload()
    taxonomy.reload()
    feed.reload()
    history.reload()
    timeline.reload()
    warehouse.reload()
    whAssets.reload()
    whRollups.reload()
  }

  return (
    <>
      <PageHeader
        title="Attack surface"
        subtitle="ASM ranking + warehouse catalog + timeline — inventory cues, not a commercial crawler"
        actions={
          <>
            <label className="muted" style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
              Window
              <select
                className="mono"
                value={histDays}
                onChange={(e) => setHistDays(Number(e.target.value))}
                aria-label="History window days"
              >
                <option value={14}>14d</option>
                <option value={90}>90d</option>
                <option value={180}>180d</option>
                <option value={365}>365d</option>
              </select>
            </label>
            <button className="btn" type="button" onClick={async () => {
              await CnappApi.asmSnapshot()
              reloadAll()
            }}>
              Snapshot
            </button>
            <button
              className="btn"
              type="button"
              onClick={async () => {
                try {
                  const sync = await CnappApi.asmWarehouseSync({ forceSeed: true, dryRun: false })
                  const exp = await CnappApi.asmWarehouseExport({ format: 'csv', limit: 20 })
                  setWarehouseMsg(
                    `Warehouse sync mode=${sync.mode} upserted=${sync.upserted ?? 0}` +
                      ` · export rows=${exp.count ?? 0}`,
                  )
                  reloadAll()
                } catch (e) {
                  setWarehouseMsg(String(e.message || e))
                }
              }}
            >
              Warehouse sync
            </button>
            <button
              className="btn"
              type="button"
              onClick={async () => {
                try {
                  const pol = await CnappApi.asmWarehouseRetentionPut({
                    retentionDays: 180,
                    enabled: true,
                  })
                  const run = await CnappApi.asmWarehouseRetentionExecute({ dryRun: true })
                  setWarehouseMsg(
                    `Retention ${pol.retentionDays}d · dry-run wouldDelete=${run.wouldDelete ?? 0}`,
                  )
                  warehouse.reload()
                } catch (e) {
                  setWarehouseMsg(String(e.message || e))
                }
              }}
            >
              Retention
            </button>
            <button className="btn" type="button" onClick={reloadAll}>
              Refresh
            </button>
          </>
        }
      />
      <ErrorBanner error={ranked.error || taxonomy.error || feed.error || history.error || timeline.error || warehouse.error} />
      {warehouseMsg ? <p className="muted">{warehouseMsg}</p> : null}
      <MetricRow
        items={[
          { label: 'Internet-facing', value: r.internetFacing ?? '—' },
          { label: 'High-risk', value: r.highRisk ?? '—', tone: 'crit' },
          { label: 'Warehouse', value: wh.assets ?? '—', tone: 'high' },
          { label: 'WH public', value: wh.public ?? '—' },
          { label: 'Appeared', value: h.appearedCount ?? 0, tone: 'high' },
          { label: 'Disappeared', value: h.disappearedCount ?? 0 },
          { label: 'Port changed', value: h.changedCount ?? 0, tone: 'high' },
          { label: 'Batches', value: tl.batchCount ?? (h.batches || []).length },
        ]}
      />

      <section className="panel">
        <div className="panel-head">
          <h2>Warehouse catalog (Wave 89)</h2>
          <p>{wh.cue || 'Latest exposure per asset — rollups/export/retention; not commercial ASM SaaS'}</p>
        </div>
        <p className="muted">
          Retention {wh.retentionDays ?? '—'}d · public={wh.public ?? 0} high-risk={wh.highRiskPublic ?? 0}
        </p>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem', marginBottom: '1rem' }}>
          <div>
            <h3 className="muted">Rollups by provider</h3>
            <BarList
              data={Object.fromEntries((rollupItems || []).map((x) => [x.key, x.public ?? x.assets ?? 0]))}
              empty="Sync warehouse to build rollups"
            />
          </div>
          <div>
            <h3 className="muted">Catalog sample</h3>
            <DataTable
              rows={whItems.slice(0, 8)}
              empty="Sync warehouse catalog (forceSeed lab or derive from snapshots)"
              columns={[
                { key: 'name', label: 'Asset', render: (row) => <span className="mono">{row.name || '—'}</span> },
                { key: 'provider', label: 'Provider' },
                { key: 'riskScore', label: 'Score', render: (row) => <span className="mono">{row.riskScore ?? '—'}</span> },
                { key: 'public', label: 'Public', render: (row) => (row.public ? 'yes' : 'no') },
              ]}
            />
          </div>
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Snapshot timeline (Wave 23)</h2>
          <p>{tl.cue || `Public / high-risk counts per batch (last ${tl.windowDays ?? histDays}d)`}</p>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
          <div>
            <h3 className="muted">Public assets</h3>
            <BarList data={tl.publicCountByBatch || {}} empty="Capture snapshots to build a timeline" />
          </div>
          <div>
            <h3 className="muted">High-risk public</h3>
            <BarList data={tl.highRiskCountByBatch || {}} empty="No high-risk public points yet" />
          </div>
        </div>
        <p className="muted" style={{ marginTop: '0.5rem' }}>
          Retention {tl.retentionDays ?? '—'}d · prune via Continuous Detect or{' '}
          <code className="mono">POST /api/v1/cnapp/asm/prune</code>
        </p>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Ranked external surface</h2>
          <p>{r.cue || 'Public assets + open ports, risk-ranked'}</p>
        </div>
        <DataTable
          rows={surfaces}
          empty="No internet-facing surfaces — enrich inventory graph"
          columns={[
            { key: 'severity', label: 'Severity', render: (row) => <SeverityBadge value={(row.severity || '').toUpperCase()} /> },
            { key: 'riskScore', label: 'Score', render: (row) => <span className="mono">{row.riskScore ?? '—'}</span> },
            { key: 'name', label: 'Asset', render: (row) => <span className="mono">{row.name || '—'}</span> },
            { key: 'type', label: 'Type' },
            { key: 'provider', label: 'Provider' },
            {
              key: 'services',
              label: 'Services',
              render: (row) => (
                <span className="mono">
                  {(row.serviceLabels || []).slice(0, 6).join(', ') || (row.openPorts || []).slice(0, 4).join(', ') || '—'}
                </span>
              ),
            },
            { key: 'adminRemote', label: 'Admin', render: (row) => (row.adminRemote || row.riskyAdminPort ? 'yes' : 'no') },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Port / service taxonomy</h2>
          <p>{t.cue || 'Families and well-known services from opens: edges'}</p>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
          <div>
            <h3 className="muted">By family</h3>
            <BarList data={t.byFamily || {}} empty="No port families yet" />
          </div>
          <div>
            <h3 className="muted">By service</h3>
            <BarList data={t.byService || {}} empty="No services yet" />
          </div>
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>History delta</h2>
          <p>{h.cue || 'Appeared / disappeared / CHANGED ports vs prior snapshot batch'}</p>
        </div>
        <DataTable
          rows={delta}
          empty="Capture two snapshots to see appeared/disappeared/CHANGED deltas"
          columns={[
            { key: 'kind', label: 'Change', render: (row) => <span className="mono">{row.kind || '—'}</span> },
            { key: 'name', label: 'Asset', render: (row) => <span className="mono">{row.name || '—'}</span> },
            { key: 'type', label: 'Type' },
            { key: 'provider', label: 'Provider' },
            {
              key: 'ports',
              label: 'Ports Δ',
              render: (row) => (
                <span className="mono">
                  {row.kind === 'CHANGED'
                    ? `+${(row.portsAdded || []).join(',') || '∅'} −${(row.portsRemoved || []).join(',') || '∅'}`
                    : '—'}
                </span>
              ),
            },
            { key: 'riskScore', label: 'Score', render: (row) => <span className="mono">{row.riskScore ?? '—'}</span> },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Exposure change feed</h2>
          <p>{f.cue || `Active public assets + exposure findings (last ${f.windowDays ?? 14}d)`}</p>
        </div>
        <p className="muted" style={{ marginTop: '-0.5rem' }}>
          <Link to="/issues">Triage related Issues →</Link>
          {' · '}
          <Link to="/posture">Posture ASM snapshot →</Link>
        </p>
        <DataTable
          rows={events}
          empty="No exposure feed events in window"
          columns={[
            { key: 'severity', label: 'Severity', render: (row) => <SeverityBadge value={(row.severity || '').toUpperCase()} /> },
            { key: 'kind', label: 'Kind', render: (row) => <span className="mono">{row.kind || '—'}</span> },
            { key: 'title', label: 'Event', render: (row) => row.title || '—' },
            { key: 'at', label: 'When', render: (row) => <span className="mono">{row.at ? String(row.at).slice(0, 19) : '—'}</span> },
            { key: 'provider', label: 'Provider', render: (row) => row.provider || '—' },
          ]}
        />
      </section>
    </>
  )
}
