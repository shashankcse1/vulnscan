import { useState } from 'react'
import { CnappApi, MetricsApi, OpsApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { BarList } from '../components/BarList'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge } from '../components/SeverityBadge'

export function RiskPage() {
  const sla = useAsync(() => CnappApi.sla(), [])
  const burndown = useAsync(() => CnappApi.slaBurndown(30).catch(() => null), [])
  const board = useAsync(() => CnappApi.boardDigest().catch(() => null), [])
  const playbooks = useAsync(() => CnappApi.playbooks(), [])
  const k8s = useAsync(() => CnappApi.k8sToCloud(), [])
  const metrics = useAsync(() => MetricsApi.overview(), [])
  const exceptions = useAsync(() => OpsApi.exceptions(), [])
  const [driftMsg, setDriftMsg] = useState(null)
  const s = sla.data || {}
  const policy = s.policy || {}
  const m = metrics.data || {}
  const ex = exceptions.data || {}
  const bd = burndown.data || {}
  const series = bd.series || []
  const burnBars = {}
  series.slice(-14).forEach((p) => { burnBars[p.date?.slice(5) || '?'] = p.overdue ?? 0 })

  return (
    <>
      <PageHeader
        title="Risk & SLA"
        subtitle="Program risk: SLAs, aging, waivers, playbooks, and K8s→cloud lineage."
        actions={
          <>
            <a className="btn" href="/api/v1/cnapp/board/digest.html" target="_blank" rel="noreferrer">
              Board HTML
            </a>
            <a className="btn" href="/api/v1/cnapp/board/digest.pdf" target="_blank" rel="noreferrer">
              Board PDF
            </a>
            <button
              className="btn"
              type="button"
              onClick={async () => {
                try {
                  const r = await CnappApi.complianceDriftDeltas()
                  setDriftMsg(`Captured ${r.count ?? 0} pack deltas`)
                } catch (e) {
                  setDriftMsg(String(e.message || e))
                }
              }}
            >
              Capture compliance drift
            </button>
            <button className="btn" type="button" onClick={() => {
              sla.reload(); burndown.reload(); board.reload()
              playbooks.reload(); k8s.reload(); metrics.reload(); exceptions.reload()
            }}>
              Refresh
            </button>
          </>
        }
      />
      <ErrorBanner error={sla.error || playbooks.error || k8s.error || metrics.error || exceptions.error} />
      {driftMsg ? <p className="muted mono">{driftMsg}</p> : null}
      {board.data ? (
        <p className="muted">
          Board digest: score {board.data.postureScore ?? '—'} ({board.data.grade ?? '—'}) · overdue{' '}
          {board.data.sla?.overdue ?? '—'}
        </p>
      ) : null}
      <MetricRow
        items={[
          { label: 'Overdue', value: s.overdue ?? 0, tone: 'crit' },
          { label: 'Due in 7d', value: s.dueSoon7d ?? 0 },
          { label: 'Open (sampled)', value: s.openSampled ?? 0 },
          { label: 'MTTR (days)', value: m.mttrDays ?? 0 },
          { label: 'Active waivers', value: ex.active ?? 0 },
          { label: 'Expiring 14d', value: ex.expiring14d ?? 0, tone: (ex.expiring14d || 0) > 0 ? 'high' : undefined },
          { label: 'K8s↔cloud', value: k8s.data?.matched ?? 0 },
          { label: 'Playbooks', value: (playbooks.data || []).length },
        ]}
      />
      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Open finding age</h2>
            <p>Board aging buckets</p>
          </div>
          <BarList data={m.agingBuckets || {}} empty="No open findings" />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>SLA burn-down (14d overdue)</h2>
            <p>{bd.cue || 'Overdue count by day'}</p>
          </div>
          <BarList data={burnBars} empty="No burndown series yet" />
        </section>
      </div>
      <section className="panel">
        <div className="panel-head">
          <h2>Waivers by reason</h2>
          <p>Exception register codes</p>
        </div>
        <BarList data={ex.byReasonCode || {}} empty="No waivers yet" />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>SLA policy</h2>
          <p>Days to remediate (accelerated for public / KEV) — Wave 40 CRUD</p>
        </div>
        <DataTable
          rows={[
            { tier: 'CRITICAL', days: policy.CRITICAL },
            { tier: 'HIGH', days: policy.HIGH },
            { tier: 'CRITICAL + public', days: policy.CRITICAL_PUBLIC },
            { tier: 'CRITICAL + KEV', days: policy.CRITICAL_KEV },
          ]}
          columns={[
            { key: 'tier', label: 'Tier' },
            { key: 'days', label: 'Days' },
          ]}
        />
        <div className="toolbar" style={{ marginTop: '0.75rem' }}>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await CnappApi.putSlaPolicy({
                  defaults: { CRITICAL: 7, HIGH: 30, MEDIUM: 90, LOW: 180, INFO: 365 },
                  accelerators: {
                    publicDays: { CRITICAL: 3, HIGH: 14 },
                    kevDays: { CRITICAL: 2, HIGH: 7 },
                  },
                })
                setDriftMsg('SLA policy saved (tenant override)')
                sla.reload()
              } catch (e) {
                setDriftMsg(String(e.message || e))
              }
            }}
          >
            Save default SLA policy
          </button>
        </div>
      </section>
      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Overdue findings</h2>
            <p>Past SLA due date</p>
          </div>
          <DataTable
            rows={s.overdueFindings || []}
            empty="No overdue findings in sample"
            columns={[
              { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
              { key: 'title', label: 'Title' },
              { key: 'riskScore', label: 'Risk' },
              { key: 'slaDueAt', label: 'Due', render: (r) => <span className="mono">{(r.slaDueAt || '').slice(0, 10)}</span> },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Due soon (7d)</h2>
            <p>Approaching SLA</p>
          </div>
          <DataTable
            rows={s.dueSoonFindings || []}
            empty="Nothing due in the next week"
            columns={[
              { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
              { key: 'title', label: 'Title' },
              { key: 'riskScore', label: 'Risk' },
              { key: 'slaDueAt', label: 'Due', render: (r) => <span className="mono">{(r.slaDueAt || '').slice(0, 10)}</span> },
            ]}
          />
        </section>
      </div>
      <section className="panel">
        <div className="panel-head">
          <h2>Remediation playbooks</h2>
          <p>Attached to findings at ingest time</p>
        </div>
        <DataTable
          rows={playbooks.data || []}
          columns={[
            { key: 'id', label: 'ID', render: (r) => <span className="mono">{r.id}</span> },
            { key: 'title', label: 'Title' },
            { key: 'steps', label: 'Steps', render: (r) => (r.steps || []).length },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Kubernetes → cloud</h2>
          <p>Cluster findings joined to EKS/AKS/GKE inventory</p>
        </div>
        <DataTable
          rows={k8s.data?.links || []}
          empty="No K8s↔cloud links — run KUBERNETES + CLOUD_INVENTORY"
          columns={[
            { key: 'findingTitle', label: 'Finding' },
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
            { key: 'clusterName', label: 'Cluster' },
            { key: 'provider', label: 'Provider' },
            { key: 'lineage', label: 'Lineage', render: (r) => <span className="mono">{r.lineage}</span> },
          ]}
        />
      </section>
    </>
  )
}
