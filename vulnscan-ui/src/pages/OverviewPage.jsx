import { Link, useNavigate } from 'react-router-dom'
import { CnappApi, MetricsApi, ScansApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { BarList } from '../components/BarList'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge'

export function OverviewPage() {
  const nav = useNavigate()
  const metrics = useAsync(() => MetricsApi.overview(), [])
  const scans = useAsync(() => ScansApi.list(), [])
  const access = useAsync(() => CnappApi.accessSummary().catch(() => null), [])
  const digest = useAsync(() => CnappApi.dailyDigest().catch(() => null), [])
  const m = metrics.data || {}
  const acc = access.data || {}
  const dig = digest.data || {}
  const recent = (scans.data || [])
    .slice()
    .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')))
    .slice(0, 10)

  return (
    <>
      <PageHeader
        title="VulnScan"
        subtitle="Live posture across code, secrets, cloud inventory, EDR, and Zero Trust — built for team triage."
        actions={
          <Link className="btn btn-primary" to="/scans">New scan</Link>
        }
      />
      <ErrorBanner error={metrics.error || scans.error} />
      <MetricRow
        items={[
          { label: 'Total scans', value: m.totalScans },
          { label: 'Completed', value: m.completedScans, tone: 'ok' },
          { label: 'Open critical', value: m.openCritical, tone: 'crit' },
          { label: 'Open high', value: m.openHigh, tone: 'high' },
          { label: 'Secrets', value: m.openSecrets },
          { label: 'Agent gaps', value: m.agentGaps },
          { label: 'Repos', value: m.reposDiscovered },
          { label: 'Running', value: m.runningScans },
        ]}
      />
      <section className="panel">
        <div className="panel-head">
          <h2>Detect posture</h2>
          <p>Wave 7/8 daily digest — Detection → Path → Fix</p>
        </div>
        <MetricRow
          items={[
            { label: 'Security score', value: dig.postureScore ?? '—' },
            { label: 'Grade', value: dig.grade ?? '—' },
            {
              label: 'Toxic / KEV',
              value: dig.sections?.toxicScoreboard?.kevPublicOrCritical ?? '—',
              tone: 'crit',
            },
            {
              label: 'Owner cov %',
              value: dig.sections?.ownerCoverage?.coveragePercent ?? '—',
            },
            {
              label: 'Sensor drift',
              value: dig.sections?.sensorDrift?.behindMedian ?? '—',
            },
            {
              label: 'Campaigns',
              value: dig.sections?.campaigns?.suggested ?? '—',
            },
          ]}
        />
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <Link className="btn btn-primary" to="/detect">Open Detect</Link>
          <Link className="btn" to="/issues">Triage Issues</Link>
          <Link className="btn" to="/asm">Attack surface</Link>
          <Link className="btn" to="/risk">Risk & SLA</Link>
          <Link className="btn" to="/advanced">Advanced pack</Link>
          <Link className="btn" to="/forty">Forty Pack</Link>
          <Link className="btn" to="/twenty">Twenty Pack</Link>
          <Link className="btn" to="/next20">Next-20 Pack</Link>
          <Link className="btn" to="/plus20">Plus-20 Pack</Link>
          <Link className="btn" to="/leadership">Leadership Scorecard</Link>
          <Link className="btn" to="/leadership/depth">Leaders Depth</Link>
          <Link className="btn" to="/portfolio">Portfolio</Link>
          <a className="btn" href="/api/v1/cnapp/board/digest.html" target="_blank" rel="noreferrer">Board HTML</a>
          <a className="btn" href="/api/v1/cnapp/board/digest.pdf" target="_blank" rel="noreferrer">Board PDF</a>
        </div>
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Board metrics</h2>
          <p>CISO program coverage — ownership, SLA, EDR, and public exposure</p>
        </div>
        <MetricRow
          items={[
            { label: 'Repo coverage', value: m.repoCoveragePct != null ? `${m.repoCoveragePct}%` : '—' },
            { label: 'SLA overdue', value: m.slaOverdue, tone: m.slaOverdue > 0 ? 'crit' : 'ok' },
            { label: 'Unassigned critical', value: m.unassignedCritical, tone: m.unassignedCritical > 0 ? 'high' : 'ok' },
            { label: 'Bare public compute', value: m.barePublicCompute, tone: m.barePublicCompute > 0 ? 'high' : undefined },
            { label: 'EDR agents', value: m.edrAgents },
            { label: 'EDR health', value: m.edrHealthPct != null ? `${m.edrHealthPct}%` : '—' },
            { label: 'MTTR (days)', value: m.mttrDays },
            { label: 'Active waivers', value: m.activeWaivers },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Access graph</h2>
          <p>Authorization graph over inventory CIEM edges — not Veza or Wiz Identity SaaS</p>
        </div>
        <MetricRow
          items={[
            { label: 'Principals', value: acc.principals ?? acc.principalCount ?? '—' },
            { label: 'Admins', value: acc.admins ?? acc.adminCount ?? '—', tone: 'crit' },
            { label: 'Non-human identities', value: acc.nhi ?? acc.nhiCount ?? '—' },
          ]}
        />
        <Link className="btn" to="/access">Open Access explorer</Link>
      </section>
      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Finding age</h2>
            <p>Open findings by age bucket</p>
          </div>
          <BarList data={m.agingBuckets || {}} empty={metrics.loading ? 'Loading…' : 'No open findings'} />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Lifecycle status</h2>
            <p>OPEN / FIXED / ACCEPTED / FALSE_POSITIVE</p>
          </div>
          <BarList data={m.statusBreakdown || {}} empty="No findings yet" />
        </section>
      </div>
      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Recent scans</h2>
            <p>Latest jobs from this instance</p>
          </div>
          <DataTable
            rows={recent}
            onRowClick={(row) => nav(`/scans/${row.id}`)}
            columns={[
              { key: 'id', label: 'Id', render: (r) => <span className="mono">{String(r.id).slice(0, 8)}</span> },
              { key: 'targetType', label: 'Type' },
              { key: 'target', label: 'Target', render: (r) => <span className="mono">{truncate(r.target, 42)}</span> },
              { key: 'status', label: 'Status', render: (r) => <StatusBadge value={r.status} /> },
              { key: 'findingCount', label: 'Findings' },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Scans by type</h2>
            <p>Coverage mix</p>
          </div>
          <BarList data={m.scansByType || {}} empty={metrics.loading ? 'Loading…' : 'No scans yet'} />
          <div className="panel-head" style={{ marginTop: '1.5rem' }}>
            <h2>Repos by language</h2>
            <p>Discovery fingerprint</p>
          </div>
          <BarList data={m.reposByLanguage || {}} empty="Discover repositories to populate" />
        </section>
      </div>
      <section className="panel">
        <div className="panel-head">
          <h2>Severity mix</h2>
          <p>Open finding distribution</p>
        </div>
        <BarList data={m.severityBreakdown || {}} />
      </section>
    </>
  )
}

function truncate(s, n) {
  if (!s) return '—'
  return s.length <= n ? s : `${s.slice(0, n)}…`
}
