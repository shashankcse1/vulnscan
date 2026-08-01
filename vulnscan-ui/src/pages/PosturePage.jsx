import { CnappApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge } from '../components/SeverityBadge'

function hopPath(row) {
  const p = row.path || row.hops
  if (Array.isArray(p)) return p.join(' → ')
  return row.from && row.to ? `${row.from} → ${row.to}` : '—'
}

export function PosturePage() {
  const brief = useAsync(() => CnappApi.executiveBrief(), [])
  const score = useAsync(() => CnappApi.postureScore(), [])
  const asm = useAsync(() => CnappApi.attackSurface(20), [])
  const vpr = useAsync(() => CnappApi.vulnsPrioritized(15), [])
  const identity = useAsync(() => CnappApi.identityRisk(15), [])
  const ai = useAsync(() => CnappApi.aiSpmSummary(15), [])
  const cdr = useAsync(() => CnappApi.cdrDetections(15), [])
  const secrets = useAsync(() => CnappApi.secretBlastRadius(15), [])
  const lateral = useAsync(() => CnappApi.lateralMovement(10), [])
  const intel = useAsync(() => CnappApi.threatIntelMatches(15), [])

  const b = brief.data || {}
  const s = score.data || {}
  const a = asm.data || {}
  const v = vpr.data || {}
  const id = identity.data || {}
  const aiData = ai.data || {}
  const d = cdr.data || {}
  const sec = secrets.data || {}
  const lat = lateral.data || {}
  const ti = intel.data || {}

  function refreshAll() {
    ;[brief, score, asm, vpr, identity, ai, cdr, secrets, lateral, intel].forEach((x) => x.reload())
  }

  return (
    <>
      <PageHeader
        title="Posture"
        subtitle="Wiz/Falcon-inspired control plane: security score, ASM, AI-SPM, VPR, CDR, identity, secrets, lateral movement, threat intel."
        actions={
          <button className="btn" type="button" onClick={refreshAll}>
            Refresh
          </button>
        }
      />
      <ErrorBanner
        error={
          brief.error || score.error || asm.error || vpr.error || identity.error
          || ai.error || cdr.error || secrets.error || lateral.error || intel.error
        }
      />

      <MetricRow
        items={[
          { label: 'Score', value: s.score ?? b.postureScore ?? '—', tone: (s.score ?? 100) < 55 ? 'crit' : undefined },
          { label: 'Grade', value: s.grade ?? b.grade ?? '—' },
          { label: 'Internet-facing', value: a.internetFacing ?? 0 },
          { label: 'ASM high-risk', value: a.highRisk ?? 0, tone: (a.highRisk || 0) > 0 ? 'high' : undefined },
          { label: 'KEV (sample)', value: v.kevCount ?? 0, tone: (v.kevCount || 0) > 0 ? 'crit' : undefined },
          { label: 'Unused admins', value: id.unusedAdmin ?? 0 },
          { label: 'AI public', value: aiData.publicAi ?? 0 },
          { label: 'CDR cues', value: d.detectionCount ?? 0 },
          { label: 'IOC matches', value: ti.count ?? 0 },
        ]}
      />

      <section className="panel">
        <div className="panel-head">
          <h2>Executive brief</h2>
          <p>{b.cue || 'Board-ready rollup of the ten posture capabilities'}</p>
        </div>
        <ul className="plain-list">
          {(b.headlines || []).map((h) => (
            <li key={h.area}>
              <strong>{h.area}</strong> — {h.text}
            </li>
          ))}
        </ul>
        {(b.recommendations || []).length > 0 ? (
          <>
            <h3 style={{ marginTop: '1rem' }}>Recommendations</h3>
            <ol>
              {(b.recommendations || []).map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ol>
          </>
        ) : null}
      </section>

      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Score drivers</h2>
            <p>What moves the security score</p>
          </div>
          <DataTable
            rows={s.drivers || []}
            empty="No drivers — ingest inventory + run findings"
            columns={[
              { key: 'code', label: 'Code' },
              { key: 'label', label: 'Driver' },
              { key: 'impact', label: 'Impact' },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Attack surface</h2>
            <p>Internet-facing + open ports</p>
          </div>
          <DataTable
            rows={a.surfaces || []}
            empty="No public / open-port surfaces"
            columns={[
              { key: 'name', label: 'Asset' },
              { key: 'provider', label: 'Cloud' },
              {
                key: 'severity',
                label: 'Sev',
                render: (row) => <SeverityBadge severity={row.severity} />,
              },
              {
                key: 'openPorts',
                label: 'Ports',
                render: (row) => (row.openPorts || []).slice(0, 3).join(', ') || '—',
              },
              { key: 'riskScore', label: 'Risk' },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Prioritized vulns (VPR)</h2>
            <p>Severity × EPSS × KEV × exposure × reachable</p>
          </div>
          <DataTable
            rows={v.vulnerabilities || []}
            empty="No open vulnerabilities in sample"
            columns={[
              { key: 'priority', label: 'P' },
              { key: 'cveId', label: 'CVE', render: (r) => r.cveId || '—' },
              { key: 'title', label: 'Title', render: (r) => (r.title || '').slice(0, 48) },
              { key: 'vpr', label: 'VPR' },
              {
                key: 'kev',
                label: 'KEV',
                render: (r) => (r.kev ? 'yes' : '—'),
              },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Identity risk</h2>
            <p>CIEM + console admin cues</p>
          </div>
          <DataTable
            rows={id.identities || []}
            empty="No identity assets"
            columns={[
              { key: 'name', label: 'Principal' },
              {
                key: 'severity',
                label: 'Sev',
                render: (row) => <SeverityBadge severity={row.severity} />,
              },
              { key: 'identityRisk', label: 'Score' },
              {
                key: 'reasons',
                label: 'Reasons',
                render: (r) => (r.reasons || []).join(', '),
              },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>AI-SPM</h2>
            <p>LLM / vector / AI-agent surfaces</p>
          </div>
          <DataTable
            rows={aiData.assets || []}
            empty="No AI assets matched"
            columns={[
              { key: 'name', label: 'Asset' },
              { key: 'issue', label: 'Issue' },
              {
                key: 'severity',
                label: 'Sev',
                render: (row) => <SeverityBadge severity={row.severity} />,
              },
              { key: 'riskScore', label: 'Risk' },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>CDR detections</h2>
            <p>Inventory rules + EDR + runtime</p>
          </div>
          <DataTable
            rows={d.detections || []}
            empty="No detection cues"
            columns={[
              { key: 'ruleId', label: 'Rule' },
              { key: 'title', label: 'Title', render: (r) => (r.title || '').slice(0, 40) },
              {
                key: 'severity',
                label: 'Sev',
                render: (row) => <SeverityBadge severity={row.severity} />,
              },
              { key: 'source', label: 'Source' },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Secret blast radius</h2>
            <p>Secret assets + leaked findings</p>
          </div>
          <DataTable
            rows={sec.items || []}
            empty="No secret assets or findings"
            columns={[
              { key: 'kind', label: 'Kind' },
              {
                key: 'name',
                label: 'Name',
                render: (r) => r.name || r.title || '—',
              },
              {
                key: 'severity',
                label: 'Sev',
                render: (row) => <SeverityBadge severity={row.severity} />,
              },
              {
                key: 'readerCount',
                label: 'Readers',
                render: (r) => r.readerCount ?? '—',
              },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Lateral movement</h2>
            <p>{lat.count ?? 0} paths · {lat.reachableSensitive ?? 0} reach sensitive</p>
          </div>
          <DataTable
            rows={lat.paths || []}
            empty="No lateral paths from public/identity roots"
            columns={[
              {
                key: 'path',
                label: 'Path',
                render: (r) => hopPath(r),
              },
              { key: 'hops', label: 'Hops' },
              {
                key: 'severity',
                label: 'Sev',
                render: (row) => <SeverityBadge severity={row.severity} />,
              },
            ]}
          />
        </section>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h2>Threat intel matches</h2>
          <p>EDR IOCs correlated to hosts / assets / findings</p>
        </div>
        <DataTable
          rows={ti.matches || []}
          empty="No IOC matches — sync EDR IOCs first"
          columns={[
            { key: 'iocType', label: 'IOC type' },
            { key: 'iocValue', label: 'Value', render: (r) => (r.iocValue || '').slice(0, 36) },
            { key: 'targetType', label: 'Target' },
            { key: 'targetName', label: 'Name', render: (r) => (r.targetName || '').slice(0, 36) },
            {
              key: 'severity',
              label: 'Sev',
              render: (row) => <SeverityBadge severity={row.severity} />,
            },
          ]}
        />
      </section>
    </>
  )
}
