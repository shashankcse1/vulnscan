import { useState } from 'react'
import { Link } from 'react-router-dom'
import { CnappApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'

/** Wave 28 — Leaders Depth (evaluator readiness, not a Gartner MQ claim). */
export function LeadershipDepthPage() {
  const brief = useAsync(() => CnappApi.leadershipDepthBrief(), [])
  const biz = useAsync(() => CnappApi.leadershipBusinessContext(10), [])
  const trends = useAsync(() => CnappApi.leadershipTrends(30), [])
  const lineage = useAsync(() => CnappApi.leadershipCodeCloudRuntime(), [])
  const completeness = useAsync(() => CnappApi.leadershipPlatformCompleteness(), [])
  const [evidence, setEvidence] = useState(null)
  const [snapMsg, setSnapMsg] = useState(null)
  const [busy, setBusy] = useState(false)

  const b = brief.data || {}
  const bizData = biz.data || {}
  const t = trends.data || {}
  const lin = lineage.data || {}
  const comp = completeness.data || {}

  const reload = () => {
    brief.reload()
    biz.reload()
    trends.reload()
    lineage.reload()
    completeness.reload()
  }

  const takeSnapshot = async () => {
    setBusy(true)
    setSnapMsg(null)
    try {
      const r = await CnappApi.leadershipSnapshot()
      setSnapMsg(`Snapshot ${r.snapshotId?.slice?.(0, 8) || 'ok'} — score ${r.compositeScore} (${r.grade})`)
      trends.reload()
      brief.reload()
    } catch (e) {
      setSnapMsg(e.message || 'Snapshot failed')
    } finally {
      setBusy(false)
    }
  }

  const loadEvidence = async () => {
    setBusy(true)
    try {
      setEvidence(await CnappApi.leadershipEvidencePack())
    } catch (e) {
      setEvidence({ error: e.message })
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Leaders Depth"
        subtitle="Wave 28 evaluator readiness — business context, trends, lineage, evidence, completeness. Not a Gartner MQ claim."
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <Link className="btn" to="/leadership">Scorecard</Link>
            <button className="btn" type="button" onClick={reload}>Refresh</button>
            <button className="btn btn-primary" type="button" disabled={busy} onClick={takeSnapshot}>
              Snapshot scorecard
            </button>
          </div>
        }
      />
      <ErrorBanner error={brief.error || biz.error || trends.error || lineage.error || completeness.error} />
      {snapMsg && <p className="muted">{snapMsg}</p>}

      <MetricRow
        items={[
          { label: 'Composite', value: b.compositeScore ?? '—', tone: 'high' },
          { label: 'Grade', value: b.grade ?? '—' },
          { label: 'Completeness %', value: b.completenessPercent ?? comp.completenessPercent ?? '—' },
          { label: 'Depth caps', value: b.capabilityCount ?? 7 },
        ]}
      />

      <section className="panel">
        <div className="panel-head">
          <h2>Business-context risk</h2>
          <p>{bizData.cue || 'VPR × criticality / owners / crown jewels'}</p>
        </div>
        <MetricRow
          items={[
            { label: 'Crown jewels', value: bizData.crownJewelCount ?? '—', tone: 'high' },
            { label: 'Unowned', value: bizData.unownedCount ?? '—' },
            { label: 'KEV', value: bizData.kevCount ?? '—' },
          ]}
        />
        <DataTable
          rows={(bizData.vulns || []).slice(0, 10)}
          empty="No prioritized vulns"
          columns={[
            { key: 'businessVpr', label: 'Biz VPR', render: (row) => <span className="mono">{row.businessVpr}</span> },
            { key: 'title', label: 'Title', render: (row) => row.title || row.cveId || '—' },
            { key: 'crownJewel', label: 'Crown', render: (row) => (row.crownJewel ? 'yes' : '—') },
            { key: 'assetCriticality', label: 'Crit', render: (row) => row.assetCriticality || '—' },
            { key: 'contextReason', label: 'Context', render: (row) => row.contextReason || '—' },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Scorecard trends</h2>
          <p>{t.cue || 'Snapshot history'}</p>
        </div>
        <MetricRow
          items={[
            { label: 'Points', value: t.count ?? 0 },
            { label: 'Delta', value: t.compositeDelta ?? '—' },
            { label: 'Direction', value: t.direction ?? '—' },
          ]}
        />
        <DataTable
          rows={(t.series || []).slice(-12)}
          empty="No snapshots yet — click Snapshot scorecard"
          columns={[
            { key: 'capturedAt', label: 'When', render: (row) => <span className="mono">{row.capturedAt}</span> },
            { key: 'compositeScore', label: 'Score', render: (row) => row.compositeScore },
            { key: 'grade', label: 'Grade', render: (row) => row.grade },
            { key: 'postureScore', label: 'Posture', render: (row) => row.postureScore ?? '—' },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Code → cloud → runtime</h2>
          <p>{lin.cue || 'Lineage narrative'}</p>
        </div>
        <MetricRow
          items={[
            { label: 'Stories', value: lin.storyCount ?? 0 },
            { label: 'Edge links', value: lin.edgeLinks ?? 0 },
            { label: 'Runtime joins', value: lin.runtimeJoins ?? 0 },
            { label: 'Detections', value: lin.detectionCount ?? 0 },
          ]}
        />
        <DataTable
          rows={lin.stories || []}
          empty="No lineage stories in current inventory"
          columns={[
            { key: 'stage', label: 'Stage', render: (row) => row.stage },
            { key: 'line', label: 'Narrative', render: (row) => row.line || row.title || '—' },
            { key: 'severity', label: 'Sev', render: (row) => row.severity || '—' },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Platform completeness</h2>
          <p>{comp.cue || 'DESIGN matrix auto-scored'}</p>
        </div>
        <MetricRow
          items={[
            { label: 'Completeness %', value: comp.completenessPercent ?? '—', tone: 'high' },
            { label: 'Live areas', value: `${comp.liveAreas ?? '—'}/${comp.scoredAreas ?? '—'}` },
            { label: 'Honest gaps', value: comp.honestGapCount ?? '—' },
          ]}
        />
        <DataTable
          rows={comp.matrix || []}
          empty="No matrix"
          columns={[
            { key: 'area', label: 'Area', render: (row) => <span className="mono">{row.area}</span> },
            { key: 'status', label: 'Status', render: (row) => row.status },
            { key: 'liveSignal', label: 'Live', render: (row) => (row.liveSignal ? 'yes' : '—') },
            { key: 'note', label: 'Note', render: (row) => row.note },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Evidence pack</h2>
          <p>Auditor JSON lite — compliance, SLA, board, gaps, audit sample</p>
        </div>
        <button className="btn" type="button" disabled={busy} onClick={loadEvidence}>
          Load evidence pack
        </button>
        {evidence && !evidence.error && (
          <MetricRow
            items={[
              { label: 'Sections', value: evidence.sectionCount ?? '—' },
              { label: 'Audit events', value: evidence.auditEventCount ?? '—' },
            ]}
          />
        )}
        {evidence?.error && <ErrorBanner error={evidence.error} />}
        {evidence?.sections && (
          <pre className="mono" style={{ maxHeight: '16rem', overflow: 'auto', fontSize: '0.75rem' }}>
            {JSON.stringify({
              generatedAt: evidence.generatedAt,
              sectionCount: evidence.sectionCount,
              scorecard: evidence.sections.scorecard,
              sla: evidence.sections.sla,
            }, null, 2)}
          </pre>
        )}
      </section>
    </>
  )
}
