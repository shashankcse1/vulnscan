import { useState } from 'react'
import { Link } from 'react-router-dom'
import { CnappApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'

/** Wave 27 — Leadership Scorecard (evaluator maturity narrative). */
export function LeadershipPage() {
  const scorecard = useAsync(() => CnappApi.leadershipScorecard(), [])
  const coverage = useAsync(() => CnappApi.leadershipCoverage(), [])
  const risk = useAsync(() => CnappApi.leadershipRiskPriorities(10), [])
  const paths = useAsync(() => CnappApi.leadershipAttackPaths(), [])
  const compliance = useAsync(() => CnappApi.leadershipCompliance(), [])
  const board = useAsync(() => CnappApi.leadershipBoardPack(), [])
  const [showGaps, setShowGaps] = useState(false)
  const gaps = useAsync(
    () => (showGaps ? CnappApi.leadershipHonestGaps() : Promise.resolve(null)),
    [showGaps],
  )

  const s = scorecard.data || {}
  const dims = s.dimensions || []
  const drivers = s.drivers || []
  const cov = coverage.data || {}
  const riskData = risk.data || {}
  const pathData = paths.data || {}
  const comp = compliance.data || {}
  const pack = board.data || {}
  const boardJson = pack.board || {}
  const digest = boardJson.digest || {}

  const reloadAll = () => {
    scorecard.reload()
    coverage.reload()
    risk.reload()
    paths.reload()
    compliance.reload()
    board.reload()
    if (showGaps) gaps.reload()
  }

  return (
    <>
      <PageHeader
        title="Leadership Scorecard"
        subtitle="Evaluator-facing platform maturity — VPC control plane, not Wiz/Falcon SaaS or a Gartner ranking claim"
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <Link className="btn btn-primary" to="/leadership/depth">Leaders Depth</Link>
            <button className="btn" type="button" onClick={reloadAll}>
              Refresh
            </button>
          </div>
        }
      />
      <ErrorBanner
        error={scorecard.error || coverage.error || risk.error || paths.error
          || compliance.error || board.error || gaps.error}
      />

      <MetricRow
        items={[
          { label: 'Composite', value: s.compositeScore ?? '—', tone: 'high' },
          { label: 'Grade', value: s.grade ?? '—' },
          { label: 'Posture', value: s.postureScore ?? '—' },
          { label: 'Drivers', value: drivers.length },
        ]}
      />

      <section className="panel">
        <div className="panel-head">
          <h2>Maturity dimensions</h2>
          <p>{s.cue}</p>
        </div>
        <DataTable
          rows={dims}
          empty="No dimensions"
          columns={[
            { key: 'name', label: 'Dimension', render: (row) => row.name },
            { key: 'score', label: 'Score', render: (row) => <span className="mono">{row.score}</span> },
            { key: 'grade', label: 'Grade', render: (row) => row.grade },
            { key: 'description', label: 'Focus', render: (row) => row.description },
          ]}
        />
      </section>

      {(s.recommendations || []).length > 0 && (
        <section className="panel">
          <div className="panel-head">
            <h2>Recommendations</h2>
            <p>Top maturity drivers</p>
          </div>
          <ol>
            {(s.recommendations || []).map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ol>
          {drivers.length > 0 && (
            <DataTable
              rows={drivers}
              empty=""
              columns={[
                { key: 'code', label: 'Driver', render: (row) => <span className="mono">{row.code}</span> },
                { key: 'label', label: 'Signal', render: (row) => row.label },
                { key: 'impact', label: 'Impact', render: (row) => <span className="mono">{row.impact}</span> },
              ]}
            />
          )}
        </section>
      )}

      <section className="panel">
        <div className="panel-head">
          <h2>Coverage completeness</h2>
          <p>Inventory / EDR / scan coverage cues</p>
        </div>
        <MetricRow
          items={[
            { label: 'Assets', value: cov.assetCount ?? '—' },
            { label: 'Uncovered public', value: cov.uncoveredPublicCompute ?? '—', tone: 'high' },
            { label: 'Repos never scanned', value: cov.reposNeverScanned ?? '—' },
            { label: 'Schedules never run', value: cov.schedulesNeverRun ?? '—' },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Risk priorities</h2>
          <p>VPR sample + high-risk applications</p>
        </div>
        <MetricRow
          items={[
            { label: 'KEV', value: riskData.kevCount ?? '—', tone: 'high' },
            { label: 'Reachable', value: riskData.reachableCount ?? '—' },
            { label: 'High-risk apps', value: (riskData.highRiskApplications || []).length },
          ]}
        />
        <DataTable
          rows={(riskData.vulns || []).slice(0, 8)}
          empty="No prioritized vulns in sample"
          columns={[
            { key: 'priority', label: 'P', render: (row) => row.priority || '—' },
            { key: 'title', label: 'Title', render: (row) => row.title || row.cveId || '—' },
            { key: 'vpr', label: 'VPR', render: (row) => <span className="mono">{row.vpr ?? '—'}</span> },
            { key: 'severity', label: 'Sev', render: (row) => row.severity || '—' },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Attack path summary</h2>
          <p>{pathData.cue || 'Ranked paths rollup'}</p>
        </div>
        <MetricRow
          items={[
            { label: 'Paths', value: pathData.pathCount ?? '—' },
            { label: 'Reach sensitive', value: pathData.reachingSensitive ?? '—', tone: 'high' },
            { label: '% sensitive', value: pathData.percentReachingSensitive ?? '—' },
          ]}
        />
        <DataTable
          rows={pathData.topPaths || []}
          empty="No ranked attack paths"
          columns={[
            { key: 'severity', label: 'Sev', render: (row) => row.severity },
            { key: 'score', label: 'Score', render: (row) => <span className="mono">{row.score}</span> },
            { key: 'hops', label: 'Hops', render: (row) => row.hops },
            {
              key: 'path',
              label: 'Path',
              render: (row) => (
                <span className="mono">{(row.path || []).slice(0, 8).join(' → ')}</span>
              ),
            },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Compliance maturity</h2>
          <p>Pack pass rates + snapshot history</p>
        </div>
        <MetricRow
          items={[
            { label: 'Score %', value: comp.scorePercent ?? '—' },
            { label: 'Passed', value: comp.passedControls ?? '—' },
            { label: 'Failed', value: comp.failedControls ?? '—', tone: 'high' },
          ]}
        />
        <DataTable
          rows={comp.packs || []}
          empty="No compliance packs"
          columns={[
            { key: 'id', label: 'Pack', render: (row) => <span className="mono">{row.id || row.name}</span> },
            { key: 'passed', label: 'Pass', render: (row) => row.passed },
            { key: 'failed', label: 'Fail', render: (row) => row.failed },
            { key: 'scorePercent', label: '%', render: (row) => row.scorePercent },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Board pack</h2>
          <p>Single JSON for eval demos — plus existing HTML/PDF digest</p>
        </div>
        <MetricRow
          items={[
            { label: 'Board grade', value: boardJson.grade ?? pack.scorecard?.grade ?? '—' },
            { label: 'SLA overdue', value: pack.sla?.overdue ?? '—', tone: 'high' },
            { label: 'Headlines', value: (digest.headlines || []).length },
          ]}
        />
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '0.75rem' }}>
          <a className="btn" href="/api/v1/cnapp/board/digest.html" target="_blank" rel="noreferrer">
            Board HTML
          </a>
          <a className="btn" href="/api/v1/cnapp/board/digest.pdf" target="_blank" rel="noreferrer">
            Board PDF
          </a>
        </div>
        {(pack.nextActions || []).length > 0 && (
          <ol>
            {(pack.nextActions || []).map((a) => (
              <li key={a}>{a}</li>
            ))}
          </ol>
        )}
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Honest gaps</h2>
          <p>Explicit non-goals for evaluator kits</p>
        </div>
        <button className="btn" type="button" onClick={() => setShowGaps((v) => !v)}>
          {showGaps ? 'Hide gaps' : 'Show honest gaps'}
        </button>
        {showGaps && (
          <DataTable
            rows={gaps.data?.gaps || []}
            empty="No gaps listed"
            columns={[
              { key: 'code', label: 'Code', render: (row) => <span className="mono">{row.code}</span> },
              { key: 'status', label: 'Status', render: (row) => row.status },
              { key: 'detail', label: 'Detail', render: (row) => row.detail },
            ]}
          />
        )}
      </section>
    </>
  )
}
