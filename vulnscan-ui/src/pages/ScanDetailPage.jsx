import { useNavigate, useParams } from 'react-router-dom'
import { ScansApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge } from '../components/SeverityBadge'
import { useState } from 'react'

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const CATEGORIES = ['CVE', 'SCA', 'SAST', 'DAST', 'SECRET', 'MISCONFIG', 'LICENSE', 'AGENT_GAP', 'ZERO_TRUST', 'NETWORK', 'CORRELATION', 'RUNTIME']

export function ScanDetailPage() {
  const { id } = useParams()
  const nav = useNavigate()
  const [sevFilter, setSevFilter] = useState('')
  const [catFilter, setCatFilter] = useState('')
  const scan = useAsync(() => ScansApi.get(id), [id])
  const findings = useAsync(() => ScansApi.findings(id, { severity: sevFilter, category: catFilter }), [id, sevFilter, catFilter])
  const allScans = useAsync(() => ScansApi.list(), [])
  const [paths, setPaths] = useState(null)
  const [coverage, setCoverage] = useState(null)
  const [diff, setDiff] = useState(null)
  const [reportPreview, setReportPreview] = useState(null)
  const [gate, setGate] = useState(null)
  const [against, setAgainst] = useState('')
  const [ownerRepo, setOwnerRepo] = useState('')
  const [fixDryRun, setFixDryRun] = useState(true)
  const [fixReason, setFixReason] = useState('')
  const [aiPatches, setAiPatches] = useState(false)
  const [fixResult, setFixResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)
  const [actionMsg, setActionMsg] = useState(null)
  const s = scan.data
  // severity/category are enforced server-side (ScanService#findings); no client re-filter needed.
  const filteredFindings = findings.data || []

  async function run(label, fn) {
    setBusy(true)
    setActionErr(null)
    setActionMsg(null)
    try {
      const result = await fn()
      setActionMsg(label)
      return result
    } catch (e) {
      setActionErr(e)
      return null
    } finally {
      setBusy(false)
    }
  }

  async function submitFixPr() {
    const body = {
      ownerRepo,
      baseBranch: 'main',
      dryRun: fixDryRun,
      aiPatches,
    }
    if (!fixDryRun) {
      body.confirmAction = true
      body.reason = fixReason.trim() || 'ui-fix-pr'
    }
    const result = await run(fixDryRun ? 'Fix PR dry-run planned' : 'Fix PR created', () => ScansApi.fixPr(id, body))
    if (result) setFixResult(result)
  }

  async function runGate() {
    const policy = window.prompt('Quality gate policy (release|strict)', 'release') || 'release'
    const result = await run(`Quality gate (${policy})`, () => ScansApi.gate(id, { policy }))
    if (result) setGate(result)
  }

  async function recordGateEval() {
    const policy = window.prompt('Record gate policy (release|strict)', 'release') || 'release'
    const applicationId = window.prompt('Application ID (optional)', '') || undefined
    const body = { policy }
    if (applicationId) body.applicationId = applicationId
    const result = await run(`Gate evaluation recorded (${policy})`, () => ScansApi.recordGate(id, body))
    if (result) setGate(result)
  }

  async function loadGateHistory() {
    const result = await run('Gate history', () => ScansApi.gateHistory(id))
    if (result) setFixResult(result)
  }

  async function runOpaGate() {
    const policy = window.prompt('OPA gate policy (release|strict|ci) — catalog decision log', 'release') || 'release'
    let result = await run(`OPA catalog gate (${policy})`, () =>
      ScansApi.opaGateCatalog(id, { policy }).catch(() => null))
    if (!result) {
      result = await run(`OPA gate (${policy})`, () => ScansApi.opaGate(id, policy))
    }
    if (result) setGate({ ...result, opa: true })
  }

  async function runCiDecorate() {
    const result = await run('CI decorate (dry-run)', () =>
      ScansApi.ciDecorate(id, { dryRun: true, provider: 'github', opa: true }))
    if (result) setFixResult(result)
  }

  async function runSarifPreview() {
    const policy = window.prompt('SARIF policy (release|strict|ci)', 'release') || 'release'
    const result = await run(`SARIF preview (${policy})`, () => ScansApi.sarifPreview(id, policy))
    if (result) setFixResult(result)
  }

  async function runSarifPushDryRun() {
    const policy = window.prompt('SARIF push policy (release|strict|ci)', 'release') || 'release'
    const source = window.prompt('SARIF source (gate|findings)', 'gate') || 'gate'
    const result = await run('SARIF Code Scanning push (dry-run)', () =>
      ScansApi.sarifPush(id, { dryRun: true, policy, source }))
    if (result) setFixResult(result)
  }

  async function cancelScan() {
    if (!window.confirm('Cancel this scan if running (or soft-delete if finished)?')) return
    const result = await run('Cancel/delete requested', () => ScansApi.cancel(id))
    if (result) scan.reload()
  }

  async function deleteScan() {
    if (!window.confirm('Delete this scan job? This cannot be undone.')) return
    const result = await run('Delete requested', () => ScansApi.delete(id))
    if (result) nav('/scans')
  }

  return (
    <>
      <PageHeader
        title={s ? `Scan ${String(s.id).slice(0, 8)}` : 'Scan'}
        subtitle={s ? `${s.targetType} · ${s.target}` : 'Loading job…'}
        actions={
          <>
            <button className="btn" type="button" disabled={busy} onClick={() => run('Correlated', () => ScansApi.correlate(id).then(() => findings.reload()))}>
              Correlate
            </button>
            <button className="btn" type="button" disabled={busy} onClick={() => run('Paths', () => ScansApi.attackPaths(id).then(setPaths))}>
              Attack paths
            </button>
            <button className="btn" type="button" disabled={busy} onClick={() => run('Coverage', () => ScansApi.coverage(id).then(setCoverage))}>
              Coverage
            </button>
            <button className="btn" type="button" disabled={busy} onClick={() => run('Report', () => ScansApi.report(id, 'json').then(setReportPreview))}>
              Report JSON
            </button>
            <button className="btn" type="button" disabled={busy} onClick={() => run('SARIF', () => ScansApi.report(id, 'sarif').then(setReportPreview))}>
              SARIF
            </button>
            <button className="btn" type="button" disabled={busy} onClick={() => run('HTML', () => ScansApi.report(id, 'html').then(setReportPreview))}>
              Exec HTML
            </button>
            <button className="btn" type="button" disabled={busy} onClick={() => run('CSV', () => ScansApi.report(id, 'csv').then(setReportPreview))}>
              CSV
            </button>
            <button className="btn" type="button" disabled={busy} onClick={runGate}>
              Quality gate
            </button>
            <button className="btn" type="button" disabled={busy} onClick={recordGateEval}>
              Record gate
            </button>
            <button className="btn" type="button" disabled={busy} onClick={loadGateHistory}>
              Gate history
            </button>
            <button className="btn" type="button" disabled={busy} onClick={runOpaGate}>
              OPA gate
            </button>
            <button className="btn" type="button" disabled={busy} onClick={runCiDecorate}>
              CI decorate
            </button>
            <button className="btn" type="button" disabled={busy} onClick={runSarifPreview}>
              SARIF preview
            </button>
            <button className="btn" type="button" disabled={busy} onClick={runSarifPushDryRun}>
              SARIF push
            </button>
            <button className="btn" type="button" disabled={busy} onClick={cancelScan}>
              Cancel
            </button>
            <button className="btn" type="button" disabled={busy} onClick={deleteScan}>
              Delete
            </button>
          </>
        }
      />
      <ErrorBanner error={scan.error || findings.error || actionErr} />
      {actionMsg ? <p className="muted">{actionMsg}</p> : null}
      {s ? (
        <MetricRow
          items={[
            { label: 'Status', value: s.status },
            { label: 'Findings', value: s.findingCount },
            { label: 'Tenant', value: s.tenantId ? String(s.tenantId).slice(0, 8) : '—' },
            { label: 'Engines', value: truncate(s.enginesUsed, 24) },
            { label: 'Finished', value: s.finishedAt ? new Date(s.finishedAt).toLocaleString() : '—' },
          ]}
        />
      ) : null}
      {s?.errorMessage ? <div className="err">{s.errorMessage}</div> : null}

      <section className="panel">
        <div className="panel-head">
          <h2>Fix PR</h2>
          <p>Dry-run by default — live GitHub writes need confirm + GITHUB_TOKEN</p>
        </div>
        <div className="form-grid">
          <div className="field">
            <label htmlFor="ownerRepo">owner/repo</label>
            <input id="ownerRepo" className="mono" value={ownerRepo} onChange={(e) => setOwnerRepo(e.target.value)} placeholder="acme/payments" />
          </div>
          <div className="field">
            <label htmlFor="fixReason">Reason (live only)</label>
            <input id="fixReason" value={fixReason} onChange={(e) => setFixReason(e.target.value)} placeholder="incident-42" disabled={fixDryRun} />
          </div>
          <div className="field">
            <label>
              <input type="checkbox" checked={fixDryRun} onChange={(e) => setFixDryRun(e.target.checked)} /> Dry-run
            </label>
            <label>
              <input type="checkbox" checked={aiPatches} onChange={(e) => setAiPatches(e.target.checked)} /> AI/heuristic source patches
            </label>
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button
              className="btn btn-primary"
              type="button"
              disabled={busy || !ownerRepo || (!fixDryRun && fixReason.trim().length < 4)}
              onClick={submitFixPr}
            >
              {fixDryRun ? 'Plan fix PR' : 'Create fix PR'}
            </button>
          </div>
        </div>
        {fixResult ? (
          <div className="muted" style={{ marginTop: '0.75rem' }}>
            <p>
              Included {fixResult.findingsIncluded} findings ({fixResult.reachableCount ?? 0} reachable)
              {fixResult.pullRequestUrl ? (
                <>
                  {' · '}
                  <a href={fixResult.pullRequestUrl} target="_blank" rel="noreferrer">Open pull request</a>
                </>
              ) : fixResult.dryRun ? ' · dry-run (no GitHub write)' : null}
            </p>
            {Array.isArray(fixResult.findingTitles) && fixResult.findingTitles.length > 0 ? (
              <ul style={{ margin: '0.35rem 0 0', paddingLeft: '1.2rem' }}>
                {fixResult.findingTitles.slice(0, 8).map((t) => (
                  <li key={t} className="mono" style={{ fontSize: '0.8rem' }}>{t}</li>
                ))}
              </ul>
            ) : null}
          </div>
        ) : null}
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Diff against another scan</h2>
          <p>New / resolved findings</p>
        </div>
        <div className="form-grid">
          <div className="field">
            <label htmlFor="against">Compare to</label>
            <select id="against" value={against} onChange={(e) => setAgainst(e.target.value)}>
              <option value="">Select scan…</option>
              {(allScans.data || []).filter((x) => x.id !== id).map((x) => (
                <option key={x.id} value={x.id}>
                  {String(x.id).slice(0, 8)} · {x.targetType} · {x.status}
                </option>
              ))}
            </select>
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button
              className="btn"
              type="button"
              disabled={busy || !against}
              onClick={() => run('Diff loaded', () => ScansApi.diff(id, against).then(setDiff))}
            >
              Diff
            </button>
          </div>
        </div>
        {diff ? (
          <pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: '0.8rem' }}>
            {JSON.stringify(diff, null, 2)}
          </pre>
        ) : null}
      </section>

      {gate ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Quality gate — {gate.passed ? <span className="badge LOW">PASS</span> : <span className="badge CRITICAL">FAIL</span>}</h2>
            <p>
              {gate.findingCount ?? 0} findings · policy={gate.policy || 'release'}
              {' · '}failAtOrAbove={gate.failAtOrAbove || '—'}
              {' · '}blockUnsignedImages={String(gate.blockUnsignedImages)}
            </p>
          </div>
          {(gate.violations || []).length ? (
            <ul style={{ margin: 0, paddingLeft: '1.2rem' }}>
              {gate.violations.map((v, i) => <li key={i} className="mono" style={{ fontSize: '0.8rem' }}>{v}</li>)}
            </ul>
          ) : <p className="muted">No violations</p>}
        </section>
      ) : null}

      <section className="panel">
        <div className="panel-head">
          <h2>Findings</h2>
          <p>{filteredFindings.length} normalized results</p>
        </div>
        <div className="form-grid" style={{ marginBottom: '0.75rem' }}>
          <div className="field">
            <label htmlFor="scan-sev-filter">Severity</label>
            <select id="scan-sev-filter" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
              <option value="">All</option>
              {SEVERITIES.map((sv) => <option key={sv} value={sv}>{sv}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="scan-cat-filter">Category</label>
            <select id="scan-cat-filter" value={catFilter} onChange={(e) => setCatFilter(e.target.value)}>
              <option value="">All</option>
              {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </div>
        </div>
        <DataTable
          rows={filteredFindings}
          columns={[
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={r.severity} /> },
            { key: 'riskScore', label: 'Risk' },
            {
              key: 'title',
              label: 'Title',
              render: (r) => (
                <span>
                  {r.title}
                  {`${r.complianceTags || ''}|${r.subCategory || ''}`.toUpperCase().includes('REACHABLE')
                    ? <span className="badge MEDIUM" style={{ marginLeft: '0.4rem' }}>Reachable</span>
                    : null}
                </span>
              ),
            },
            { key: 'category', label: 'Category' },
            { key: 'cveId', label: 'CVE', render: (r) => <span className="mono">{r.cveId || '—'}</span> },
            { key: 'location', label: 'Location', render: (r) => <span className="mono">{r.location || '—'}</span> },
            { key: 'engineUsed', label: 'Engine', render: (r) => <span className="mono">{r.engineUsed || '—'}</span> },
          ]}
        />
      </section>

      {coverage ? (
        <section className="panel">
          <div className="panel-head"><h2>Coverage</h2></div>
          <pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: '0.8rem' }}>{JSON.stringify(coverage, null, 2)}</pre>
        </section>
      ) : null}

      {paths ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Attack paths</h2>
            <p>{paths.pathCount ?? 0} paths · {(paths.nodes || []).length} nodes</p>
          </div>
          <div className="graph">
            {(paths.nodes || []).map((n, i) => (
              <div className={`node ${n.publicExposure ? 'public' : ''}`} key={n.id || i}>
                <strong>{n.label || n.type || n.id}</strong>
                <div className="muted mono" style={{ fontSize: '0.75rem' }}>{n.type}</div>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      {reportPreview ? (
        <section className="panel">
          <div className="panel-head"><h2>Report</h2></div>
          <pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: '0.8rem', maxHeight: '20rem', overflow: 'auto' }}>
            {typeof reportPreview === 'string' ? reportPreview : JSON.stringify(reportPreview, null, 2)}
          </pre>
        </section>
      ) : null}
    </>
  )
}

function truncate(s, n) {
  if (!s) return '—'
  return s.length <= n ? s : `${s.slice(0, n)}…`
}
