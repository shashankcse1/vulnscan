import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ComplianceApi, ScansApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge'

export function CompliancePage() {
  const nav = useNavigate()
  const summary = useAsync(() => ComplianceApi.summary(), [])
  const [packId, setPackId] = useState('cis-aws-foundations')
  const pack = useAsync(() => ComplianceApi.pack(packId), [packId])
  const [provider, setProvider] = useState('aws')
  const [region, setRegion] = useState('us-east-1')
  const [prowlerBusy, setProwlerBusy] = useState(false)
  const [prowlerErr, setProwlerErr] = useState(null)
  const [prowlerResult, setProwlerResult] = useState(null)
  const [importBusy, setImportBusy] = useState(false)
  const [importErr, setImportErr] = useState(null)
  const [importMsg, setImportMsg] = useState(null)
  const [evidenceControl, setEvidenceControl] = useState(null)
  const s = summary.data || {}
  const p = pack.data || {}

  async function runProwler() {
    setProwlerBusy(true)
    setProwlerErr(null)
    try {
      const res = await ComplianceApi.prowler({ provider, region })
      setProwlerResult(res)
    } catch (e) {
      setProwlerErr(e)
    } finally {
      setProwlerBusy(false)
    }
  }

  async function importSample() {
    setImportBusy(true)
    setImportErr(null)
    setImportMsg(null)
    try {
      const job = await ScansApi.create({
        targetType: 'IMPORT',
        target: 'samples/cloud/prowler-sample.json',
        options: { format: 'prowler' },
        wait: true,
      })
      setImportMsg(`Imported sample Prowler findings — scan ${String(job.id).slice(0, 8)} · ${job.findingCount ?? 0} findings`)
      summary.reload()
    } catch (e) {
      setImportErr(e)
    } finally {
      setImportBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Compliance"
        subtitle="CIS posture packs scored against cloud inventory + findings. Optional live Prowler."
        actions={<button className="btn" type="button" onClick={() => { summary.reload(); pack.reload() }}>Refresh</button>}
      />
      <ErrorBanner error={summary.error || pack.error || prowlerErr || importErr} />
      <MetricRow
        items={[
          { label: 'Score', value: `${s.scorePercent ?? '—'}%`, tone: (s.scorePercent ?? 100) < 80 ? 'crit' : 'ok' },
          { label: 'Passed', value: s.passedControls, tone: 'ok' },
          { label: 'Failed', value: s.failedControls, tone: 'crit' },
          { label: 'Frameworks', value: (s.frameworks || []).length },
          { label: 'Mode', value: s.evaluationMode || 'inventory+findings' },
        ]}
      />
      <section className="panel">
        <div className="panel-head">
          <h2>Frameworks</h2>
          <p>Select a pack to inspect controls</p>
        </div>
        <DataTable
          rows={s.frameworks || []}
          columns={[
            { key: 'name', label: 'Pack', render: (r) => (
              <button className="btn" type="button" onClick={() => { setPackId(r.id); setEvidenceControl(null) }}>{r.name || r.id}</button>
            ) },
            { key: 'framework', label: 'Framework' },
            { key: 'scorePercent', label: 'Score', render: (r) => `${r.scorePercent ?? 0}%` },
            { key: 'failed', label: 'Failed', render: (r) => r.failed ?? 0 },
            { key: 'passed', label: 'Passed', render: (r) => r.passed ?? 0 },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>{p.name || packId}</h2>
          <p>{p.framework} {p.version} · score {p.scorePercent ?? '—'}% · assets {p.assetsEvaluated ?? '—'}</p>
        </div>
        <DataTable
          rows={p.controls || []}
          columns={[
            { key: 'id', label: 'Control', render: (r) => <span className="mono">{r.id}</span> },
            { key: 'title', label: 'Title' },
            { key: 'severity', label: 'Severity' },
            { key: 'status', label: 'Status', render: (r) => <StatusBadge value={r.status || 'PASS'} /> },
            {
              key: 'evidenceSource',
              label: 'Source',
              render: (r) => (
                (r.evidence || []).length ? (
                  <button className="btn link mono" type="button" onClick={() => setEvidenceControl(r)}>
                    {r.evidenceSource || 'evidence'}
                  </button>
                ) : (r.evidenceSource || '—')
              ),
            },
            { key: 'evidenceCount', label: 'Evidence' },
          ]}
        />
        {evidenceControl ? (
          <div style={{ marginTop: '1rem' }}>
            <div className="panel-head">
              <h2>Evidence · {evidenceControl.id}</h2>
              <p>
                {evidenceControl.evidenceCount ?? (evidenceControl.evidence || []).length} item(s) via{' '}
                <span className="mono">{evidenceControl.evidenceSource}</span>
              </p>
            </div>
            <DataTable
              rows={evidenceControl.evidence || []}
              empty="No evidence detail returned"
              columns={[
                { key: 'kind', label: 'Kind' },
                { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
                { key: 'title', label: 'Title' },
                { key: 'location', label: 'Location', render: (r) => <span className="mono">{r.location || '—'}</span> },
                {
                  key: 'actions',
                  label: '',
                  render: (r) => (
                    r.scanJobId ? (
                      <button className="btn" type="button" onClick={() => nav(`/scans/${r.scanJobId}`)}>Open scan</button>
                    ) : r.findingId ? (
                      <button className="btn" type="button" onClick={() => nav('/findings')}>Open in Findings</button>
                    ) : <span className="muted">—</span>
                  ),
                },
              ]}
            />
            <button className="btn" type="button" style={{ marginTop: '0.5rem' }} onClick={() => setEvidenceControl(null)}>
              Close
            </button>
          </div>
        ) : null}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Live Prowler (optional)</h2>
          <p>Open-source CIS/CSPM CLI — not Wiz SaaS. Requires prowler on PATH.</p>
        </div>
        <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '0.75rem' }}>
          <label>
            Provider{' '}
            <select value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="aws">aws</option>
              <option value="azure">azure</option>
              <option value="gcp">gcp</option>
            </select>
          </label>
          <label>
            Region / project{' '}
            <input value={region} onChange={(e) => setRegion(e.target.value)} className="mono" />
          </label>
          <button className="btn" type="button" disabled={prowlerBusy} onClick={runProwler}>
            {prowlerBusy ? 'Running…' : 'Run Prowler'}
          </button>
        </div>
        {prowlerResult ? (
          <>
            <p className="muted">
              available={String(prowlerResult.available)} · failed checks={prowlerResult.count ?? 0}
              {prowlerResult.hint ? ` · ${prowlerResult.hint}` : ''}
            </p>
            {prowlerResult.available === false ? (
              <div style={{ margin: '0.5rem 0 0.75rem' }}>
                <button className="btn btn-primary" type="button" disabled={importBusy} onClick={importSample}>
                  {importBusy ? 'Importing…' : 'IMPORT sample'}
                </button>
                <span className="muted" style={{ marginLeft: '0.6rem' }}>
                  Prowler isn't installed — import samples/cloud/prowler-sample.json instead (offline demo)
                </span>
              </div>
            ) : null}
            {importMsg ? <p className="muted">{importMsg}</p> : null}
            <DataTable
              rows={prowlerResult.findings || []}
              empty="No FAIL findings (or prowler not installed)"
              columns={[
                { key: 'severity', label: 'Severity' },
                { key: 'title', label: 'Check' },
                { key: 'location', label: 'Resource', render: (r) => <span className="mono">{r.location || '—'}</span> },
              ]}
            />
          </>
        ) : null}
      </section>
    </>
  )
}
