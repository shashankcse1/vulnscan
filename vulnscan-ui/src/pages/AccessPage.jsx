import { useState } from 'react'
import { Link } from 'react-router-dom'
import { CnappApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge } from '../components/SeverityBadge'

// Backend field names for the Access Graph endpoints aren't finalized, so every reader below
// tries a handful of plausible keys and falls back to '—' / 0 rather than throwing. See
// CnappApi.access*/ciem*/dspmAccess in src/api/client.js for the routes this page calls.
function pick(obj, keys, fallback) {
  if (!obj) return fallback
  for (const k of keys) {
    if (obj[k] != null) return obj[k]
  }
  return fallback
}

function hopString(row) {
  const path = row.path || row.hops || row.chain
  if (Array.isArray(path)) return path.join(' → ')
  if (typeof path === 'string') return path
  return row.relation || '—'
}

function truncate(s, n = 40) {
  if (!s) return '—'
  const str = String(s)
  return str.length <= n ? str : `${str.slice(0, n)}…`
}

export function AccessPage() {
  const summary = useAsync(() => CnappApi.accessSummary(), [])
  const nhi = useAsync(() => CnappApi.nhiGovernance(50).catch(() => CnappApi.ciemNhi(25)), [])
  const challenges = useAsync(() => CnappApi.nhiChallenges().catch(() => null), [])
  const trusts = useAsync(() => CnappApi.ciemTrusts(25), [])
  const accessIssues = useAsync(() => CnappApi.accessIssues(20), [])
  const sod = useAsync(() => CnappApi.sodConflicts(20).catch(() => null), [])
  const standing = useAsync(() => CnappApi.standingVsJit(20).catch(() => null), [])
  const trustViz = useAsync(() => CnappApi.trustPathViz(15).catch(() => null), [])
  const [reviewMsg, setReviewMsg] = useState(null)

  const [resource, setResource] = useState('')
  const [whoCanBusy, setWhoCanBusy] = useState(false)
  const [whoCanErr, setWhoCanErr] = useState(null)
  const [whoCanRes, setWhoCanRes] = useState(null)

  const [pathFrom, setPathFrom] = useState('')
  const [pathTo, setPathTo] = useState('')
  const [pathBusy, setPathBusy] = useState(false)
  const [pathErr, setPathErr] = useState(null)
  const [pathRes, setPathRes] = useState(null)

  const [qAction, setQAction] = useState('')
  const [qResource, setQResource] = useState('')
  const [qAdminOnly, setQAdminOnly] = useState(false)
  const [qUnusedOnly, setQUnusedOnly] = useState(false)
  const [qBusy, setQBusy] = useState(false)
  const [qErr, setQErr] = useState(null)
  const [qRes, setQRes] = useState(null)

  const [assetQuery, setAssetQuery] = useState('')
  const [dspmBusy, setDspmBusy] = useState(false)
  const [dspmErr, setDspmErr] = useState(null)
  const [dspmRes, setDspmRes] = useState(null)

  const s = summary.data || {}
  const n = nhi.data || {}
  const ch = challenges.data || {}
  const t = trusts.data || {}
  const ai = accessIssues.data || {}
  const sodData = sod.data || {}
  const standData = standing.data || {}
  const tv = trustViz.data || {}

  const nhiRows = n.principals || n.identities || n.results || []
  const challengeRows = (ch.challenges || []).filter((c) => c.open)
  const trustRows = t.trusts || t.results || []
  const issueRows = ai.issues || []
  const sodRows = sodData.conflicts || []
  const standingRows = standData.standing || []
  const jitRows = standData.jitHints || []
  const trustPathRows = tv.paths || []

  async function downloadAccessReview() {
    setReviewMsg(null)
    try {
      const exp = await CnappApi.accessReview()
      const blob = new Blob([exp.csv || ''], { type: 'text/csv;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = exp.filename || 'vulnscan-access-review.csv'
      a.click()
      URL.revokeObjectURL(url)
      setReviewMsg(`Exported ${exp.count ?? 0} principals`)
    } catch (e) {
      setReviewMsg(String(e.message || e))
    }
  }

  async function runWhoCan(e) {
    e.preventDefault()
    setWhoCanBusy(true); setWhoCanErr(null)
    try {
      setWhoCanRes(await CnappApi.accessWhoCan({ resource: resource.trim(), limit: 50 }))
    } catch (err) {
      setWhoCanErr(err)
    } finally {
      setWhoCanBusy(false)
    }
  }

  async function runPaths(e) {
    e.preventDefault()
    setPathBusy(true); setPathErr(null)
    try {
      setPathRes(await CnappApi.accessPaths({ from: pathFrom.trim(), to: pathTo.trim(), limit: 50 }))
    } catch (err) {
      setPathErr(err)
    } finally {
      setPathBusy(false)
    }
  }

  async function runQuery(e) {
    e.preventDefault()
    setQBusy(true); setQErr(null)
    try {
      setQRes(await CnappApi.ciemQuery({
        action: qAction.trim() || undefined,
        resource: qResource.trim() || undefined,
        adminOnly: qAdminOnly || undefined,
        unusedOnly: qUnusedOnly || undefined,
        limit: 50,
      }))
    } catch (err) {
      setQErr(err)
    } finally {
      setQBusy(false)
    }
  }

  async function runDspmAccess(e) {
    e.preventDefault()
    setDspmBusy(true); setDspmErr(null)
    try {
      setDspmRes(await CnappApi.dspmAccess({ assetId: assetQuery.trim(), limit: 50 }))
    } catch (err) {
      setDspmErr(err)
    } finally {
      setDspmBusy(false)
    }
  }

  const whoCanRows = whoCanRes ? (whoCanRes.principals || whoCanRes.results || []) : []
  const pathRows = pathRes ? (pathRes.paths || pathRes.results || []) : []
  const qRows = qRes ? (qRes.results || qRes.entitlements || qRes.principals || []) : []
  const dspmRows = dspmRes ? (dspmRes.principals || dspmRes.results || []) : []

  return (
    <>
      <PageHeader
        title="Access graph"
        subtitle="Authorization graph over inventory CIEM edges — not Veza or Wiz Identity SaaS"
        actions={
          <>
            <button className="btn" type="button" onClick={downloadAccessReview}>
              Export access review CSV
            </button>
            <button className="btn" type="button" onClick={() => {
              summary.reload(); nhi.reload(); challenges.reload()
              trusts.reload(); accessIssues.reload()
              sod.reload(); standing.reload(); trustViz.reload()
            }}>Refresh</button>
          </>
        }
      />
      <ErrorBanner error={summary.error || nhi.error || challenges.error || trusts.error || accessIssues.error} />
      {reviewMsg ? <p className="muted mono">{reviewMsg}</p> : null}
      <MetricRow
        items={[
          { label: 'Principals', value: pick(s, ['principals', 'principalCount', 'totalPrincipals'], '—') },
          { label: 'Non-human identities', value: pick(s, ['nhi', 'nhiCount', 'nonHumanCount'], pick(n, ['nhi', 'nhiCount'], '—')) },
          { label: 'Ownerless NHI', value: pick(s, ['ownerlessNhi'], pick(n, ['ownerless'], '—')), tone: 'crit' },
          { label: 'Agentic NHI', value: pick(s, ['agenticNhi'], pick(n, ['agentic'], '—')) },
          { label: 'Open NHI challenges', value: pick(ch, ['openCount'], challengeRows.length || '—'), tone: 'crit' },
          { label: 'Unused admins', value: pick(s, ['unusedAdmins', 'unusedAdminCount'], '—'), tone: 'crit' },
          { label: 'Access edges', value: pick(s, ['accessEdges', 'accessEdgeCount', 'edgeCount', 'edges'], '—') },
        ]}
      />

      <section className="panel">
        <div className="panel-head">
          <h2>Open NHI challenges</h2>
          <p>Industry gaps still present in this inventory — ownership, lifecycle, rotation, standing privilege, agentic AI, trust, blast radius</p>
        </div>
        <DataTable
          rows={challengeRows}
          empty="No open NHI challenges in current inventory"
          columns={[
            { key: 'title', label: 'Challenge', render: (r) => r.title || r.id || '—' },
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge severity={r.severity} /> },
            { key: 'count', label: 'Affected', render: (r) => r.count ?? '—' },
            { key: 'description', label: 'Why it matters', render: (r) => truncate(r.description, 80) },
            { key: 'nextStep', label: 'Next step', render: (r) => <span className="mono">{truncate(r.nextStep, 56)}</span> },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Non-human identities (governance)</h2>
          <p>Ownership, lifecycle, agentic flags, and unified risk — not Veza/IdP SaaS</p>
        </div>
        <p className="muted" style={{ marginTop: '-0.5rem' }}>
          <Link to="/issues">Open risky principals ranking in Issues →</Link>
        </p>
        <DataTable
          rows={nhiRows}
          empty="No non-human identities — run CLOUD_INVENTORY / CIEM"
          columns={[
            { key: 'principal', label: 'Principal', render: (r) => <span className="mono">{r.principal || r.name || '—'}</span> },
            { key: 'kind', label: 'Kind', render: (r) => r.kind || r.type || '—' },
            { key: 'lifecycle', label: 'Lifecycle', render: (r) => r.lifecycle || r.lifecycleStatus || '—' },
            { key: 'owners', label: 'Owner', render: (r) => {
              if (r.ownerless) return '—'
              const o = r.owners || r.assignee
              if (Array.isArray(o)) return o[0] || '—'
              return o || '—'
            } },
            { key: 'adminEquivalent', label: 'Admin', render: (r) => (r.adminEquivalent ? 'yes' : 'no') },
            { key: 'agentic', label: 'Agentic', render: (r) => (r.agentic ? 'yes' : 'no') },
            { key: 'riskScore', label: 'Risk', render: (r) => (
              <span>
                <SeverityBadge severity={r.severity} />{' '}
                <span className="mono">{r.riskScore ?? '—'}</span>
              </span>
            ) },
            { key: 'challenges', label: 'Gaps', render: (r) => {
              const tags = r.challenges || r.challengeTags || []
              if (!Array.isArray(tags) || !tags.length) return '—'
              return truncate(tags.filter((t) => t !== 'GOVERNED').join(', '), 36)
            } },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Who can access</h2>
          <p>Principals with a path to a given resource, plus the hop chain</p>
        </div>
        <form className="form-grid" onSubmit={runWhoCan}>
          <div className="field">
            <label htmlFor="wc-resource">Resource</label>
            <input id="wc-resource" className="mono" required value={resource}
              onChange={(e) => setResource(e.target.value)} placeholder="asset id, name, or ARN" />
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={whoCanBusy || !resource.trim()}>
              {whoCanBusy ? 'Running…' : 'Run'}
            </button>
          </div>
        </form>
        <ErrorBanner error={whoCanErr} />
        {whoCanRes ? (
          <>
            <p className="muted">
              {pick(whoCanRes, ['count'], whoCanRows.length)} principal(s) can reach {whoCanRes.resource || resource}
            </p>
            <DataTable
              rows={whoCanRows}
              empty="No principals found with a path to this resource"
              columns={[
                { key: 'principal', label: 'Principal', render: (r) => <span className="mono">{r.principal || r.name || '—'}</span> },
                { key: 'provider', label: 'Provider', render: (r) => r.provider || '—' },
                { key: 'privilege', label: 'Privilege', render: (r) => r.privilege || r.relation || '—' },
                { key: 'path', label: 'Path', render: (r) => <span className="mono">{hopString(r)}</span> },
              ]}
            />
          </>
        ) : null}
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Access paths</h2>
          <p>Multi-hop authorization path between two nodes in the graph</p>
        </div>
        <form className="form-grid" onSubmit={runPaths}>
          <div className="field">
            <label htmlFor="ap-from">From</label>
            <input id="ap-from" className="mono" required value={pathFrom}
              onChange={(e) => setPathFrom(e.target.value)} placeholder="principal id or name" />
          </div>
          <div className="field">
            <label htmlFor="ap-to">To</label>
            <input id="ap-to" className="mono" required value={pathTo}
              onChange={(e) => setPathTo(e.target.value)} placeholder="resource id or name" />
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={pathBusy || !pathFrom.trim() || !pathTo.trim()}>
              {pathBusy ? 'Running…' : 'Run'}
            </button>
          </div>
        </form>
        <ErrorBanner error={pathErr} />
        {pathRes ? (
          <>
            <p className="muted">{pick(pathRes, ['count'], pathRows.length)} path(s) found</p>
            <DataTable
              rows={pathRows}
              empty="No access path found between these nodes"
              columns={[
                { key: 'path', label: 'Hops', render: (r) => <span className="mono">{hopString(r)}</span> },
                { key: 'privilege', label: 'Privilege', render: (r) => r.privilege || r.relation || '—' },
                { key: 'length', label: 'Length', render: (r) => r.length ?? r.hopCount ?? (Array.isArray(r.path) ? r.path.length : '—') },
              ]}
            />
          </>
        ) : null}
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Entitlement query</h2>
          <p>Filter CIEM entitlements by action, resource, admin-only, or unused-only</p>
        </div>
        <form className="form-grid" onSubmit={runQuery}>
          <div className="field">
            <label htmlFor="eq-action">Action</label>
            <input id="eq-action" className="mono" value={qAction}
              onChange={(e) => setQAction(e.target.value)} placeholder="s3:GetObject, iam:*" />
          </div>
          <div className="field">
            <label htmlFor="eq-resource">Resource contains</label>
            <input id="eq-resource" className="mono" value={qResource}
              onChange={(e) => setQResource(e.target.value)} placeholder="bucket, arn fragment" />
          </div>
          <div className="field">
            <label>
              <input type="checkbox" checked={qAdminOnly} onChange={(e) => setQAdminOnly(e.target.checked)} /> Admin only
            </label>
            <label>
              <input type="checkbox" checked={qUnusedOnly} onChange={(e) => setQUnusedOnly(e.target.checked)} /> Unused only
            </label>
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={qBusy}>
              {qBusy ? 'Running…' : 'Run'}
            </button>
          </div>
        </form>
        <ErrorBanner error={qErr} />
        {qRes ? (
          <>
            <p className="muted">{pick(qRes, ['count'], qRows.length)} result(s)</p>
            <DataTable
              rows={qRows}
              empty="No entitlements matched this query"
              columns={[
                { key: 'principal', label: 'Principal', render: (r) => <span className="mono">{r.principal || '—'}</span> },
                { key: 'action', label: 'Action', render: (r) => <span className="mono">{r.action || '—'}</span> },
                { key: 'resource', label: 'Resource', render: (r) => <span className="mono">{r.resource || '—'}</span> },
                { key: 'adminEquivalent', label: 'Admin', render: (r) => (r.adminEquivalent ? 'yes' : 'no') },
                { key: 'unused', label: 'Unused', render: (r) => (r.unused ? 'yes' : 'no') },
              ]}
            />
          </>
        ) : null}
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Trusts</h2>
          <p>Cross-account / assume-role and federation trust relationships</p>
        </div>
        <DataTable
          rows={trustRows}
          empty="No trust relationships — run CLOUD_INVENTORY / CIEM"
          columns={[
            { key: 'principal', label: 'Principal', render: (r) => <span className="mono">{r.principal || '—'}</span> },
            { key: 'trustedPrincipal', label: 'Trusts', render: (r) => <span className="mono">{r.trustedPrincipal || r.trusts || r.target || '—'}</span> },
            { key: 'provider', label: 'Provider', render: (r) => r.provider || '—' },
            { key: 'kind', label: 'Kind', render: (r) => r.kind || r.type || '—' },
            { key: 'external', label: 'External', render: (r) => (r.external ? 'yes' : 'no') },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>DSPM access</h2>
          <p>Principals that can reach a given data asset</p>
        </div>
        <form className="form-grid" onSubmit={runDspmAccess}>
          <div className="field">
            <label htmlFor="dspm-asset">Asset id or name</label>
            <input id="dspm-asset" className="mono" required value={assetQuery}
              onChange={(e) => setAssetQuery(e.target.value)} placeholder="s3 bucket, DB instance…" />
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={dspmBusy || !assetQuery.trim()}>
              {dspmBusy ? 'Running…' : 'Run'}
            </button>
          </div>
        </form>
        <ErrorBanner error={dspmErr} />
        {dspmRes ? (
          <>
            <p className="muted">
              {pick(dspmRes, ['count'], dspmRows.length)} principal(s) can reach {dspmRes.assetName || dspmRes.assetId || assetQuery}
            </p>
            <DataTable
              rows={dspmRows}
              empty="No principals found reaching this asset"
              columns={[
                { key: 'principal', label: 'Principal', render: (r) => <span className="mono">{r.principal || r.name || '—'}</span> },
                { key: 'provider', label: 'Provider', render: (r) => r.provider || '—' },
                { key: 'privilege', label: 'Privilege', render: (r) => r.privilege || r.relation || '—' },
                { key: 'path', label: 'Path', render: (r) => <span className="mono">{hopString(r)}</span> },
              ]}
            />
          </>
        ) : null}
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Identity depth (Wave 9)</h2>
          <p>SoD conflicts, standing vs JIT admin cues, and trust-path visualization</p>
        </div>
        <MetricRow
          items={[
            { label: 'SoD conflicts', value: sodData.count ?? sodRows.length, tone: 'crit' },
            { label: 'Standing admins', value: standData.standingCount ?? standingRows.length, tone: 'high' },
            { label: 'JIT hints', value: standData.jitCount ?? jitRows.length },
            { label: 'Trust paths', value: tv.count ?? trustPathRows.length },
          ]}
        />
        <DataTable
          rows={sodRows}
          empty="No SoD conflict cues"
          columns={[
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
            { key: 'title', label: 'Conflict', render: (r) => r.title || '—' },
            { key: 'principal', label: 'Principal', render: (r) => <span className="mono">{r.principal || '—'}</span> },
            { key: 'dualRoleTags', label: 'Dual role', render: (r) => (r.dualRoleTags ? 'yes' : 'no') },
          ]}
        />
        <DataTable
          rows={[...standingRows, ...jitRows].slice(0, 25)}
          empty="No standing/JIT admin cues"
          columns={[
            { key: 'mode', label: 'Mode', render: (r) => <span className="mono">{r.mode || '—'}</span> },
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
            { key: 'principal', label: 'Principal', render: (r) => <span className="mono">{r.principal || '—'}</span> },
            { key: 'lastUsed', label: 'Last used', render: (r) => <span className="mono">{r.lastUsed || '—'}</span> },
            { key: 'recommendation', label: 'Hint', render: (r) => r.recommendation || r.title || '—' },
          ]}
        />
        <DataTable
          rows={trustPathRows}
          empty="No trust paths — enrich graph after CIEM / CLOUD_INVENTORY"
          columns={[
            { key: 'from', label: 'From', render: (r) => <span className="mono">{r.from || '—'}</span> },
            { key: 'relation', label: 'Relation', render: (r) => <span className="mono">{r.relation || '—'}</span> },
            { key: 'to', label: 'To', render: (r) => <span className="mono">{r.to || '—'}</span> },
            { key: 'crossAccount', label: 'Cross-account', render: (r) => (r.crossAccount ? 'yes' : 'no') },
            { key: 'path', label: 'Path', render: (r) => <span className="mono">{hopString(r)}</span> },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Access path issues</h2>
          <p>ACCESS_PATH category issues — see full queue in Issues</p>
        </div>
        <p className="muted" style={{ marginTop: '-0.5rem' }}>
          <Link to="/issues">Open full issue queue (filter: ACCESS_PATH) →</Link>
        </p>
        <DataTable
          rows={issueRows}
          empty="No ACCESS_PATH issues — enrich graph after CLOUD_INVENTORY / CIEM"
          columns={[
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
            { key: 'title', label: 'Issue', render: (r) => r.title || '—' },
            { key: 'principal', label: 'Principal', render: (r) => <span className="mono">{r.principal || '—'}</span> },
            { key: 'resource', label: 'Resource', render: (r) => <span className="mono">{truncate(r.resource, 30)}</span> },
            { key: 'assignee', label: 'Owner', render: (r) => <span className="mono">{r.assignee || (r.owners && r.owners[0]) || '—'}</span> },
          ]}
        />
      </section>
    </>
  )
}
