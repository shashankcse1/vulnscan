import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { CnappApi, EdrApi, FindingsApi, InventoryApi, RuntimeApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge } from '../components/SeverityBadge'

const ISSUE_CATEGORIES = [
  'ALL', 'ATTACK_PATH', 'ACCESS_PATH', 'TOXIC_COMBO', 'TOXIC_SCOREBOARD', 'RUNTIME', 'CIEM', 'DSPM', 'ZERO_TRUST',
  'OWNER_GAP', 'SENSOR_DRIFT', 'UNUSED_ENTITLEMENT', 'IMAGE_FANOUT', 'SOD_CONFLICT', 'STANDING_ADMIN',
  'AGENT_GAP', 'FALCO', 'OSQUERY',
  'AGENT_GAP', 'FALCO', 'OSQUERY',
]

// CNAPP demo fixtures loader (task #13) — same sequence as samples/poc/cnapp-demo.sh, driven from
// the UI instead of curl. Files are fetched from vulnscan-ui/public/samples/* (bundled statically).
const DEMO_FIXTURE_STEPS = [
  { key: 'inventory', label: 'Cloud inventory fixture', file: '/samples/cloud/inventory-fixture.json' },
  { key: 'edr', label: 'EDR sample (CrowdStrike-style)', file: '/samples/edr/crowdstrike-ingest.json', optional: true },
  { key: 'falco', label: 'Falco events', file: '/samples/runtime/falco-events.json' },
  { key: 'osquery', label: 'osquery results', file: '/samples/runtime/osquery-results.json' },
]

export function IssuesPage() {
  const nav = useNavigate()
  const issues = useAsync(() => CnappApi.issues(), [])
  const lineage = useAsync(() => CnappApi.codeToCloud(), [])
  const attackPaths = useAsync(() => CnappApi.attackPaths(25), [])
  const agentless = useAsync(() => CnappApi.agentlessSummary(), [])
  const imageAl = useAsync(() => CnappApi.imageAgentlessSummary(), [])
  const snapAl = useAsync(() => CnappApi.snapshotAgentlessSummary(), [])
  const risky = useAsync(() => CnappApi.ciemRiskyPrincipals(20), [])
  const uncovered = useAsync(() => CnappApi.uncoveredCompute(40), [])
  const dspm = useAsync(() => CnappApi.dspmSummary(20), [])
  const runtime = useAsync(() => RuntimeApi.summary(), [])
  const [blast, setBlast] = useState(null)
  const [pathEvidence, setPathEvidence] = useState(null)
  const [playbook, setPlaybook] = useState(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [msg, setMsg] = useState(null)
  const [principal, setPrincipal] = useState('')
  const [ents, setEnts] = useState(null)
  const [assigneeDraft, setAssigneeDraft] = useState('')
  const [issueCategory, setIssueCategory] = useState('ALL')
  const [demoBusy, setDemoBusy] = useState(false)
  const [demoSteps, setDemoSteps] = useState(null)
  const data = issues.data || {}
  const links = lineage.data || {}
  const paths = attackPaths.data || {}
  const al = agentless.data || {}
  const ial = imageAl.data || {}
  const sal = snapAl.data || {}
  const riskyData = risky.data || {}
  const unc = uncovered.data || {}
  const dspmData = dspm.data || {}
  const rt = runtime.data || {}

  async function enrich() {
    setBusy(true); setErr(null); setMsg(null)
    try {
      const res = await CnappApi.evaluateToxicPaths()
      setMsg(`Graph enriched · +${res.edgesAdded ?? 0} edges · toxic paths ${res.toxicPathCount ?? 0}`)
      issues.reload()
      attackPaths.reload()
      risky.reload()
      dspm.reload()
      uncovered.reload()
    } catch (e) {
      setErr(e)
    } finally {
      setBusy(false)
    }
  }

  async function openBlast(assetId) {
    setBusy(true); setErr(null)
    try {
      setBlast(await CnappApi.blastRadius(assetId, 2))
    } catch (e) {
      setErr(e)
    } finally {
      setBusy(false)
    }
  }

  async function triageAssign(findingId, assetId) {
    if (!assigneeDraft.trim()) return
    setBusy(true); setErr(null); setMsg(null)
    try {
      if (findingId) {
        await FindingsApi.assign(findingId, assigneeDraft.trim())
        setMsg(`Assigned finding ${findingId.slice(0, 8)}… → ${assigneeDraft.trim()}`)
      } else if (assetId) {
        await CnappApi.setAssetOwners(assetId, [assigneeDraft.trim()])
        setMsg(`Asset owner ${assetId.slice(0, 8)}… → ${assigneeDraft.trim()}`)
      }
      issues.reload()
      attackPaths.reload()
      dspm.reload()
      uncovered.reload()
    } catch (e) {
      setErr(e)
    } finally {
      setBusy(false)
    }
  }

  async function triageStatus(findingId, status) {
    if (!findingId) return
    setBusy(true); setErr(null); setMsg(null)
    try {
      await FindingsApi.setStatus(findingId, status)
      setMsg(`Status ${findingId.slice(0, 8)}… → ${status}`)
      issues.reload()
    } catch (e) {
      setErr(e)
    } finally {
      setBusy(false)
    }
  }

  async function openPlaybook(row) {
    setBusy(true); setErr(null)
    try {
      setPlaybook(await CnappApi.playbookMatch({
        findingId: row.findingId || undefined,
        category: row.category || undefined,
        subCategory: row.type || undefined,
      }))
    } catch (e) {
      setErr(e)
    } finally {
      setBusy(false)
    }
  }

  function openPath(row) {
    setPathEvidence(row)
  }

  // RUNTIME cues (Falco alerts / osquery rows) have no findingId to hang a triage action off — match
  // a playbook on category/type instead, reusing the same CnappApi.playbookMatch as openPlaybook.
  async function openRuntimePlaybook(category, type) {
    setBusy(true); setErr(null)
    try {
      setPlaybook(await CnappApi.playbookMatch({ category, subCategory: type }))
    } catch (e) {
      setErr(e)
    } finally {
      setBusy(false)
    }
  }

  async function loadDemoFixtures() {
    setDemoBusy(true)
    setErr(null)
    const steps = DEMO_FIXTURE_STEPS.map((s) => ({ ...s, status: 'pending', detail: '' }))
    setDemoSteps(steps)
    const setStep = (i, patch) => {
      steps[i] = { ...steps[i], ...patch }
      setDemoSteps([...steps])
    }
    for (let i = 0; i < steps.length; i++) {
      const step = steps[i]
      try {
        const res = await fetch(step.file)
        if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${step.file}`)
        if (step.key === 'inventory') {
          const body = await res.json()
          const out = await InventoryApi.ingest(body)
          setStep(i, { status: 'ok', detail: `${out.assetsUpserted ?? '—'} assets · ${out.edgesAdded ?? '—'} edges` })
        } else if (step.key === 'edr') {
          const text = await res.text()
          const out = await EdrApi.ingest(text, 'crowdstrike')
          setStep(i, { status: 'ok', detail: `${out.agentsUpserted ?? '—'} agents · ${out.alertsCreated ?? '—'} alerts` })
        } else if (step.key === 'falco') {
          const body = await res.json()
          const out = await RuntimeApi.falcoIngest(body)
          setStep(i, { status: 'ok', detail: `${out.ingested ?? '—'} events · ${out.criticalOrHigh ?? '—'} crit/high` })
        } else if (step.key === 'osquery') {
          const body = await res.json()
          const out = await RuntimeApi.osqueryIngest(body)
          setStep(i, { status: 'ok', detail: `${out.ingested ?? '—'} rows · ${out.sensitiveListeners ?? '—'} sensitive listeners` })
        }
      } catch (e) {
        setStep(i, { status: step.optional ? 'skipped' : 'error', detail: e.message || String(e) })
      }
    }
    issues.reload(); attackPaths.reload(); risky.reload(); dspm.reload(); uncovered.reload(); runtime.reload()
    setDemoBusy(false)
  }

  function issueMatchesCategory(row, cat) {
    if (cat === 'ALL') return true
    const blob = `${row.category || ''}|${row.type || ''}`.toUpperCase()
    return blob.includes(cat)
  }
  const filteredIssues = (data.issues || []).filter((r) => issueMatchesCategory(r, issueCategory))

  return (
    <>
      <PageHeader
        title="Security issues"
        subtitle="Control-plane issues: exposure, toxic combos, hop evidence, CIEM risk, EDR gaps — not Wiz/Falcon SaaS parity."
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <Link className="btn" to="/access">Open Access explorer</Link>
            <button className="btn" type="button" disabled={busy} onClick={enrich}>Enrich graph</button>
            <button className="btn" type="button" disabled={demoBusy} onClick={loadDemoFixtures}>
              {demoBusy ? 'Loading fixtures…' : 'Load CNAPP demo fixtures'}
            </button>
            <button className="btn" type="button" onClick={() => {
              issues.reload(); lineage.reload(); attackPaths.reload(); agentless.reload()
              imageAl.reload(); snapAl.reload(); risky.reload(); uncovered.reload(); dspm.reload(); runtime.reload()
            }}>Refresh</button>
          </div>
        }
      />
      <ErrorBanner error={issues.error || lineage.error || attackPaths.error || agentless.error
        || imageAl.error || snapAl.error || risky.error || uncovered.error || dspm.error || runtime.error || err} />
      {msg ? <p className="muted">{msg}</p> : null}
      {demoSteps ? (
        <section className="panel">
          <div className="panel-head">
            <h2>CNAPP demo fixtures</h2>
            <p>Offline sequence from `samples/poc/cnapp-demo.sh`, run from the browser against `/samples/*`</p>
          </div>
          <ul style={{ listStyle: 'none', padding: 0, margin: 0, display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
            {demoSteps.map((s) => (
              <li key={s.key} className="mono" style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                <span className={`badge ${s.status === 'ok' ? 'OPEN' : s.status === 'error' ? 'CANCELLED' : s.status === 'skipped' ? 'INFO' : 'PENDING'}`}>
                  {s.status === 'pending' ? '…' : s.status}
                </span>
                <span>{s.label}</span>
                {s.detail ? <span className="muted">— {s.detail}</span> : null}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      <MetricRow
        items={[
          { label: 'Open issues', value: data.count ?? (data.issues || []).length, tone: 'crit' },
          { label: 'Ranked paths', value: paths.count ?? (paths.paths || []).length },
          { label: 'Risky principals', value: riskyData.count ?? (riskyData.principals || []).length, tone: 'crit' },
          { label: 'DSPM public data', value: dspmData.publicData ?? 0, tone: 'crit' },
          { label: 'Falco critical/high', value: rt.falcoCriticalOrHigh ?? 0, tone: 'crit' },
          { label: 'Uncovered public compute', value: unc.uncoveredPublicCompute ?? 0, tone: 'crit' },
          { label: 'Agentless assets', value: al.assetsWithAgentless ?? 0 },
        ]}
      />
      <section className="panel">
        <div className="panel-head">
          <h2>Open-source runtime (Falco / osquery)</h2>
          <p>Falcon-like cues from operator-exported feeds — not CrowdStrike sensors</p>
        </div>
        <MetricRow
          items={[
            { label: 'Falco events', value: rt.falcoEvents ?? 0 },
            { label: 'Falco crit/high', value: rt.falcoCriticalOrHigh ?? 0, tone: 'crit' },
            { label: 'osquery rows', value: rt.osqueryRows ?? 0 },
            { label: 'Sensitive listeners', value: rt.osquerySensitiveListeners ?? 0, tone: 'crit' },
          ]}
        />
        <DataTable
          rows={rt.recentFalco || []}
          empty="No Falco events — POST /runtime/falco/ingest with samples/runtime/falco-events.json"
          columns={[
            { key: 'status', label: 'Status' },
            { key: 'name', label: 'Alert' },
            { key: 'externalId', label: 'Id', render: (r) => <span className="mono">{truncateId(r.externalId)}</span> },
            {
              key: 'actions',
              label: '',
              // No findingId on raw Falco rows — match a playbook on category/type instead (task #17).
              render: (r) => (
                <button className="btn" type="button" disabled={busy} onClick={() => openRuntimePlaybook('RUNTIME', r.name || 'FALCO')}>
                  Playbook
                </button>
              ),
            },
          ]}
        />
        {Array.isArray(rt.osqueryIssueCues) ? (
          <DataTable
            rows={rt.osqueryIssueCues}
            empty="No osquery issue cues — ingest osquery after inventory fixture"
            columns={[
              { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
              { key: 'title', label: 'Cue' },
              { key: 'assetId', label: 'Host', render: (r) => <span className="mono">{r.assetId || r.hostname || '—'}</span> },
              {
                key: 'actions',
                label: '',
                render: (r) => (
                  <button className="btn" type="button" disabled={busy} onClick={() => openRuntimePlaybook('RUNTIME', r.title || 'OSQUERY')}>
                    Playbook
                  </button>
                ),
              },
            ]}
          />
        ) : (
          <p className="muted">osquery issue cues not present in this build's runtime summary.</p>
        )}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>DSPM posture</h2>
          <p>Classified / public / unencrypted data stores from inventory</p>
        </div>
        <MetricRow
          items={[
            { label: 'Data stores', value: dspmData.dataStores ?? 0 },
            { label: 'Classified', value: dspmData.classified ?? 0 },
            { label: 'Public data', value: dspmData.publicData ?? 0, tone: 'crit' },
            { label: 'Unencrypted', value: dspmData.unencrypted ?? 0, tone: 'crit' },
          ]}
        />
        <DataTable
          rows={dspmData.topAssets || []}
          empty="No DSPM signals — ingest inventory fixture or run CLOUD_INVENTORY"
          columns={[
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
            { key: 'name', label: 'Asset', render: (r) => <span className="mono">{r.name}</span> },
            { key: 'type', label: 'Type' },
            { key: 'public', label: 'Public', render: (r) => (r.public ? 'yes' : 'no') },
            { key: 'classified', label: 'Classified', render: (r) => (r.classified ? 'yes' : 'no') },
            { key: 'unencrypted', label: 'Unenc', render: (r) => (r.unencrypted ? 'yes' : 'no') },
            { key: 'assignee', label: 'Owner', render: (r) => <span className="mono">{r.assignee || '—'}</span> },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Ranked attack paths</h2>
          <p>Public entry → open ports / identity / data × findings × agent gaps — click Evidence for hop detail</p>
        </div>
        <DataTable
          rows={paths.paths || []}
          empty="No ranked paths — enrich graph after CLOUD_INVENTORY"
          columns={[
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
            { key: 'score', label: 'Score' },
            { key: 'assignee', label: 'Owner', render: (r) => <span className="mono">{r.assignee || (r.owners && r.owners[0]) || '—'}</span> },
            { key: 'path', label: 'Path', render: (r) => <span className="mono">{(r.path || []).join(' → ')}</span> },
            { key: 'rationale', label: 'Signals' },
            {
              key: 'actions',
              label: '',
              render: (r) => (
                <button className="btn" type="button" onClick={() => openPath(r)}>Evidence</button>
              ),
            },
          ]}
        />
      </section>
      {pathEvidence ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Path evidence · score {pathEvidence.score}</h2>
            <p>{pathEvidence.rationale || (pathEvidence.signals || []).join(', ')}</p>
          </div>
          <ol className="mono" style={{ paddingLeft: '1.25rem', lineHeight: 1.7 }}>
            {(pathEvidence.hopDetails || []).map((h, i) => (
              <li key={i}>
                {h.kind === 'entry' && <span>internet</span>}
                {h.kind === 'edge' && <span>⟶ {h.relation}</span>}
                {h.kind === 'asset' && (
                  <span>
                    <strong>{h.label || h.name || h.type || (h.assetId ? h.assetId.slice(0, 8) : 'asset')}</strong>
                    {h.public ? ' · public' : ''}
                    {(h.signals || []).length ? ` · ${(h.signals || []).join(', ')}` : ''}
                    {h.assetId ? (
                      <>
                        {' · '}
                        <button className="btn" type="button" disabled={busy}
                          onClick={() => openBlast(h.assetId)}>Blast</button>
                      </>
                    ) : null}
                  </span>
                )}
              </li>
            ))}
          </ol>
          {(pathEvidence.findingRefs || []).length ? (
            <>
              <p className="muted" style={{ marginTop: '1rem' }}>Linked findings on path</p>
              <DataTable
                rows={pathEvidence.findingRefs || []}
                columns={[
                  { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
                  { key: 'title', label: 'Finding' },
                  { key: 'findingId', label: 'Id', render: (r) => <span className="mono">{(r.findingId || '').slice(0, 8)}</span> },
                  {
                    key: 'actions',
                    label: '',
                    render: (r) => (
                      <button
                        className="btn"
                        type="button"
                        onClick={() => nav(r.scanJobId ? `/scans/${r.scanJobId}` : '/findings')}
                      >
                        {r.scanJobId ? 'Open scan' : 'Open in Findings'}
                      </button>
                    ),
                  },
                ]}
              />
            </>
          ) : <p className="muted">No open findings matched to path assets</p>}
          <button className="btn" type="button" style={{ marginTop: '0.75rem' }} onClick={() => setPathEvidence(null)}>Close</button>
        </section>
      ) : null}
      <section className="panel">
        <div className="panel-head">
          <h2>Risky principals (CIEM)</h2>
          <p>Admin-equivalent × entitlement breadth × graph reach</p>
        </div>
        <DataTable
          rows={riskyData.principals || []}
          empty="No identity assets — run CLOUD_INVENTORY / CIEM"
          columns={[
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
            { key: 'riskScore', label: 'Risk' },
            { key: 'principal', label: 'Principal', render: (r) => <span className="mono">{r.principal}</span> },
            { key: 'provider', label: 'Provider' },
            { key: 'adminEquivalent', label: 'Admin', render: (r) => (r.adminEquivalent ? 'yes' : 'no') },
            { key: 'entitlementCount', label: 'Entitlements' },
            { key: 'reachEdges', label: 'Reach' },
            {
              key: 'actions',
              label: '',
              render: (r) => (
                <button className="btn" type="button" disabled={busy} onClick={async () => {
                  setBusy(true); setErr(null)
                  try {
                    setPrincipal(r.principal || '')
                    setEnts(await CnappApi.ciemEntitlements(r.principal))
                  } catch (ex) { setErr(ex) } finally { setBusy(false) }
                }}>Entitlements</button>
              ),
            },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Uncovered public compute</h2>
          <p>Inventory public/internet-facing compute without a matching EDR agent hostname or instance id</p>
        </div>
        <DataTable
          rows={unc.uncovered || []}
          empty="No uncovered public compute (or inventory empty)"
          columns={[
            { key: 'name', label: 'Asset', render: (r) => <span className="mono">{r.name}</span> },
            { key: 'type', label: 'Type' },
            { key: 'provider', label: 'Provider' },
            { key: 'assignee', label: 'Owner', render: (r) => <span className="mono">{r.assignee || '—'}</span> },
            {
              key: 'actions',
              label: '',
              render: (r) => r.assetId ? (
                <button className="btn" type="button" disabled={busy} onClick={() => openBlast(r.assetId)}>
                  Blast radius
                </button>
              ) : <span className="muted">—</span>,
            },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>CIEM entitlements</h2>
          <p>AWS policy Actions, Azure RBAC role→scope, GCP IAM role→project</p>
        </div>
        <form className="form-grid" onSubmit={async (e) => {
          e.preventDefault()
          setBusy(true); setErr(null)
          try {
            setEnts(await CnappApi.ciemEntitlements(principal))
          } catch (ex) {
            setErr(ex)
          } finally {
            setBusy(false)
          }
        }}>
          <div className="field">
            <label htmlFor="principal">Principal</label>
            <input id="principal" className="mono" required value={principal} onChange={(e) => setPrincipal(e.target.value)} placeholder="AdminRole or ARN" />
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn" type="submit" disabled={busy}>Lookup</button>
          </div>
        </form>
        {ents ? (
          <>
            <p className="muted">
              {ents.found ? `${ents.principal} · entitlements ${ents.entitlementCount} · admin ${ents.adminEquivalent ? 'yes' : 'no'}` : ents.message}
            </p>
            <DataTable
              rows={ents.entitlements || []}
              empty="No entitlements parsed"
              columns={[
                { key: 'action', label: 'Action', render: (r) => <span className="mono">{r.action}</span> },
                { key: 'resource', label: 'Resource', render: (r) => <span className="mono">{r.resource}</span> },
                { key: 'privilege', label: 'Privilege' },
              ]}
            />
          </>
        ) : null}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Issue queue</h2>
          <p>Exposure, attack paths, CIEM, DSPM — triage assign/status when a findingId is present</p>
        </div>
        <div className="form-grid" style={{ marginBottom: '0.75rem' }}>
          <div className="field">
            <label htmlFor="assigneeDraft">Assignee for triage</label>
            <input id="assigneeDraft" className="mono" value={assigneeDraft}
              onChange={(e) => setAssigneeDraft(e.target.value)} placeholder="team@example.com" />
          </div>
        </div>
        <div className="toolbar" style={{ marginBottom: '0.75rem', flexWrap: 'wrap' }}>
          {ISSUE_CATEGORIES.map((c) => (
            <button
              key={c}
              type="button"
              className={`btn${issueCategory === c ? ' btn-primary' : ''}`}
              onClick={() => setIssueCategory(c)}
            >
              {c}
            </button>
          ))}
        </div>
        <DataTable
          rows={filteredIssues}
          empty={issueCategory === 'ALL'
            ? 'No issues — run CLOUD_INVENTORY + DSPM/CIEM/AGENTLESS'
            : `No ${issueCategory} issues in the current queue (RUNTIME/FALCO/OSQUERY cues live in the panel above, not this queue)`}
          columns={[
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
            { key: 'title', label: 'Issue', render: (r) => (
              r.category === 'ATTACK_PATH' || r.hopDetails ? (
                <button type="button" className="linkish" style={{ background: 'none', border: 0, padding: 0, textAlign: 'left', cursor: 'pointer' }}
                  onClick={() => openPath(r)}>
                  {r.title}
                </button>
              ) : r.title
            ) },
            { key: 'category', label: 'Category' },
            { key: 'assignee', label: 'Owner', render: (r) => <span className="mono">{r.assignee || (r.owners && r.owners[0]) || '—'}</span> },
            { key: 'provider', label: 'Provider', render: (r) => r.provider || '—' },
            { key: 'type', label: 'Type' },
            { key: 'riskScore', label: 'Risk', render: (r) => r.riskScore ?? '—' },
            { key: 'agentCovered', label: 'Agent', render: (r) => (r.agentCovered ? 'yes' : 'no') },
            {
              key: 'actions',
              label: 'Triage',
              render: (r) => (
                <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                  {r.scanJobId ? (
                    <button className="btn" type="button" onClick={() => nav(`/scans/${r.scanJobId}`)}>
                      Open scan
                    </button>
                  ) : null}
                  {r.assetId ? (
                    <button className="btn" type="button" disabled={busy} onClick={() => openBlast(r.assetId)}>
                      Blast
                    </button>
                  ) : null}
                  {(r.findingId || r.assetId) ? (
                    <button className="btn" type="button" disabled={busy || !assigneeDraft.trim()}
                      onClick={() => triageAssign(r.findingId, r.assetId)}>Assign</button>
                  ) : null}
                  {r.findingId ? (
                    <>
                      <button className="btn" type="button" disabled={busy}
                        onClick={() => triageStatus(r.findingId, 'ACCEPTED')}>Accept</button>
                      <button className="btn" type="button" disabled={busy}
                        onClick={() => triageStatus(r.findingId, 'CLOSED')}>Close</button>
                      <button className="btn" type="button" disabled={busy}
                        onClick={() => openPlaybook(r)}>Playbook</button>
                    </>
                  ) : null}
                  {!r.assetId && !r.findingId && !r.scanJobId ? <span className="muted">—</span> : null}
                </div>
              ),
            },
          ]}
        />
      </section>
      {playbook ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Playbook {playbook.matched ? playbook.playbookId : '—'}</h2>
            <p>{playbook.matched ? playbook.title : (playbook.message || 'No match')}</p>
          </div>
          {playbook.matched ? (
            <ol style={{ paddingLeft: '1.25rem', lineHeight: 1.7 }}>
              {(playbook.steps || []).map((s, i) => <li key={i}>{s}</li>)}
            </ol>
          ) : null}
          <button className="btn" type="button" onClick={() => setPlaybook(null)}>Close</button>
        </section>
      ) : null}
      {blast ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Blast radius — {blast.root?.name || blast.root?.id}</h2>
            <p>{blast.blastRadius ?? 0} nodes · agent {blast.agentCovered ? 'yes' : 'no'} · host CVEs {blast.hostVulns ?? 0}</p>
          </div>
          <div className="graph">
            {(blast.nodes || []).map((n) => (
              <div className={`node ${n.public ? 'public' : ''}`} key={n.id}>
                <strong>{n.name || n.id}</strong>
                <div className="muted mono" style={{ fontSize: '0.75rem' }}>
                  {n.provider} · {n.type}
                </div>
              </div>
            ))}
          </div>
          <DataTable
            rows={blast.edges || []}
            columns={[
              { key: 'from', label: 'From', render: (r) => <span className="mono">{r.from?.slice(0, 8)}</span> },
              { key: 'relation', label: 'Relation' },
              { key: 'to', label: 'To', render: (r) => <span className="mono">{r.to?.slice(0, 8)}</span> },
            ]}
          />
        </section>
      ) : null}
      <section className="panel">
        <div className="panel-head">
          <h2>Code to cloud</h2>
          <p>Findings joined to inventory assets</p>
        </div>
        <DataTable
          rows={links.links || []}
          empty="No lineage yet — scan CODE/SCA and CLOUD_INVENTORY"
          columns={[
            { key: 'findingTitle', label: 'Finding' },
            { key: 'findingSeverity', label: 'Severity', render: (r) => <SeverityBadge value={(r.findingSeverity || '').toUpperCase()} /> },
            { key: 'assetName', label: 'Asset' },
            { key: 'assetType', label: 'Type' },
            { key: 'provider', label: 'Provider' },
            { key: 'matchReason', label: 'Match', render: (r) => r.matchReason || '—' },
            { key: 'lineage', label: 'Lineage', render: (r) => <span className="mono">{r.lineage}</span> },
          ]}
        />
      </section>
    </>
  )
}

function truncateId(s) {
  if (!s) return '—'
  return s.length <= 12 ? s : `${s.slice(0, 12)}…`
}
