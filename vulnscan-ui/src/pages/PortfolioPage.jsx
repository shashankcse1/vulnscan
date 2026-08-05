import { useState } from 'react'
import { Link } from 'react-router-dom'
import { AppsApi, EngagementsApi, OpsApi, PortfolioApi, ProductTypesApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'

/** Wave 30 — Dependency-Track-style project portfolio + DD engagements. */
export function PortfolioPage() {
  const portfolio = useAsync(() => PortfolioApi.summary(), [])
  const health = useAsync(() => PortfolioApi.health().catch(() => null), [])
  const analysis = useAsync(() => PortfolioApi.analysisSummary().catch(() => null), [])
  const [q, setQ] = useState('')
  const components = useAsync(() => PortfolioApi.components(q, 80), [q])
  const engagements = useAsync(() => EngagementsApi.list(), [])
  const productTypes = useAsync(() => ProductTypesApi.summary().catch(() => null), [])
  const [ptMsg, setPtMsg] = useState(null)
  const [engTitle, setEngTitle] = useState('')
  const [engApp, setEngApp] = useState('')
  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)
  const [createdSecret, setCreatedSecret] = useState(null)
  const [analysisMsg, setAnalysisMsg] = useState(null)

  const data = portfolio.data || {}
  const projects = data.projects || []

  async function createEngagement(e) {
    e.preventDefault()
    setBusy(true)
    setActionErr(null)
    try {
      const body = { title: engTitle }
      if (engApp) body.applicationId = engApp
      await EngagementsApi.create(body)
      setEngTitle('')
      engagements.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function linkFirstSbom(appId) {
    setBusy(true)
    setActionErr(null)
    setCreatedSecret(null)
    try {
      const sboms = await OpsApi.sboms(20)
      const unlinked = (sboms || []).find((s) => !s.applicationId)
      if (!unlinked) {
        setActionErr(new Error('No unlinked SBOMs — run an SBOM scan first'))
        return
      }
      await AppsApi.linkSbom(appId, unlinked.id)
      setCreatedSecret(`Linked SBOM ${unlinked.id.slice(0, 8)}… → app`)
      portfolio.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Portfolio"
        subtitle="Dependency-Track-style projects (Applications + linked SBOMs) and DefectDojo Product Type → Engagement hierarchy"
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <Link className="btn" to="/apps">Applications</Link>
            <button className="btn" type="button" onClick={() => { portfolio.reload(); health.reload(); analysis.reload(); components.reload(); engagements.reload(); productTypes.reload() }}>
              Refresh
            </button>
          </div>
        }
      />
      <ErrorBanner error={portfolio.error || components.error || engagements.error || actionErr} />
      {createdSecret ? <p className="muted">{createdSecret}</p> : null}
      {analysisMsg ? <p className="muted">{analysisMsg}</p> : null}
      {ptMsg ? <p className="muted">{ptMsg}</p> : null}

      <MetricRow
        items={[
          { label: 'Projects', value: data.projectCount ?? '—', tone: 'high' },
          { label: 'Linked SBOMs', value: data.sbomCount ?? '—' },
          { label: 'Open findings', value: data.openFindings ?? '—' },
          { label: 'Grade A', value: health.data?.grades?.A ?? '—' },
          { label: 'Product types', value: productTypes.data?.productTypes ?? '—' },
          { label: 'PT-bound products', value: productTypes.data?.productsBound ?? '—' },
        ]}
      />

      <section className="panel">
        <div className="panel-head">
          <h2>Product types</h2>
          <p>
            DefectDojo Product Type hierarchy (84) · ACL evaluate (95) · SSO group bind (96)
          </p>
        </div>
        <div className="toolbar" style={{ gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const r = await ProductTypesApi.seed({ dryRun: false, bindExisting: true })
                productTypes.reload()
                setPtMsg(`Seeded types created=${r.created ?? 0} bound=${r.boundProducts ?? 0}`)
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Seed product types
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const r = await ProductTypesApi.aclSeed({ dryRun: false, forceSeed: true })
                setPtMsg(`Product Type ACL seeded members=${r.upserted ?? 0}`)
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Seed Product Type ACL
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const listed = await ProductTypesApi.list({ limit: 1 })
                const id = listed.items?.[0]?.id
                if (!id) {
                  setPtMsg('No product types — seed first')
                  return
                }
                const m = await ProductTypesApi.members(id)
                const s = await ProductTypesApi.aclSummary(id)
                setPtMsg(
                  `Members=${m.count ?? 0} · roles L/A/V=${s.byRole?.LEAD ?? 0}/${s.byRole?.ANALYST ?? 0}/${s.byRole?.VIEWER ?? 0}` +
                    ` · evals=${s.evaluations ?? 0}`,
                )
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Members / summary
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const sync = await ProductTypesApi.ssoGroupsSync({
                  forceSeed: true,
                  dryRun: false,
                  autoBind: true,
                })
                const apply = await ProductTypesApi.ssoGroupsApply({ dryRun: false })
                const s = await ProductTypesApi.ssoGroupsSummary()
                setPtMsg(
                  `SSO groups upserted=${sync.upserted ?? 0} bound=${sync.bound ?? 0}` +
                    ` · applied=${apply.membersApplied ?? 0} · catalog=${s.groups ?? 0}`,
                )
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Sync SSO groups
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const listed = await ProductTypesApi.list({ limit: 1 })
                const id = listed.items?.[0]?.id
                if (!id) {
                  setPtMsg('No product types — seed first')
                  return
                }
                const allow = await ProductTypesApi.aclEvaluate(id, {
                  subject: 'alice',
                  action: 'LEAD',
                  groups: ['eng-appsec'],
                })
                const deny = await ProductTypesApi.aclEvaluate(id, {
                  subject: 'bob',
                  action: 'MANAGE',
                  groups: ['dev-platform'],
                })
                setPtMsg(
                  `Evaluate alice+eng-appsec/LEAD=${allow.decision}(${allow.matchedVia})` +
                    ` · bob+dev-platform/MANAGE=${deny.decision}`,
                )
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Evaluate access
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const listed = await ProductTypesApi.list({ limit: 1 })
                const id = listed.items?.[0]?.id
                if (!id) {
                  setPtMsg('No product types — seed first')
                  return
                }
                const exp = await ProductTypesApi.aclExport(id, 'csv', 20)
                const lines = String(exp.csv || '')
                  .split('\n')
                  .filter(Boolean).length
                setPtMsg(`ACL export format=${exp.format} rows≈${Math.max(0, lines - 1)}`)
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Export ACL
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const h = await ProductTypesApi.hierarchy(10)
                const first = (h.items || [])[0]
                setPtMsg(
                  `Hierarchy types=${h.count ?? 0} unbound=${h.unboundCount ?? 0}` +
                    (first ? ` · ${first.name}: products=${first.productCount} eng=${first.engagementCount}` : ''),
                )
                productTypes.reload()
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Show hierarchy
          </button>
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>DT analysis</h2>
          <p>Portfolio risk summary, policy evaluate, project metrics/trend</p>
        </div>
        <MetricRow
          items={[
            { label: 'Unique CVEs', value: analysis.data?.uniqueCves ?? '—' },
            { label: 'Affected projects', value: analysis.data?.affectedProjects ?? '—' },
            { label: 'KEV', value: analysis.data?.kev ?? '—' },
            { label: 'Stale SBOM projects', value: analysis.data?.staleSbomProjects ?? '—' },
            { label: 'Analyzed', value: analysis.data?.analyzedCount ?? '—' },
            { label: 'VEX-ready', value: analysis.data?.analysisBridgeReady ?? '—' },
          ]}
        />
        <div className="toolbar" style={{ gap: '0.5rem', flexWrap: 'wrap', marginTop: '0.75rem' }}>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              try {
                const r = await PortfolioApi.evaluatePortfolio({})
                setAnalysisMsg(`Portfolio policy passed=${r.passed} failed=${r.failedCount}/${r.projectCount}`)
                analysis.reload()
              } catch (e) {
                setAnalysisMsg(String(e.message || e))
              }
            }}
          >
            Evaluate portfolio policy
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy || !projects[0]}
            onClick={async () => {
              try {
                const id = projects[0].id
                const r = await PortfolioApi.vulnMetrics(id)
                setAnalysisMsg(`${projects[0].name}: open=${r.openFindings} cves=${r.uniqueCves} kev=${r.kev}`)
              } catch (e) {
                setAnalysisMsg(String(e.message || e))
              }
            }}
          >
            First project metrics
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy || !projects[0]}
            onClick={async () => {
              try {
                const id = projects[0].id
                await PortfolioApi.vulnSnapshot(id)
                const r = await PortfolioApi.vulnTrend(id, 14)
                setAnalysisMsg(`Trend points=${(r.points || []).length} snapshots=${(r.snapshots || []).length}`)
              } catch (e) {
                setAnalysisMsg(String(e.message || e))
              }
            }}
          >
            Snapshot + trend
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              try {
                const top = (analysis.data?.topCves || [])[0]
                if (!top?.cveId) {
                  setAnalysisMsg('No top CVEs yet')
                  return
                }
                const r = await PortfolioApi.cveImpact(top.cveId)
                setAnalysisMsg(`${r.cveId}: projects=${r.projectCount} components=${(r.components || []).length}`)
              } catch (e) {
                setAnalysisMsg(String(e.message || e))
              }
            }}
          >
            Top CVE impact
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy || !projects[0]}
            onClick={async () => {
              try {
                const top = (analysis.data?.topCves || [])[0]
                const cveId = window.prompt('CVE ID', top?.cveId || 'CVE-2024-9001')
                if (!cveId) return
                const component = window.prompt('Component', 'left-pad')
                if (!component) return
                const version = window.prompt('Version', '1.0.0') || '?'
                const state = window.prompt(
                  'State (NOT_SET|EXPLOITABLE|IN_TRIAGE|FALSE_POSITIVE|NOT_AFFECTED|RESOLVED)',
                  'NOT_AFFECTED',
                )
                if (!state) return
                const r = await PortfolioApi.upsertAnalysisState({
                  applicationId: projects[0].id,
                  component,
                  version,
                  cveId,
                  state,
                  response: 'WILL_NOT_FIX',
                  justification: 'code_not_reachable',
                  details: 'Wave 59 UI triage',
                })
                setAnalysisMsg(`Analysis ${r.state}: ${r.component}@${r.version} ${r.cveId}`)
                analysis.reload()
              } catch (e) {
                setAnalysisMsg(String(e.message || e))
              }
            }}
          >
            Set analysis state
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              try {
                const r = await PortfolioApi.analysisRollup()
                setAnalysisMsg(
                  `States total=${r.total} analyzed=${r.analyzedCount} VEX-ready=${r.bridgeReady}`,
                )
                analysis.reload()
              } catch (e) {
                setAnalysisMsg(String(e.message || e))
              }
            }}
          >
            Analysis rollup
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy || !projects[0]}
            onClick={async () => {
              try {
                const listed = await PortfolioApi.analysisStates({
                  applicationId: projects[0].id,
                  limit: 20,
                })
                const ready = (listed.states || []).find((s) => s.bridgeReady)
                if (!ready) {
                  setAnalysisMsg('No NOT_AFFECTED/FALSE_POSITIVE states yet — Set analysis state first')
                  return
                }
                const r = await PortfolioApi.applyAnalysisVex(ready.id, { dryRun: true })
                setAnalysisMsg(
                  `Apply VEX dry-run: ${r.state} → ${r.planned?.openVexStatus} (${r.planned?.reasonCode})`,
                )
              } catch (e) {
                setAnalysisMsg(String(e.message || e))
              }
            }}
          >
            Apply VEX (dry-run)
          </button>
        </div>
        <p className="muted" style={{ marginTop: '0.35rem' }}>
          Wave 59: DT analysis state write-path + OpenVEX bridge
        </p>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Projects</h2>
          <p>{data.cue}</p>
        </div>
        <DataTable
          rows={projects}
          empty="No applications yet — create one under Applications"
          columns={[
            { key: 'name', label: 'Name', render: (r) => <Link to="/apps">{r.name}</Link> },
            { key: 'criticality', label: 'Crit' },
            { key: 'riskScore', label: 'Risk' },
            {
              key: 'grade',
              label: 'Health',
              render: (r) => {
                const g = (health.data?.projects || []).find((p) => p.applicationId === r.id)
                return g?.grade || '—'
              },
            },
            { key: 'sbomCount', label: 'SBOMs' },
            { key: 'openFindings', label: 'Open' },
            { key: 'owners', label: 'Owners' },
            {
              key: 'actions',
              label: '',
              render: (r) => (
                <button className="btn" type="button" disabled={busy} onClick={() => linkFirstSbom(r.id)}>
                  Link SBOM
                </button>
              ),
            },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Component inventory</h2>
          <p>Aggregated from CycloneDX SBOMs (+ SCA packages)</p>
        </div>
        <form
          className="form-grid"
          onSubmit={(e) => { e.preventDefault(); components.reload() }}
          style={{ marginBottom: '1rem' }}
        >
          <div className="field">
            <label htmlFor="comp-q">Filter</label>
            <input id="comp-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="package name…" />
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn" type="submit">Search</button>
          </div>
        </form>
        <DataTable
          rows={components.data?.components || []}
          empty="No components — generate an SBOM scan"
          columns={[
            { key: 'name', label: 'Package' },
            { key: 'version', label: 'Version' },
            { key: 'occurrenceCount', label: 'Count' },
            { key: 'sampleCve', label: 'CVE' },
            {
              key: 'applicationIds',
              label: 'Apps',
              render: (r) => (r.applicationIds || []).length,
            },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Engagements</h2>
          <p>DefectDojo Product→Engagement — Application = product, campaign = engagement</p>
        </div>
        <form className="form-grid" onSubmit={createEngagement}>
          <div className="field">
            <label htmlFor="eng-title">Title</label>
            <input id="eng-title" required value={engTitle} onChange={(e) => setEngTitle(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="eng-app">Application id (optional)</label>
            <select id="eng-app" value={engApp} onChange={(e) => setEngApp(e.target.value)}>
              <option value="">—</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={busy}>Create engagement</button>
          </div>
        </form>
        <DataTable
          rows={engagements.data || []}
          empty="No engagements"
          columns={[
            { key: 'title', label: 'Title' },
            { key: 'applicationName', label: 'Product' },
            { key: 'status', label: 'Status' },
            { key: 'findingCount', label: 'Findings' },
            { key: 'assignee', label: 'Assignee' },
            { key: 'key', label: 'Key' },
            {
              key: 'actions',
              label: '',
              render: (r) => (
                <span style={{ display: 'inline-flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true)
                      setActionErr(null)
                      try {
                        const m = await EngagementsApi.metrics(r.id)
                        setCreatedSecret(
                          `${r.title}: grade=${m.grade} open=${m.open} checklist=${m.checklistDone}/${m.checklistTotal}`,
                        )
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    Metrics
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy || r.status === 'IN_PROGRESS' || r.status === 'CLOSED'}
                    onClick={async () => {
                      setBusy(true)
                      setActionErr(null)
                      try {
                        await EngagementsApi.transition(r.id, { status: 'IN_PROGRESS' })
                        setCreatedSecret(`${r.title} → IN_PROGRESS`)
                        engagements.reload()
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    Start
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy || r.status === 'CLOSED'}
                    onClick={async () => {
                      const reason = window.prompt('Closure reason', 'Remediation complete') || ''
                      if (!reason.trim()) return
                      setBusy(true)
                      setActionErr(null)
                      try {
                        await EngagementsApi.transition(r.id, { status: 'CLOSED', closureReason: reason })
                        setCreatedSecret(`${r.title} closed`)
                        engagements.reload()
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    Close
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy || r.status !== 'CLOSED'}
                    onClick={async () => {
                      setBusy(true)
                      setActionErr(null)
                      try {
                        await EngagementsApi.reopen(r.id, { note: 'reopen from UI' })
                        setCreatedSecret(`${r.title} reopened`)
                        engagements.reload()
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    Reopen
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true)
                      setActionErr(null)
                      try {
                        const c = await EngagementsApi.checklist(r.id)
                        const first = (c.items || []).find((i) => i.status !== 'DONE')
                        if (first) {
                          await EngagementsApi.completeChecklist(r.id, first.id)
                          setCreatedSecret(`Completed: ${first.title}`)
                        } else {
                          setCreatedSecret(`Checklist done ${c.count}/${c.count}`)
                        }
                        engagements.reload()
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    Checklist ✓
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true)
                      setActionErr(null)
                      try {
                        const s = await EngagementsApi.campaignSla(r.id)
                        setCreatedSecret(`${r.title}: SLA breached=${s.slaBreached} dueSoon=${s.dueSoon}`)
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    SLA
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true)
                      setActionErr(null)
                      try {
                        const t = await EngagementsApi.tree(r.id)
                        const tests = t.tests || []
                        const endpoints = t.endpoints || []
                        const summary = tests
                          .slice(0, 3)
                          .map((x) => `${x.name || x.id}: findings=${x.findingCount ?? 0}`)
                          .join(' · ')
                        const epSummary = endpoints
                          .slice(0, 3)
                          .map((x) => `${x.method || 'GET'} ${x.host || ''}${x.path || '/'}: ${x.findingCount ?? 0}`)
                          .join(' · ')
                        setCreatedSecret(
                          `${r.title}: tests=${tests.length} testBindings=${t.testFindingBindings ?? 0}` +
                            ` · endpoints=${endpoints.length} epBindings=${t.endpointFindingBindings ?? 0}` +
                            `${summary ? ` — ${summary}` : ''}${epSummary ? ` | ${epSummary}` : ''}`,
                        )
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    Tree
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      const scanId = window.prompt('Scan ID to import into a Test')
                      if (!scanId) return
                      setBusy(true)
                      setActionErr(null)
                      try {
                        const test = await EngagementsApi.addTest(r.id, {
                          scanId,
                          name: `Import ${String(scanId).slice(0, 8)}`,
                        })
                        const imported = await EngagementsApi.importTestFromScan(r.id, test.id, { scanId })
                        setCreatedSecret(
                          `${r.title}: test=${test.name} bound=${imported.bound ?? 0} from scan`,
                        )
                        engagements.reload()
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    Bind from scan
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      const scanId = window.prompt('Scan ID to derive endpoints + bind findings')
                      if (!scanId) return
                      setBusy(true)
                      setActionErr(null)
                      try {
                        const derived = await EngagementsApi.deriveEndpoints(r.id, { scanId })
                        setCreatedSecret(
                          `${r.title}: endpoints created=${derived.created ?? 0} bound=${derived.bound ?? 0}`,
                        )
                        engagements.reload()
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    Derive endpoints
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true)
                      setActionErr(null)
                      try {
                        const report = await EngagementsApi.findingsReport(r.id, 'json')
                        setCreatedSecret(
                          `${r.title}: report findings=${report.count ?? 0}` +
                            ` tests=${report.testBindings ?? 0} endpoints=${report.endpointBindings ?? 0}`,
                        )
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    Findings report
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      const body = window.prompt('Engagement note')
                      if (!body) return
                      setBusy(true)
                      setActionErr(null)
                      try {
                        await EngagementsApi.addNote(r.id, { body })
                        const n = await EngagementsApi.notes(r.id, 5)
                        setCreatedSecret(`${r.title}: notes=${n.total ?? n.count ?? 0}`)
                        engagements.reload()
                      } catch (err) {
                        setActionErr(err)
                      } finally {
                        setBusy(false)
                      }
                    }}
                  >
                    Note
                  </button>
                </span>
              ),
            },
          ]}
        />
        <p className="muted" style={{ marginTop: '0.75rem' }}>
          Wave 62: Endpoint↔Finding + findings report · Wave 61 Test↔Finding / notes
          {' · '}
          <code className="mono">GET /api/v1/engagements/&#123;id&#125;/findings/report</code>
          {' · '}
          <Link to="/registries">Harbor-lite registries</Link>
        </p>
      </section>
    </>
  )
}
