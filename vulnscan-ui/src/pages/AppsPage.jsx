import { useState } from 'react'
import { AnalysisApi, AppsApi, BaselinesApi, PoliciesApi, ReposApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { DataTable } from '../components/DataTable'
import { MetricRow } from '../components/MetricRow'
import { ErrorBanner } from '../components/ErrorBanner'

export function AppsPage() {
  const { data, error, reload } = useAsync(() => AppsApi.list(), [])
  const repos = useAsync(() => ReposApi.list(), [])
  const [name, setName] = useState('')
  const [owners, setOwners] = useState('')
  const [selectedRepos, setSelectedRepos] = useState([])
  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)
  const [detail, setDetail] = useState(null)

  function toggleRepo(id) {
    setSelectedRepos((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  async function create(e) {
    e.preventDefault()
    setBusy(true)
    setActionErr(null)
    try {
      await AppsApi.create({ name, owners, repositoryIds: selectedRepos })
      setName('')
      setOwners('')
      setSelectedRepos([])
      reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function recompute(id) {
    setBusy(true)
    setActionErr(null)
    try {
      await AppsApi.recompute(id)
      reload()
      if (detail?.id === id) {
        setDetail(await AppsApi.get(id))
      }
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function openDetail(id) {
    setBusy(true)
    setActionErr(null)
    try {
      const app = await AppsApi.get(id)
      const [baselines, vulns] = await Promise.all([
        BaselinesApi.list(id).catch(() => []),
        AnalysisApi.portfolioVulns(id).catch(() => null),
      ])
      setDetail({ ...app, baselines, vulns })
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Applications"
        subtitle="Product-team risk rollup across linked repositories."
        actions={<button className="btn" type="button" onClick={reload}>Refresh</button>}
      />
      <ErrorBanner error={error || repos.error || actionErr} />
      <section className="panel">
        <form className="form-grid" onSubmit={create}>
          <div className="field">
            <label htmlFor="app-name">Name</label>
            <input id="app-name" required value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="owners">Owners</label>
            <input id="owners" value={owners} onChange={(e) => setOwners(e.target.value)} placeholder="sec-team" />
          </div>
          <div className="field" style={{ gridColumn: '1 / -1' }}>
            <label>Link repositories</label>
            <div className="graph">
              {(repos.data || []).map((r) => (
                <label key={r.id} className="node" style={{ cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={selectedRepos.includes(r.id)}
                    onChange={() => toggleRepo(r.id)}
                    style={{ marginRight: '0.4rem' }}
                  />
                  {r.name}
                </label>
              ))}
              {!repos.data?.length ? <span className="muted">Discover repos first</span> : null}
            </div>
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={busy}>Create app</button>
          </div>
        </form>
      </section>
      <DataTable
        rows={data || []}
        columns={[
          { key: 'name', label: 'Name' },
          { key: 'owners', label: 'Owners' },
          { key: 'riskScore', label: 'Risk' },
          { key: 'repositoryIds', label: 'Repos', render: (r) => <span className="mono">{truncate(r.repositoryIds, 40)}</span> },
          {
            key: 'actions',
            label: '',
            render: (r) => (
              <div className="toolbar">
                <button className="btn" type="button" disabled={busy} onClick={() => openDetail(r.id)}>Detail</button>
                <button className="btn" type="button" disabled={busy} onClick={() => recompute(r.id)}>Recompute</button>
              </div>
            ),
          },
        ]}
      />
      {detail ? (
        <section className="panel">
          <div className="panel-head">
            <h2>{detail.name}</h2>
            <p>Open findings rollup · owners {detail.owners || '—'}</p>
          </div>
          <MetricRow
            items={[
              { label: 'Risk', value: detail.riskScore },
              { label: 'Open', value: detail.openFindings },
              { label: 'Critical', value: detail.openCritical },
              { label: 'High', value: detail.openHigh },
              { label: 'Repos', value: detail.repositoryCount },
              { label: 'CNAPP paths', value: detail.cnappPathCount ?? 0 },
              { label: 'CNAPP issues', value: detail.cnappIssueCount ?? 0, tone: 'crit' },
            ]}
          />
          {detail.vulns ? (
            <p className="muted">
              Portfolio vulns open={detail.vulns.openFindings ?? 0}
              {' · '}bySeverity={JSON.stringify(detail.vulns.bySeverity || {})}
            </p>
          ) : null}
          {(detail.baselines || []).length ? (
            <p className="muted">Baselines: {detail.baselines.map((b) => b.name || b.id).join(', ')}</p>
          ) : (
            <p className="muted">No baselines yet</p>
          )}
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              const scanId = window.prompt('Scan ID to lock as baseline')
              if (!scanId) return
              setBusy(true)
              try {
                await BaselinesApi.lock(detail.id, { scanId, name: 'main' })
                await openDetail(detail.id)
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Lock baseline from scan
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const catalog = await PoliciesApi.rulesets()
                const pick = (catalog.rulesets || []).find((r) => r.name === 'p/ci')
                  || (catalog.rulesets || []).find((r) => !r.bundled)
                  || (catalog.rulesets || [])[0]
                if (!pick) {
                  window.alert('No Semgrep rulesets in catalog')
                  return
                }
                const bound = await AppsApi.bindRulesets(detail.id, {
                  rulesetIds: [pick.id],
                  mode: 'REPLACE',
                })
                const preview = await AppsApi.previewRulesets(detail.id)
                window.alert(
                  `Bound ${pick.name}; resolve source=${preview.source} configs=${(preview.configs || []).join(',')}` +
                    ` (bindings=${bound.count ?? 0})`,
                )
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Bind Semgrep ruleset
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const catalog = await PoliciesApi.qualityProfiles({ language: 'java' })
                const pick = (catalog.profiles || []).find((p) => p.bundled)
                  || (catalog.profiles || [])[0]
                if (!pick) {
                  window.alert('No quality profiles in catalog')
                  return
                }
                const bound = await AppsApi.bindQualityProfiles(detail.id, {
                  profileIds: [pick.id],
                  mode: 'REPLACE',
                })
                const preview = await AppsApi.previewQualityProfiles(detail.id)
                window.alert(
                  `Bound ${pick.name} (${pick.language}); filtering=${preview.filtering}` +
                    ` active=${(preview.activeRules || []).length} (bindings=${bound.count ?? 0})`,
                )
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Bind quality profile
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const catalog = await PoliciesApi.iacRulesets()
                const pick = (catalog.rulesets || []).find((r) => r.name === 'terraform-cis')
                  || (catalog.rulesets || []).find((r) => r.bundled)
                  || (catalog.rulesets || [])[0]
                if (!pick) {
                  window.alert('No IaC rulesets in catalog')
                  return
                }
                const bound = await AppsApi.bindIacRulesets(detail.id, {
                  rulesetIds: [pick.id],
                  mode: 'REPLACE',
                })
                const preview = await AppsApi.previewIacRulesets(detail.id)
                window.alert(
                  `Bound ${pick.name}; resolve source=${preview.source}` +
                    ` frameworks=${(preview.frameworks || []).join(',')}` +
                    ` checkov=${(preview.checkovArgs || []).join(' ')}` +
                    ` (bindings=${bound.count ?? 0})`,
                )
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Bind IaC ruleset
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const catalog = await PoliciesApi.nucleiTemplatesets()
                const pick = (catalog.templatesets || []).find((r) => r.name === 'cves')
                  || (catalog.templatesets || []).find((r) => r.bundled)
                  || (catalog.templatesets || [])[0]
                if (!pick) {
                  window.alert('No Nuclei templatesets in catalog')
                  return
                }
                const bound = await AppsApi.bindNucleiTemplatesets(detail.id, {
                  templatesetIds: [pick.id],
                  mode: 'REPLACE',
                })
                const preview = await AppsApi.previewNucleiTemplatesets(detail.id)
                window.alert(
                  `Bound ${pick.name}; resolve source=${preview.source}` +
                    ` tags=${(preview.tags || []).join(',')}` +
                    ` args=${(preview.nucleiArgs || []).join(' ')}` +
                    ` (bindings=${bound.count ?? 0})`,
                )
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Bind Nuclei templateset
          </button>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              setActionErr(null)
              try {
                const catalog = await PoliciesApi.zapPolicies()
                const pick = (catalog.policies || []).find((r) => r.name === 'baseline-quick')
                  || (catalog.policies || []).find((r) => r.bundled)
                  || (catalog.policies || [])[0]
                if (!pick) {
                  window.alert('No ZAP policies in catalog')
                  return
                }
                const bound = await AppsApi.bindZapPolicies(detail.id, {
                  policyIds: [pick.id],
                  mode: 'REPLACE',
                })
                const preview = await AppsApi.previewZapPolicies(detail.id)
                window.alert(
                  `Bound ${pick.name}; resolve source=${preview.source}` +
                    ` mode=${preview.scanMode} args=${(preview.zapArgs || []).join(' ')}` +
                    ` (bindings=${bound.count ?? 0})`,
                )
              } catch (err) {
                setActionErr(err)
              } finally {
                setBusy(false)
              }
            }}
          >
            Bind ZAP policy
          </button>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginTop: '0.5rem' }}>
            <button
              className="btn"
              type="button"
              disabled={busy}
              onClick={async () => {
                setBusy(true)
                setActionErr(null)
                try {
                  const h = await BaselinesApi.gateHistory(detail.id)
                  const s = h.summary || {}
                  window.alert(
                    `Gate history: total=${s.total ?? 0} passRate=${s.passRate ?? 'n/a'}% streak=${s.passStreak ?? 0}`,
                  )
                } catch (err) {
                  setActionErr(err)
                } finally {
                  setBusy(false)
                }
              }}
            >
              Gate history
            </button>
            <button
              className="btn"
              type="button"
              disabled={busy}
              onClick={async () => {
                setBusy(true)
                setActionErr(null)
                try {
                  const s = await BaselinesApi.driftSummary(detail.id)
                  window.alert(
                    `Drift: baselines=${s.baselineCount ?? 0} alert=${s.alert?.configured ? `${s.alert.lastStatus || 'ready'} maxNew=${s.alert.maxNew}` : 'none'}`,
                  )
                } catch (err) {
                  setActionErr(err)
                } finally {
                  setBusy(false)
                }
              }}
            >
              Drift summary
            </button>
            <button
              className="btn"
              type="button"
              disabled={busy}
              onClick={async () => {
                const maxNew = window.prompt('Max new findings (0 = none allowed)', '0')
                if (maxNew == null) return
                const maxRegressed = window.prompt('Max regressed findings', '0')
                if (maxRegressed == null) return
                setBusy(true)
                setActionErr(null)
                try {
                  await BaselinesApi.upsertDriftAlert(detail.id, {
                    enabled: true,
                    maxNew: Number(maxNew) || 0,
                    maxRegressed: Number(maxRegressed) || 0,
                  })
                  window.alert('Drift alert thresholds saved')
                } catch (err) {
                  setActionErr(err)
                } finally {
                  setBusy(false)
                }
              }}
            >
              Configure drift alert
            </button>
            <button
              className="btn"
              type="button"
              disabled={busy}
              onClick={async () => {
                const scanId = window.prompt('Scan ID to check against baseline')
                if (!scanId) return
                setBusy(true)
                setActionErr(null)
                try {
                  const r = await BaselinesApi.driftCheck(detail.id, { scanId, dryRun: true })
                  window.alert(
                    `Drift check: ${r.status} new=${r.new} regressed=${r.regressed} (dry-run)`,
                  )
                } catch (err) {
                  setActionErr(err)
                } finally {
                  setBusy(false)
                }
              }}
            >
              Drift check (dry-run)
            </button>
          </div>
          <p className="muted" style={{ marginTop: '0.35rem' }}>
            Wave 58: quality gate history + baseline drift alerts
          </p>
          <h3 style={{ marginTop: '1rem' }}>Linked repositories</h3>
          <DataTable
            rows={detail.repositories || []}
            columns={[
              { key: 'name', label: 'Repo' },
              { key: 'openFindings', label: 'Open' },
              { key: 'url', label: 'URL', render: (r) => <span className="mono">{truncate(r.url, 48)}</span> },
            ]}
          />
          <h3 style={{ marginTop: '1rem' }}>Top findings</h3>
          <DataTable
            rows={detail.topFindings || []}
            columns={[
              { key: 'severity', label: 'Sev' },
              { key: 'title', label: 'Title' },
              { key: 'riskScore', label: 'Risk' },
              { key: 'location', label: 'Location', render: (r) => <span className="mono">{truncate(r.location, 40)}</span> },
            ]}
          />
          {(detail.cnappPaths || []).length ? (
            <>
              <h3 style={{ marginTop: '1rem' }}>Related attack paths</h3>
              <DataTable
                rows={detail.cnappPaths || []}
                columns={[
                  { key: 'severity', label: 'Sev' },
                  { key: 'score', label: 'Score' },
                  { key: 'path', label: 'Path', render: (r) => <span className="mono">{truncate((r.path || []).join(' → '), 64)}</span> },
                ]}
              />
            </>
          ) : null}
          {(detail.cnappIssues || []).length ? (
            <>
              <h3 style={{ marginTop: '1rem' }}>Related CNAPP issues</h3>
              <DataTable
                rows={detail.cnappIssues || []}
                columns={[
                  { key: 'severity', label: 'Sev' },
                  { key: 'category', label: 'Category' },
                  { key: 'title', label: 'Issue', render: (r) => truncate(r.title, 72) },
                ]}
              />
            </>
          ) : null}
        </section>
      ) : null}
    </>
  )
}

function truncate(s, n) {
  if (!s) return '—'
  return s.length <= n ? s : `${s.slice(0, n)}…`
}
