import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { FindingsApi, OpsApi, ScansApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge } from '../components/SeverityBadge'

const PAGE_SIZES = [10, 25, 50, 100]

export function FindingsPage() {
  const nav = useNavigate()
  const [severity, setSeverity] = useState('')
  const [category, setCategory] = useState('')
  const [status, setStatus] = useState('')
  const [branch, setBranch] = useState('')
  const [projectVersion, setProjectVersion] = useState('')
  const [scopeMode, setScopeMode] = useState(false)
  const [reachableOnly, setReachableOnly] = useState(false)
  const [query, setQuery] = useState('')
  const [pageSize, setPageSize] = useState(50)
  const [page, setPage] = useState(0)
  // severity/category/status/reachable/q/limit/page → GET /findings; branch/version → POST by-scope (Wave 345).
  const { data, error, reload } = useAsync(
    () => {
      if (scopeMode && (branch.trim() || projectVersion.trim())) {
        return FindingsApi.byScope({
          branch: branch.trim() || undefined,
          projectVersion: projectVersion.trim() || undefined,
          limit: pageSize,
        }).then((r) => r.items || [])
      }
      return FindingsApi.feed({
        severity,
        category,
        status: status || undefined,
        reachable: reachableOnly,
        q: query || undefined,
        limit: pageSize,
        page,
      })
    },
    [severity, category, status, reachableOnly, query, pageSize, page, scopeMode, branch, projectVersion],
  )
  const rows = data || []
  const hasNext = !scopeMode && rows.length >= pageSize
  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)
  const [msg, setMsg] = useState(null)

  async function act(fn) {
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      const r = await fn()
      setMsg(typeof r === 'string' ? r : 'Done')
      reload()
    } catch (e) {
      setActionErr(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Findings"
        subtitle="Query language: severity:CRITICAL kev:true assignee:none epss:>0.5 cve:CVE-… (Wave 38)."
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              className="btn"
              type="button"
              disabled={busy}
              onClick={() => act(async () => {
                const csv = await FindingsApi.exportCsv({ severity, limit: 500 })
                const blob = new Blob([csv], { type: 'text/csv' })
                const a = document.createElement('a')
                a.href = URL.createObjectURL(blob)
                a.download = 'findings.csv'
                a.click()
                URL.revokeObjectURL(a.href)
                return 'CSV downloaded'
              })}
            >
              Export CSV
            </button>
            <button
              className="btn"
              type="button"
              disabled={busy}
              onClick={() => act(async () => {
                const d = await FindingsApi.duplicates(20)
                const first = (d.duplicates || [])[0]
                if (!first) return 'No duplicate fingerprints'
                if (!window.confirm(`Merge ${first.count} opens for ${first.fingerprint}?`)) return 'Cancelled'
                const r = await FindingsApi.merge({ fingerprint: first.fingerprint, othersStatus: 'FIXED' })
                return `Merged ${r.merged} → keep ${String(r.keepId).slice(0, 8)}`
              })}
            >
              Merge duplicates
            </button>
            <button
              className="btn"
              type="button"
              disabled={busy || !rows.length}
              onClick={() => act(async () => {
                const next = window.prompt('Bulk status for visible page (OPEN|FIXED|ACCEPTED|FALSE_POSITIVE)', 'ACCEPTED')
                if (!next) return 'Cancelled'
                const ids = rows.map((r) => r.id)
                const r = await FindingsApi.bulkStatus(ids, next)
                return `Bulk status → ${r.status}: ${r.updated} updated`
              })}
            >
              Bulk status
            </button>
            <button
              className="btn"
              type="button"
              disabled={busy}
              title="Wave 343 — fingerprint auto-resolve dry-run"
              onClick={() => act(async () => {
                const currentScanId = window.prompt('Current scan UUID (or leave blank for repositoryId)', '')
                const repositoryId = currentScanId ? undefined : window.prompt('Repository UUID', '')
                if (!currentScanId && !repositoryId) return 'Cancelled'
                const r = await FindingsApi.autoResolve({
                  dryRun: true,
                  currentScanId: currentScanId || undefined,
                  repositoryId: repositoryId || undefined,
                })
                const a = r.autoResolve || r
                return `Auto-resolve dry-run: wouldFix=${a.wouldFix ?? a.fixed ?? 0} wouldReopen=${a.wouldReopen ?? a.reopened ?? 0}`
              })}
            >
              Auto-resolve (dry)
            </button>
            <button
              className="btn"
              type="button"
              disabled={busy}
              title="Wave 344 — expire accepted-risk + reopen"
              onClick={() => act(async () => {
                const r = await FindingsApi.expireAndReopen({ dryRun: true, reopenFindings: true })
                const a = r.acceptedRiskExpiry || r
                return `Risk expiry dry-run: wouldExpire=${a.wouldExpire ?? 0} wouldReopen=${a.wouldReopen ?? 0}`
              })}
            >
              Expire risks (dry)
            </button>
            <button
              className="btn"
              type="button"
              disabled={busy}
              title="Wave 348 — list import parser SPI formats"
              onClick={() => act(async () => {
                const r = await FindingsApi.importParsers()
                return `Import parsers: ${r.count ?? (r.parsers || []).length} formats`
              })}
            >
              Import parsers
            </button>
            <button
              className="btn"
              type="button"
              disabled={busy}
              title="Wave 360 — multi-feed provenance"
              onClick={() => act(async () => {
                const r = await FindingsApi.multiFeedProvenance({ dryRun: true, minEngines: 2 })
                const a = r.multiFeedProvenance || r
                return `Multi-feed: ${a.multiFeedCount ?? 0} / ${a.uniqueKeys ?? 0} keys`
              })}
            >
              Multi-feed
            </button>
            <button className="btn" type="button" onClick={reload}>Refresh</button>
          </div>
        }
      />
      <ErrorBanner error={error || actionErr} />
      {msg ? <p className="muted">{msg}</p> : null}
      <div className="form-grid" style={{ marginBottom: '1.25rem' }}>
        <div className="field" style={{ gridColumn: '1 / -1' }}>
          <label htmlFor="fq">Query</label>
          <input
            id="fq"
            value={query}
            onChange={(e) => { setQuery(e.target.value); setPage(0); setScopeMode(false) }}
            placeholder="severity:CRITICAL kev:true assignee:none"
            disabled={scopeMode}
          />
        </div>
        <div className="field">
          <label htmlFor="sev">Severity</label>
          <select id="sev" value={severity} disabled={scopeMode} onChange={(e) => { setSeverity(e.target.value); setPage(0); setScopeMode(false) }}>
            <option value="">All</option>
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="cat">Category</label>
          <select id="cat" value={category} disabled={scopeMode} onChange={(e) => { setCategory(e.target.value); setPage(0); setScopeMode(false) }}>
            <option value="">All</option>
            {['CVE', 'SCA', 'SAST', 'DAST', 'SECRET', 'MISCONFIG', 'LICENSE', 'AGENT_GAP', 'ZERO_TRUST', 'NETWORK', 'CORRELATION', 'RUNTIME'].map((c) => (
              <option key={c} value={c}>{c}</option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="st">Status</label>
          <select id="st" value={status} disabled={scopeMode} onChange={(e) => { setStatus(e.target.value); setPage(0); setScopeMode(false) }}>
            <option value="">All</option>
            {['OPEN', 'FIXED', 'ACCEPTED', 'FALSE_POSITIVE'].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="branch">Branch (Wave 345)</label>
          <input
            id="branch"
            value={branch}
            onChange={(e) => { setBranch(e.target.value); setPage(0) }}
            placeholder="main"
          />
        </div>
        <div className="field">
          <label htmlFor="pver">Project version</label>
          <input
            id="pver"
            value={projectVersion}
            onChange={(e) => { setProjectVersion(e.target.value); setPage(0) }}
            placeholder="1.2.0"
          />
        </div>
        <div className="field">
          <label>
            <input
              type="checkbox"
              checked={scopeMode}
              onChange={(e) => { setScopeMode(e.target.checked); setPage(0) }}
              disabled={!branch.trim() && !projectVersion.trim()}
            />
            {' '}Scope filter
          </label>
        </div>
        <div className="field">
          <label>
            <input type="checkbox" checked={reachableOnly} disabled={scopeMode} onChange={(e) => { setReachableOnly(e.target.checked); setPage(0); setScopeMode(false) }} /> Reachable only
          </label>
        </div>
        <div className="field">
          <label htmlFor="page-size">Page size</label>
          <select id="page-size" value={pageSize} onChange={(e) => { setPageSize(Number(e.target.value)); setPage(0) }}>
            {PAGE_SIZES.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </div>
      </div>
      <div className="toolbar" style={{ marginBottom: '0.75rem' }}>
        <button className="btn" type="button" disabled={page <= 0} onClick={() => setPage(page - 1)}>← Prev</button>
        <span className="muted">Page {page + 1} · {rows.length} shown</span>
        <button className="btn" type="button" disabled={!hasNext} onClick={() => setPage(page + 1)}>Next →</button>
      </div>
      <DataTable
        rows={rows}
        onRowClick={(r) => r.scanJobId && nav(`/scans/${r.scanJobId}`)}
        columns={[
          { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={r.severity} /> },
          { key: 'riskScore', label: 'Risk' },
          {
            key: 'title',
            label: 'Title',
            render: (r) => (
              <span>
                {r.title}
                {isReachable(r) ? <span className="badge MEDIUM" style={{ marginLeft: '0.4rem' }}>Reachable</span> : null}
              </span>
            ),
          },
          { key: 'tenantId', label: 'Tenant', render: (r) => <span className="mono">{r.tenantId ? String(r.tenantId).slice(0, 8) : '—'}</span> },
          { key: 'category', label: 'Category' },
          { key: 'status', label: 'Status', render: (r) => <span className="mono">{r.status || 'OPEN'}</span> },
          { key: 'assignee', label: 'Owner', render: (r) => <span className="mono" title={r.ownerHint || ''}>{r.assignee || '—'}</span> },
          { key: 'complianceTags', label: 'Frameworks', render: (r) => <span className="mono" title={r.complianceTags || ''}>{truncateTags(r.complianceTags)}</span> },
          { key: 'location', label: 'Location', render: (r) => <span className="mono">{r.location || '—'}</span> },
          { key: 'scanJobId', label: 'Scan', render: (r) => <span className="mono">{r.scanJobId ? String(r.scanJobId).slice(0, 8) : '—'}</span> },
          {
            key: 'actions',
            label: 'Actions',
            render: (r) => (
              <div className="toolbar" onClick={(e) => e.stopPropagation()}>
                <button className="btn" type="button" disabled={busy} title="Wave 346 — author OpenVEX (dry)" onClick={() => act(async () => {
                  const out = await FindingsApi.authorVex({ findingId: r.id, dryRun: true, status: 'not_affected' })
                  const a = out.openVexAuthor || out
                  return `VEX dry-run: ${a.statement?.vulnerability || r.cveId || r.id}`
                })}>
                  VEX
                </button>
                <button className="btn" type="button" disabled={busy} title="Wave 355 — blast radius" onClick={() => act(async () => {
                  const out = await FindingsApi.blastRadius({ findingId: r.id, cveId: r.cveId })
                  const a = out.findingBlastRadius || out
                  return `Blast: ${a.affectedProjects ?? 0} projects (${a.mode || '—'})`
                })}>
                  Blast
                </button>
                <button className="btn" type="button" disabled={busy} onClick={() => act(async () => {
                  const who = window.prompt('Assignee (user or team)', r.assignee || '')
                  if (!who) return 'Cancelled'
                  await FindingsApi.assign(r.id, who)
                  return `Assigned to ${who}`
                })}>
                  Assign
                </button>
                <button className="btn" type="button" disabled={busy} onClick={() => act(async () => {
                  const body = window.prompt('Comment', '')
                  if (!body) return 'Cancelled'
                  await FindingsApi.addComment(r.id, body)
                  return 'Comment added'
                })}>
                  Comment
                </button>
                <button className="btn" type="button" disabled={busy} onClick={() => act(async () => {
                  const st = window.prompt('Status: OPEN | FIXED | ACCEPTED | FALSE_POSITIVE', r.status || 'OPEN')
                  if (!st) return 'Cancelled'
                  await FindingsApi.setStatus(r.id, st.trim().toUpperCase())
                  return `Status → ${st}`
                })}>
                  Status
                </button>
                <button className="btn" type="button" disabled={busy} onClick={() => act(async () => {
                  const r2 = await FindingsApi.retest(r.id)
                  return `Retest → ${r2.outcome || '?'}`
                })}>
                  Retest
                </button>
                {r.fingerprint ? (
                  <>
                    <button className="btn" type="button" disabled={busy} onClick={() => act(async () => {
                      await OpsApi.createSuppression({
                        fingerprint: r.fingerprint,
                        reason: 'false positive from findings UI',
                        reasonCode: 'FALSE_POSITIVE',
                      })
                      return 'Suppressed (false positive)'
                    })}>
                      False positive
                    </button>
                    <button className="btn" type="button" disabled={busy} onClick={() => act(async () => {
                      const ticket = window.prompt('Ticket required for accept-risk (e.g. SEC-123)')
                      if (!ticket) return 'Cancelled — ticket required'
                      const reason = window.prompt('Waiver reason', 'Accepted risk pending remediation') || 'Accepted risk'
                      await OpsApi.createSuppression({
                        fingerprint: r.fingerprint,
                        reason,
                        reasonCode: 'ACCEPTED_RISK',
                        ticket: ticket.trim(),
                      })
                      return `Accepted risk (${ticket.trim()})`
                    })}>
                      Accept risk
                    </button>
                  </>
                ) : null}
                {r.category === 'SECRET' ? (
                  <>
                    <button className="btn" type="button" disabled={busy} onClick={() => act(async () => {
                      await FindingsApi.rotate(r.id, { provider: 'vault', secretPath: 'secret/data/app' })
                      return 'Rotate requested'
                    })}>
                      Rotate
                    </button>
                    <button className="btn" type="button" disabled={busy} onClick={() => act(async () => {
                      await FindingsApi.revoke(r.id, { provider: 'vault', secretPath: 'secret/data/app' })
                      return 'Revoke requested'
                    })}>
                      Revoke
                    </button>
                  </>
                ) : null}
                {r.scanJobId ? (
                  <button className="btn" type="button" disabled={busy} onClick={() => act(async () => {
                    await ScansApi.correlate(r.scanJobId)
                    return 'Correlated'
                  })}>
                    Correlate
                  </button>
                ) : null}
                <button className="btn" type="button" disabled={busy} onClick={() => act(async () => {
                  const t = await FindingsApi.ticket(r.id, { provider: 'local' })
                  return `Ticket ${t.ticketKey || 'created'}`
                })}>
                  Ticket
                </button>
              </div>
            ),
          },
        ]}
      />
    </>
  )
}

function truncateTags(tags) {
  if (!tags) return '—'
  const s = String(tags)
  return s.length <= 28 ? s : `${s.slice(0, 28)}…`
}

function isReachable(r) {
  const tags = `${r.complianceTags || ''}|${r.subCategory || ''}`.toUpperCase()
  return tags.includes('REACHABLE')
}
