import { useState } from 'react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/PageHeader'
import { ErrorBanner } from '../components/ErrorBanner'
import { MetricRow } from '../components/MetricRow'
import { useAsync } from '../hooks/useAsync'
import { PoliciesApi } from '../api/client'

function apiFn(name) {
  return typeof PoliciesApi[name] === 'function' ? PoliciesApi[name] : null
}

/** Wave 198/212/233 — MSSP portal lite + isolation drill + fail-closed cue. */
export function MsspPortalPage() {
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const summary = useAsync(() => apiFn('msspPortalSummary')?.().catch(() => null) ?? Promise.resolve(null), [])
  const customers = useAsync(() => apiFn('msspPortalCustomers')?.().catch(() => null) ?? Promise.resolve(null), [])
  const drill = useAsync(() => apiFn('msspIsolationDrillLatest')?.().catch(() => null) ?? Promise.resolve(null), [])
  const s = summary.data?.msspPortal || summary.data || {}
  const items = customers.data?.msspPortal?.items || customers.data?.items || []
  const d = drill.data?.msspPortal || drill.data || {}

  async function handoff(customerId) {
    const fn = apiFn('msspPortalHandoff')
    if (!fn) return
    setBusy(true); setErr('')
    try {
      const res = await fn({ customerId, dryRun: false })
      const h = res.msspPortal || res
      setMsg(`Handoff ${h.manifestHash?.slice?.(0, 12) ?? 'ok'} · sections ${h.sectionCount ?? 0}`)
      summary.reload(); customers.reload()
    } catch (e) {
      setErr(e.message || String(e))
    } finally {
      setBusy(false)
    }
  }

  async function runDrill() {
    const fn = apiFn('msspIsolationDrill')
    if (!fn) return
    setBusy(true); setErr('')
    try {
      const res = await fn({ dryRun: false })
      const r = res.msspPortal || res
      setMsg(`Isolation drill ${r.pass ? 'pass' : 'fail'} · ${r.checksPassed ?? 0}/${r.checksTotal ?? 0}`)
      summary.reload(); drill.reload()
    } catch (e) {
      setErr(e.message || String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="MSSP Portal"
        subtitle={
          s.requireTenant
            ? 'Per-customer EU scorecard · handoff fail-closed (require-tenant) · isolation drill — Wave 233'
            : 'Per-customer EU scorecard · readiness · capsule · SLA · isolation drill — Wave 198/212 (not full MSSP SaaS)'
        }
        actions={<Link className="btn" to="/eu-compliance/proof">Proof board</Link>}
      />
      <ErrorBanner error={summary.error || customers.error || err} />
      {msg ? <p className="muted">{msg}</p> : null}
      <MetricRow
        items={[
          { label: 'Customers', value: s.customers ?? items.length ?? '—' },
          { label: 'With scorecard', value: s.customersWithScorecard ?? '—' },
          { label: 'With capsule', value: s.customersWithCapsuleLink ?? '—' },
          { label: 'Open SLA', value: s.openSlaAlerts ?? '—', tone: (s.openSlaAlerts ?? 0) > 0 ? 'crit' : 'ok' },
          { label: 'Drill runs', value: s.isolationDrillRuns ?? '—' },
          { label: 'Latest drill', value: d.available == null ? '—' : d.pass ? 'pass' : 'fail', tone: d.pass ? 'ok' : 'crit' },
          { label: 'Drill age (h)', value: d.ageHours ?? '—', tone: d.drillOpen ? 'crit' : 'ok' },
          { label: 'Scoped', value: s.scoped == null ? '—' : s.scoped ? 'yes' : 'no', tone: s.scoped ? 'ok' : 'crit' },
          { label: 'Require tenant', value: s.requireTenant == null ? '—' : s.requireTenant ? 'on' : 'off', tone: s.requireTenant ? 'ok' : '' },
        ]}
      />
      {!s.scoped && s.scopeCue ? (
        <p className="muted" style={{ marginBottom: '1rem' }}>{s.scopeCue}</p>
      ) : null}
      {s.requireTenant ? (
        <p className="muted" style={{ marginBottom: '1rem' }}>
          Fail-closed: handoff (and isolation-drill when require-tenant) need X-Tenant-Id — Wave 233.
        </p>
      ) : null}
      <section className="panel" style={{ marginBottom: '1rem' }}>
        <div className="panel-head">
          <h2>Isolation drill</h2>
          <p>Wave 212 — live guard + envelope keyId deny + article cross-tenant negatives</p>
        </div>
        <p className="muted">
          Latest: {d.available
            ? `${d.pass ? 'pass' : 'fail'} · age ${d.ageHours ?? '—'}h${d.drillOpen ? ' · open' : ''} · ${String(d.createdAt || '').slice(0, 19)} · ${d.checksPassed ?? 0}/${d.checksTotal ?? 0}`
            : 'none yet'}
        </p>
        <button className="btn" type="button" disabled={busy || !apiFn('msspIsolationDrill')} onClick={runDrill}>
          Run isolation drill
        </button>
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Customers</h2>
          <p>Set X-Tenant-Id in Settings to scope the MSSP book. Handoff builds a hashed evidence manifest.</p>
        </div>
        <table className="table">
          <thead>
            <tr>
              <th>Remote</th>
              <th>Grade</th>
              <th>Readiness</th>
              <th>Capsule</th>
              <th>SLA open</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {items.map((c) => (
              <tr key={c.customerId || c.remoteId}>
                <td>{c.remoteId || c.name || '—'}</td>
                <td>{c.scorecardGrade ?? '—'}</td>
                <td>{c.readinessGrade ?? '—'} {c.readinessScorePercent != null ? `(${c.readinessScorePercent}%)` : ''}</td>
                <td>{c.lastCapsuleLinkStatus ?? 'NONE'}</td>
                <td>{c.openSlaAlerts ?? 0}</td>
                <td>
                  <button className="btn" type="button" disabled={busy || !c.customerId}
                    onClick={() => handoff(c.customerId)}>Handoff</button>
                </td>
              </tr>
            ))}
            {items.length === 0 ? (
              <tr><td colSpan={6} className="muted">No customers — sync MSSP scorecards under a tenant scope.</td></tr>
            ) : null}
          </tbody>
        </table>
      </section>
    </>
  )
}
