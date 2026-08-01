import { useState } from 'react'
import { TeamApi, setTenantId, getTenantId } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { MetricRow } from '../components/MetricRow'

export function TeamPage() {
  const tenants = useAsync(() => TeamApi.tenants(), [])
  const [selected, setSelected] = useState(getTenantId())
  const members = useAsync(
    () => (selected ? TeamApi.members(selected) : Promise.resolve([])),
    [selected],
  )
  const usage = useAsync(
    () => (selected ? TeamApi.usage(selected) : Promise.resolve(null)),
    [selected],
  )
  const invoices = useAsync(
    () => (selected ? TeamApi.invoices(selected) : Promise.resolve([])),
    [selected],
  )
  const [slug, setSlug] = useState('')
  const [name, setName] = useState('')
  const [subject, setSubject] = useState('')
  const [role, setRole] = useState('ANALYST')
  const [quota, setQuota] = useState('1000')
  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)
  const [msg, setMsg] = useState(null)

  function selectTenant(id) {
    setSelected(id)
    setTenantId(id)
  }

  async function wrap(fn) {
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      const r = await fn()
      setMsg(typeof r === 'string' ? r : 'Saved')
      return r
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  const u = usage.data || {}

  return (
    <>
      <PageHeader
        title="Team"
        subtitle="Tenants, membership, quotas, and billing for shared use."
        actions={<button className="btn" type="button" onClick={() => { tenants.reload(); members.reload(); usage.reload(); invoices.reload() }}>Refresh</button>}
      />
      <ErrorBanner error={tenants.error || members.error || usage.error || invoices.error || actionErr} />
      {msg ? <p className="muted">{msg}</p> : null}
      <section className="panel">
        <div className="panel-head">
          <h2>Create tenant</h2>
          <p>Admin role required</p>
        </div>
        <form className="form-grid" onSubmit={(e) => { e.preventDefault(); wrap(async () => {
          const t = await TeamApi.createTenant({ slug, name: name || slug })
          setSlug(''); setName('')
          tenants.reload(); selectTenant(t.id)
          return `Tenant ${t.slug}`
        })}}>
          <div className="field">
            <label htmlFor="slug">Slug</label>
            <input id="slug" required value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="acme" />
          </div>
          <div className="field">
            <label htmlFor="tname">Name</label>
            <input id="tname" value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Security" />
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={busy}>Create</button>
          </div>
        </form>
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Tenants</h2>
          <p>Select to scope API calls via X-Tenant-Id</p>
        </div>
        <DataTable
          rows={tenants.data || []}
          onRowClick={(r) => selectTenant(r.id)}
          columns={[
            { key: 'slug', label: 'Slug', render: (r) => <strong>{r.slug}</strong> },
            { key: 'name', label: 'Name' },
            { key: 'scanCount', label: 'Used' },
            { key: 'scanQuota', label: 'Quota' },
            { key: 'billingStatus', label: 'Billing', render: (r) => r.billingStatus || '—' },
            {
              key: 'active',
              label: '',
              render: (r) => (String(r.id) === String(selected) ? <span className="badge OPEN">Active</span> : null),
            },
          ]}
        />
      </section>
      {selected ? (
        <>
          <MetricRow
            items={[
              { label: 'Scans used', value: u.scanCount },
              { label: 'Quota', value: u.scanQuota },
              { label: 'Remaining', value: u.remaining, tone: 'ok' },
              { label: 'Recent events', value: u.recentEvents },
            ]}
          />
          <div className="split">
            <section className="panel">
              <div className="panel-head">
                <h2>Members</h2>
                <p>RBAC: VIEWER / ANALYST / ADMIN</p>
              </div>
              <DataTable
                rows={members.data || []}
                columns={[
                  { key: 'subject', label: 'Subject', render: (r) => <span className="mono">{r.subject}</span> },
                  { key: 'role', label: 'Role' },
                ]}
                empty="No members yet"
              />
              <form className="form-grid" onSubmit={(e) => { e.preventDefault(); wrap(async () => {
                await TeamApi.addMember(selected, { subject, role })
                setSubject(''); members.reload(); return 'Member added'
              })}} style={{ marginTop: '1rem' }}>
                <div className="field">
                  <label htmlFor="subject">Subject</label>
                  <input id="subject" required value={subject} onChange={(e) => setSubject(e.target.value)} placeholder="alice@acme.io" />
                </div>
                <div className="field">
                  <label htmlFor="role">Role</label>
                  <select id="role" value={role} onChange={(e) => setRole(e.target.value)}>
                    <option>VIEWER</option>
                    <option>ANALYST</option>
                    <option>ADMIN</option>
                  </select>
                </div>
                <div className="field" style={{ justifyContent: 'end' }}>
                  <label>&nbsp;</label>
                  <button className="btn btn-primary" type="submit" disabled={busy}>Add member</button>
                </div>
              </form>
            </section>
            <section className="panel">
              <div className="panel-head">
                <h2>Quota & billing</h2>
                <p>Metered scans + Stripe/local checkout</p>
              </div>
              <form className="form-grid" onSubmit={(e) => { e.preventDefault(); wrap(async () => {
                await TeamApi.setQuota(selected, Number(quota))
                usage.reload(); tenants.reload(); return 'Quota updated'
              })}}>
                <div className="field">
                  <label htmlFor="quota">Scan quota</label>
                  <input id="quota" type="number" min="1" value={quota} onChange={(e) => setQuota(e.target.value)} />
                </div>
                <div className="field" style={{ justifyContent: 'end' }}>
                  <label>&nbsp;</label>
                  <button className="btn" type="submit" disabled={busy}>Update quota</button>
                </div>
              </form>
              <button
                className="btn btn-primary"
                type="button"
                disabled={busy}
                style={{ marginTop: '0.75rem' }}
                onClick={() => wrap(async () => {
                  const r = await TeamApi.checkout(selected, {
                    priceId: '',
                    successUrl: `${window.location.origin}/team?paid=1`,
                    cancelUrl: `${window.location.origin}/team?canceled=1`,
                  })
                  invoices.reload(); usage.reload(); tenants.reload()
                  if (r.url) window.open(r.url, '_blank', 'noopener')
                  return r.message || `Checkout ${r.mode || 'ok'}`
                })}
              >
                Billing checkout
              </button>
              <div className="panel-head" style={{ marginTop: '1.25rem' }}>
                <h2>Invoices</h2>
              </div>
              <DataTable
                rows={invoices.data || []}
                columns={[
                  { key: 'id', label: 'Id', render: (r) => <span className="mono">{String(r.id).slice(0, 8)}</span> },
                  { key: 'amountCents', label: 'Amount', render: (r) => `${(r.amountCents / 100).toFixed(2)} ${r.currency || 'usd'}` },
                  { key: 'status', label: 'Status' },
                  { key: 'createdAt', label: 'When', render: (r) => <span className="mono">{fmt(r.createdAt)}</span> },
                ]}
                empty="No invoices"
              />
            </section>
          </div>
        </>
      ) : null}
    </>
  )
}

function fmt(v) {
  if (!v) return '—'
  try { return new Date(v).toLocaleString() } catch { return String(v) }
}
