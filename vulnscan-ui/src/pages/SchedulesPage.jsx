import { useState } from 'react'
import { OpsApi, CnappApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'

export function SchedulesPage() {
  const schedules = useAsync(() => OpsApi.schedules(), [])
  const watchlists = useAsync(() => OpsApi.watchlists().catch(() => ({ items: [] })), [])
  const watchMatches = useAsync(() => OpsApi.watchlistMatches(25).catch(() => null), [])
  const suppressions = useAsync(() => OpsApi.suppressions(), [])
  const pending = useAsync(() => OpsApi.pendingSuppressions().catch(() => []), [])
  const exceptions = useAsync(() => OpsApi.exceptions(), [])
  const sboms = useAsync(() => OpsApi.sboms(50).catch(() => []), [])
  const continuous = useAsync(() => CnappApi.continuousStatus().catch(() => null), [])
  const [cron, setCron] = useState('0 0 * * * *')
  const [targetType, setTargetType] = useState('SECRETS')
  const [target, setTarget] = useState('')
  const [wlKind, setWlKind] = useState('CVE')
  const [wlValue, setWlValue] = useState('')
  const [fp, setFp] = useState('')
  const [reason, setReason] = useState('accepted risk')
  const [reasonCode, setReasonCode] = useState('ACCEPTED_RISK')
  const [ticket, setTicket] = useState('')
  const [expiresOn, setExpiresOn] = useState('')
  const [sbomId, setSbomId] = useState('')
  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)
  const [msg, setMsg] = useState(null)
  const continuousIds = new Set((continuous.data?.schedules || []).map((s) => s.id))

  async function createSchedule(e) {
    e.preventDefault()
    setBusy(true)
    setActionErr(null)
    try {
      await OpsApi.createSchedule({ cron, targetType, target, options: {} })
      setTarget('')
      schedules.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function removeSchedule(id) {
    if (!window.confirm('Delete this schedule?')) return
    setBusy(true)
    setActionErr(null)
    try {
      await OpsApi.deleteSchedule(id)
      schedules.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function toggleSchedule(r) {
    setBusy(true)
    setActionErr(null)
    try {
      await OpsApi.updateSchedule(r.id, { enabled: !r.enabled })
      setMsg(`Schedule ${r.enabled ? 'disabled' : 'enabled'}`)
      schedules.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function runNow(id) {
    setBusy(true)
    setActionErr(null)
    try {
      const r = await OpsApi.runScheduleNow(id)
      setMsg(`Run-now scan ${String(r.scanId || '').slice(0, 8)}…`)
      schedules.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function createWatchlist(e) {
    e.preventDefault()
    setBusy(true)
    setActionErr(null)
    try {
      await OpsApi.createWatchlist({ kind: wlKind, value: wlValue })
      setWlValue('')
      setMsg('Watchlist entry added')
      watchlists.reload()
      watchMatches.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function createSuppression(e) {
    e.preventDefault()
    setBusy(true)
    setActionErr(null)
    try {
      await OpsApi.createSuppression({
        fingerprint: fp,
        reason,
        reasonCode,
        ticket: ticket || undefined,
        expiresOn: expiresOn || undefined,
      })
      setFp('')
      setTicket('')
      setExpiresOn('')
      setMsg('Suppression created (may be PENDING if dual-control armed)')
      suppressions.reload()
      pending.reload()
      exceptions.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function approveSuppression(id) {
    setBusy(true)
    setActionErr(null)
    try {
      await OpsApi.approveSuppression(id)
      setMsg('Suppression approved')
      suppressions.reload()
      pending.reload()
      exceptions.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function rejectSuppression(id) {
    setBusy(true)
    setActionErr(null)
    try {
      await OpsApi.rejectSuppression(id)
      setMsg('Suppression rejected')
      suppressions.reload()
      pending.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Schedules & suppressions"
        subtitle="Recurring scans, watchlists, waiver exceptions, and dual-control risk acceptance (Waves 33–41)."
      />
      <ErrorBanner error={schedules.error || suppressions.error || pending.error || exceptions.error || actionErr} />
      {msg ? <p className="muted">{msg}</p> : null}
      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Schedules</h2>
            <p>Cron-driven jobs</p>
          </div>
          <p className="muted" style={{ marginTop: '-0.5rem' }}>
            Server env vars (<code className="mono">VULNSCAN_CONTINUOUS_CRON</code>,{' '}
            <code className="mono">VULNSCAN_CONTINUOUS_CLOUD</code>,{' '}
            <code className="mono">VULNSCAN_CONTINUOUS_K8S</code>,{' '}
            <code className="mono">VULNSCAN_CONTINUOUS_IAC</code>,{' '}
            <code className="mono">VULNSCAN_CONTINUOUS_CLOUD_ZT</code>,{' '}
            <code className="mono">VULNSCAN_CONTINUOUS_AGENT_GAP</code>,{' '}
            <code className="mono">VULNSCAN_CONTINUOUS_EDR</code> (+ <code className="mono">_EDR_MS</code>),{' '}
            <code className="mono">VULNSCAN_CONTINUOUS_SBOM</code> (+ <code className="mono">_SBOM_MS</code>),{' '}
            <code className="mono">VULNSCAN_CONTINUOUS_DETECT</code> (+ <code className="mono">detect-ms</code>),{' '}
            <code className="mono">VULNSCAN_CONTINUOUS_EU</code> (+ <code className="mono">_EU_MS</code>)) only
            control what gets <em>bootstrapped</em> at startup. Once armed, each continuous job is an ordinary{' '}
            <code className="mono">Schedule</code> row (tagged internally) — it shows up in the table below and can
            be edited or deleted with the same <code className="mono">DELETE /api/v1/schedules/{'{id}'}</code> used
            for hand-created schedules; deleting it just stops that recurring job (the env var itself isn't unset).
          </p>
          {continuous.data ? (
            <p className="muted" style={{ marginTop: 0 }}>
              Continuous jobs: cron <code className="mono">{continuous.data.cron}</code> ·{' '}
              {Object.values(continuous.data.envVars || {}).filter((v) => v.armed).length} armed env var
              {Object.values(continuous.data.envVars || {}).filter((v) => v.armed).length === 1 ? '' : 's'} ·{' '}
              {continuous.data.scheduleCount ?? 0} scheduled job{continuous.data.scheduleCount === 1 ? '' : 's'} total
              {Array.isArray(continuous.data.schedules) ? ` (${continuous.data.schedules.length} continuous-owned)` : ''}
              {continuous.data.envVars?.VULNSCAN_CONTINUOUS_DETECT?.armed
                ? ' · Detect digest webhook armed'
                : ''}
              {continuous.data.euArmed || continuous.data.envVars?.VULNSCAN_CONTINUOUS_EU?.armed
                ? ' · EU compliance detect armed'
                : ''}
            </p>
          ) : null}
          {Array.isArray(continuous.data?.schedules) && continuous.data.schedules.length ? (
            <div style={{ marginBottom: '1rem' }}>
              <p className="muted" style={{ marginTop: 0 }}>
                Continuous-owned rows (also listed in the Schedules table below, deletable there):
              </p>
              <DataTable
                rows={continuous.data.schedules}
                columns={[
                  { key: 'id', label: 'Id', render: (r) => <span className="mono">{String(r.id).slice(0, 8)}</span> },
                  { key: 'cron', label: 'Cron', render: (r) => <span className="mono">{r.cron}</span> },
                  { key: 'targetType', label: 'Type' },
                  { key: 'target', label: 'Target', render: (r) => <span className="mono">{r.target}</span> },
                ]}
              />
            </div>
          ) : null}
          <form className="form-grid" onSubmit={createSchedule}>
            <div className="field">
              <label htmlFor="cron">Cron</label>
              <input id="cron" className="mono" required value={cron} onChange={(e) => setCron(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="stype">Type</label>
              <input id="stype" required value={targetType} onChange={(e) => setTargetType(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="starget">Target</label>
              <input id="starget" required value={target} onChange={(e) => setTarget(e.target.value)} />
            </div>
            <div className="field" style={{ justifyContent: 'end' }}>
              <label>&nbsp;</label>
              <button className="btn btn-primary" type="submit" disabled={busy}>Add schedule</button>
            </div>
          </form>
          <DataTable
            rows={schedules.data || []}
            columns={[
              { key: 'cron', label: 'Cron', render: (r) => <span className="mono">{r.cron}</span> },
              { key: 'targetType', label: 'Type' },
              { key: 'target', label: 'Target', render: (r) => <span className="mono">{r.target}</span> },
              { key: 'enabled', label: 'Enabled', render: (r) => String(r.enabled) },
              {
                key: 'lastRunAt',
                label: 'Last run',
                render: (r) => <span className="mono">{(r.lastRunAt || '—').toString().slice(0, 19)}</span>,
              },
              { key: 'continuous', label: 'Continuous', render: (r) => (continuousIds.has(r.id) ? 'yes' : 'no') },
              {
                key: 'actions',
                label: '',
                render: (r) => (
                  <span style={{ display: 'inline-flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                    <button className="btn" type="button" disabled={busy} onClick={() => toggleSchedule(r)}>
                      {r.enabled ? 'Disable' : 'Enable'}
                    </button>
                    <button className="btn" type="button" disabled={busy} onClick={() => runNow(r.id)}>
                      Run now
                    </button>
                    <button className="btn" type="button" disabled={busy} onClick={() => removeSchedule(r.id)}>
                      Delete
                    </button>
                  </span>
                ),
              },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Watchlists</h2>
            <p>CVE / package / repo watches · {(watchMatches.data?.matchCount ?? 0)} open matches</p>
          </div>
          <form className="form-grid" onSubmit={createWatchlist}>
            <div className="field">
              <label htmlFor="wlKind">Kind</label>
              <select id="wlKind" value={wlKind} onChange={(e) => setWlKind(e.target.value)}>
                {['CVE', 'PACKAGE', 'REPO'].map((k) => <option key={k} value={k}>{k}</option>)}
              </select>
            </div>
            <div className="field">
              <label htmlFor="wlValue">Value</label>
              <input id="wlValue" className="mono" required value={wlValue} onChange={(e) => setWlValue(e.target.value)} placeholder="CVE-2024-1234" />
            </div>
            <div className="field" style={{ justifyContent: 'end' }}>
              <label>&nbsp;</label>
              <button className="btn btn-primary" type="submit" disabled={busy}>Watch</button>
            </div>
          </form>
          <DataTable
            rows={watchlists.data?.items || []}
            empty="No watchlist entries"
            columns={[
              { key: 'kind', label: 'Kind' },
              { key: 'value', label: 'Value', render: (r) => <span className="mono">{r.value}</span> },
              { key: 'enabled', label: 'On', render: (r) => String(r.enabled) },
              {
                key: 'actions',
                label: '',
                render: (r) => (
                  <button className="btn" type="button" disabled={busy} onClick={async () => {
                    setBusy(true)
                    try {
                      await OpsApi.deleteWatchlist(r.id)
                      watchlists.reload()
                      watchMatches.reload()
                    } catch (err) {
                      setActionErr(err)
                    } finally {
                      setBusy(false)
                    }
                  }}>
                    Delete
                  </button>
                ),
              },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Suppressions</h2>
            <p>Fingerprint exceptions · pending dual-control: {(pending.data || []).length}</p>
          </div>
          <form className="form-grid" onSubmit={createSuppression}>
            <div className="field">
              <label htmlFor="fp">Fingerprint</label>
              <input id="fp" className="mono" required value={fp} onChange={(e) => setFp(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="reasonCode">Reason code</label>
              <select id="reasonCode" value={reasonCode} onChange={(e) => setReasonCode(e.target.value)}>
                {['FALSE_POSITIVE', 'ACCEPTED_RISK', 'COMPENSATING_CONTROL', 'WONT_FIX', 'DUPLICATE', 'PENDING_FIX', 'OTHER'].map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="reason">Detail</label>
              <input id="reason" required value={reason} onChange={(e) => setReason(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="ticket">Ticket {['ACCEPTED_RISK', 'COMPENSATING_CONTROL', 'WONT_FIX'].includes(reasonCode) ? '(required)' : ''}</label>
              <input id="ticket" className="mono" value={ticket} onChange={(e) => setTicket(e.target.value)} placeholder="JIRA-123" required={['ACCEPTED_RISK', 'COMPENSATING_CONTROL', 'WONT_FIX'].includes(reasonCode)} />
            </div>
            <div className="field">
              <label htmlFor="expiresOn">Expires (ISO, optional)</label>
              <input id="expiresOn" className="mono" value={expiresOn} onChange={(e) => setExpiresOn(e.target.value)} placeholder="2026-12-31T00:00:00Z" />
            </div>
            <div className="field" style={{ justifyContent: 'end' }}>
              <label>&nbsp;</label>
              <button className="btn" type="submit" disabled={busy}>Suppress</button>
            </div>
          </form>
          <DataTable
            rows={suppressions.data || []}
            columns={[
              { key: 'fingerprint', label: 'Fingerprint', render: (r) => <span className="mono">{r.fingerprint}</span> },
              { key: 'status', label: 'Status', render: (r) => <span className="mono">{r.status || 'APPROVED'}</span> },
              { key: 'reasonCode', label: 'Code' },
              { key: 'reason', label: 'Detail' },
              { key: 'ticket', label: 'Ticket', render: (r) => <span className="mono">{r.ticket || '—'}</span> },
              { key: 'createdBy', label: 'By' },
              {
                key: 'actions',
                label: '',
                render: (r) => (r.status === 'PENDING' ? (
                  <div className="toolbar">
                    <button className="btn btn-primary" type="button" disabled={busy} onClick={() => approveSuppression(r.id)}>Approve</button>
                    <button className="btn" type="button" disabled={busy} onClick={() => rejectSuppression(r.id)}>Reject</button>
                  </div>
                ) : null),
              },
            ]}
          />
        </section>
      </div>
      <section className="panel">
        <div className="panel-head">
          <h2>Exception register</h2>
          <p>
            Active {exceptions.data?.active ?? 0} · Expiring 14d {exceptions.data?.expiring14d ?? 0} · Expired {exceptions.data?.expired ?? 0}
          </p>
        </div>
        <DataTable
          rows={exceptions.data?.activeExceptions || []}
          empty="No active exceptions"
          columns={[
            { key: 'state', label: 'State' },
            { key: 'reasonCode', label: 'Code' },
            { key: 'fingerprint', label: 'Fingerprint', render: (r) => <span className="mono">{r.fingerprint}</span> },
            { key: 'ticket', label: 'Ticket', render: (r) => <span className="mono">{r.ticket || '—'}</span> },
            { key: 'expiresOn', label: 'Expires', render: (r) => <span className="mono">{(r.expiresOn || 'never').toString().slice(0, 10)}</span> },
            { key: 'createdBy', label: 'By' },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>SBOM re-evaluate &amp; freshness</h2>
          <p>
            Rematch stored CycloneDX to OSV without recloning.
            Continuous: <code className="mono">VULNSCAN_CONTINUOUS_SBOM=true</code>
            {' · '}Wave 50 freshness vs <code className="mono">maxSbomAgeDays</code>
          </p>
        </div>
        <div className="toolbar" style={{ marginBottom: '0.75rem', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button className="btn" type="button" disabled={busy} onClick={async () => {
            setBusy(true); setActionErr(null); setMsg(null)
            try {
              const r = await OpsApi.sbomFreshness(50)
              setMsg(`Freshness: stale=${r.stale} fresh=${r.fresh} maxAge=${r.maxSbomAgeDays}d`)
            } catch (err) {
              setActionErr(err)
            } finally {
              setBusy(false)
            }
          }}>
            Freshness overview
          </button>
          <button className="btn" type="button" disabled={busy} onClick={async () => {
            setBusy(true); setActionErr(null); setMsg(null)
            try {
              const r = await OpsApi.sbomReevalStale(25)
              setMsg(`Re-eval stale: ${r.reevaluated} SBOMs, ${r.osvFindings} findings`)
              sboms.reload()
            } catch (err) {
              setActionErr(err)
            } finally {
              setBusy(false)
            }
          }}>
            Re-eval stale
          </button>
          <button className="btn" type="button" disabled={busy} onClick={async () => {
            setBusy(true); setActionErr(null); setMsg(null)
            try {
              const r = await OpsApi.sbomReevalAll(25)
              setMsg(`Re-eval all: ${r.reevaluated} SBOMs, ${r.osvFindings} findings`)
              sboms.reload()
            } catch (err) {
              setActionErr(err)
            } finally {
              setBusy(false)
            }
          }}>
            Re-eval all (25)
          </button>
          <button className="btn" type="button" onClick={() => sboms.reload()}>Refresh list</button>
        </div>
        <DataTable
          rows={sboms.data || []}
          empty="No stored SBOMs yet — run an SBOM scan first"
          columns={[
            { key: 'id', label: 'Id', render: (r) => <button className="btn" type="button" onClick={() => setSbomId(r.id)}>{r.id.slice(0, 8)}…</button> },
            { key: 'target', label: 'Target', render: (r) => <span className="mono">{(r.target || '—').toString().slice(0, 40)}</span> },
            { key: 'lastReevalAt', label: 'Last reeval', render: (r) => <span className="mono">{(r.lastReevalAt || 'never').toString().slice(0, 19)}</span> },
            {
              key: 'actions',
              label: '',
              render: (r) => (
                <span style={{ display: 'inline-flex', gap: '0.35rem' }}>
                  <button className="btn" type="button" disabled={busy} onClick={async () => {
                    setBusy(true); setActionErr(null); setMsg(null)
                    try {
                      const res = await OpsApi.sbomFreshnessOne(r.id)
                      setMsg(`${r.id.slice(0, 8)}: ${res.freshness} age=${res.ageDays}d`)
                    } catch (err) {
                      setActionErr(err)
                    } finally {
                      setBusy(false)
                    }
                  }}
                  >
                    Fresh
                  </button>
                  <button className="btn" type="button" disabled={busy} onClick={async () => {
                    setBusy(true); setActionErr(null); setMsg(null)
                    try {
                      const res = await OpsApi.sbomReevalCompare(r.id)
                      setMsg(`Compare ${r.id.slice(0, 8)}: +${res.addedCount} −${res.removedCount}`)
                      sboms.reload()
                    } catch (err) {
                      setActionErr(err)
                    } finally {
                      setBusy(false)
                    }
                  }}
                  >
                    Compare
                  </button>
                  <button className="btn" type="button" disabled={busy} onClick={async () => {
                    setBusy(true); setActionErr(null); setMsg(null)
                    try {
                      const res = await OpsApi.sbomReeval(r.id)
                      setMsg(`SBOM ${r.id.slice(0, 8)} → ${res.osvFindings} findings (scan ${String(res.scanId).slice(0, 8)})`)
                      sboms.reload()
                    } catch (err) {
                      setActionErr(err)
                    } finally {
                      setBusy(false)
                    }
                  }}
                  >
                    Re-eval
                  </button>
                </span>
              ),
            },
          ]}
        />
        <form className="form-grid" style={{ marginTop: '1rem' }} onSubmit={async (e) => {
          e.preventDefault()
          setBusy(true); setActionErr(null); setMsg(null)
          try {
            const r = await OpsApi.sbomReeval(sbomId)
            setMsg(JSON.stringify(r))
            sboms.reload()
          } catch (err) {
            setActionErr(err)
          } finally {
            setBusy(false)
          }
        }}>
          <div className="field">
            <label htmlFor="sbom">SBOM id (manual)</label>
            <input id="sbom" className="mono" required value={sbomId} onChange={(e) => setSbomId(e.target.value)} />
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn" type="submit" disabled={busy}>Re-evaluate</button>
          </div>
        </form>
      </section>
    </>
  )
}
