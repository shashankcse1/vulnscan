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

function gradeTone(g) {
  if (g === 'A' || g === 'B') return 'ok'
  if (g === 'C') return ''
  return 'crit'
}

/** Waves 203–279 — EU leadership proof dashboard + acceptance + QES/receipt + evaluator share. */
export function EuProofPage() {
  const [msg, setMsg] = useState('')
  const [role, setRole] = useState('manufacturer')
  const proof = useAsync(() => apiFn('euProofSummary')?.().catch(() => null)
    ?? apiFn('euProof')?.().catch(() => null)
    ?? Promise.resolve(null), [])
  const gate = useAsync(() => apiFn('euProofGate')?.({ role }).catch(() => null) ?? Promise.resolve(null), [role])
  const history = useAsync(() => apiFn('euProofHistory')?.({ limit: 5 }).catch(() => null) ?? Promise.resolve(null), [])
  const alerts = useAsync(() => apiFn('euProofAlertsSummary')?.().catch(() => null) ?? Promise.resolve(null), [])
  const capsules = useAsync(() => apiFn('euProofCapsuleSummary')?.().catch(() => null) ?? Promise.resolve(null), [])
  const shares = useAsync(() => apiFn('euProofEvaluatorShares')?.({ limit: 5 }).catch(() => null) ?? Promise.resolve(null), [])
  const qes = useAsync(() => apiFn('euQesHandoff')?.({ limit: 3 }).catch(() => null) ?? Promise.resolve(null), [])

  const p = proof.data?.euProof || proof.data || {}
  const g = gate.data?.euProof || gate.data || {}
  const h = history.data?.euProof || history.data || {}
  const a = alerts.data?.euProof || alerts.data || {}
  const c = capsules.data?.euProof || capsules.data || {}
  const sh = shares.data?.euProof || shares.data || {}
  const qesItems = qes.data?.euQesHandoff?.items || qes.data?.items || []
  const gaps = p.gaps || []

  async function copyText(text) {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text)
        return true
      }
    } catch {
      /* fall through */
    }
    try {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.setAttribute('readonly', '')
      ta.style.position = 'fixed'
      ta.style.left = '-9999px'
      document.body.appendChild(ta)
      ta.select()
      const ok = document.execCommand('copy')
      document.body.removeChild(ta)
      return ok
    } catch {
      return false
    }
  }

  async function run(label, fn) {
    try {
      const res = await fn()
      setMsg(`${label} ok`)
      proof.reload?.()
      history.reload?.()
      alerts.reload?.()
      capsules.reload?.()
      gate.reload?.()
      shares.reload?.()
      qes.reload?.()
      return res
    } catch (e) {
      setMsg(`${label} failed: ${e.message || e}`)
      return null
    }
  }

  async function exportRef() {
    const fn = apiFn('euPathReferenceExport')
    if (!fn) return
    const res = await fn()
    const aEl = document.createElement('a')
    aEl.href = URL.createObjectURL(new Blob([JSON.stringify(res.euPath || res, null, 2)], { type: 'application/json' }))
    aEl.download = 'eu-reference-evaluator-bundle.json'
    aEl.click()
  }

  async function downloadShare() {
    const fn = apiFn('euProofEvaluatorShare')
    if (!fn) return
    const res = await run('Evaluator share', () => fn({ dryRun: false, role, runIsolationDrill: false }))
    if (!res) return
    const pack = res.euProof || res
    const aEl = document.createElement('a')
    aEl.href = URL.createObjectURL(new Blob([JSON.stringify(pack, null, 2)], { type: 'application/json' }))
    aEl.download = `eu-evaluator-share-${role}.json`
    aEl.click()
  }

  return (
    <>
      <PageHeader
        title="EU Leadership Proof"
        subtitle="Path · articles · air-gap · MSSP isolation · gate · acceptance · share · week-ops close — Waves 203–279"
        actions={
          <>
            <Link className="btn" to="/eu-compliance">Journey</Link>
            <Link className="btn" to="/mssp">MSSP</Link>
            <button className="btn" type="button" onClick={exportRef}>Download reference export</button>
          </>
        }
      />
      <ErrorBanner error={proof.error} />
      {msg ? <p className="muted">{msg}</p> : null}

      <section className="panel" style={{ marginBottom: '1rem' }}>
        <div className="panel-head">
          <div className="brand-mark" style={{ fontSize: '1.1rem' }}>
            <span>VulnScan</span>
            <span style={{ color: 'var(--ink)', fontWeight: 600 }}> · Proof</span>
          </div>
          <p>{p.cue || 'Self-hosted EU CRA/NIS2/DORA evidence proof board'}</p>
        </div>
        <MetricRow
          items={[
            { label: 'Composite', value: p.compositeScorePercent != null ? `${p.compositeScorePercent}%` : '—', tone: gradeTone(p.grade) },
            { label: 'Grade', value: p.grade ?? '—', tone: gradeTone(p.grade) },
            { label: 'Path', value: p.pathCompletionPercent != null ? `${p.pathCompletionPercent}%` : '—' },
            { label: 'Articles', value: p.articleCoveragePercent != null ? `${p.articleCoveragePercent}%` : '—' },
            { label: 'Bindings hashed', value: p.bindingsHashed ?? p.articles?.bindingsHashed ?? '—' },
            { label: 'Air-gap', value: p.airGapFreshnessStatus ?? '—', tone: p.airGapFreshnessStatus === 'GREEN' ? 'ok' : 'crit' },
            { label: 'MSSP isolation', value: p.msspIsolationPass ? 'pass' : 'fail', tone: p.msspIsolationPass ? 'ok' : 'crit' },
            { label: 'Drill age (h)', value: p.msspIsolationDrillAgeHours ?? '—' },
            { label: 'Acceptance', value: p.acceptancePass == null ? '—' : p.acceptancePass ? 'pass' : 'fail', tone: p.acceptancePass ? 'ok' : 'crit' },
            { label: 'Accept age (h)', value: p.acceptanceAgeHours ?? '—', tone: p.acceptanceOpen ? 'crit' : 'ok' },
            { label: 'QES', value: p.qesReturn?.available ? (p.qesReturn.status ?? 'yes') : 'none', tone: p.qesReturn?.hashMatch === true ? 'ok' : (p.qesReturn?.available ? '' : '') },
            { label: 'Receipt', value: p.airGapReceipt?.available ? 'yes' : 'no', tone: p.airGapReceipt?.available ? 'ok' : '' },
            { label: 'Last close', value: p.lastCloseShare?.available ? (p.lastCloseShare.pass ? 'pass' : 'fail') : '—', tone: p.lastCloseShare?.pass ? 'ok' : p.lastCloseShare?.available ? 'crit' : '' },
            { label: 'Close skipAcc', value: p.lastCloseShare?.skipAcceptance ? 'yes' : '—', tone: p.lastCloseShare?.skipAcceptance ? 'ok' : '' },
            { label: 'Close age (h)', value: p.lastCloseShare?.ageHours ?? '—', tone: p.lastCloseShare?.shareOpen ? 'crit' : 'ok' },
            { label: 'Snapshots', value: p.snapshotCount ?? h.count ?? '—' },
            { label: 'Open alerts', value: a.open ?? p.openProofAlerts ?? '—', tone: (a.open ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'Capsule links', value: c.linked ?? p.capsuleLinked ?? '—' },
          ]}
        />
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginTop: '0.75rem' }}>
          <button className="btn" type="button" disabled={!apiFn('euProofSnapshot')}
            onClick={() => run('Snapshot', () => apiFn('euProofSnapshot')({ dryRun: false, roleCue: role }))}>
            Capture snapshot
          </button>
          <button className="btn" type="button" disabled={!apiFn('euProofAlertsEvaluate')}
            onClick={() => run('Evaluate alerts', () => apiFn('euProofAlertsEvaluate')({ dryRun: false, forceSeed: true, role }))}>
            Evaluate grade-drop alerts
          </button>
          <button className="btn" type="button" disabled={!apiFn('euProofCapsuleSync')}
            onClick={() => run('Seal capsule', () => apiFn('euProofCapsuleSync')({ dryRun: false, forceSnapshot: true }))}>
            Seal proof capsule
          </button>
          <button className="btn" type="button" disabled={!apiFn('euProofAlertsDigest')}
            onClick={() => run('Digest', () => apiFn('euProofAlertsDigest')({ dryRun: true }))}>
            Digest (dry-run)
          </button>
          <button className="btn" type="button" disabled={!apiFn('euProofReferenceAcceptance')}
            onClick={() => run('Reference acceptance', () =>
              apiFn('euProofReferenceAcceptance')({ dryRun: false, role, runIsolationDrill: true }))}>
            Run acceptance
          </button>
          <button className="btn" type="button" disabled={!apiFn('euProofEvaluatorShare')}
            onClick={downloadShare}>
            Evaluator share pack
          </button>
          <button className="btn" type="button" disabled={!apiFn('euPathWeekOpsClose')}
            onClick={async () => {
              const fn = apiFn('euPathWeekOpsClose')
              if (!fn) return
              const res = await run('Week-ops close (dry-run)', () => fn({ dryRun: true, role }))
              if (res) {
                const d = res.euPath || res
                setMsg(`Week-ops close dry-run · pass=${d.pass ? 'yes' : 'no'} · skipAcc=${d.skipAcceptance ? 'yes' : 'no'} · wave ${d.wave ?? 266}`)
              }
            }}>
            Week-ops close (preview)
          </button>
          <button className="btn btn-primary" type="button" disabled={!apiFn('euPathWeekOpsClose')}
            onClick={async () => {
              const fn = apiFn('euPathWeekOpsClose')
              if (!fn) return
              const res = await run('Week-ops close', () => fn({ dryRun: false, role }))
              if (res) {
                const d = res.euPath || res
                setMsg(`Week-ops close · pass=${d.pass ? 'yes' : 'no'} · next=${d.path?.nextAction || '—'} · wave ${d.wave ?? 266}`)
              }
            }}>
            Week-ops close
          </button>
          <button className="btn" type="button" disabled={!apiFn('euQesHandoffPrepare')}
            onClick={() => run('QES prepare', () => apiFn('euQesHandoffPrepare')({ dryRun: false }))}>
            Prepare QES
          </button>
          {qesItems[0]?.id && qesItems[0]?.status !== 'SENT' && qesItems[0]?.status !== 'RETURNED' ? (
            <button className="btn" type="button" disabled={!apiFn('euQesHandoffMarkSent')}
              onClick={() => run('QES mark-sent', () => apiFn('euQesHandoffMarkSent')(qesItems[0].id, {}))}>
              Mark QES sent
            </button>
          ) : null}
          {qesItems[0]?.id && qesItems[0]?.status === 'SENT' ? (
            <button className="btn" type="button" disabled={!apiFn('euQesHandoffReturn')}
              onClick={() => run('QES return', () => apiFn('euQesHandoffReturn')(qesItems[0].id, {}))}>
              Record QES return
            </button>
          ) : null}
          <button className="btn" type="button" disabled={!apiFn('euCounselPackExport')}
            onClick={async () => {
              try {
                const pack = await apiFn('euCounselPackExport')()
                const aEl = document.createElement('a')
                aEl.href = URL.createObjectURL(new Blob([JSON.stringify(pack, null, 2)], { type: 'application/json' }))
                aEl.download = 'eu-counsel-pack.json'
                aEl.click()
                setMsg('Counsel pack downloaded')
              } catch (e) {
                setMsg(`Counsel pack failed: ${e.message || e}`)
              }
            }}>
            Download counsel pack
          </button>
        </div>
        <p className="muted" style={{ marginTop: '0.5rem', fontSize: '0.85rem' }}>
          Offline capsule verify (no HTTP): <code>{p.offlineVerifyCue || './samples/poc/capsule-verify.sh --local export.json'}</code>
          {' '}
          <button className="btn" type="button" style={{ padding: '0.15rem 0.45rem', fontSize: '0.8rem' }}
            onClick={async () => {
              const ok = await copyText(p.offlineVerifyCue || './samples/poc/capsule-verify.sh --local export.json')
              setMsg(ok ? 'Offline verify cue copied' : 'Copy failed — select text manually')
            }}>
            Copy
          </button>
          {' '}· counsel: <code>{p.counselPackHref || '/api/v1/compliance/eu/counsel-pack/export'}</code>
          {' '}
          <button className="btn" type="button" style={{ padding: '0.15rem 0.45rem', fontSize: '0.8rem' }}
            onClick={async () => {
              const ok = await copyText(p.counselPackHref || '/api/v1/compliance/eu/counsel-pack/export')
              setMsg(ok ? 'Counsel href copied' : 'Copy failed — select text manually')
            }}>
            Copy
          </button>
        </p>
      </section>

      <section className="panel" style={{ marginBottom: '1rem' }}>
        <div className="panel-head">
          <h2>Reference threshold gate</h2>
          <p>Wave 239 — mirrors samples/reference/*/expected-thresholds.json (acceptance freshness + hashed bindings)</p>
        </div>
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.75rem' }}>
          Role
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="manufacturer">manufacturer</option>
            <option value="mssp">mssp</option>
            <option value="dora-fi">dora-fi</option>
          </select>
        </label>
        <button className="btn" type="button" style={{ marginBottom: '0.75rem' }}
          onClick={() => gate.reload?.()}>
          Refresh gate
        </button>
        <MetricRow
          items={[
            { label: 'Pass', value: g.pass == null ? '—' : g.pass ? 'yes' : 'no', tone: g.pass ? 'ok' : 'crit' },
            { label: 'Failures', value: g.failureCount ?? '—' },
            { label: 'Min grade', value: g.thresholds?.minGrade ?? '—' },
            { label: 'Min score', value: g.thresholds?.minScorePercent ?? '—' },
            { label: 'Min hashed', value: g.thresholds?.minBindingsHashed ?? '—' },
            { label: 'Live hashed', value: g.live?.bindingsHashed ?? '—' },
            { label: 'Accept fresh', value: g.thresholds?.requireAcceptanceFresh ? 'req' : '—', tone: g.live?.acceptanceOpen ? 'crit' : 'ok' },
            { label: 'Accept age (h)', value: g.live?.acceptanceAgeHours ?? '—' },
            { label: 'Receipt', value: g.live?.airGapReceiptAvailable == null ? '—' : g.live.airGapReceiptAvailable ? 'yes' : 'no' },
            { label: 'Portal customers', value: g.live?.portalCustomers ?? '—' },
          ]}
        />
        {(g.failures || []).length > 0 ? (
          <>
            <ul>{g.failures.map((f) => <li key={f}>{f}</li>)}</ul>
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginTop: '0.5rem' }}>
              <button className="btn" type="button"
                onClick={async () => {
                  const ok = await copyText((g.failures || []).join('\n'))
                  setMsg(ok ? 'Gate failures copied' : 'Copy failed — select text manually')
                }}>
                Copy failures
              </button>
              <button className="btn" type="button"
                onClick={() => {
                  const blob = new Blob([JSON.stringify({
                    role: g.role || role,
                    pass: g.pass,
                    failures: g.failures || [],
                    live: g.live || {},
                    thresholds: g.thresholds || {},
                  }, null, 2)], { type: 'application/json' })
                  const aEl = document.createElement('a')
                  aEl.href = URL.createObjectURL(blob)
                  aEl.download = `eu-gate-failures-${role}.json`
                  aEl.click()
                  setMsg('Gate failures downloaded')
                }}>
                Download failures.json
              </button>
            </div>
          </>
        ) : (
          <p className="muted">No gate failures for {role}.</p>
        )}
      </section>

      <section className="panel" style={{ marginBottom: '1rem' }}>
        <div className="panel-head">
          <h2>Gaps</h2>
          <p>{p.gapCount ?? gaps.length} open proof gap(s)</p>
        </div>
        <ul>
          {gaps.map((gap) => <li key={gap}>{gap}</li>)}
          {gaps.length === 0 ? <li className="muted">No proof gaps — ready for reference share-out.</li> : null}
        </ul>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Recent snapshots</h2>
          <p>Wave 204 history · <Link to="/eu-compliance">journey</Link> for capsules / QES</p>
        </div>
        <ul>
          {(h.items || []).map((s) => (
            <li key={s.id}>
              {s.grade} · {s.compositeScorePercent}% · {String(s.createdAt || '').slice(0, 19)} · {s.roleCue || '—'}
            </li>
          ))}
          {(h.items || []).length === 0 ? <li className="muted">No snapshots yet.</li> : null}
        </ul>
      </section>

      <section className="panel" style={{ marginTop: '1rem' }}>
        <div className="panel-head">
          <h2>Evaluator share history</h2>
          <p>Wave 248/267 — share packs with age/stale + QES/receipt + skipAcceptance cues</p>
        </div>
        <ul>
          {(sh.items || []).map((s) => (
            <li key={s.id} className={s.shareOpen ? 'crit' : undefined} style={s.shareOpen ? { color: 'var(--crit, #b33)' } : undefined}>
              {s.pass ? 'pass' : 'fail'} · {s.roleCue || '—'} · acceptance {s.acceptancePass ? 'yes' : 'no'}
              {s.ageHours != null ? ` · age ${s.ageHours}h` : ''}
              {s.shareOpen ? ' · stale' : ' · fresh'}
              {s.skipAcceptance ? ' · skipAcc' : ''}
              {s.qesHashMatch != null ? ` · qesMatch ${s.qesHashMatch ? 'yes' : 'no'}` : ''}
              {s.airGapReceiptAvailable != null ? ` · receipt ${s.airGapReceiptAvailable ? 'yes' : 'no'}` : ''}
              {' · '}{String(s.createdAt || '').slice(0, 19)}
            </li>
          ))}
          {(sh.items || []).length === 0 ? <li className="muted">No evaluator shares yet — run Evaluator share pack.</li> : null}
        </ul>
      </section>
    </>
  )
}
