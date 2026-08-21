import { useState } from 'react'
import { Link } from 'react-router-dom'
import { PoliciesApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { StatusBadge } from '../components/SeverityBadge'

function gradeTone(grade) {
  if (!grade) return ''
  if (grade === 'A' || grade === 'B') return 'ok'
  if (grade === 'C' || grade === 'D') return 'high'
  return 'crit'
}

function moduleTone(status) {
  if (status === 'READY') return 'ok'
  if (status === 'PARTIAL') return 'high'
  return 'crit'
}

function apiFn(name) {
  return typeof PoliciesApi?.[name] === 'function' ? PoliciesApi[name] : null
}

function stepTone(status) {
  if (status === 'DONE') return 'ok'
  if (status === 'FAILED') return 'crit'
  if (status === 'PENDING') return ''
  return 'high'
}

/** Wave 192 — deepen surfaces stay available but collapse behind the journey. */
function Collapsible({ title, subtitle, children, defaultOpen = false }) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <h2 style={{ margin: 0 }}>{title}</h2>
          {subtitle ? <p style={{ margin: '0.15rem 0 0' }}>{subtitle}</p> : null}
        </div>
        <button className="btn" type="button" onClick={() => setOpen((v) => !v)}>
          {open ? 'Hide' : 'Show'}
        </button>
      </div>
      {open ? children : null}
    </section>
  )
}

/**
 * Wave 192 — EU Compliance journey. The hero is the golden path's single next action;
 * the Waves 127–190 deepen surfaces stay reachable but collapse below it.
 */
export function EuCompliancePage() {
  const [pathRole, setPathRole] = useState('manufacturer')
  const pathStatus = useAsync(
    () => apiFn('euPathStatus')?.({ role: pathRole }).catch(() => null) ?? Promise.resolve(null),
    [pathRole],
  )
  const readiness = useAsync(() => PoliciesApi.euComplianceReadiness(), [])
  const modules = useAsync(() => PoliciesApi.euComplianceModules(), [])
  const summary = useAsync(() => PoliciesApi.euComplianceSummary(), [])
  const continuous = useAsync(() => PoliciesApi.euContinuousStatus().catch(() => null), [])
  const cvdSla = useAsync(() => PoliciesApi.cvdSummary().catch(() => null), [])
  const nis2Sla = useAsync(() => PoliciesApi.nis2Summary().catch(() => null), [])
  const capsules = useAsync(() => PoliciesApi.evidenceCapsuleSummary().catch(() => null), [])
  const alerts = useAsync(() => PoliciesApi.euAlertsSummary().catch(() => null), [])
  const docSummary = useAsync(() => apiFn('craDocSummary')?.().catch(() => null) ?? Promise.resolve(null), [])
  const supportWatchSummary = useAsync(
    () => apiFn('craSupportWatchSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const alertCapsuleSummary = useAsync(
    () => apiFn('euAlertCapsuleSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const dossierExcerptSummary = useAsync(
    () => apiFn('craPublicDossierExcerptSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const authorityPackSummary = useAsync(
    () => apiFn('nis2AuthorityPackSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const publicIndexSummary = useAsync(
    () => apiFn('craPublicIndexSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const publicDocPubSummary = useAsync(
    () => apiFn('craPublicDocSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const supportWatchDigestSummary = useAsync(
    () => apiFn('craSupportWatchDigestDeepenSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const authorityCapsuleSummary = useAsync(
    () => apiFn('nis2AuthorityCapsuleSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const riskClassSummary = useAsync(
    () => apiFn('craRiskClassSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const cvdTriageSummary = useAsync(
    () => apiFn('cvdTriageSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const doraCapsuleSummary = useAsync(
    () => apiFn('doraCapsuleSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euAuditorBundleSummary = useAsync(
    () => apiFn('euAuditorBundleSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const publicRiskClassSummary = useAsync(
    () => apiFn('craPublicRiskClassSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euBundleCapsuleSummary = useAsync(
    () => apiFn('euBundleCapsuleSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euSlaBoardSummary = useAsync(
    () => apiFn('euSlaBoardSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const csafPublicIndexSummary = useAsync(
    () => apiFn('csafPublicIndexSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euSlaAlertsSummary = useAsync(
    () => apiFn('euSlaAlertsSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const publicPortalSummary = useAsync(
    () => apiFn('craPublicPortalSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const msspEuCapsuleSummary = useAsync(
    () => apiFn('msspEuCapsuleSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euTrendsSummary = useAsync(
    () => apiFn('euTrendsSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euSlaCapsuleSummary = useAsync(
    () => apiFn('euSlaCapsuleSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euTrendAlertsSummary = useAsync(
    () => apiFn('euTrendAlertsSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const portalTrendCueSummary = useAsync(
    () => apiFn('portalTrendCueSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euBundleEnrichmentSummary = useAsync(
    () => apiFn('euBundleEnrichmentSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euArticlesSummary = useAsync(
    () => apiFn('euArticlesSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euArticlesReadiness = useAsync(
    () => apiFn('euArticlesReadiness')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euCounselPackSummary = useAsync(
    () => apiFn('euCounselPack')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euQesHandoffSummary = useAsync(
    () => apiFn('euQesHandoffSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euQesHandoffList = useAsync(
    () => apiFn('euQesHandoff')?.({ limit: 5 }).catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euProofSummary = useAsync(
    () => apiFn('euProofSummary')?.().catch(() => null) ?? Promise.resolve(null),
    [],
  )
  const euProofShares = useAsync(
    () => apiFn('euProofEvaluatorShares')?.({ limit: 5 }).catch(() => null) ?? Promise.resolve(null),
    [],
  )

  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)
  const [msg, setMsg] = useState(null)
  const [brief, setBrief] = useState(null)
  const [lastClose, setLastClose] = useState(null)

  const path = pathStatus.data?.euPath || pathStatus.data || {}
  const pathSteps = path.steps || []
  const r = readiness.data?.euCompliance || readiness.data || {}
  const modItems = modules.data?.euCompliance?.items || r.modules || []
  const sum = summary.data?.euCompliance || summary.data || {}
  const eu = continuous.data?.euContinuous || continuous.data || {}
  const cvd = cvdSla.data?.cvd || cvdSla.data || {}
  const nis2 = nis2Sla.data?.nis2 || nis2Sla.data || {}
  const cap = capsules.data?.evidenceCapsule || capsules.data || {}
  const al = alerts.data?.euAlerts || alerts.data || {}
  const doc = docSummary.data?.doc || docSummary.data || {}
  const sw = supportWatchSummary.data?.supportWatch || supportWatchSummary.data || {}
  const ac = alertCapsuleSummary.data?.alertCapsule || alertCapsuleSummary.data || {}
  const pde = dossierExcerptSummary.data?.publicDossierExcerpt || dossierExcerptSummary.data || {}
  const ap = authorityPackSummary.data?.authorityPack || authorityPackSummary.data || {}
  const pi = publicIndexSummary.data?.publicIndex || publicIndexSummary.data || {}
  const pd = publicDocPubSummary.data?.publicDoc || publicDocPubSummary.data || {}
  const swd = supportWatchDigestSummary.data?.supportWatchDigest || supportWatchDigestSummary.data || {}
  const acp = authorityCapsuleSummary.data?.authorityCapsule || authorityCapsuleSummary.data || {}
  const rc = riskClassSummary.data?.craRiskClass || riskClassSummary.data || {}
  const tri = cvdTriageSummary.data?.cvdTriage || cvdTriageSummary.data || {}
  const dc = doraCapsuleSummary.data?.doraCapsule || doraCapsuleSummary.data || {}
  const eb = euAuditorBundleSummary.data?.euBundle || euAuditorBundleSummary.data || {}
  const prc = publicRiskClassSummary.data?.publicRiskClass || publicRiskClassSummary.data || {}
  const ebc = euBundleCapsuleSummary.data?.euBundleCapsule || euBundleCapsuleSummary.data || {}
  const esb = euSlaBoardSummary.data?.euSlaBoard || euSlaBoardSummary.data || {}
  const cpi = csafPublicIndexSummary.data?.csafPublicIndex || csafPublicIndexSummary.data || {}
  const esa = euSlaAlertsSummary.data?.euSlaAlerts || euSlaAlertsSummary.data || {}
  const pp = publicPortalSummary.data?.publicPortal || publicPortalSummary.data || {}
  const mec = msspEuCapsuleSummary.data?.msspEuCapsule || msspEuCapsuleSummary.data || {}
  const et = euTrendsSummary.data?.euTrends || euTrendsSummary.data || {}
  const esc = euSlaCapsuleSummary.data?.euSlaCapsule || euSlaCapsuleSummary.data || {}
  const eta = euTrendAlertsSummary.data?.euTrendAlerts || euTrendAlertsSummary.data || {}
  const ptc = portalTrendCueSummary.data?.portalTrendCue || portalTrendCueSummary.data || {}
  const ebe = euBundleEnrichmentSummary.data?.euBundleEnrichment || euBundleEnrichmentSummary.data || {}
  const eart = euArticlesSummary.data?.euArticles || euArticlesSummary.data || {}
  const eartr = euArticlesReadiness.data?.euArticles || euArticlesReadiness.data || {}
  const ecp = euCounselPackSummary.data?.euCounselPack || euCounselPackSummary.data || {}
  const eqh = euQesHandoffSummary.data?.euQesHandoff || euQesHandoffSummary.data || {}
  const eqhItems = euQesHandoffList.data?.euQesHandoff?.items || euQesHandoffList.data?.items || []
  const epr = euProofSummary.data?.euProof || euProofSummary.data || {}
  const eprShares = euProofShares.data?.euProof || euProofShares.data || {}
  const lastShare = (eprShares.items || [])[0] || null

  const reloadAll = () => {
    pathStatus.reload()
    readiness.reload()
    modules.reload()
    summary.reload()
    continuous.reload()
    cvdSla.reload()
    nis2Sla.reload()
    capsules.reload()
    alerts.reload()
    docSummary.reload()
    supportWatchSummary.reload()
    alertCapsuleSummary.reload()
    dossierExcerptSummary.reload()
    authorityPackSummary.reload()
    publicIndexSummary.reload()
    publicDocPubSummary.reload()
    supportWatchDigestSummary.reload()
    authorityCapsuleSummary.reload()
    riskClassSummary.reload()
    cvdTriageSummary.reload()
    doraCapsuleSummary.reload()
    euAuditorBundleSummary.reload()
    publicRiskClassSummary.reload()
    euBundleCapsuleSummary.reload()
    euSlaBoardSummary.reload()
    csafPublicIndexSummary.reload()
    euSlaAlertsSummary.reload()
    publicPortalSummary.reload()
    msspEuCapsuleSummary.reload()
    euTrendsSummary.reload()
    euSlaCapsuleSummary.reload()
    euTrendAlertsSummary.reload()
    portalTrendCueSummary.reload()
    euBundleEnrichmentSummary.reload()
    euArticlesSummary.reload()
    euArticlesReadiness.reload()
    euCounselPackSummary.reload()
    euQesHandoffSummary.reload()
    euQesHandoffList.reload?.()
    euProofSummary.reload()
  }

  async function runAction(label, fn) {
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      const res = await fn()
      setMsg(label)
      reloadAll()
      return res
    } catch (e) {
      setActionErr(e)
      return null
    } finally {
      setBusy(false)
    }
  }

  async function advanceNextStep() {
    const advance = apiFn('euPathAdvance')
    if (!advance) return
    const res = await runAction('Golden path advanced', () => advance({ dryRun: false }))
    if (res) {
      const p = res.euPath || res
      if (p.executed === false) {
        setMsg(p.reason || 'Golden path already complete')
        return
      }
      const score = p.result?.scorePercent ?? p.scorePercent
      setMsg(
        `${p.step} ${p.stepStatus ?? 'OK'} · ${p.completedSteps ?? 0}/${p.totalSteps ?? 8} steps`
        + (score != null ? ` · readiness ${score}%` : ''),
      )
    }
  }

  async function planNextStep() {
    const advance = apiFn('euPathAdvance')
    if (!advance) return
    const res = await runAction('Next step planned (dry-run)', () => advance({ dryRun: true }))
    if (res) {
      const p = res.euPath || res
      setMsg(`Plan ${p.step ?? '—'} → ${p.plan?.service ?? 'no service'} · ${(p.plan?.calls || []).join(', ')}`)
    }
  }

  async function runWeeklyDigest() {
    const digest = apiFn('euPathWeeklyDigest')
    if (!digest) return
    const res = await runAction('Week-ops digest sent', () => digest({ dryRun: false }))
    if (res) {
      const d = res.euPath || res
      const c = d.openCounts || {}
      setMsg(
        `Digest · SLA ${c.slaAlertsOpen ?? 0} · trends ${c.trendAlertsOpen ?? 0}`
        + ` · article gaps ${c.articleGapCount ?? 0} · stale catalogs ${c.airGapStaleCount ?? 0}`
        + ` · isolation ${c.isolationDrillOpen ?? 0}@${c.isolationDrillAgeHours ?? '—'}h`
        + ` · acceptance ${c.acceptanceOpen ?? 0}@${c.acceptanceAgeHours ?? '—'}h`
        + ` · QES ${c.qesReturnOpen ?? 0} · share ${c.evaluatorShareOpen ?? 0}@${c.evaluatorShareAgeHours ?? '—'}h`,
      )
    }
  }

  async function loadEvaluatorBrief() {
    const briefFn = apiFn('euPathEvaluatorBrief')
    if (!briefFn) return
    const res = await runAction('Evaluator brief loaded', () => briefFn())
    if (res) {
      const b = res.euPath || res
      setBrief(b)
      setMsg(b.narrative || 'Evaluator brief loaded')
    }
  }

  async function syncEu() {
    const res = await runAction('EU modules synced', () =>
      PoliciesApi.euComplianceSync({ forceSeed: true, dryRun: false }))
    if (res) {
      const ec = res.euCompliance || res
      setMsg(`Synced ${ec.modulesSynced ?? 0} module(s) · score ${ec.scorePercent ?? r.scorePercent ?? '—'}%`)
    }
  }

  async function snapshot() {
    const res = await runAction('Snapshot persisted', () =>
      PoliciesApi.euComplianceSnapshot({ dryRun: false }))
    if (res) {
      const ec = res.euCompliance || res
      setMsg(`Snapshot ${String(ec.id || '').slice(0, 8)} · grade ${ec.grade ?? '?'}`)
    }
  }

  async function exportPack() {
    setBusy(true)
    setActionErr(null)
    try {
      const res = await PoliciesApi.euComplianceExport()
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `eu-compliance-export-${new Date().toISOString().slice(0, 10)}.json`
      a.click()
      URL.revokeObjectURL(url)
      setMsg('Board pack exported')
    } catch (e) {
      setActionErr(e)
    } finally {
      setBusy(false)
    }
  }

  async function runContinuous() {
    const res = await runAction('Continuous detect completed', () =>
      PoliciesApi.euContinuousRun({ dryRun: false }))
    if (res) {
      const ec = res.euContinuous || res
      setMsg(`Detect grade ${ec.grade ?? '?'} · score ${ec.scorePercent ?? '—'}%`)
    }
  }

  async function sealCapsule() {
    await PoliciesApi.evidenceCapsuleEnsureKey().catch(() => null)
    const res = await runAction('EU readiness capsule sealed', () =>
      PoliciesApi.evidenceCapsuleSeal({ capsuleType: 'EU_READINESS', dryRun: false }))
    if (res) {
      const ec = res.evidenceCapsule || res
      setMsg(`Capsule ${String(ec.id || ec.capsuleId || '').slice(0, 8)} sealed`)
    }
  }

  async function syncTransparency() {
    const res = await runAction('CRA transparency synced', () =>
      PoliciesApi.craTransparencySync({ forceSeed: true, dryRun: false }))
    if (res) {
      const t = res.craTransparency || res
      setMsg(`Transparency sync · products ${t.productsSynced ?? t.upserted ?? 'ok'}`)
    }
  }

  async function evaluateAlerts() {
    const res = await runAction('EU grade alerts evaluated', () =>
      PoliciesApi.euAlertsEvaluate({ forceSeedSnapshots: true, dryRun: false }))
    if (res) {
      const a = res.euAlerts || res
      setMsg(`Alerts created ${a.alertsCreated ?? 0} · open ${a.open ?? al.open ?? '—'}`)
    }
  }

  async function generateSignDoc() {
    const generate = apiFn('craDocGenerate')
    const sign = apiFn('craDocSign')
    const list = apiFn('craDocs')
    if (!generate) return
    const res = await runAction('CRA DoC generated', () => generate({ dryRun: false }))
    if (!res || !sign || !list) return
    const g = res.doc || res
    const listed = await list({ limit: 10 }).catch(() => null)
    const items = listed?.doc?.items || listed?.items || []
    const ready = items.find((item) => item.status === 'READY') || items[0]
    if (!ready?.id) {
      setMsg(`DoC generated ${g.generated ?? 0} · no doc to sign`)
      return
    }
    const signed = await runAction('CRA DoC signed (lab cue)', () =>
      sign(ready.id, { dryRun: false }))
    if (signed) {
      const d = signed.doc || signed
      setMsg(`DoC signed ${String(ready.id).slice(0, 8)} · status ${d.status ?? 'SIGNED'}`)
    }
  }

  async function evaluateSupportWatches() {
    const evaluate = apiFn('craSupportWatchEvaluate')
    if (!evaluate) return
    const res = await runAction('Support watches evaluated', () =>
      evaluate({ forceSeed: true, dryRun: false }))
    if (res) {
      const s = res.supportWatch || res
      setMsg(`Watches created ${s.watchesCreated ?? 0} · open ${s.open ?? sw.open ?? '—'}`)
    }
  }

  async function sealAlertCapsule() {
    const seal = apiFn('euAlertCapsuleSeal')
    if (!seal) return
    const res = await runAction('Alert-capsule bridge sealed', () => seal({ dryRun: false }))
    if (res) {
      const a = res.alertCapsule || res
      setMsg(`Alert capsule sealed · link ${a.link?.status ?? 'LINKED'}`)
    }
  }

  async function syncPublicDossierExcerpts() {
    const sync = apiFn('craPublicDossierExcerptSync')
    if (!sync) return
    const res = await runAction('Public dossier excerpts synced', () =>
      sync({ forceSeed: true, dryRun: false }))
    if (res) {
      const p = res.publicDossierExcerpt || res
      setMsg(`Dossier excerpts upserted ${p.upserted ?? 0}`)
    }
  }

  async function generateNis2AuthorityPack() {
    const generate = apiFn('nis2AuthorityPackGenerate')
    if (!generate) return
    const res = await runAction('NIS2 authority pack generated', () =>
      generate({ packType: 'FULL', dryRun: false }))
    if (res) {
      const p = res.authorityPack || res
      setMsg(`Authority packs generated ${p.generated ?? 0} · type ${p.packType ?? 'FULL'}`)
    }
  }

  async function syncPublicIndex() {
    const sync = apiFn('craPublicIndexSync')
    if (!sync) return
    const res = await runAction('Public transparency index synced', () =>
      sync({ forceSeed: true, dryRun: false }))
    if (res) {
      const p = res.publicIndex || res
      setMsg(`Index synced ${p.indexed ?? 0} · SBOMs ${p.publishedSboms ?? '—'} · DoCs ${p.publishedDocs ?? '—'}`)
    }
  }

  async function syncPublishPublicDocs() {
    const sync = apiFn('craPublicDocSync')
    const publish = apiFn('craPublicDocPublish')
    if (!sync) return
    await runAction('Public DoCs synced', () => sync({ forceSeed: true, dryRun: false }))
    if (!publish) return
    const res = await runAction('Public DoCs published', () => publish({ dryRun: false }))
    if (res) {
      const p = res.publicDoc || res
      setMsg(`Public DoCs published ${p.published ?? 0}`)
    }
  }

  async function runSupportWatchDigestDeepen() {
    const deepen = apiFn('craSupportWatchDigestDeepen')
    if (!deepen) return
    const res = await runAction('Support-watch digest deepen', () =>
      deepen({ forceSeed: true, dryRun: false, scheduleKind: 'manual' }))
    if (res) {
      const s = res.supportWatchDigest || res
      setMsg(`Digest deepen · open ${s.digest?.openCount ?? '—'} · sent ${s.digest?.sent ?? 0}`)
    }
  }

  async function sealAuthorityCapsule() {
    const seal = apiFn('nis2AuthorityCapsuleSeal')
    if (!seal) return
    const res = await runAction('NIS2 authority capsule sealed', () => seal({ dryRun: false }))
    if (res) {
      const a = res.authorityCapsule || res
      setMsg(`Authority capsule sealed · link ${a.link?.status ?? 'LINKED'}`)
    }
  }

  async function syncRiskClassCatalog() {
    const sync = apiFn('craRiskClassSync')
    if (!sync) return
    const res = await runAction('CRA risk-class catalog synced', () =>
      sync({ forceSeed: true, dryRun: false }))
    if (res) {
      const rcc = res.craRiskClass || res
      setMsg(`Risk-class upserted ${rcc.upserted ?? 0} · critical ${rc.critical ?? '—'}`)
    }
  }

  async function evaluateCvdTriage() {
    const sync = apiFn('cvdIntakeSync')
    const evaluate = apiFn('cvdTriageEvaluate')
    if (!evaluate) return
    await sync?.({ forceSeed: true, dryRun: false }).catch(() => null)
    const res = await runAction('CVD intake triage evaluated', () => evaluate({ dryRun: false }))
    if (res) {
      const t = res.cvdTriage || res
      setMsg(`Triage spam=${t.spamMarked ?? 0} · dup=${t.duplicateMarked ?? 0}`)
    }
  }

  async function sealDoraCapsule() {
    const seal = apiFn('doraCapsuleSeal')
    if (!seal) return
    const res = await runAction('DORA supervisory capsule sealed', () => seal({ dryRun: false }))
    if (res) {
      const d = res.doraCapsule || res
      setMsg(`DORA capsule sealed · link ${d.link?.status ?? 'LINKED'}`)
    }
  }

  async function generateAuditorBundle() {
    const gen = apiFn('euAuditorBundleGenerate')
    if (!gen) return
    const res = await runAction('EU auditor bundle generated', () => gen({ dryRun: false }))
    if (res) {
      const b = res.euBundle || res
      setMsg(`Auditor bundle ${String(b.remoteId || b.id || '').slice(0, 12)} · ${b.status ?? 'READY'}`)
    }
  }

  async function syncPublicRiskClasses() {
    const sync = apiFn('craPublicRiskClassSync')
    if (!sync) return
    const res = await runAction('Public risk-classes synced', () =>
      sync({ forceSeed: true, dryRun: false }))
    if (res) {
      const p = res.publicRiskClass || res
      setMsg(`Public risk-classes published ${p.published ?? 0}`)
    }
  }

  async function sealBundleCapsule() {
    const seal = apiFn('euBundleCapsuleSeal')
    if (!seal) return
    const res = await runAction('EU bundle capsule sealed', () => seal({ dryRun: false }))
    if (res) {
      const b = res.euBundleCapsule || res
      setMsg(`Bundle capsule sealed · link ${b.link?.status ?? 'LINKED'}`)
    }
  }

  async function refreshSlaBoard() {
    const refresh = apiFn('euSlaBoardRefresh')
    if (!refresh) return
    const res = await runAction('EU SLA board refreshed', () =>
      refresh({ forceSeed: true, dryRun: false }))
    if (res) {
      const s = res.euSlaBoard || res
      setMsg(`SLA board ${s.scoreCue ?? '—'} · snapshot ${String(s.snapshotId || '').slice(0, 8)}`)
    }
  }

  async function syncCsafPublicIndex() {
    const sync = apiFn('csafPublicIndexSync')
    if (!sync) return
    const res = await runAction('CSAF public index synced', () =>
      sync({ forceSeed: true, dryRun: false }))
    if (res) {
      const c = res.csafPublicIndex || res
      setMsg(`CSAF public advisories published ${c.published ?? 0}`)
    }
  }

  async function evaluateSlaBoardAlerts() {
    const ev = apiFn('euSlaAlertsEvaluate')
    if (!ev) return
    const res = await runAction('SLA board alerts evaluated', () =>
      ev({ forceSeed: true, dryRun: false }))
    if (res) {
      const a = res.euSlaAlerts || res
      setMsg(`SLA alerts created ${a.alertsCreated ?? 0}`)
    }
  }

  async function syncPublicPortal() {
    const sync = apiFn('craPublicPortalSync')
    if (!sync) return
    const res = await runAction('CRA public portal synced', () =>
      sync({ forceSeed: true, dryRun: false }))
    if (res) {
      const p = res.publicPortal || res
      setMsg(`Public portal products ${p.counts?.products ?? p.products ?? '—'}`)
    }
  }

  async function sealMsspEuCapsule() {
    const seal = apiFn('msspEuCapsuleSeal')
    if (!seal) return
    const res = await runAction('MSSP EU scorecard capsule sealed', () => seal({ dryRun: false }))
    if (res) {
      const m = res.msspEuCapsule || res
      setMsg(`MSSP capsule sealed · ${m.link?.status ?? 'LINKED'}`)
    }
  }

  async function refreshEuTrends() {
    const refresh = apiFn('euTrendsRefresh')
    if (!refresh) return
    const res = await runAction('EU readiness trends refreshed', () =>
      refresh({ forceSeed: true, dryRun: false, limit: 12 }))
    if (res) {
      const t = res.euTrends || res
      setMsg(`Trend board ${t.points ?? 0} point(s) · snapshot ${String(t.trendSnapshotId || '').slice(0, 8)}`)
    }
  }

  async function sealSlaCapsule() {
    const seal = apiFn('euSlaCapsuleSeal')
    if (!seal) return
    const res = await runAction('SLA board alert capsule sealed', () => seal({ dryRun: false }))
    if (res) {
      const s = res.euSlaCapsule || res
      setMsg(`SLA alert capsule sealed · link ${s.link?.status ?? 'LINKED'}`)
    }
  }

  async function evaluateTrendAlerts() {
    const ev = apiFn('euTrendAlertsEvaluate')
    if (!ev) return
    const res = await runAction('EU trend alerts evaluated', () =>
      ev({ forceSeed: true, dryRun: false }))
    if (res) {
      const a = res.euTrendAlerts || res
      setMsg(`Trend alerts created ${a.alertsCreated ?? 0}`)
    }
  }

  async function syncPortalTrends() {
    const sync = apiFn('portalTrendCueSync')
    if (!sync) return
    const res = await runAction('CRA portal trend cue synced', () =>
      sync({ forceSeed: true, dryRun: false }))
    if (res) {
      const p = res.portalTrendCue || res
      setMsg(`Portal trend ${p.trendDirection ?? '—'} · Δ${p.scoreDelta ?? '—'}`)
    }
  }

  async function enrichAuditorBundle() {
    const sync = apiFn('euBundleEnrichmentSync')
    if (!sync) return
    const res = await runAction('EU auditor bundle enriched', () =>
      sync({ forceSeed: true, dryRun: false }))
    if (res) {
      const e = res.euBundleEnrichment || res
      setMsg(`Bundle enrichments created ${e.enrichmentsCreated ?? 0}`)
    }
  }

  async function syncArticleTrace() {
    const sync = apiFn('euArticlesSync')
    if (!sync) return
    const res = await runAction('EU article traceability synced', () =>
      sync({ forceSeed: true, dryRun: false }))
    if (res) {
      const a = res.euArticles || res
      setMsg(`Articles seeded ${a.articlesSeeded ?? 0} · bindings ${a.bindingsEvaluated ?? 0}`)
    }
  }

  async function downloadCounselPack() {
    const exportFn = apiFn('euCounselPackExport')
    if (!exportFn) return
    setBusy(true)
    setActionErr(null)
    try {
      const res = await exportFn()
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `eu-counsel-pack-${new Date().toISOString().slice(0, 10)}.json`
      a.click()
      URL.revokeObjectURL(url)
      setMsg('Counsel pack exported (not legal advice)')
    } catch (e) {
      setActionErr(e)
    } finally {
      setBusy(false)
    }
  }

  async function prepareQesHandoff() {
    const prepare = apiFn('euQesHandoffPrepare')
    if (!prepare) return
    const res = await runAction('QES handoff pack prepared', () =>
      prepare({ dryRun: false }))
    if (res) {
      const q = res.euQesHandoff || res
      setMsg(`QES handoff pack ${String(q.id || '').slice(0, 8)} · docCue ${q.docCue ?? 'LAB_CUE'}`)
      euQesHandoffList.reload?.()
    }
  }

  async function markQesSent(id) {
    const fn = apiFn('euQesHandoffMarkSent')
    if (!fn || !id) return
    const res = await runAction('QES marked sent', () => fn(id, { receiptStub: 'ui-sent' }))
    if (res) {
      const q = res.euQesHandoff || res
      setMsg(`QES ${String(q.id || id).slice(0, 8)} · ${q.status ?? 'SENT'}`)
      euQesHandoffList.reload?.()
    }
  }

  async function returnQes(id, capsuleHash) {
    const fn = apiFn('euQesHandoffReturn')
    if (!fn || !id) return
    const body = capsuleHash ? { returnedHash: capsuleHash, receiptStub: 'ui-return' } : { receiptStub: 'ui-return' }
    const res = await runAction('QES return recorded', () => fn(id, body))
    if (res) {
      const q = res.euQesHandoff || res
      setMsg(`QES return ${q.hashMatch ? 'match' : 'mismatch'} · ${q.status ?? 'RETURNED'}`)
      euQesHandoffList.reload?.()
    }
  }

  async function captureProofSnapshot() {
    const fn = apiFn('euProofSnapshot')
    if (!fn) return
    const res = await runAction('Proof snapshot captured', () =>
      fn({ dryRun: false, roleCue: 'control-center' }))
    if (res) {
      const s = res.euProof?.snapshot || res.snapshot || {}
      setMsg(`Proof snapshot ${String(s.id || '').slice(0, 8)} · grade ${s.grade ?? '—'}`)
    }
  }

  async function evaluateProofAlerts() {
    const fn = apiFn('euProofAlertsEvaluate')
    if (!fn) return
    const res = await runAction('Proof alerts evaluated', () =>
      fn({ dryRun: false, forceSeed: true, role: 'manufacturer' }))
    if (res) {
      const e = res.euProof || res
      setMsg(`Proof alerts created ${e.alertsCreated ?? 0}`)
    }
  }

  async function sealProofCapsule() {
    const fn = apiFn('euProofCapsuleSync')
    if (!fn) return
    const res = await runAction('Proof capsule sealed', () =>
      fn({ dryRun: false, forceSnapshot: true }))
    if (res) {
      const e = res.euProof || res
      setMsg(`Proof capsules sealed ${e.sealed ?? 0}`)
    }
  }

  async function runReferenceAcceptance() {
    const fn = apiFn('euProofReferenceAcceptance')
    if (!fn) return
    const res = await runAction('Reference acceptance', () =>
      fn({ dryRun: false, role: pathRole, runIsolationDrill: true }))
    if (res) {
      const e = res.euProof || res
      setMsg(`Acceptance ${e.pass ? 'pass' : 'fail'} · hashed ${e.bindingsHashed ?? 0}`)
    }
  }

  async function runEvaluatorShare() {
    const fn = apiFn('euProofEvaluatorShare')
    if (!fn) return
    const res = await runAction('Evaluator share', () =>
      fn({ dryRun: false, role: pathRole, runIsolationDrill: false }))
    if (res) {
      const e = res.euProof || res
      const blob = new Blob([JSON.stringify(e, null, 2)], { type: 'application/json' })
      const aEl = document.createElement('a')
      aEl.href = URL.createObjectURL(blob)
      aEl.download = 'eu-evaluator-share.json'
      aEl.click()
      setMsg(`Share pack ${e.pass ? 'pass' : 'fail'} · wave ${e.wave ?? 248}`)
    }
  }

  async function runKubeHunterArt21() {
    const fn = apiFn('kubeHunterArt21Evidence')
    if (!fn) return
    const res = await runAction('kube-hunter→Art.21', () => fn({ forceSeed: true, dryRun: true }))
    if (res) {
      const e = res.nis2Art21Evidence || res
      setMsg(`kube-hunter→Art.21 mapped ${e.mappedMeasures ?? 0} · wave ${e.wave ?? 336}`)
    }
  }

  async function runOsqueryArt21() {
    const fn = apiFn('osqueryArt21Evidence')
    if (!fn) return
    const res = await runAction('osquery→Art.21', () => fn({ forceSeed: true, dryRun: true }))
    if (res) {
      const e = res.nis2Art21Evidence || res
      setMsg(`osquery→Art.21 mapped ${e.mappedMeasures ?? 0} · wave ${e.wave ?? 337}`)
    }
  }

  async function runWazuhEarlyWarning() {
    const fn = apiFn('wazuhNis2EarlyWarning')
    if (!fn) return
    const res = await runAction('Wazuh early-warning', () => fn({ forceSeed: true, dryRun: true }))
    if (res) {
      const e = res.nis2EarlyWarning || res
      setMsg(`Wazuh Art.23 warnings ${e.earlyWarningCount ?? 0} · wave ${e.wave ?? 338}`)
    }
  }

  async function runArt21EvidenceGate() {
    const fn = apiFn('euEvidenceGapGateEvaluate')
    if (!fn) return
    const res = await runAction('Art.21 evidence gate', () =>
      fn({ failOn: ['ART21'], minArt21Present: 1, maxGaps: 999, dryRun: true }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`Art.21 gate ${e.passed ? 'pass' : 'fail'} · gaps ${e.gapCount ?? 0} · wave ${e.wave ?? 339}`)
    }
  }

  async function runFalcoArt21() {
    const fn = apiFn('falcoArt21Evidence')
    if (!fn) return
    const res = await runAction('Falco→Art.21', () => fn({ forceSeed: true, dryRun: true }))
    if (res) {
      const e = res.nis2Art21Evidence || res
      setMsg(`Falco→Art.21 mapped ${e.mappedMeasures ?? 0} · wave ${e.wave ?? 340}`)
    }
  }

  async function runOpenVexArt20() {
    const fn = apiFn('openVexArt20Evidence')
    if (!fn) return
    const res = await runAction('OpenVEX→Art.20', () => fn({ forceSeed: true, dryRun: true }))
    if (res) {
      const e = res.craArt20Evidence || res
      setMsg(`OpenVEX→Art.20 mapped ${e.mappedObligations ?? 0} · wave ${e.wave ?? 341}`)
    }
  }

  async function runBomInventory() {
    const fn = apiFn('bomInventory')
    if (!fn) return
    const res = await runAction('BOM inventory', () => fn({ limit: 50 }))
    if (res) {
      const e = res.bomInventory || res
      setMsg(`BOM inventory: ${e.uniqueComponents ?? 0} components · ${e.sbomCount ?? 0} SBOMs · wave ${e.wave ?? 350}`)
    }
  }

  async function runVdrExport() {
    const fn = apiFn('vdrExport')
    if (!fn) return
    const res = await runAction('VDR export', () => fn({ dryRun: true }))
    if (res) {
      const e = res.vdrExport || res
      setMsg(`VDR dry-run: ${e.vulnerabilityCount ?? 0} vulns · wave ${e.wave ?? 351}`)
    }
  }

  async function runCsafVexExport() {
    const fn = apiFn('csafVexExport')
    if (!fn) return
    const res = await runAction('CSAF VEX export', () => fn({ dryRun: true }))
    if (res) {
      const e = res.csafVexExport || res
      setMsg(`CSAF VEX export · wave ${e.wave ?? 352}`)
    }
  }

  async function runSbomHashIntegrity() {
    const fn = apiFn('sbomHashIntegrity')
    if (!fn) return
    const res = await runAction('SBOM hash integrity', () => fn({ dryRun: true, minCoveragePercent: 0 }))
    if (res) {
      const e = res.sbomHashIntegrity || res
      setMsg(`Hash integrity: ${e.coveragePercent ?? 0}% · passed=${e.passed} · wave ${e.wave ?? 353}`)
    }
  }

  async function runSbomVexGate() {
    const fn = apiFn('euEvidenceGateSbomVex')
    if (!fn) return
    const res = await runAction('SBOM+VEX gate', () => fn({
      failOn: ['SBOM', 'VEX'], maxGaps: 999, dryRun: true, maxStaleSboms: 999, minVexStatements: 0,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`SBOM+VEX gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 355}`)
    }
  }

  const deepen9Actions = [
    { label: 'kube-hunter→Art.21', fn: runKubeHunterArt21, ok: apiFn('kubeHunterArt21Evidence') },
    { label: 'osquery→Art.21', fn: runOsqueryArt21, ok: apiFn('osqueryArt21Evidence') },
    { label: 'Wazuh Art.23 early-warning', fn: runWazuhEarlyWarning, ok: apiFn('wazuhNis2EarlyWarning') },
    { label: 'Art.21 evidence gate', fn: runArt21EvidenceGate, ok: apiFn('euEvidenceGapGateEvaluate') },
    { label: 'Falco→Art.21', fn: runFalcoArt21, ok: apiFn('falcoArt21Evidence') },
    { label: 'OpenVEX→Art.20', fn: runOpenVexArt20, ok: apiFn('openVexArt20Evidence') },
  ].filter((a) => a.ok)

  const deepen10Actions = [
    { label: 'BOM inventory', fn: runBomInventory, ok: apiFn('bomInventory') },
    { label: 'VDR export (dry)', fn: runVdrExport, ok: apiFn('vdrExport') },
    { label: 'CSAF VEX export', fn: runCsafVexExport, ok: apiFn('csafVexExport') },
    { label: 'SBOM hash integrity', fn: runSbomHashIntegrity, ok: apiFn('sbomHashIntegrity') },
    { label: 'SBOM+VEX evidence gate', fn: runSbomVexGate, ok: apiFn('euEvidenceGateSbomVex') },
  ].filter((a) => a.ok)

  async function runLicenseGroups() {
    const fn = apiFn('licenseGroupsClassify')
    if (!fn) return
    const res = await runAction('License groups', () => fn({ dryRun: true }))
    if (res) {
      const e = res.licenseGroupsClassify || res
      setMsg(`License groups: copyleft=${e.byGroup?.copyleft ?? 0} · wave ${e.wave ?? 357}`)
    }
  }

  async function runFreshnessSlo() {
    const fn = apiFn('sbomFreshnessSlo')
    if (!fn) return
    const res = await runAction('SBOM freshness SLO', () => fn({ dryRun: true, minFreshnessPercent: 0, maxStale: 999 }))
    if (res) {
      const e = res.sbomFreshnessSlo || res
      setMsg(`Freshness SLO: ${e.freshnessPercent ?? 0}% passed=${e.passed} · wave ${e.wave ?? 359}`)
    }
  }

  async function runSbomExplore() {
    const fn = apiFn('sbomExplore')
    if (!fn) return
    const res = await runAction('SBOM explore', () => fn({ limit: 20 }))
    if (res) {
      const e = res.sbomExplorer || res
      setMsg(`SBOM explore: ${e.count ?? 0} components · wave ${e.wave ?? 361}`)
    }
  }

  async function runLicenseGate() {
    const fn = apiFn('euEvidenceGateLicense')
    if (!fn) return
    const res = await runAction('LICENSE gate', () => fn({
      failOn: ['LICENSE'], maxGaps: 999, dryRun: true, maxDeniedLicenses: 999,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`LICENSE gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 362}`)
    }
  }

  const deepen11Actions = [
    { label: 'License groups', fn: runLicenseGroups, ok: apiFn('licenseGroupsClassify') },
    { label: 'SBOM freshness SLO', fn: runFreshnessSlo, ok: apiFn('sbomFreshnessSlo') },
    { label: 'SBOM explore', fn: runSbomExplore, ok: apiFn('sbomExplore') },
    { label: 'LICENSE evidence gate', fn: runLicenseGate, ok: apiFn('euEvidenceGateLicense') },
  ].filter((a) => a.ok)

  async function runGuacCollect() {
    const fn = apiFn('guacCollect')
    if (!fn) return
    const res = await runAction('GUAC collect', () => fn({ dryRun: true, forceSeed: true }))
    if (res) {
      const e = res.guacCollect || res
      setMsg(`GUAC: nodes=${e.nodesCollected ?? 0} edges=${e.edgesCollected ?? 0} · wave ${e.wave ?? 364}`)
    }
  }

  async function runScorecard() {
    const fn = apiFn('openssfScorecardEvaluate')
    if (!fn) return
    const res = await runAction('OpenSSF Scorecard', () => fn({ dryRun: true, forceSeed: true, minScore: 5 }))
    if (res) {
      const e = res.openssfScorecard || res
      setMsg(`Scorecard passed=${e.passed} repos=${e.repoCount ?? 0} · wave ${e.wave ?? 365}`)
    }
  }

  async function runAllStar() {
    const fn = apiFn('allStarEvaluate')
    if (!fn) return
    const res = await runAction('AllStar', () => fn({ dryRun: true, forceSeed: true }))
    if (res) {
      const e = res.allStar || res
      setMsg(`AllStar passed=${e.passed} failures=${e.failureCount ?? 0} · wave ${e.wave ?? 366}`)
    }
  }

  async function runSlsaBoard() {
    const fn = apiFn('slsaLevelBoard')
    if (!fn) return
    const res = await runAction('SLSA level board', () => fn({ minLevel: 2 }))
    if (res) {
      const e = res.slsaLevelBoard || res
      setMsg(`SLSA board subjects=${e.subjectCount ?? 0} belowMin=${e.belowMin ?? 0} · wave ${e.wave ?? 367}`)
    }
  }

  async function runReleaseChecklist() {
    const fn = apiFn('releaseChecklist')
    if (!fn) return
    const res = await runAction('Release checklist', () => fn({
      dryRun: true, maxFailedChecks: 99, minScore: 0, minSlsaLevel: 0,
    }))
    if (res) {
      const e = res.releaseChecklist || res
      setMsg(`Release checklist passed=${e.passed} failed=${e.failedChecks ?? 0} · wave ${e.wave ?? 369}`)
    }
  }

  const deepen12Actions = [
    { label: 'GUAC collect', fn: runGuacCollect, ok: apiFn('guacCollect') },
    { label: 'OpenSSF Scorecard', fn: runScorecard, ok: apiFn('openssfScorecardEvaluate') },
    { label: 'AllStar policies', fn: runAllStar, ok: apiFn('allStarEvaluate') },
    { label: 'SLSA level board', fn: runSlsaBoard, ok: apiFn('slsaLevelBoard') },
    { label: 'Release checklist', fn: runReleaseChecklist, ok: apiFn('releaseChecklist') },
  ].filter((a) => a.ok)

  async function runChainguardArt13() {
    const fn = apiFn('chainguardArt13Board')
    if (!fn) return
    const res = await runAction('Chainguard Art.13 board', () => fn({ dryRun: true, forceSeed: true }))
    if (res) {
      const e = res.chainguardArt13Board || res
      setMsg(`Chainguard Art.13 recs=${e.count ?? 0} · wave ${e.wave ?? 371}`)
    }
  }

  async function runZizmor() {
    const fn = apiFn('zizmorEvaluate')
    if (!fn) return
    const res = await runAction('zizmor GHA', () => fn({ dryRun: true, forceSeed: true }))
    if (res) {
      const e = res.zizmor || res
      setMsg(`zizmor passed=${e.passed} failed=${e.failed ?? 0} · wave ${e.wave ?? 372}`)
    }
  }

  async function runAttackPathCanvas() {
    const fn = apiFn('attackPathCanvas')
    if (!fn) return
    const res = await runAction('Attack-path canvas', () => fn({ limit: 10 }))
    if (res) {
      const e = res.attackPathCanvas || res
      setMsg(`Canvas nodes=${e.nodeCount ?? 0} edges=${e.edgeCount ?? 0} paths=${e.pathCount ?? 0} · wave ${e.wave ?? 373}`)
    }
  }

  async function runScorecardArt13() {
    const fn = apiFn('designTagsFromScorecard')
    if (!fn) return
    const res = await runAction('Scorecard→Art.13', () => fn({ dryRun: true, forceSeed: true, minScore: 5 }))
    if (res) {
      const e = res.craDesignTags || res
      setMsg(`Scorecard Art.13 tagged=${e.count ?? 0} · wave ${e.wave ?? 374}`)
    }
  }

  async function runGuacBlast() {
    const fn = apiFn('guacBlastRadius')
    if (!fn) return
    const res = await runAction('GUAC blast-radius', () =>
      fn({ forceSeed: true, maxHops: 3, seed: 'portfolio:default' }))
    if (res) {
      const e = res.guacBlastRadius || res
      setMsg(`GUAC blast reached=${e.reachedCount ?? 0} · wave ${e.wave ?? 375}`)
    }
  }

  async function runScorecardSlsaReleaseGate() {
    const fn = apiFn('euEvidenceGateScorecardSlsaRelease')
    if (!fn) return
    const res = await runAction('SCORECARD|SLSA|RELEASE gate', () => fn({
      failOn: ['SCORECARD', 'SLSA', 'RELEASE'], maxGaps: 999, dryRun: true,
      maxScorecardFailures: 999, maxSlsaBelowMin: 999, maxFailedChecks: 99, minScore: 0, minSlsaLevel: 0,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`SCORECARD/SLSA/RELEASE gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 376}`)
    }
  }

  const deepen13Actions = [
    { label: 'Chainguard Art.13', fn: runChainguardArt13, ok: apiFn('chainguardArt13Board') },
    { label: 'zizmor GHA', fn: runZizmor, ok: apiFn('zizmorEvaluate') },
    { label: 'Attack-path canvas', fn: runAttackPathCanvas, ok: apiFn('attackPathCanvas') },
    { label: 'Scorecard→Art.13', fn: runScorecardArt13, ok: apiFn('designTagsFromScorecard') },
    { label: 'GUAC blast-radius', fn: runGuacBlast, ok: apiFn('guacBlastRadius') },
    { label: 'SCORECARD|SLSA|RELEASE gate', fn: runScorecardSlsaReleaseGate, ok: apiFn('euEvidenceGateScorecardSlsaRelease') },
  ].filter((a) => a.ok)

  async function runScoutSuite() {
    const fn = apiFn('scoutSuiteEvaluate')
    if (!fn) return
    const res = await runAction('Scout Suite', () => fn({ dryRun: true, forceSeed: true }))
    if (res) {
      const e = res.scoutSuite || res
      setMsg(`Scout Suite failed=${e.failed ?? 0} findings=${e.findingCount ?? 0} · wave ${e.wave ?? 378}`)
    }
  }

  async function runSteampipe() {
    const fn = apiFn('steampipeQuery')
    if (!fn) return
    const res = await runAction('Steampipe query', () => fn({ dryRun: true, forceSeed: true, queryId: 'aws_public_s3' }))
    if (res) {
      const e = res.steampipeQuery || res
      setMsg(`Steampipe rows=${e.rowCount ?? 0} · wave ${e.wave ?? 379}`)
    }
  }

  async function runOpenScap() {
    const fn = apiFn('openScapIngest')
    if (!fn) return
    const res = await runAction('OpenSCAP ingest', () => fn({ dryRun: true, forceSeed: true }))
    if (res) {
      const e = res.openScapIngest || res
      setMsg(`OpenSCAP count=${e.count ?? 0} failed=${e.failed ?? 0} · wave ${e.wave ?? 380}`)
    }
  }

  async function runProwlerLive() {
    const fn = apiFn('prowlerEvaluateLive')
    if (!fn) return
    const res = await runAction('Prowler LIVE', () => fn({ dryRun: true, forceSeed: true }))
    if (res) {
      const e = res.prowlerLive || res
      setMsg(`Prowler LIVE mode=${e.mode} failed=${e.failed ?? 0} · wave ${e.wave ?? 381}`)
    }
  }

  async function runKubescapeLive() {
    const fn = apiFn('kubescapeEvaluateLive')
    if (!fn) return
    const res = await runAction('Kubescape LIVE', () => fn({ dryRun: true, forceSeed: true }))
    if (res) {
      const e = res.kubescapeLive || res
      setMsg(`Kubescape LIVE mode=${e.mode} failed=${e.failed ?? 0} · wave ${e.wave ?? 382}`)
    }
  }

  async function runCspmBoard() {
    const fn = apiFn('cspmBoard')
    if (!fn) return
    const res = await runAction('CSPM evidence board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.cspmBoard || res
      setMsg(`CSPM board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 388}`)
    }
  }

  async function runCspmKspmGate() {
    const fn = apiFn('euEvidenceGateCspmKspm')
    if (!fn) return
    const res = await runAction('CSPM|KSPM gate', () => fn({
      failOn: ['CSPM', 'KSPM'], maxGaps: 999, dryRun: true, maxCspmFails: 999, minCspmSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`CSPM/KSPM gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 390}`)
    }
  }

  const deepen14Actions = [
    { label: 'Scout Suite', fn: runScoutSuite, ok: apiFn('scoutSuiteEvaluate') },
    { label: 'Steampipe query', fn: runSteampipe, ok: apiFn('steampipeQuery') },
    { label: 'OpenSCAP ingest', fn: runOpenScap, ok: apiFn('openScapIngest') },
    { label: 'Prowler LIVE', fn: runProwlerLive, ok: apiFn('prowlerEvaluateLive') },
    { label: 'Kubescape LIVE', fn: runKubescapeLive, ok: apiFn('kubescapeEvaluateLive') },
    { label: 'CSPM evidence board', fn: runCspmBoard, ok: apiFn('cspmBoard') },
    { label: 'CSPM|KSPM gate', fn: runCspmKspmGate, ok: apiFn('euEvidenceGateCspmKspm') },
  ].filter((a) => a.ok)

  async function runWazuhEval() {
    const fn = apiFn('wazuhEvaluate')
    if (!fn) return
    const res = await runAction('Wazuh evaluate', () => fn({ dryRun: true, forceSeed: true }))
    if (res) {
      const e = res.wazuh || res
      setMsg(`Wazuh failed=${e.failed ?? 0} · wave ${e.wave ?? 392}`)
    }
  }

  async function runFalcoCiGate() {
    const fn = apiFn('falcoCiGate')
    if (!fn) return
    const res = await runAction('Falco CI gate', () => fn({ dryRun: true, maxCritical: 999, maxHigh: 999 }))
    if (res) {
      const e = res.falcoCiGate || res
      setMsg(`Falco CI passed=${e.passed} critical=${e.critical ?? 0} · wave ${e.wave ?? 393}`)
    }
  }

  async function runRuntimeBoard() {
    const fn = apiFn('runtimeBoard')
    if (!fn) return
    const res = await runAction('Runtime evidence board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.runtimeBoard || res
      setMsg(`Runtime board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 403}`)
    }
  }

  async function runRuntimeCdrGate() {
    const fn = apiFn('euEvidenceGateRuntimeCdr')
    if (!fn) return
    const res = await runAction('RUNTIME|CDR|FALCO gate', () => fn({
      failOn: ['RUNTIME', 'CDR', 'FALCO'], maxGaps: 999, dryRun: true,
      maxRuntimeFails: 999, minRuntimeSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`RUNTIME/CDR/FALCO gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 418}`)
    }
  }

  async function runCiPipelinePlan() {
    const fn = apiFn('ciPipelinePlan')
    if (!fn) return
    const res = await runAction('CI pipeline plan', () => fn({ dryRun: true, forge: 'github' }))
    if (res) {
      const e = res.ciPipelinePlan || res
      setMsg(`CI plan forge=${e.forge} steps=${e.stepCount ?? 0} · wave ${e.wave ?? 406}`)
    }
  }

  async function runCiDxBoard() {
    const fn = apiFn('ciDxBoard')
    if (!fn) return
    const res = await runAction('CI/DX evidence board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.ciDxBoard || res
      setMsg(`CI/DX board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 418}`)
    }
  }

  async function runCiDxGate() {
    const fn = apiFn('euEvidenceGateCiDx')
    if (!fn) return
    const res = await runAction('CI|DX|PIPELINE gate', () => fn({
      failOn: ['CI', 'DX', 'PIPELINE'], maxGaps: 999, dryRun: true,
      maxCiFails: 999, minCiSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`CI/DX/PIPELINE gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 432}`)
    }
  }

  async function runEuCompleteness() {
    const fn = apiFn('euEvidenceCompleteness')
    if (!fn) return
    const res = await runAction('EU evidence completeness', () => fn({ dryRun: true }))
    if (res) {
      const e = res.euEvidenceCompleteness || res
      setMsg(`Completeness grade=${e.grade} ${e.overallPercent ?? 0}% · wave ${e.wave ?? 420}`)
    }
  }

  async function runEuProductizationBoard() {
    const fn = apiFn('euProductizationBoard')
    if (!fn) return
    const res = await runAction('EU productization board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.euProductizationBoard || res
      setMsg(`Productization board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 431}`)
    }
  }

  async function runEuProductizationGate() {
    const fn = apiFn('euEvidenceGateProductization')
    if (!fn) return
    const res = await runAction('DOC|PORTAL|AUTHORITY|TLPT gate', () => fn({
      failOn: ['DOC', 'PORTAL', 'AUTHORITY', 'TLPT'], maxGaps: 999, dryRun: true,
      maxProductizationFails: 999, minProductizationSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`DOC/PORTAL/AUTHORITY/TLPT gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 446}`)
    }
  }

  async function runScaleSuite() {
    const fn = apiFn('findingsScaleSuitePlan')
    if (!fn) return
    const res = await runAction('Findings scale suite', () => fn({ dryRun: true, labCap: 10000 }))
    if (res) {
      const e = res.findingsScaleSuite || res
      setMsg(`Scale suite effective=${e.effectiveCount ?? 0} phases=${e.phaseCount ?? 0} · wave ${e.wave ?? 434}`)
    }
  }

  async function runScalePolishBoard() {
    const fn = apiFn('scalePolishBoard')
    if (!fn) return
    const res = await runAction('Scale/polish board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.scalePolishBoard || res
      setMsg(`Scale/polish board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 445}`)
    }
  }

  async function runScalePolishGate() {
    const fn = apiFn('euEvidenceGateScalePolish')
    if (!fn) return
    const res = await runAction('SCALE|BACKUP|HEALTH|EXPORT gate', () => fn({
      failOn: ['SCALE', 'BACKUP', 'HEALTH', 'EXPORT'], maxGaps: 999, dryRun: true,
      maxScalePolishFails: 999, minScalePolishSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`SCALE/BACKUP/HEALTH/EXPORT gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 460}`)
    }
  }

  async function runReferenceKitCheck() {
    const fn = apiFn('referenceKitSelfCheck')
    if (!fn) return
    const res = await runAction('Reference kit self-check', () => fn({ dryRun: true }))
    if (res) {
      const e = res.referenceKitSelfCheck || res
      setMsg(`Reference kit passed=${e.passed} checks=${e.checkCount ?? 0} · wave ${e.wave ?? 448}`)
    }
  }

  async function runOperatorBoard() {
    const fn = apiFn('operatorBoard')
    if (!fn) return
    const res = await runAction('Operator evidence board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.operatorBoard || res
      setMsg(`Operator board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 459}`)
    }
  }

  async function runOperatorGate() {
    const fn = apiFn('euEvidenceGateOperator')
    if (!fn) return
    const res = await runAction('OPS|AIRGAP|ISOLATION|METRICS gate', () => fn({
      failOn: ['OPS', 'AIRGAP', 'ISOLATION', 'METRICS'], maxGaps: 999, dryRun: true,
      maxOperatorFails: 999, minOperatorSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`OPS/AIRGAP/ISOLATION/METRICS gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 474}`)
    }
  }

  async function runConnectorHealth() {
    const fn = apiFn('connectorHealth')
    if (!fn) return
    const res = await runAction('Connector health', () => fn({ dryRun: true }))
    if (res) {
      const e = res.connectorHealth || res
      setMsg(`Connectors passed=${e.passed} degraded=${e.degradedOrDown ?? 0} · wave ${e.wave ?? 462}`)
    }
  }

  async function runIntegrationHealthBoard() {
    const fn = apiFn('integrationHealthBoard')
    if (!fn) return
    const res = await runAction('Integration health board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.integrationHealthBoard || res
      setMsg(`Integration board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 473}`)
    }
  }

  async function runIntegrationGate() {
    const fn = apiFn('euEvidenceGateIntegration')
    if (!fn) return
    const res = await runAction('CONNECTOR|RETENTION|RBAC|UPGRADE gate', () => fn({
      failOn: ['CONNECTOR', 'RETENTION', 'RBAC', 'UPGRADE'], maxGaps: 999, dryRun: true,
      maxIntegrationFails: 999, minIntegrationSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`CONNECTOR/RETENTION/RBAC/UPGRADE gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 488}`)
    }
  }

  async function runDataResidency() {
    const fn = apiFn('dataResidencyEvaluate')
    if (!fn) return
    const res = await runAction('Data residency', () => fn({ dryRun: true }))
    if (res) {
      const e = res.dataResidency || res
      setMsg(`Residency passed=${e.passed} failed=${e.failedCount ?? 0} · wave ${e.wave ?? 476}`)
    }
  }

  async function runSovereignTrustBoard() {
    const fn = apiFn('sovereignTrustBoard')
    if (!fn) return
    const res = await runAction('Sovereign trust board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.sovereignTrustBoard || res
      setMsg(`Sovereign board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 487}`)
    }
  }

  async function runSovereignGate() {
    const fn = apiFn('euEvidenceGateSovereign')
    if (!fn) return
    const res = await runAction('RESIDENCY|BOUNDARY|WEBHOOK|ASPM gate', () => fn({
      failOn: ['RESIDENCY', 'BOUNDARY', 'WEBHOOK', 'ASPM'], maxGaps: 999, dryRun: true,
      maxSovereignFails: 999, minSovereignSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`RESIDENCY/BOUNDARY/WEBHOOK/ASPM gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 502}`)
    }
  }

  async function runAssurancePulse() {
    const fn = apiFn('continuousAssurancePulse')
    if (!fn) return
    const res = await runAction('Assurance pulse', () => fn({ dryRun: true }))
    if (res) {
      const e = res.continuousAssurancePulse || res
      setMsg(`Assurance pulse passed=${e.passed} failed=${e.failedCount ?? 0} · wave ${e.wave ?? 490}`)
    }
  }

  async function runContinuousAssuranceBoard() {
    const fn = apiFn('continuousAssuranceBoard')
    if (!fn) return
    const res = await runAction('Continuous assurance board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.continuousAssuranceBoard || res
      setMsg(`Assurance board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 501}`)
    }
  }

  async function runAssuranceGate() {
    const fn = apiFn('euEvidenceGateAssurance')
    if (!fn) return
    const res = await runAction('ASSURANCE|COUNSEL|HANDOFF|TREND gate', () => fn({
      failOn: ['ASSURANCE', 'COUNSEL', 'HANDOFF', 'TREND'], maxGaps: 999, dryRun: true,
      maxAssuranceFails: 999, minAssuranceSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`ASSURANCE/COUNSEL/HANDOFF/TREND gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 516}`)
    }
  }

  async function runCraArt13Checklist() {
    const fn = apiFn('craArt13Checklist')
    if (!fn) return
    const res = await runAction('CRA Art.13 checklist', () => fn({ dryRun: true }))
    if (res) {
      const e = res.craArt13Checklist || res
      setMsg(`Art.13 checklist passed=${e.passed} failed=${e.failedCount ?? 0} · wave ${e.wave ?? 504}`)
    }
  }

  async function runCraManufacturerBoard() {
    const fn = apiFn('craManufacturerBoard')
    if (!fn) return
    const res = await runAction('CRA manufacturer board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.craManufacturerBoard || res
      setMsg(`CRA mfg board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 515}`)
    }
  }

  async function runCraMfgGate() {
    const fn = apiFn('euEvidenceGateCraMfg')
    if (!fn) return
    const res = await runAction('ART13|CVD|DOCSHELL|SUPPORT gate', () => fn({
      failOn: ['ART13', 'CVD', 'DOCSHELL', 'SUPPORT'], maxGaps: 999, dryRun: true,
      maxCraMfgFails: 999, minCraMfgSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`ART13/CVD/DOCSHELL/SUPPORT gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  async function runEnhCatalogSync() {
    const fn = apiFn('enhancementCatalogSync')
    if (!fn) return
    const res = await runAction('Enhancement catalog sync', () => fn({ dryRun: true }))
    if (res) {
      const e = res.enhancementCatalogSync || res
      setMsg(`Enh catalog count=${e.count ?? 0} passed=${e.passed} · wave ${e.wave ?? 518}`)
    }
  }

  async function runEnhBacklogBoard() {
    const fn = apiFn('enhancementBacklogBoard')
    if (!fn) return
    const res = await runAction('Enhancement backlog board', () => fn({ dryRun: true, from: 1, to: 8000 }))
    if (res) {
      const e = res.enhancementBacklogBoard || res
      setMsg(`Enh board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 529}`)
    }
  }

  async function runEnhGate() {
    const fn = apiFn('euEvidenceGateEnh')
    if (!fn) return
    const res = await runAction('ENH gate (8000 catalog)', () => fn({
      failOn: ['ENH'], maxGaps: 999, dryRun: true,
      maxEnhFails: 999, minEnhSensors: 1, enhFrom: 1, enhTo: 8000,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`ENH gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  async function runEnhBatchStatus() {
    const fn = apiFn('enhancementBatchStatus')
    if (!fn) return
    const res = await runAction('Enhancement batch status', () => fn({ dryRun: true }))
    if (res) {
      const e = res.enhancementBatchStatus || res
      setMsg(`Enh batch status catalog=${e.catalogCount ?? 0} complete=${e.allComplete} · wave ${e.wave ?? 1303}`)
    }
  }

  async function runEnhBatchEnhanceAll() {
    const fn = apiFn('enhancementBatchEnhanceAll')
    if (!fn) return
    const res = await runAction('Enhancement batch enhance-all (8000)', () =>
      fn({ dryRun: true, from: 1, to: 8000, batchSize: 250 }))
    if (res) {
      const e = res.enhancementBatchEnhanceAll || res
      setMsg(`Enhance-all batches=${e.batchCount ?? 0} enhanced=${e.enhancedCount ?? 0} failed=${e.failedBatches ?? 0} · wave ${e.wave ?? 1303}`)
    }
  }

  async function runEvalCompetitive() {
    const fn = apiFn('enhancementEvalCompetitiveMatrix')
    if (!fn) return
    const res = await runAction('EVAL competitive matrix', () => fn({ dryRun: true }))
    if (res) {
      const e = res.enhancementEvalCompetitiveMatrix || res
      setMsg(`EVAL matrix rows=${e.rowCount ?? 0} passed=${e.passed} · wave ${e.wave ?? 1304}`)
    }
  }
  async function runEvalDiligence() {
    const fn = apiFn('enhancementEvalBuyerDiligence')
    if (!fn) return
    const res = await runAction('EVAL buyer diligence', () => fn({ dryRun: true }))
    if (res) {
      const e = res.enhancementEvalBuyerDiligence || res
      setMsg(`EVAL diligence rooms=${e.roomCount ?? 0} passed=${e.passed} · wave ${e.wave ?? 1305}`)
    }
  }
  async function runEvalRoi() {
    const fn = apiFn('enhancementEvalRoiCalculator')
    if (!fn) return
    const res = await runAction('EVAL ROI calculator', () => fn({ dryRun: true }))
    if (res) {
      const e = res.enhancementEvalRoiCalculator || res
      setMsg(`EVAL ROI avoided=${e.estimatedCostAvoided ?? 0} passed=${e.passed} · wave ${e.wave ?? 1306}`)
    }
  }
  async function runEvalPoc() {
    const fn = apiFn('enhancementEvalPocChecklist')
    if (!fn) return
    const res = await runAction('EVAL PoC checklist', () => fn({ dryRun: true }))
    if (res) {
      const e = res.enhancementEvalPocChecklist || res
      setMsg(`EVAL PoC steps=${e.stepCount ?? 0} passed=${e.passed} · wave ${e.wave ?? 1307}`)
    }
  }
  async function runGaReadiness() {
    const fn = apiFn('enhancementGaReadiness')
    if (!fn) return
    const res = await runAction('GA readiness', () => fn({ dryRun: true }))
    if (res) {
      const e = res.enhancementGaReadiness || res
      setMsg(`GA readiness enhanced=${e.enhancedCount ?? 0} passed=${e.passed} · wave ${e.wave ?? 1308}`)
    }
  }
  async function runEvalBuyerBoard() {
    const fn = apiFn('enhancementEvalBuyerBoard')
    if (!fn) return
    const res = await runAction('EVAL_BUYER board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.enhancementEvalBuyerBoard || res
      setMsg(`EVAL board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 1309}`)
    }
  }
  async function runEvalBuyerGate() {
    const fn = apiFn('euEvidenceGateEvalBuyer')
    if (!fn) return
    const res = await runAction('EVAL|BUYER gate', () => fn({
      failOn: ['EVAL', 'BUYER'], maxGaps: 999, dryRun: true,
      maxEvalFails: 999, minEvalSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`EVAL gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  async function runNis2Classifier() {
    const fn = apiFn('nis2EntityClassifierWizard')
    if (!fn) return
    const res = await runAction('NIS2 classifier wizard', () => fn({ dryRun: true }))
    if (res) {
      const e = res.nis2EntityClassifierWizard || res
      setMsg(`NIS2 class=${e.entityClass ?? '—'} passed=${e.passed} · wave ${e.wave ?? 1318}`)
    }
  }
  async function runNis2Art23() {
    const fn = apiFn('nis2Art23SlaHeatmaps')
    if (!fn) return
    const res = await runAction('NIS2 Art.23 SLA heatmaps', () => fn({ dryRun: true }))
    if (res) {
      const e = res.nis2Art23SlaHeatmaps || res
      setMsg(`NIS2 Art.23 checks=${e.checkCount ?? 0} passed=${e.passed} · wave ${e.wave ?? 1321}`)
    }
  }
  async function runNis2EntityBoard() {
    const fn = apiFn('nis2EntityContinuityBoard')
    if (!fn) return
    const res = await runAction('NIS2 entity continuity board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.nis2EntityContinuityBoard || res
      setMsg(`NIS2 entity board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 1329}`)
    }
  }
  async function runNis2EntityGate() {
    const fn = apiFn('euEvidenceGateNis2Entity')
    if (!fn) return
    const res = await runAction('CLASSIF|ART23|CSIRT|XBORDER gate', () => fn({
      failOn: ['CLASSIF', 'ART23', 'CSIRT', 'XBORDER'], maxGaps: 999, dryRun: true,
      maxNis2EntityFails: 999, minNis2EntitySensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`NIS2 entity gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  async function runDoraIctRegister() {
    const fn = apiFn('doraIctRiskRegister')
    if (!fn) return
    const res = await runAction('DORA ICT risk register', () => fn({ dryRun: true }))
    if (res) {
      const e = res.doraIctRiskRegister || res
      setMsg(`DORA ICT assets=${e.assets ?? 0} passed=${e.passed} · wave ${e.wave ?? 1332}`)
    }
  }
  async function runDoraIctBoard() {
    const fn = apiFn('doraIctContinuityBoard')
    if (!fn) return
    const res = await runAction('DORA ICT continuity board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.doraIctContinuityBoard || res
      setMsg(`DORA ICT board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 1343}`)
    }
  }
  async function runDoraIctGate() {
    const fn = apiFn('euEvidenceGateDoraIct')
    if (!fn) return
    const res = await runAction('ICTREG|TPP|MAJOR|RESIL gate', () => fn({
      failOn: ['ICTREG', 'TPP', 'MAJOR', 'RESIL'], maxGaps: 999, dryRun: true,
      maxDoraIctFails: 999, minDoraIctSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`DORA ICT gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  async function runSovereignResidency() {
    const fn = apiFn('sovereignResidencyPolicyDsl')
    if (!fn) return
    const res = await runAction('Sovereign residency DSL', () => fn({ dryRun: true }))
    if (res) {
      const e = res.sovereignResidencyPolicyDsl || res
      setMsg(`Sovereign residency region=${e.region ?? '?'} passed=${e.passed} · wave ${e.wave ?? 1346}`)
    }
  }
  async function runSovereignBoard() {
    const fn = apiFn('sovereignContinuityBoard')
    if (!fn) return
    const res = await runAction('Sovereign continuity board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.sovereignContinuityBoard || res
      setMsg(`Sovereign board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 1357}`)
    }
  }
  async function runSovereignGate() {
    const fn = apiFn('euEvidenceGateSovereign')
    if (!fn) return
    const res = await runAction('LOCALITY|SCHREMS|EGRESS|OFFFEED gate', () => fn({
      failOn: ['LOCALITY', 'SCHREMS', 'EGRESS', 'OFFFEED'], maxGaps: 999, dryRun: true,
      maxSovereignFails: 999, minSovereignSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`Sovereign gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  async function runAspmParser() {
    const fn = apiFn('aspmUniversalParserSpi')
    if (!fn) return
    const res = await runAction('ASPM universal parser SPI', () => fn({ dryRun: true }))
    if (res) {
      const e = res.aspmUniversalParserSpi || res
      setMsg(`ASPM parser formats=${e.formats ?? 0} passed=${e.passed} · wave ${e.wave ?? 1360}`)
    }
  }
  async function runAspmLifecycleBoard() {
    const fn = apiFn('aspmFindingLifecycleBoard')
    if (!fn) return
    const res = await runAction('ASPM finding lifecycle board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.aspmFindingLifecycleBoard || res
      setMsg(`ASPM lifecycle board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 1371}`)
    }
  }
  async function runAspmLifecycleGate() {
    const fn = apiFn('euEvidenceGateAspmLifecycle')
    if (!fn) return
    const res = await runAction('TRIAGE|DEDUPE|OWNR|FSLA gate', () => fn({
      failOn: ['TRIAGE', 'DEDUPE', 'OWNR', 'FSLA'], maxGaps: 999, dryRun: true,
      maxAspmLifecycleFails: 999, minAspmLifecycleSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`ASPM lifecycle gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  async function runSbomBomGraph() {
    const fn = apiFn('sbomBomInventoryGraph')
    if (!fn) return
    const res = await runAction('SBOM BOM inventory graph', () => fn({ dryRun: true }))
    if (res) {
      const e = res.sbomBomInventoryGraph || res
      setMsg(`SBOM BOM nodes=${e.nodes ?? 0} passed=${e.passed} · wave ${e.wave ?? 1374}`)
    }
  }
  async function runSbomVexBoard() {
    const fn = apiFn('sbomVexContinuityBoard')
    if (!fn) return
    const res = await runAction('SBOM/VEX continuity board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.sbomVexContinuityBoard || res
      setMsg(`SBOM/VEX board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 1385}`)
    }
  }
  async function runSbomVexGate() {
    const fn = apiFn('euEvidenceGateSbomVex')
    if (!fn) return
    const res = await runAction('BOMINV|VDR|CSAF|CELIC gate', () => fn({
      failOn: ['BOMINV', 'VDR', 'CSAF', 'CELIC'], maxGaps: 999, dryRun: true,
      maxSbomVexFails: 999, minSbomVexSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`SBOM/VEX gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  async function runSupplyGuac() {
    const fn = apiFn('supplyGuacCollectorAdapter')
    if (!fn) return
    const res = await runAction('Supply GUAC adapter', () => fn({ dryRun: true }))
    if (res) {
      const e = res.supplyGuacCollectorAdapter || res
      setMsg(`Supply GUAC optional=${e.optional} passed=${e.passed} · wave ${e.wave ?? 1388}`)
    }
  }
  async function runSupplyBoard() {
    const fn = apiFn('supplyChainContinuityBoard')
    if (!fn) return
    const res = await runAction('Supply-chain continuity board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.supplyChainContinuityBoard || res
      setMsg(`Supply board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 1399}`)
    }
  }
  async function runSupplyGate() {
    const fn = apiFn('euEvidenceGateSupply')
    if (!fn) return
    const res = await runAction('GUAC|BLAST|ALLSTAR|ZIZMOR gate', () => fn({
      failOn: ['GUAC', 'BLAST', 'ALLSTAR', 'ZIZMOR'], maxGaps: 999, dryRun: true,
      maxSupplyFails: 999, minSupplySensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`Supply gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  async function runCspmScout() {
    const fn = apiFn('cspmScoutSuiteImport')
    if (!fn) return
    const res = await runAction('CSPM Scout Suite import', () => fn({ dryRun: true }))
    if (res) {
      const e = res.cspmScoutSuiteImport || res
      setMsg(`CSPM Scout cloud=${e.cloud ?? '?'} passed=${e.passed} · wave ${e.wave ?? 1402}`)
    }
  }
  async function runCspmKspmBoard() {
    const fn = apiFn('cspmKspmContinuityBoard')
    if (!fn) return
    const res = await runAction('CSPM/KSPM continuity board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.cspmKspmContinuityBoard || res
      setMsg(`CSPM/KSPM board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 1413}`)
    }
  }
  async function runCspmKspmGate() {
    const fn = apiFn('euEvidenceGateCspmKspm')
    if (!fn) return
    const res = await runAction('SCOUT|STEAM|TOXIC|ADMITR gate', () => fn({
      failOn: ['SCOUT', 'STEAM', 'TOXIC', 'ADMITR'], maxGaps: 999, dryRun: true,
      maxCspmKspmFails: 999, minCspmKspmSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`CSPM/KSPM gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  async function runRuntimeWazuh() {
    const fn = apiFn('runtimeWazuhArt21Bridge')
    if (!fn) return
    const res = await runAction('Runtime Wazuh Art.21 bridge', () => fn({ dryRun: true }))
    if (res) {
      const e = res.runtimeWazuhArt21Bridge || res
      setMsg(`Runtime Wazuh alerts=${e.alerts ?? 0} passed=${e.passed} · wave ${e.wave ?? 1416}`)
    }
  }
  async function runRuntimeCdrBoard() {
    const fn = apiFn('runtimeCdrContinuityBoard')
    if (!fn) return
    const res = await runAction('Runtime/CDR continuity board', () => fn({ dryRun: true }))
    if (res) {
      const e = res.runtimeCdrContinuityBoard || res
      setMsg(`Runtime/CDR board sensors=${e.sensorCount ?? 0} failed=${e.totalFailed ?? 0} · wave ${e.wave ?? 1427}`)
    }
  }
  async function runRuntimeCdrGate() {
    const fn = apiFn('euEvidenceGateRuntimeCdr')
    if (!fn) return
    const res = await runAction('WAZUH|OSQUERY|ATTCK|DRIFT gate', () => fn({
      failOn: ['WAZUH', 'OSQUERY', 'ATTCK', 'DRIFT'], maxGaps: 999, dryRun: true,
      maxRuntimeCdrFails: 999, minRuntimeCdrSensors: 1,
    }))
    if (res) {
      const e = res.euEvidenceGate || res
      setMsg(`Runtime/CDR gate passed=${e.passed} gaps=${e.gapCount ?? 0} · wave ${e.wave ?? 530}`)
    }
  }

  const deepen33Actions = [
    { label: 'Runtime Wazuh Art.21 bridge', fn: runRuntimeWazuh, ok: apiFn('runtimeWazuhArt21Bridge') },
    { label: 'Runtime/CDR continuity board', fn: runRuntimeCdrBoard, ok: apiFn('runtimeCdrContinuityBoard') },
    { label: 'WAZUH|OSQUERY|ATTCK|DRIFT gate', fn: runRuntimeCdrGate, ok: apiFn('euEvidenceGateRuntimeCdr') },
  ].filter((a) => a.ok)

  const deepen32Actions = [
    { label: 'CSPM Scout Suite import', fn: runCspmScout, ok: apiFn('cspmScoutSuiteImport') },
    { label: 'CSPM/KSPM continuity board', fn: runCspmKspmBoard, ok: apiFn('cspmKspmContinuityBoard') },
    { label: 'SCOUT|STEAM|TOXIC|ADMITR gate', fn: runCspmKspmGate, ok: apiFn('euEvidenceGateCspmKspm') },
  ].filter((a) => a.ok)

  const deepen31Actions = [
    { label: 'Supply GUAC adapter', fn: runSupplyGuac, ok: apiFn('supplyGuacCollectorAdapter') },
    { label: 'Supply-chain continuity board', fn: runSupplyBoard, ok: apiFn('supplyChainContinuityBoard') },
    { label: 'GUAC|BLAST|ALLSTAR|ZIZMOR gate', fn: runSupplyGate, ok: apiFn('euEvidenceGateSupply') },
  ].filter((a) => a.ok)

  const deepen30Actions = [
    { label: 'SBOM BOM inventory graph', fn: runSbomBomGraph, ok: apiFn('sbomBomInventoryGraph') },
    { label: 'SBOM/VEX continuity board', fn: runSbomVexBoard, ok: apiFn('sbomVexContinuityBoard') },
    { label: 'BOMINV|VDR|CSAF|CELIC gate', fn: runSbomVexGate, ok: apiFn('euEvidenceGateSbomVex') },
  ].filter((a) => a.ok)

  const deepen29Actions = [
    { label: 'ASPM universal parser SPI', fn: runAspmParser, ok: apiFn('aspmUniversalParserSpi') },
    { label: 'ASPM finding lifecycle board', fn: runAspmLifecycleBoard, ok: apiFn('aspmFindingLifecycleBoard') },
    { label: 'TRIAGE|DEDUPE|OWNR|FSLA gate', fn: runAspmLifecycleGate, ok: apiFn('euEvidenceGateAspmLifecycle') },
  ].filter((a) => a.ok)

  const deepen28Actions = [
    { label: 'Sovereign residency DSL', fn: runSovereignResidency, ok: apiFn('sovereignResidencyPolicyDsl') },
    { label: 'Sovereign continuity board', fn: runSovereignBoard, ok: apiFn('sovereignContinuityBoard') },
    { label: 'LOCALITY|SCHREMS|EGRESS|OFFFEED gate', fn: runSovereignGate, ok: apiFn('euEvidenceGateSovereign') },
  ].filter((a) => a.ok)

  const deepen27Actions = [
    { label: 'DORA ICT risk register', fn: runDoraIctRegister, ok: apiFn('doraIctRiskRegister') },
    { label: 'DORA ICT continuity board', fn: runDoraIctBoard, ok: apiFn('doraIctContinuityBoard') },
    { label: 'ICTREG|TPP|MAJOR|RESIL gate', fn: runDoraIctGate, ok: apiFn('euEvidenceGateDoraIct') },
  ].filter((a) => a.ok)

  const deepen26Actions = [
    { label: 'NIS2 classifier wizard', fn: runNis2Classifier, ok: apiFn('nis2EntityClassifierWizard') },
    { label: 'NIS2 Art.23 SLA heatmaps', fn: runNis2Art23, ok: apiFn('nis2Art23SlaHeatmaps') },
    { label: 'NIS2 entity continuity board', fn: runNis2EntityBoard, ok: apiFn('nis2EntityContinuityBoard') },
    { label: 'CLASSIF|ART23|CSIRT|XBORDER gate', fn: runNis2EntityGate, ok: apiFn('euEvidenceGateNis2Entity') },
  ].filter((a) => a.ok)

  const deepen25Actions = [
    { label: 'EVAL competitive matrix', fn: runEvalCompetitive, ok: apiFn('enhancementEvalCompetitiveMatrix') },
    { label: 'EVAL buyer diligence', fn: runEvalDiligence, ok: apiFn('enhancementEvalBuyerDiligence') },
    { label: 'EVAL ROI calculator', fn: runEvalRoi, ok: apiFn('enhancementEvalRoiCalculator') },
    { label: 'EVAL PoC checklist', fn: runEvalPoc, ok: apiFn('enhancementEvalPocChecklist') },
    { label: 'GA readiness', fn: runGaReadiness, ok: apiFn('enhancementGaReadiness') },
    { label: 'EVAL_BUYER board', fn: runEvalBuyerBoard, ok: apiFn('enhancementEvalBuyerBoard') },
    { label: 'EVAL|BUYER gate', fn: runEvalBuyerGate, ok: apiFn('euEvidenceGateEvalBuyer') },
  ].filter((a) => a.ok)

  const deepen24Actions = [
    { label: 'Enhancement catalog sync', fn: runEnhCatalogSync, ok: apiFn('enhancementCatalogSync') },
    { label: 'Enhancement backlog board', fn: runEnhBacklogBoard, ok: apiFn('enhancementBacklogBoard') },
    { label: 'Enhancement batch status', fn: runEnhBatchStatus, ok: apiFn('enhancementBatchStatus') },
    { label: 'Enhance-all 8000 batches', fn: runEnhBatchEnhanceAll, ok: apiFn('enhancementBatchEnhanceAll') },
    { label: 'ENH gate (8000)', fn: runEnhGate, ok: apiFn('euEvidenceGateEnh') },
  ].filter((a) => a.ok)

  const deepen23Actions = [
    { label: 'CRA Art.13 checklist', fn: runCraArt13Checklist, ok: apiFn('craArt13Checklist') },
    { label: 'CRA manufacturer board', fn: runCraManufacturerBoard, ok: apiFn('craManufacturerBoard') },
    { label: 'ART13|CVD|DOCSHELL|SUPPORT gate', fn: runCraMfgGate, ok: apiFn('euEvidenceGateCraMfg') },
  ].filter((a) => a.ok)

  const deepen22Actions = [
    { label: 'Assurance pulse', fn: runAssurancePulse, ok: apiFn('continuousAssurancePulse') },
    { label: 'Continuous assurance board', fn: runContinuousAssuranceBoard, ok: apiFn('continuousAssuranceBoard') },
    { label: 'ASSURANCE|COUNSEL|HANDOFF|TREND gate', fn: runAssuranceGate, ok: apiFn('euEvidenceGateAssurance') },
  ].filter((a) => a.ok)

  const deepen21Actions = [
    { label: 'Data residency', fn: runDataResidency, ok: apiFn('dataResidencyEvaluate') },
    { label: 'Sovereign trust board', fn: runSovereignTrustBoard, ok: apiFn('sovereignTrustBoard') },
    { label: 'RESIDENCY|BOUNDARY|WEBHOOK|ASPM gate', fn: runSovereignGate, ok: apiFn('euEvidenceGateSovereign') },
  ].filter((a) => a.ok)

  const deepen20Actions = [
    { label: 'Connector health', fn: runConnectorHealth, ok: apiFn('connectorHealth') },
    { label: 'Integration health board', fn: runIntegrationHealthBoard, ok: apiFn('integrationHealthBoard') },
    { label: 'CONNECTOR|RETENTION|RBAC|UPGRADE gate', fn: runIntegrationGate, ok: apiFn('euEvidenceGateIntegration') },
  ].filter((a) => a.ok)

  const deepen19Actions = [
    { label: 'Reference kit self-check', fn: runReferenceKitCheck, ok: apiFn('referenceKitSelfCheck') },
    { label: 'Operator evidence board', fn: runOperatorBoard, ok: apiFn('operatorBoard') },
    { label: 'OPS|AIRGAP|ISOLATION|METRICS gate', fn: runOperatorGate, ok: apiFn('euEvidenceGateOperator') },
  ].filter((a) => a.ok)

  const deepen18Actions = [
    { label: 'Findings scale suite', fn: runScaleSuite, ok: apiFn('findingsScaleSuitePlan') },
    { label: 'Scale/polish board', fn: runScalePolishBoard, ok: apiFn('scalePolishBoard') },
    { label: 'SCALE|BACKUP|HEALTH|EXPORT gate', fn: runScalePolishGate, ok: apiFn('euEvidenceGateScalePolish') },
  ].filter((a) => a.ok)

  const deepen17Actions = [
    { label: 'EU evidence completeness', fn: runEuCompleteness, ok: apiFn('euEvidenceCompleteness') },
    { label: 'EU productization board', fn: runEuProductizationBoard, ok: apiFn('euProductizationBoard') },
    { label: 'DOC|PORTAL|AUTHORITY|TLPT gate', fn: runEuProductizationGate, ok: apiFn('euEvidenceGateProductization') },
  ].filter((a) => a.ok)

  const deepen16Actions = [
    { label: 'CI pipeline plan', fn: runCiPipelinePlan, ok: apiFn('ciPipelinePlan') },
    { label: 'CI/DX evidence board', fn: runCiDxBoard, ok: apiFn('ciDxBoard') },
    { label: 'CI|DX|PIPELINE gate', fn: runCiDxGate, ok: apiFn('euEvidenceGateCiDx') },
  ].filter((a) => a.ok)

  const deepen15Actions = [
    { label: 'Wazuh evaluate', fn: runWazuhEval, ok: apiFn('wazuhEvaluate') },
    { label: 'Falco CI gate', fn: runFalcoCiGate, ok: apiFn('falcoCiGate') },
    { label: 'Runtime evidence board', fn: runRuntimeBoard, ok: apiFn('runtimeBoard') },
    { label: 'RUNTIME|CDR|FALCO gate', fn: runRuntimeCdrGate, ok: apiFn('euEvidenceGateRuntimeCdr') },
  ].filter((a) => a.ok)

  const deepen8Actions = [
    { label: 'Capture proof snapshot', fn: captureProofSnapshot, ok: apiFn('euProofSnapshot') },
    { label: 'Evaluate proof alerts', fn: evaluateProofAlerts, ok: apiFn('euProofAlertsEvaluate') },
    { label: 'Seal proof capsule', fn: sealProofCapsule, ok: apiFn('euProofCapsuleSync') },
    { label: 'Run reference acceptance', fn: runReferenceAcceptance, ok: apiFn('euProofReferenceAcceptance') },
    { label: 'Evaluator share pack', fn: runEvaluatorShare, ok: apiFn('euProofEvaluatorShare') },
  ].filter((a) => a.ok)

  const deepen7Actions = [
    { label: 'Sync article traceability', fn: syncArticleTrace, ok: apiFn('euArticlesSync') },
    { label: 'Download counsel pack', fn: downloadCounselPack, ok: apiFn('euCounselPackExport') },
    { label: 'Prepare QES handoff', fn: prepareQesHandoff, ok: apiFn('euQesHandoffPrepare') },
  ].filter((a) => a.ok)

  const deepen6Actions = [
    { label: 'Seal SLA alert capsule', fn: sealSlaCapsule, ok: apiFn('euSlaCapsuleSeal') },
    { label: 'Evaluate trend alerts', fn: evaluateTrendAlerts, ok: apiFn('euTrendAlertsEvaluate') },
    { label: 'Sync portal trends', fn: syncPortalTrends, ok: apiFn('portalTrendCueSync') },
    { label: 'Enrich auditor bundle', fn: enrichAuditorBundle, ok: apiFn('euBundleEnrichmentSync') },
  ].filter((a) => a.ok)

  const deepen5Actions = [
    { label: 'Evaluate SLA alerts', fn: evaluateSlaBoardAlerts, ok: apiFn('euSlaAlertsEvaluate') },
    { label: 'Sync CRA public portal', fn: syncPublicPortal, ok: apiFn('craPublicPortalSync') },
    { label: 'Seal MSSP EU capsule', fn: sealMsspEuCapsule, ok: apiFn('msspEuCapsuleSeal') },
    { label: 'Refresh EU trends', fn: refreshEuTrends, ok: apiFn('euTrendsRefresh') },
  ].filter((a) => a.ok)

  const deepen4Actions = [
    { label: 'Sync public risk-classes', fn: syncPublicRiskClasses, ok: apiFn('craPublicRiskClassSync') },
    { label: 'Seal bundle capsule', fn: sealBundleCapsule, ok: apiFn('euBundleCapsuleSeal') },
    { label: 'Refresh SLA board', fn: refreshSlaBoard, ok: apiFn('euSlaBoardRefresh') },
    { label: 'Sync CSAF public index', fn: syncCsafPublicIndex, ok: apiFn('csafPublicIndexSync') },
  ].filter((a) => a.ok)

  const deepen3Actions = [
    { label: 'Sync CRA risk-class', fn: syncRiskClassCatalog, ok: apiFn('craRiskClassSync') },
    { label: 'Evaluate CVD triage', fn: evaluateCvdTriage, ok: apiFn('cvdTriageEvaluate') },
    { label: 'Seal DORA capsule', fn: sealDoraCapsule, ok: apiFn('doraCapsuleSeal') },
    { label: 'Generate auditor bundle', fn: generateAuditorBundle, ok: apiFn('euAuditorBundleGenerate') },
  ].filter((a) => a.ok)

  const deepen2Actions = [
    { label: 'Sync public index', fn: syncPublicIndex, ok: apiFn('craPublicIndexSync') },
    { label: 'Sync/publish public DoCs', fn: syncPublishPublicDocs, ok: apiFn('craPublicDocSync') },
    { label: 'Support-watch digest deepen', fn: runSupportWatchDigestDeepen, ok: apiFn('craSupportWatchDigestDeepen') },
    { label: 'Seal NIS2 authority capsule', fn: sealAuthorityCapsule, ok: apiFn('nis2AuthorityCapsuleSeal') },
  ].filter((a) => a.ok)

  const deepenActions = [
    { label: 'Generate/Sign DoC', fn: generateSignDoc, ok: apiFn('craDocGenerate') },
    { label: 'Evaluate support watches', fn: evaluateSupportWatches, ok: apiFn('craSupportWatchEvaluate') },
    { label: 'Seal alert capsule', fn: sealAlertCapsule, ok: apiFn('euAlertCapsuleSeal') },
    { label: 'Sync public dossier excerpts', fn: syncPublicDossierExcerpts, ok: apiFn('craPublicDossierExcerptSync') },
    { label: 'Generate NIS2 authority pack', fn: generateNis2AuthorityPack, ok: apiFn('nis2AuthorityPackGenerate') },
  ].filter((a) => a.ok)

  const nextStep = pathSteps.find((s) => s.status !== 'DONE')
  const pathComplete = pathSteps.length > 0 && !nextStep
  const heroGrade = path.grade ?? r.grade
  const heroScore = path.scorePercent ?? r.scorePercent
  const canAdvance = !!apiFn('euPathAdvance')

  return (
    <>
      <section className="panel" style={{ marginBottom: '1rem' }}>
        <div className="panel-head">
          <div>
            <div className="brand-mark" style={{ fontSize: '1.1rem', marginBottom: '0.25rem' }}>
              <span>VulnScan</span>
              <span style={{ color: 'var(--ink)', fontWeight: 600 }}> · EU Compliance</span>
            </div>
            <p>
              {path.nextAction
                || r.cue
                || sum.cue
                || 'Leadership control center — not full GRC / not ENISA filing SaaS'}
            </p>
          </div>
          <div style={{ textAlign: 'right' }}>
            <div className={`value ${gradeTone(heroGrade)}`} style={{ fontSize: '2.4rem', lineHeight: 1 }}>
              {heroGrade ?? '—'}
            </div>
            <div className="muted">{heroScore != null ? `${heroScore}% composite` : 'no score yet'}</div>
          </div>
        </div>
        <MetricRow
          items={[
            { label: 'Composite score', value: heroScore != null ? `${heroScore}%` : '—', tone: gradeTone(heroGrade) },
            { label: 'Grade', value: heroGrade ?? '—', tone: gradeTone(heroGrade) },
            {
              label: 'Path steps',
              value: `${path.completedSteps ?? 0}/${path.totalSteps ?? 8}`,
              tone: pathComplete ? 'ok' : 'high',
            },
            { label: 'Role', value: path.role || pathRole },
            { label: 'Gaps', value: path.gapCount ?? r.gapCount ?? '—', tone: (path.gapCount ?? r.gapCount ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'Modules', value: r.modulesCounted ?? modItems.length ?? '—' },
            { label: 'EU continuous', value: eu.armed ? 'armed' : 'idle', tone: eu.armed ? 'ok' : '' },
          ]}
        />
        <p className="muted" style={{ marginTop: '0.5rem' }}>
          Next action ({path.role || pathRole}): {path.nextAction || nextStep?.title || 'All eight golden path steps are done'}
        </p>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginTop: '0.75rem', alignItems: 'center' }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
            Role
            <select value={pathRole} onChange={(e) => setPathRole(e.target.value)}>
              <option value="manufacturer">manufacturer</option>
              <option value="mssp">mssp</option>
              <option value="dora-fi">dora-fi</option>
            </select>
          </label>
          <button
            className="btn btn-primary"
            type="button"
            disabled={busy || !canAdvance || pathComplete}
            onClick={advanceNextStep}
          >
            {pathComplete
              ? 'Golden path complete'
              : `Next action: run ${nextStep?.code ?? 'ONBOARD_PRODUCT'}`}
          </button>
          <button className="btn" type="button" disabled={busy || !canAdvance} onClick={planNextStep}>
            Preview (dry-run)
          </button>
          <button className="btn" type="button" disabled={busy} onClick={runWeeklyDigest}>Week-ops digest</button>
          <button className="btn" type="button" disabled={busy || !apiFn('euPathWeekOpsClose')}
            onClick={async () => {
              const fn = apiFn('euPathWeekOpsClose')
              if (!fn) return
              const res = await runAction('Week-ops close (dry-run)', () =>
                fn({ dryRun: true, role: pathRole }))
              if (res) {
                const d = res.euPath || res
                setLastClose({ ...d, dryRun: true })
                setMsg(`Week-ops close dry-run · pass=${d.pass ? 'yes' : 'no'} · wave ${d.wave ?? 266} · skipAcceptance=${d.skipAcceptance ? 'yes' : 'no'}`)
              }
            }}>
            Week-ops close (preview)
          </button>
          <button className="btn btn-primary" type="button" disabled={busy || !apiFn('euPathWeekOpsClose')}
            onClick={async () => {
              const fn = apiFn('euPathWeekOpsClose')
              if (!fn) return
              const res = await runAction('Week-ops close persisted', () =>
                fn({ dryRun: false, role: pathRole }))
              if (res) {
                const d = res.euPath || res
                setLastClose({ ...d, dryRun: false })
                setMsg(`Week-ops close · pass=${d.pass ? 'yes' : 'no'} · next=${d.path?.nextAction || '—'} · wave ${d.wave ?? 266}`)
                pathStatus.reload?.()
                euProofSummary.reload?.()
                euProofShares.reload?.()
              }
            }}>
            Week-ops close
          </button>
          <button className="btn" type="button" disabled={busy} onClick={loadEvaluatorBrief}>Evaluator brief</button>
          <Link className="btn" to="/eu-compliance/proof">Leadership proof</Link>
        </div>
      </section>

      <PageHeader
        title="EU Compliance Control Center"
        subtitle="One ordered journey — onboard → grade → article bind → SLA → authority → seal → air-gap → publish"
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button className="btn" type="button" disabled={busy} onClick={syncEu}>Sync EU</button>
            <button className="btn" type="button" disabled={busy} onClick={snapshot}>Snapshot</button>
            <button className="btn" type="button" disabled={busy} onClick={exportPack}>Export</button>
            <button className="btn" type="button" disabled={busy} onClick={reloadAll}>Refresh</button>
          </div>
        }
      />

      <ErrorBanner error={readiness.error || modules.error || summary.error || actionErr} />
      {msg ? <p className="muted" style={{ margin: '0 0 1rem' }}>{msg}</p> : null}

      <section className="panel">
        <div className="panel-head">
          <h2>Golden path</h2>
          <p>
            {path.status ?? 'NOT_STARTED'} · {path.completedSteps ?? 0}/{path.totalSteps ?? 8} steps
            {path.runId ? ` · run ${String(path.runId).slice(0, 8)}` : ''}
          </p>
        </div>
        <DataTable
          rows={pathSteps}
          empty="Golden path not loaded"
          columns={[
            { key: 'order', label: '#' },
            { key: 'code', label: 'Step', render: (row) => <span className="mono">{row.code}</span> },
            { key: 'title', label: 'What it does' },
            { key: 'status', label: 'Status', render: (row) => <StatusBadge value={row.status} /> },
            {
              key: 'evidence',
              label: 'Evidence',
              render: (row) => {
                const res = row.result || {}
                const bits = [
                  res.products != null ? `products ${res.products}` : null,
                  res.scorePercent != null ? `score ${res.scorePercent}%` : null,
                  res.openCounts?.totalOpen != null ? `open ${res.openCounts.totalOpen}` : null,
                  res.packsGenerated != null ? `packs ${res.packsGenerated}` : null,
                  res.payloadHash ? `hash ${String(res.payloadHash).slice(0, 10)}` : null,
                  res.transparencyScorePercent != null ? `public ${res.transparencyScorePercent}%` : null,
                ].filter(Boolean)
                return bits.length
                  ? <span className={`value ${stepTone(row.status)}`}>{bits.join(' · ')}</span>
                  : '—'
              },
            },
          ]}
        />
      </section>

      {brief ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Evaluator brief</h2>
            <p>{brief.disclaimer}</p>
          </div>
          <p>{brief.narrative}</p>
          <MetricRow
            items={[
              { label: 'Score', value: brief.scorePercent != null ? `${brief.scorePercent}%` : '—', tone: gradeTone(brief.grade) },
              { label: 'Grade', value: brief.grade ?? '—', tone: gradeTone(brief.grade) },
              { label: 'Steps done', value: `${brief.completedSteps ?? 0}/${brief.totalSteps ?? 8}` },
              { label: 'Article score', value: brief.articleScore?.scorePercent != null ? `${brief.articleScore.scorePercent}%` : '—' },
              { label: 'Article gaps', value: brief.articleScore?.gapCount ?? '—', tone: (brief.articleScore?.gapCount ?? 0) > 0 ? 'crit' : 'ok' },
              { label: 'Declared gaps', value: brief.honestGapCount ?? (brief.honestGaps || []).length },
            ]}
          />
          <DataTable
            rows={brief.honestGaps || []}
            empty="No declared gaps"
            columns={[
              { key: 'code', label: 'Gap', render: (row) => <span className="mono">{row.code}</span> },
              { key: 'status', label: 'Status' },
              { key: 'detail', label: 'Honest note', render: (row) => row.detail || row.message || '—' },
            ]}
          />
        </section>
      ) : null}

      <Collapsible
        title="Deepen actions"
        subtitle="Waves 146–405 module operations — the journey above already sequences the important ones"
      >
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button className="btn" type="button" disabled={busy} onClick={runContinuous}>Run continuous detect</button>
          <button className="btn" type="button" disabled={busy} onClick={sealCapsule}>Seal capsule</button>
          <button className="btn" type="button" disabled={busy} onClick={syncTransparency}>Sync CRA transparency</button>
          <button className="btn" type="button" disabled={busy} onClick={evaluateAlerts}>Evaluate grade alerts</button>
          {[...deepenActions, ...deepen2Actions, ...deepen3Actions, ...deepen4Actions,
            ...deepen5Actions, ...deepen6Actions, ...deepen7Actions, ...deepen8Actions, ...deepen9Actions,
            ...deepen10Actions, ...deepen11Actions, ...deepen12Actions, ...deepen13Actions, ...deepen14Actions,
            ...deepen15Actions, ...deepen16Actions, ...deepen17Actions, ...deepen18Actions, ...deepen19Actions,
            ...deepen20Actions, ...deepen21Actions, ...deepen22Actions, ...deepen23Actions, ...deepen24Actions, ...deepen25Actions, ...deepen26Actions, ...deepen27Actions, ...deepen28Actions, ...deepen29Actions, ...deepen30Actions, ...deepen31Actions, ...deepen32Actions, ...deepen33Actions].map((a) => (
            <button key={a.label} className="btn" type="button" disabled={busy} onClick={a.fn}>{a.label}</button>
          ))}
        </div>
      </Collapsible>

      <section className="panel">
        <div className="panel-head">
          <h2>Module readiness</h2>
          <p>
            {sum.modulesReady ?? 0} ready · {sum.modulesPartial ?? 0} partial · {sum.modulesMissing ?? 0} missing
          </p>
        </div>
        <DataTable
          rows={modItems}
          empty="No modules — run Sync EU"
          columns={[
            { key: 'code', label: 'Module', render: (row) => <span className="mono">{row.code}</span> },
            { key: 'label', label: 'Surface' },
            { key: 'status', label: 'Status', render: (row) => <StatusBadge value={row.status} /> },
            {
              key: 'scorePercent',
              label: 'Score',
              render: (row) => (
                <span className={`value ${moduleTone(row.status)}`}>
                  {row.scorePercent != null ? `${row.scorePercent}%` : '—'}
                </span>
              ),
            },
            { key: 'cue', label: 'Cue', render: (row) => row.cue || row.detail?.cue || '—' },
          ]}
        />
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>SLA &amp; evidence panels</h2>
          <p>CVD / NIS2 overdue · Wave 142 grade alerts · sealed capsules · continuous detect</p>
        </div>
        <MetricRow
          items={[
            { label: 'CVD open', value: cvd.open ?? cvd.openCases ?? '—' },
            { label: 'CVD overdue triage', value: cvd.overdueTriage ?? cvd.triageOverdue ?? '—', tone: (cvd.overdueTriage ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'CVD overdue fix', value: cvd.overdueFix ?? cvd.fixOverdue ?? '—', tone: (cvd.overdueFix ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'NIS2 open', value: nis2.open ?? '—' },
            { label: 'NIS2 EW overdue', value: nis2.earlyWarningOverdue ?? '—', tone: (nis2.earlyWarningOverdue ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'NIS2 notify overdue', value: nis2.notificationOverdue ?? '—', tone: (nis2.notificationOverdue ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'EU alerts open', value: al.open ?? al.openCount ?? '—', tone: (al.open ?? al.openCount ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'EU alerts total', value: al.total ?? al.count ?? '—' },
            { label: 'Capsules sealed', value: cap.sealed ?? cap.count ?? '—' },
            { label: 'Last EU detect', value: eu.lastRun?.grade ?? eu.lastRun?.scorePercent ?? '—' },
          ]}
        />
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginTop: '0.75rem' }}>
          <Link className="btn" to="/settings">Settings (EU ops)</Link>
          <Link className="btn" to="/schedules">Schedules (EU armed)</Link>
          <Link className="btn" to="/compliance">Cloud compliance</Link>
          <Link className="btn" to="/leadership">Leadership scorecard</Link>
        </div>
      </section>

      <Collapsible
        title="Waves 146–150 deepen"
        subtitle="DoC · support watches · alert-capsule bridge · public dossier excerpts · NIS2 authority packs"
      >
        <MetricRow
          items={[
            { label: 'Support watches OPEN', value: sw.open ?? '—', tone: (sw.open ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'DoC SIGNED', value: doc.signed ?? '—', tone: (doc.signed ?? 0) > 0 ? 'ok' : '' },
            { label: 'Alert-capsule links', value: ac.linked ?? ac.count ?? '—' },
            { label: 'Authority packs READY', value: ap.ready ?? '—', tone: (ap.ready ?? 0) > 0 ? 'ok' : '' },
            { label: 'Public dossiers published', value: pde.published ?? '—' },
            { label: 'DoC total', value: doc.docs ?? '—' },
          ]}
        />
      </Collapsible>

      <Collapsible
        title="Waves 151–159 deepen II"
        subtitle="Public DoC/SBOM index · support-watch digest deepen · DOC/transparency readiness · NIS2 authority capsules"
      >
        <MetricRow
          items={[
            { label: 'Public index SBOMs', value: pi.sbomPublished ?? '—', tone: (pi.sbomPublished ?? 0) > 0 ? 'ok' : '' },
            { label: 'Public index DoCs', value: pi.docPublished ?? '—', tone: (pi.docPublished ?? 0) > 0 ? 'ok' : '' },
            { label: 'Public DoCs published', value: pd.published ?? '—' },
            { label: 'Digest deepen runs', value: swd.digestRuns ?? '—' },
            { label: 'Authority capsule links', value: acp.linked ?? acp.total ?? '—' },
            { label: 'DOC module score', value: r.docScore != null ? `${r.docScore}%` : '—' },
            { label: 'Transparency score', value: r.publicTransparencyScore != null ? `${r.publicTransparencyScore}%` : '—' },
          ]}
        />
      </Collapsible>

      <Collapsible
        title="Waves 161–164 deepen III"
        subtitle="CRA risk-class cues · CVD intake triage · DORA supervisory capsules · EU auditor sneakernet bundles"
      >
        <MetricRow
          items={[
            { label: 'Risk-class ACTIVE', value: rc.active ?? '—', tone: (rc.active ?? 0) > 0 ? 'ok' : '' },
            { label: 'Risk-class CRITICAL', value: rc.critical ?? '—', tone: (rc.critical ?? 0) > 0 ? 'high' : '' },
            { label: 'CVD triage spam', value: tri.spam ?? '—', tone: (tri.spam ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'CVD triage pending', value: tri.pending ?? '—' },
            { label: 'DORA capsule links', value: dc.linked ?? dc.total ?? '—', tone: (dc.linked ?? 0) > 0 ? 'ok' : '' },
            { label: 'Auditor bundles READY', value: eb.ready ?? '—', tone: (eb.ready ?? 0) > 0 ? 'ok' : '' },
            { label: 'Auditor bundles total', value: eb.total ?? '—' },
          ]}
        />
      </Collapsible>

      <Collapsible
        title="Waves 166–169 deepen IV"
        subtitle="Public risk-classes · bundle-capsule seal · SLA operations board · CSAF public advisories"
      >
        <MetricRow
          items={[
            { label: 'Public risk-classes', value: prc.published ?? '—', tone: (prc.published ?? 0) > 0 ? 'ok' : '' },
            { label: 'Risk-class CRITICAL', value: prc.critical ?? '—', tone: (prc.critical ?? 0) > 0 ? 'high' : '' },
            { label: 'Bundle-capsule links', value: ebc.linked ?? ebc.total ?? '—', tone: (ebc.linked ?? 0) > 0 ? 'ok' : '' },
            { label: 'SLA board snapshots', value: esb.snapshots ?? '—' },
            { label: 'SLA score cue', value: esb.latestScoreCue ?? esb.scoreCue ?? '—', tone: esb.latestScoreCue === 'GREEN' || esb.scoreCue === 'GREEN' ? 'ok' : 'high' },
            { label: 'CSAF public published', value: cpi.published ?? '—', tone: (cpi.published ?? 0) > 0 ? 'ok' : '' },
          ]}
        />
      </Collapsible>

      <Collapsible
        title="Waves 171–174 deepen V"
        subtitle="SLA board alerts · CRA public portal · MSSP scorecard capsules · EU readiness trends"
      >
        <MetricRow
          items={[
            { label: 'SLA alerts open', value: esa.open ?? '—', tone: (esa.open ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'SLA alerts total', value: esa.total ?? '—' },
            { label: 'Public portal products', value: pp.counts?.products ?? pp.products ?? '—', tone: (pp.counts?.products ?? pp.products ?? 0) > 0 ? 'ok' : '' },
            { label: 'MSSP capsule links', value: mec.linked ?? mec.total ?? '—', tone: (mec.linked ?? 0) > 0 ? 'ok' : '' },
            { label: 'Trend snapshots', value: et.trendSnapshots ?? '—' },
            { label: 'Source snapshots', value: et.sourceSnapshots ?? et.sourceSnapshotCount ?? '—' },
          ]}
        />
      </Collapsible>

      <Collapsible
        title="Waves 176–179 deepen VI"
        subtitle="SLA alert-capsule seal bridge · EU trend alerts · CRA portal trend cue · auditor bundle enrichment"
      >
        <MetricRow
          items={[
            { label: 'SLA alert-capsule links', value: esc.linked ?? esc.total ?? '—', tone: (esc.linked ?? 0) > 0 ? 'ok' : '' },
            { label: 'Trend alerts open', value: eta.open ?? '—', tone: (eta.open ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'Trend alerts total', value: eta.total ?? '—' },
            { label: 'Portal trend direction', value: ptc.trendDirection ?? '—', tone: ptc.trendDirection === 'UP' ? 'ok' : ptc.trendDirection === 'DOWN' ? 'high' : '' },
            { label: 'Portal score Δ', value: ptc.scoreDelta ?? '—' },
            { label: 'Bundle enrichments', value: ebe.total ?? '—', tone: (ebe.total ?? 0) > 0 ? 'ok' : '' },
          ]}
        />
      </Collapsible>

      <Collapsible
        title="Waves 181–190 deepen VII"
        subtitle="Article traceability · counsel pack · QES handoff + return receipt (Wave 225)"
      >
        <MetricRow
          items={[
            { label: 'Articles tracked', value: eart.articles ?? '—' },
            { label: 'Article score', value: eartr.scorePercent != null ? `${eartr.scorePercent}%` : '—' },
            { label: 'Article gaps', value: eartr.gapCount ?? '—', tone: (eartr.gapCount ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'Counsel clauses', value: ecp.articleCount ?? '—' },
            { label: 'QES handoff packs', value: eqh.total ?? eqh.packs ?? '—' },
            { label: 'QES returned', value: eqh.returned ?? '—' },
          ]}
        />
        {(eqhItems || []).length > 0 ? (
          <table className="table" style={{ marginTop: '0.75rem' }}>
            <thead>
              <tr>
                <th>Pack</th>
                <th>Status</th>
                <th>Doc cue</th>
                <th>Hash match</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {eqhItems.map((p) => (
                <tr key={p.id}>
                  <td>{String(p.id || '').slice(0, 8)}</td>
                  <td>{p.status ?? '—'}</td>
                  <td>{p.docCue ?? '—'}</td>
                  <td>{p.hashMatch == null ? '—' : p.hashMatch ? 'yes' : 'no'}</td>
                  <td style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                    {p.status !== 'SENT' && p.status !== 'RETURNED' ? (
                      <button className="btn" type="button" disabled={busy}
                        onClick={() => markQesSent(p.id)}>Mark sent</button>
                    ) : null}
                    {p.status !== 'RETURNED' ? (
                      <button className="btn" type="button" disabled={busy}
                        onClick={() => returnQes(p.id, p.capsuleHash)}>Record return</button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="muted">No QES packs — Prepare QES handoff above.</p>
        )}
      </Collapsible>

      <Collapsible
        title="Waves 203–279 deepen VIII"
        subtitle="Leadership proof · week-ops close · gate freshness · QES/receipt · acceptance open · evaluator share"
      >
        <MetricRow
          items={[
            { label: 'Proof grade', value: epr.grade ?? '—', tone: gradeTone(epr.grade) },
            { label: 'Proof score', value: epr.compositeScorePercent != null ? `${epr.compositeScorePercent}%` : '—' },
            { label: 'Bindings hashed', value: epr.bindingsHashed ?? '—' },
            { label: 'Acceptance', value: epr.acceptancePass == null ? '—' : epr.acceptancePass ? 'pass' : 'fail', tone: epr.acceptancePass ? 'ok' : 'crit' },
            { label: 'Accept open', value: epr.acceptanceOpen == null ? '—' : epr.acceptanceOpen ? 'yes' : 'no', tone: epr.acceptanceOpen ? 'crit' : 'ok' },
            { label: 'Accept age (h)', value: epr.acceptanceAgeHours ?? '—', tone: epr.acceptanceOpen ? 'crit' : 'ok' },
            { label: 'QES status', value: epr.qesReturn?.available ? (epr.qesReturn.status ?? 'yes') : 'none', tone: epr.qesReturn?.available ? 'ok' : '' },
            { label: 'Receipt', value: epr.airGapReceipt?.available ? 'yes' : 'no', tone: epr.airGapReceipt?.available ? 'ok' : '' },
            { label: 'Snapshots', value: epr.snapshotCount ?? '—' },
            { label: 'Open proof alerts', value: epr.openProofAlerts ?? '—', tone: (epr.openProofAlerts ?? 0) > 0 ? 'crit' : 'ok' },
            { label: 'Capsule links', value: epr.capsuleLinked ?? epr.capsuleLinks ?? '—', tone: (epr.capsuleLinked ?? 0) > 0 ? 'ok' : '' },
            { label: 'Air-gap', value: epr.airGapFreshnessStatus ?? '—', tone: epr.airGapFreshnessStatus === 'GREEN' ? 'ok' : 'crit' },
            { label: 'Drill age (h)', value: epr.msspIsolationDrillAgeHours ?? '—' },
            {
              label: 'Last close',
              value: lastClose != null
                ? `${lastClose.pass ? 'pass' : 'fail'}${lastClose.dryRun ? ' (preview)' : ''}`
                : (epr.lastCloseShare?.available ? (epr.lastCloseShare.pass ? 'pass' : 'fail') : '—'),
              tone: (lastClose?.pass || epr.lastCloseShare?.pass) ? 'ok'
                : (lastClose != null || epr.lastCloseShare?.available) ? 'crit' : '',
            },
            {
              label: 'Close wave',
              value: lastClose?.wave ?? (epr.lastCloseShare?.available ? 'share' : '—'),
            },
            {
              label: 'Share skipAcc',
              value: lastClose?.skipAcceptance || epr.lastCloseShare?.skipAcceptance || lastShare?.skipAcceptance
                ? 'yes' : '—',
              tone: (lastClose?.skipAcceptance || epr.lastCloseShare?.skipAcceptance || lastShare?.skipAcceptance) ? 'ok' : '',
            },
            {
              label: 'Share age (h)',
              value: epr.lastCloseShare?.ageHours ?? lastShare?.ageHours ?? '—',
              tone: (epr.lastCloseShare?.shareOpen || lastShare?.shareOpen) ? 'crit' : 'ok',
            },
          ]}
        />
      </Collapsible>

      {sum.latestSnapshot ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Latest snapshot</h2>
            <p>Persisted readiness board state</p>
          </div>
          <MetricRow
            items={[
              { label: 'ID', value: String(sum.latestSnapshot.id || '').slice(0, 8) },
              { label: 'Grade', value: sum.latestSnapshot.grade ?? '—', tone: gradeTone(sum.latestSnapshot.grade) },
              { label: 'Score', value: sum.latestSnapshot.scorePercent != null ? `${sum.latestSnapshot.scorePercent}%` : '—' },
              { label: 'Source', value: sum.latestSnapshot.source ?? '—' },
              { label: 'Created', value: sum.latestSnapshot.createdAt ? String(sum.latestSnapshot.createdAt).slice(0, 19) : '—' },
            ]}
          />
        </section>
      ) : null}

      {(r.recommendations || []).length > 0 ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Recommendations</h2>
            <p>From latest readiness evaluation</p>
          </div>
          <ol>
            {(r.recommendations || []).map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ol>
        </section>
      ) : null}
    </>
  )
}
