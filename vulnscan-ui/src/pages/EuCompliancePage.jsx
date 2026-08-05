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
        subtitle="Waves 146–190 module operations — the journey above already sequences the important ones"
      >
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button className="btn" type="button" disabled={busy} onClick={runContinuous}>Run continuous detect</button>
          <button className="btn" type="button" disabled={busy} onClick={sealCapsule}>Seal capsule</button>
          <button className="btn" type="button" disabled={busy} onClick={syncTransparency}>Sync CRA transparency</button>
          <button className="btn" type="button" disabled={busy} onClick={evaluateAlerts}>Evaluate grade alerts</button>
          {[...deepenActions, ...deepen2Actions, ...deepen3Actions, ...deepen4Actions,
            ...deepen5Actions, ...deepen6Actions, ...deepen7Actions, ...deepen8Actions].map((a) => (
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
