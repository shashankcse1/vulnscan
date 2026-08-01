import { useState } from 'react'
import { CnappApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge } from '../components/SeverityBadge'
import { BarList } from '../components/BarList'

/**
 * Wave 7 UI — Detection → Path → Fix (30-day roadmap days 1–3).
 */
export function DetectPage() {
  const digest = useAsync(() => CnappApi.dailyDigest(), [])
  const timeline = useAsync(() => CnappApi.detectTimeline(40), [])
  const mitre = useAsync(() => CnappApi.detectMitre(20), [])
  const paths = useAsync(() => CnappApi.pathEvidence(12), [])
  const owners = useAsync(() => CnappApi.ownerCoverage(), [])
  const toxic = useAsync(() => CnappApi.toxicScoreboard(15), [])
  const drift = useAsync(() => CnappApi.sensorDrift(15), [])
  const campaigns = useAsync(() => CnappApi.detectCampaigns(15), [])
  const unused = useAsync(() => CnappApi.unusedEntitlements(15), [])
  const images = useAsync(() => CnappApi.imageFanOut(15), [])

  const [campaignMsg, setCampaignMsg] = useState(null)
  const [campaignBusy, setCampaignBusy] = useState(false)
  const continuous = useAsync(() => CnappApi.detectContinuousStatus().catch(() => null), [])
  const [runMsg, setRunMsg] = useState(null)
  const [runBusy, setRunBusy] = useState(false)

  const d = digest.data || {}
  const t = timeline.data || {}
  const m = mitre.data || {}
  const o = owners.data || {}
  const tox = toxic.data || {}
  const dr = drift.data || {}
  const camp = campaigns.data || {}

  const all = [digest, timeline, mitre, paths, owners, toxic, drift, campaigns, unused, images, continuous]

  async function startCampaign(key) {
    setCampaignBusy(true)
    setCampaignMsg(null)
    try {
      const res = await CnappApi.createCampaign({ key, assignee: 'security-oncall' })
      setCampaignMsg(`Started campaign ${res.id || res.key} (${res.findingCount || 0} findings)`)
      campaigns.reload()
    } catch (e) {
      setCampaignMsg(String(e.message || e))
    } finally {
      setCampaignBusy(false)
    }
  }

  async function ticketCampaign(id) {
    setCampaignBusy(true)
    setCampaignMsg(null)
    try {
      const res = await CnappApi.ticketCampaign(id, { provider: 'local', maxFindings: 3 })
      setCampaignMsg(res.error
        ? String(res.error)
        : `Ticket ${res.ticketKey || res.campaignTicket?.ticketKey || '—'} · members ${res.memberTicketCount ?? 0}`)
      campaigns.reload()
    } catch (e) {
      setCampaignMsg(String(e.message || e))
    } finally {
      setCampaignBusy(false)
    }
  }

  const mitreBars = {}
  for (const row of m.tactics || []) {
    if (row.hitCount) mitreBars[row.tactic] = row.hitCount
  }

  return (
    <>
      <PageHeader
        title="Detect"
        subtitle="Wave 7 — Detection → Path → Fix: timeline, MITRE, path evidence, toxic scoreboard, campaigns, digest."
        actions={
          <>
            <button
              className="btn"
              type="button"
              disabled={runBusy}
              onClick={async () => {
                setRunBusy(true); setRunMsg(null)
                try {
                  const r = await CnappApi.detectContinuousRun()
                  setRunMsg(r.ok
                    ? `Digest tick OK · score ${r.digest?.postureScore ?? '—'} · webhook ${r.webhook?.delivered ? 'sent' : 'not configured'}`
                    : `Tick failed: ${r.error || 'unknown'}`)
                  continuous.reload(); digest.reload()
                } catch (e) {
                  setRunMsg(String(e.message || e))
                } finally {
                  setRunBusy(false)
                }
              }}
            >
              Run digest tick
            </button>
            <button className="btn" type="button" onClick={() => all.forEach((x) => x.reload())}>
              Refresh
            </button>
          </>
        }
      />
      <ErrorBanner error={all.map((x) => x.error).find(Boolean)} />
      {runMsg ? <p className="muted mono">{runMsg}</p> : null}
      {continuous.data ? (
        <p className="muted">
          Continuous Detect: {continuous.data.armed ? 'armed' : 'off'} — set{' '}
          <code className="mono">VULNSCAN_CONTINUOUS_DETECT=true</code> for daily webhook cards
          {continuous.data.lastRun?.at ? ` · last tick ${String(continuous.data.lastRun.at).slice(0, 19)}` : ''}
        </p>
      ) : null}

      <MetricRow
        items={[
          { label: 'Score', value: d.postureScore ?? '—' },
          { label: 'Timeline', value: t.count ?? 0 },
          { label: 'MITRE %', value: m.coveragePercent ?? 0 },
          { label: 'Path evidence', value: paths.data?.count ?? 0 },
          { label: 'Owner cov %', value: o.coveragePercent ?? 0 },
          { label: 'Toxic board', value: tox.count ?? 0, tone: (tox.count || 0) > 0 ? 'crit' : undefined },
          { label: 'Sensor drift', value: dr.behindMedian ?? 0 },
          { label: 'Campaigns', value: camp.suggestedCount ?? 0 },
          { label: 'Image fan-out', value: images.data?.fanOutCount ?? 0 },
        ]}
      />

      <section className="panel">
        <div className="panel-head">
          <h2>Daily digest</h2>
          <p>{d.subject || d.cue || 'CISO daily rollup'}</p>
        </div>
        <ul>
          {(d.headlines || []).map((h) => (
            <li key={h.area}><strong>{h.area}</strong> — {h.text}</li>
          ))}
        </ul>
        {(d.actions || []).length > 0 ? (
          <>
            <h3 style={{ marginTop: '0.75rem' }}>Actions</h3>
            <ol>{(d.actions || []).map((a) => <li key={a}>{a}</li>)}</ol>
          </>
        ) : null}
      </section>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Detection timeline</h2><p>EDR / Falco / findings</p></div>
          <DataTable
            rows={t.events || []}
            empty="No detection events — sync EDR or ingest Falco"
            columns={[
              { key: 'at', label: 'When', render: (r) => String(r.at || '').slice(0, 19) },
              { key: 'source', label: 'Source' },
              { key: 'title', label: 'Title', render: (r) => String(r.title || '').slice(0, 42) },
              { key: 'tactic', label: 'Tactic', render: (r) => r.tactic || '—' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>MITRE map</h2>
            <p>{m.coveredTactics ?? 0}/{m.totalTactics ?? 12} tactics · {m.coveragePercent ?? 0}%</p>
          </div>
          <BarList data={mitreBars} empty="No MITRE hits yet" />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Path evidence</h2><p>Attack paths with evidence</p></div>
          <DataTable
            rows={paths.data?.paths || []}
            empty="No ranked paths — enrich inventory graph"
            columns={[
              {
                key: 'path',
                label: 'Path',
                render: (r) => Array.isArray(r.path) ? r.path.slice(0, 6).join(' → ') : '—',
              },
              { key: 'score', label: 'Score' },
              {
                key: 'evidenceSummary',
                label: 'Evidence',
                render: (r) => String(r.evidenceSummary || '').slice(0, 48),
              },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Toxic scoreboard</h2></div>
          <DataTable
            rows={tox.scoreboard || []}
            empty="No toxic / KEV rows"
            columns={[
              { key: 'kind', label: 'Kind' },
              { key: 'title', label: 'Title', render: (r) => String(r.title || '').slice(0, 40) },
              { key: 'score', label: 'Score' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Owner coverage</h2>
            <p>{o.coveragePercent ?? 0}% owned · {o.publicUnowned ?? 0} public unowned</p>
          </div>
          <DataTable
            rows={o.gaps || []}
            empty="All sampled assets have owners"
            columns={[
              { key: 'name', label: 'Asset' },
              { key: 'provider', label: 'Cloud' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Sensor version drift</h2>
            <p>Median {dr.medianVersion || '—'} · {dr.behindMedian ?? 0} behind</p>
          </div>
          <DataTable
            rows={dr.items || []}
            empty="No version drift (or no versioned agents)"
            columns={[
              { key: 'hostname', label: 'Host' },
              { key: 'agentVersion', label: 'Version' },
              { key: 'medianVersion', label: 'Median' },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Fix campaigns</h2><p>Suggested → start runner</p></div>
          {campaignMsg ? <p className="mono">{campaignMsg}</p> : null}
          <DataTable
            rows={camp.suggested || []}
            empty="No suggested campaigns"
            columns={[
              { key: 'title', label: 'Campaign' },
              { key: 'count', label: '#' },
              { key: 'maxRisk', label: 'Risk' },
              {
                key: 'actions',
                label: '',
                render: (r) => (
                  <button
                    type="button"
                    className="btn"
                    disabled={campaignBusy}
                    onClick={() => startCampaign(r.key)}
                  >
                    Start
                  </button>
                ),
              },
            ]}
          />
          {(camp.active || []).length > 0 ? (
            <>
              <h3 style={{ marginTop: '1rem' }}>Active</h3>
              <DataTable
                rows={camp.active || []}
                columns={[
                  { key: 'key', label: 'Key' },
                  { key: 'status', label: 'Status' },
                  { key: 'assignee', label: 'Assignee' },
                  { key: 'findingCount', label: '#' },
                  { key: 'ticketKey', label: 'Ticket', render: (r) => <span className="mono">{r.ticketKey || '—'}</span> },
                  {
                    key: 'actions',
                    label: '',
                    render: (r) => (
                      <button
                        type="button"
                        className="btn"
                        disabled={campaignBusy || !r.id}
                        onClick={() => ticketCampaign(r.id)}
                      >
                        Push ticket
                      </button>
                    ),
                  },
                ]}
              />
            </>
          ) : null}
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Unused entitlements</h2><p>Burn-down candidates</p></div>
          <DataTable
            rows={unused.data?.items || []}
            empty="No unused identities"
            columns={[
              { key: 'name', label: 'Principal' },
              { key: 'burnDownAction', label: 'Action' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>

      <section className="panel">
        <div className="panel-head"><h2>Image CVE deploy fan-out</h2></div>
        <DataTable
          rows={images.data?.items || []}
          empty="No vulnerable image→workload fan-outs"
          columns={[
            { key: 'image', label: 'Image' },
            { key: 'workloadCount', label: 'Workloads' },
            { key: 'publicWorkloads', label: 'Public' },
            { key: 'cveCount', label: 'CVEs' },
            { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
          ]}
        />
      </section>
    </>
  )
}
