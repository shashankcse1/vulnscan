import { CnappApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge } from '../components/SeverityBadge'
import { BarList } from '../components/BarList'

export function AdvancedPage() {
  const brief = useAsync(() => CnappApi.advancedBrief(), [])
  const stale = useAsync(() => CnappApi.staleAssets(30, 15), [])
  const shadow = useAsync(() => CnappApi.shadowIt(15), [])
  const sensors = useAsync(() => CnappApi.sensorHealth(15), [])
  const policies = useAsync(() => CnappApi.policyCoverage(15), [])
  const clouds = useAsync(() => CnappApi.multiCloud(), [])
  const seg = useAsync(() => CnappApi.networkSegmentation(15), [])
  const enc = useAsync(() => CnappApi.encryptionPosture(15), [])
  const backup = useAsync(() => CnappApi.backupResilience(15), [])
  const exfil = useAsync(() => CnappApi.dataExfiltration(10), [])
  const recent = useAsync(() => CnappApi.recentExposure(14, 15), [])
  const privesc = useAsync(() => CnappApi.privilegeEscalation(10), [])
  const trusts = useAsync(() => CnappApi.crossAccountTrusts(15), [])
  const orphans = useAsync(() => CnappApi.orphanedIdentities(15), [])
  const escape = useAsync(() => CnappApi.containerEscape(15), [])
  const k8s = useAsync(() => CnappApi.k8sAdmission(15), [])
  const campaigns = useAsync(() => CnappApi.remediationCampaigns(15), [])
  const mttr = useAsync(() => CnappApi.mttrTrend(), [])
  const clusters = useAsync(() => CnappApi.findingClusters(15), [])
  const triage = useAsync(() => CnappApi.autoTriage(15), [])
  const heat = useAsync(() => CnappApi.criticalityHeatmap(), [])
  const toxic = useAsync(() => CnappApi.toxicComboFeed(10), [])
  const supply = useAsync(() => CnappApi.supplyChainRisk(15), [])
  const webhooks = useAsync(() => CnappApi.webhookAlertPreview(15), [])

  const b = brief.data || {}
  const hy = b.hygiene || {}
  const nd = b.networkData || {}
  const iw = b.identityWorkload || {}
  const pr = b.program || {}

  const all = [brief, stale, shadow, sensors, policies, clouds, seg, enc, backup, exfil,
    recent, privesc, trusts, orphans, escape, k8s, campaigns, mttr, clusters, triage,
    heat, toxic, supply, webhooks]

  return (
    <>
      <PageHeader
        title="Advanced"
        subtitle="24 Wiz/Falcon-inspired control-plane capabilities: hygiene, network/data, identity/workload, and program intelligence."
        actions={
          <button className="btn" type="button" onClick={() => all.forEach((x) => x.reload())}>
            Refresh
          </button>
        }
      />
      <ErrorBanner error={all.map((x) => x.error).find(Boolean)} />

      <MetricRow
        items={[
          { label: 'Capabilities', value: b.capabilityCount ?? 24 },
          { label: 'Stale assets', value: hy.stale ?? stale.data?.staleAssets ?? 0 },
          { label: 'Sensor offline', value: hy.sensorOffline ?? sensors.data?.offline ?? 0, tone: 'high' },
          { label: 'Unencrypted', value: nd.unencrypted ?? enc.data?.unencrypted ?? 0, tone: 'crit' },
          { label: 'Exfil paths', value: nd.exfilPaths ?? exfil.data?.count ?? 0 },
          { label: 'Priv-esc', value: iw.privEsc ?? privesc.data?.count ?? 0 },
          { label: 'Container escape', value: iw.containerEscape ?? escape.data?.riskyWorkloads ?? 0, tone: 'crit' },
          { label: 'Campaigns', value: pr.campaigns ?? campaigns.data?.count ?? 0 },
          { label: 'Webhook fire', value: pr.webhookWouldFire ?? webhooks.data?.wouldFire ?? 0 },
        ]}
      />

      <section className="panel">
        <div className="panel-head">
          <h2>Advanced brief</h2>
          <p>{b.cue || 'Rollup of all 24 capabilities'}</p>
        </div>
        <DataTable
          rows={b.capabilities || []}
          empty="Load inventory + findings to populate"
          columns={[
            { key: 'id', label: '#' },
            { key: 'code', label: 'Capability' },
            { key: 'metric', label: 'Metric' },
          ]}
        />
        {(b.recommendations || []).length > 0 ? (
          <>
            <h3 style={{ marginTop: '1rem' }}>Recommendations</h3>
            <ol>
              {(b.recommendations || []).map((r) => <li key={r}>{r}</li>)}
            </ol>
          </>
        ) : null}
      </section>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Stale assets</h2><p>Not seen in 30d</p></div>
          <DataTable
            rows={stale.data?.items || []}
            empty="No stale assets"
            columns={[
              { key: 'name', label: 'Asset' },
              { key: 'ageDays', label: 'Age (d)' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Shadow IT</h2><p>Untagged / no owner</p></div>
          <DataTable
            rows={shadow.data?.items || []}
            empty="No shadow-IT cues"
            columns={[
              { key: 'name', label: 'Asset' },
              { key: 'provider', label: 'Cloud' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Sensor health</h2><p>Offline / RFM agents</p></div>
          <DataTable
            rows={sensors.data?.issues || []}
            empty="All sensors healthy (or none synced)"
            columns={[
              { key: 'hostname', label: 'Host' },
              { key: 'status', label: 'Status' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Policy coverage</h2><p>Disabled / unassigned</p></div>
          <MetricRow items={[
            { label: 'Coverage', value: `${Math.round(policies.data?.coverageScore ?? 0)}%` },
            { label: 'Disabled', value: policies.data?.disabledPolicies ?? 0 },
          ]} />
          <DataTable
            rows={policies.data?.gaps || []}
            empty="No policy gaps"
            columns={[
              { key: 'name', label: 'Policy' },
              { key: 'issue', label: 'Issue' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>

      <section className="panel">
        <div className="panel-head"><h2>Multi-cloud comparison</h2><p>Risk index by provider</p></div>
        <DataTable
          rows={clouds.data?.clouds || []}
          empty="No cloud assets"
          columns={[
            { key: 'provider', label: 'Cloud' },
            { key: 'assets', label: 'Assets' },
            { key: 'public', label: 'Public' },
            { key: 'compute', label: 'Compute' },
            { key: 'riskIndex', label: 'Risk index' },
          ]}
        />
      </section>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Segmentation gaps</h2><p>Broad / admin opens</p></div>
          <DataTable
            rows={seg.data?.gaps || []}
            empty="No risky opens"
            columns={[
              { key: 'from', label: 'From' },
              { key: 'to', label: 'To' },
              { key: 'issue', label: 'Issue' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Encryption / backup</h2><p>Data-store hygiene</p></div>
          <DataTable
            rows={[...(enc.data?.items || []), ...(backup.data?.items || [])].slice(0, 20)}
            empty="No encryption/backup gaps"
            columns={[
              { key: 'name', label: 'Asset' },
              { key: 'issue', label: 'Issue' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Data exfiltration paths</h2><p>Public → sensitive</p></div>
          <DataTable
            rows={exfil.data?.paths || []}
            empty="No exfil paths"
            columns={[
              { key: 'from', label: 'From' },
              { key: 'to', label: 'To' },
              { key: 'hops', label: 'Hops' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Recent internet exposure</h2><p>Last 14 days</p></div>
          <DataTable
            rows={recent.data?.items || []}
            empty="No recent public assets"
            columns={[
              { key: 'name', label: 'Asset' },
              { key: 'provider', label: 'Cloud' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Privilege escalation</h2><p>assumes → admin</p></div>
          <DataTable
            rows={privesc.data?.paths || []}
            empty="No priv-esc paths"
            columns={[
              { key: 'from', label: 'From' },
              { key: 'hops', label: 'Hops' },
              {
                key: 'path',
                label: 'Path',
                render: (r) => Array.isArray(r.path) ? r.path.join(' → ') : '—',
              },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Cross-account / orphaned NHI</h2></div>
          <DataTable
            rows={[...(trusts.data?.items || []), ...(orphans.data?.items || [])].slice(0, 20)}
            empty="No trust / orphan cues"
            columns={[
              { key: 'name', label: 'Name', render: (r) => r.name || r.relation || '—' },
              { key: 'issue', label: 'Issue', render: (r) => r.issue || r.recommendation || r.relation || '—' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Container escape</h2><p>Privileged / hostPath</p></div>
          <DataTable
            rows={escape.data?.items || []}
            empty="No escape-risk workloads"
            columns={[
              { key: 'name', label: 'Workload' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
              {
                key: 'flags',
                label: 'Flags',
                render: (r) => [
                  r.privileged ? 'privileged' : null,
                  r.hostNamespace ? 'hostNS' : null,
                  r.dangerousCaps ? 'caps' : null,
                ].filter(Boolean).join(', ') || '—',
              },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>K8s admission gaps</h2><p>NetworkPolicy / admission</p></div>
          <DataTable
            rows={k8s.data?.items || []}
            empty="No cluster gaps (or no clusters)"
            columns={[
              { key: 'name', label: 'Cluster' },
              {
                key: 'gaps',
                label: 'Gaps',
                render: (r) => [
                  r.missingNetworkPolicy ? 'NetworkPolicy' : null,
                  r.missingAdmission ? 'Admission' : null,
                ].filter(Boolean).join(', ') || '—',
              },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Remediation campaigns</h2></div>
          <DataTable
            rows={campaigns.data?.campaigns || []}
            empty="No open campaigns"
            columns={[
              { key: 'priority', label: 'P' },
              { key: 'campaign', label: 'Campaign' },
              { key: 'findingCount', label: '#' },
              { key: 'playbookHint', label: 'Playbook' },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>MTTR / aging</h2></div>
          <MetricRow items={[
            { label: 'MTTR (d)', value: mttr.data?.mttrDays ?? 0 },
            { label: 'Avg open age', value: mttr.data?.avgOpenAgeDays ?? 0 },
            { label: 'Open', value: mttr.data?.openSampled ?? 0 },
          ]} />
          <BarList data={mttr.data?.agingBuckets || {}} empty="No aging data" />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Finding clusters</h2><p>Dedup groups</p></div>
          <DataTable
            rows={clusters.data?.clusters || []}
            empty="No multi-finding clusters"
            columns={[
              { key: 'title', label: 'Sample', render: (r) => (r.title || '').slice(0, 40) },
              { key: 'count', label: '#' },
              { key: 'maxRisk', label: 'Risk' },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Auto-triage</h2></div>
          <DataTable
            rows={triage.data?.suggestions || []}
            empty="No suggestions"
            columns={[
              { key: 'suggestedAction', label: 'Action' },
              { key: 'title', label: 'Finding', render: (r) => (r.title || '').slice(0, 36) },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Criticality heatmap</h2><p>Crit × public/private</p></div>
          <DataTable
            rows={heat.data?.matrix || []}
            empty="No assets"
            columns={[
              { key: 'criticality', label: 'Crit' },
              { key: 'private', label: 'Private' },
              { key: 'public', label: 'Public' },
              { key: 'hot', label: 'Hot', render: (r) => (r.hot ? 'yes' : '—') },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Supply chain</h2><p>SCA / malicious / provenance</p></div>
          <MetricRow items={[
            { label: 'SBOMs', value: supply.data?.sboms ?? 0 },
            { label: 'SCA', value: supply.data?.scaFindings ?? 0 },
            { label: 'Malicious', value: supply.data?.maliciousFindings ?? 0, tone: 'crit' },
          ]} />
          <DataTable
            rows={supply.data?.items || []}
            empty="No supply-chain findings"
            columns={[
              { key: 'category', label: 'Cat' },
              { key: 'title', label: 'Title', render: (r) => (r.title || '').slice(0, 36) },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>

      <div className="split">
        <section className="panel">
          <div className="panel-head"><h2>Toxic combo feed</h2></div>
          <DataTable
            rows={(toxic.data?.items || []).map((item, i) => ({
              id: i,
              title: item.title || item.ruleId || item.name || 'toxic path',
              severity: item.severity || 'HIGH',
              hops: item.hops || item.hopCount || (Array.isArray(item.path) ? item.path.length : '—'),
            }))}
            empty="No toxic paths"
            columns={[
              { key: 'title', label: 'Signal' },
              { key: 'hops', label: 'Hops' },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Webhook alert preview</h2></div>
          <DataTable
            rows={webhooks.data?.preview || []}
            empty="Nothing would fire"
            columns={[
              { key: 'event', label: 'Event' },
              { key: 'title', label: 'Finding', render: (r) => (r.title || '').slice(0, 36) },
              { key: 'severity', label: 'Sev', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
        </section>
      </div>
    </>
  )
}
