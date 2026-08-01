import { useState } from 'react'
import { EdrApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { SeverityBadge, StatusBadge } from '../components/SeverityBadge'

const SAMPLE = `{
  "resources":[
    {"hostname":"api-host","status":"online","device_id":"dev-api-001","agent_version":"7.18.0","platform_name":"Linux"},
    {"hostname":"laptop-42","status":"offline","device_id":"dev-lap-042","agent_version":"","platform_name":"Windows","reduced_functionality_mode":"yes"}
  ],
  "alerts":[
    {"name":"Credential Access","severity":"high","hostname":"api-host","description":"lsass dump sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa CVE-2024-1234 203.0.113.9"},
    {"name":"Suspicious PowerShell","severity":"medium","hostname":"laptop-42","description":"encoded command sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
  ]
}`

const RTR_TEMPLATES = ['ps', 'netstat', 'ls', 'env', 'hostname', 'ifconfig', 'ipconfig']

export function EdrPage() {
  const overview = useAsync(() => EdrApi.overview(), [])
  const agents = useAsync(() => EdrApi.agents(), [])
  const alerts = useAsync(() => EdrApi.alerts(), [])
  const incidents = useAsync(() => EdrApi.incidents(), [])
  const iocs = useAsync(() => EdrApi.iocs(), [])
  const hostVulns = useAsync(() => EdrApi.hostVulns(), [])
  const policies = useAsync(() => EdrApi.policies(), [])
  const coverage = useAsync(() => EdrApi.coverage(), [])
  const hostGroups = useAsync(() => EdrApi.assets('host-group'), [])
  const discoverApps = useAsync(() => EdrApi.assets('discover-app'), [])
  const sensorTokens = useAsync(() => EdrApi.assets('sensor-token'), [])
  const zta = useAsync(() => EdrApi.assets('zta'), [])
  const [payload, setPayload] = useState(SAMPLE)
  const [format, setFormat] = useState('crowdstrike')
  const [syncProvider, setSyncProvider] = useState('auto')
  const [rtrCmd, setRtrCmd] = useState('ps')
  const [actionReason, setActionReason] = useState('investigation')
  const [dryRun, setDryRun] = useState(true)
  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)
  const [msg, setMsg] = useState(null)
  const o = overview.data || {}
  const cov = coverage.data || {}

  function reloadAll() {
    overview.reload(); agents.reload(); alerts.reload()
    incidents.reload(); iocs.reload(); hostVulns.reload(); policies.reload()
    coverage.reload(); hostGroups.reload(); discoverApps.reload()
    sensorTokens.reload(); zta.reload()
  }

  async function wrap(fn) {
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      return await fn()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  const actionOpts = () => ({ reason: actionReason || 'ui-action', dryRun })

  return (
    <>
      <PageHeader
        title="EDR console"
        subtitle="CrowdStrike / Defender sync: incidents, IOCs, host CVEs, policies, contain, RTR."
        actions={<button className="btn" type="button" onClick={reloadAll}>Refresh</button>}
      />
      <ErrorBanner error={overview.error || agents.error || alerts.error || actionErr} />
      {msg ? <p className="muted">{msg}</p> : null}
      <MetricRow
        items={[
          { label: 'Agents', value: o.agents },
          { label: 'Open alerts', value: o.openAlerts, tone: 'crit' },
          { label: 'Incidents', value: o.incidentsOpen ?? o.incidents, tone: 'crit' },
          { label: 'IOCs', value: o.iocs },
          { label: 'Host CVEs', value: o.hostVulns },
          { label: 'Policies', value: o.policies },
          { label: 'ZTA critical', value: o.ztaCritical ?? 0, tone: 'crit' },
          { label: 'Admin roles', value: o.adminRoles ?? 0, tone: 'crit' },
          { label: 'Identity risks', value: o.identityRisks ?? 0, tone: 'crit' },
        ]}
      />
      <section className="panel">
        <div className="panel-head">
          <h2>Coverage</h2>
          <p>Sensor online/offline and reduced-functionality posture</p>
        </div>
        <MetricRow
          items={[
            { label: 'Online', value: cov.online },
            { label: 'Offline', value: cov.offline, tone: 'crit' },
            { label: 'Contained', value: cov.contained, tone: 'crit' },
            { label: 'Reduced function', value: cov.reducedFunctionality, tone: 'crit' },
            { label: 'Sensor tokens', value: cov.sensorTokens },
            { label: 'Uncovered public compute', value: cov.uncoveredPublicCompute ?? 0, tone: 'crit' },
            { label: 'Agents low ZTA', value: cov.agentsWithLowZta ?? 0, tone: 'crit' },
            { label: 'Admin roles', value: cov.adminRoles ?? 0, tone: 'crit' },
          ]}
        />
        {(cov.uncovered || []).length ? (
          <>
            <p className="muted" style={{ marginTop: '0.75rem' }}>
              Public/internet-facing compute in inventory without a matching EDR hostname or instance id
            </p>
            <DataTable
              rows={cov.uncovered || []}
              columns={[
                { key: 'name', label: 'Asset', render: (r) => <span className="mono">{r.name}</span> },
                { key: 'type', label: 'Type' },
                { key: 'provider', label: 'Provider' },
                { key: 'assignee', label: 'Owner', render: (r) => <span className="mono">{r.assignee || '—'}</span> },
              ]}
            />
          </>
        ) : null}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Live sync</h2>
          <p>Devices/alerts + deep sync (Spotlight, Discover, ZTA, incidents, IOCs, policies)</p>
        </div>
        <div className="form-grid">
          <div className="field">
            <label htmlFor="sync-provider">Provider</label>
            <select id="sync-provider" value={syncProvider} onChange={(e) => setSyncProvider(e.target.value)}>
              <option value="auto">auto (both)</option>
              <option value="crowdstrike">crowdstrike</option>
              <option value="defender">defender</option>
            </select>
          </div>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.75rem' }}>
          <button className="btn btn-primary" type="button" disabled={busy} onClick={() => wrap(async () => {
            const res = await EdrApi.sync(syncProvider)
            setMsg(`Sync complete · deep incidents ${res.deep?.incidentsGrouped ?? 0} · iocs ${res.deep?.iocsExtracted ?? 0}`)
            reloadAll()
          })}>
            Sync (full)
          </button>
          <button className="btn" type="button" disabled={busy} onClick={() => wrap(async () => {
            const res = await EdrApi.syncDeep(syncProvider)
            setMsg(`Deep sync · grouped ${res.incidentsGrouped ?? 0}`)
            reloadAll()
          })}>
            Deep only
          </button>
        </div>
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Incidents</h2>
          <p>Grouped host clusters + vendor incidents</p>
        </div>
        <DataTable
          rows={incidents.data || []}
          columns={[
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
            { key: 'title', label: 'Title' },
            { key: 'hostname', label: 'Host', render: (r) => <span className="mono">{r.hostname || '—'}</span> },
            { key: 'alertCount', label: 'Alerts' },
            { key: 'status', label: 'Status', render: (r) => <StatusBadge value={(r.status || 'OPEN').toUpperCase()} /> },
            {
              key: 'actions',
              label: '',
              render: (r) => (
                <button className="btn" type="button" disabled={busy} onClick={() => wrap(async () => {
                  await EdrApi.triageIncident(r.id, 'closed')
                  incidents.reload(); overview.reload()
                })}>
                  Close
                </button>
              ),
            },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Alerts / IOA</h2>
          <p>Detections with tactic enrichment</p>
        </div>
        <DataTable
          rows={alerts.data || []}
          columns={[
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
            { key: 'title', label: 'Title', render: (r) => r.title || r.name },
            { key: 'tactic', label: 'Tactic', render: (r) => r.tactic || r.ioaName || '—' },
            { key: 'hostname', label: 'Host', render: (r) => <span className="mono">{r.hostname || '—'}</span> },
            { key: 'status', label: 'Status', render: (r) => <StatusBadge value={(r.status || 'OPEN').toUpperCase()} /> },
            {
              key: 'actions',
              label: '',
              render: (r) => (
                <button className="btn" type="button" disabled={busy} onClick={() => wrap(async () => {
                  await EdrApi.triage(r.id, 'closed')
                  alerts.reload(); overview.reload()
                })}>
                  Close
                </button>
              ),
            },
          ]}
        />
      </section>
      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>IOCs</h2>
            <p>Hashes, IPs, CVEs from alerts / vendors</p>
          </div>
          <DataTable
            rows={iocs.data || []}
            columns={[
              { key: 'iocType', label: 'Type' },
              { key: 'value', label: 'Value', render: (r) => <span className="mono">{r.value}</span> },
              { key: 'severity', label: 'Severity' },
              { key: 'source', label: 'Source' },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Host vulnerabilities</h2>
            <p>Spotlight / Defender CVE feed</p>
          </div>
          <DataTable
            rows={hostVulns.data || []}
            columns={[
              { key: 'cveId', label: 'CVE', render: (r) => <span className="mono">{r.cveId}</span> },
              { key: 'hostname', label: 'Host' },
              { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge value={(r.severity || '').toUpperCase()} /> },
              { key: 'exploited', label: 'Exploited', render: (r) => (r.exploited ? 'yes' : 'no') },
            ]}
          />
        </section>
      </div>
      <section className="panel">
        <div className="panel-head">
          <h2>Prevention policies</h2>
          <p>Synced prevention / ASR posture</p>
        </div>
        <DataTable
          rows={policies.data || []}
          columns={[
            { key: 'name', label: 'Name' },
            { key: 'provider', label: 'Provider' },
            { key: 'policyType', label: 'Type' },
            { key: 'enabled', label: 'Enabled', render: (r) => (r.enabled ? 'yes' : 'no') },
            { key: 'assignedHosts', label: 'Hosts' },
          ]}
        />
      </section>
      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Host groups</h2>
            <p>Synced device groups</p>
          </div>
          <DataTable
            rows={hostGroups.data || []}
            columns={[
              { key: 'name', label: 'Name' },
              { key: 'status', label: 'Status' },
              { key: 'externalId', label: 'Id', render: (r) => <span className="mono">{r.externalId || '—'}</span> },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Discover apps</h2>
            <p>Application inventory (when licensed)</p>
          </div>
          <DataTable
            rows={discoverApps.data || []}
            columns={[
              { key: 'name', label: 'Name' },
              { key: 'status', label: 'Status' },
            ]}
          />
        </section>
      </div>
      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Sensor tokens</h2>
            <p>Metadata only — raw token values are never stored</p>
          </div>
          <DataTable
            rows={sensorTokens.data || []}
            columns={[
              { key: 'name', label: 'Name' },
              { key: 'status', label: 'Status' },
            ]}
          />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Zero Trust assessments</h2>
            <p>ZTA scores by host</p>
          </div>
          <DataTable
            rows={zta.data || []}
            columns={[
              { key: 'name', label: 'Name' },
              { key: 'status', label: 'Status' },
            ]}
          />
        </section>
      </div>
      <section className="panel">
        <div className="panel-head">
          <h2>Agents · contain / RTR</h2>
          <p>RTR templates only: {RTR_TEMPLATES.join(', ')}. Actions require reason; dry-run default on.</p>
        </div>
        <div className="form-grid" style={{ marginBottom: '0.75rem' }}>
          <div className="field">
            <label htmlFor="rtr">RTR command</label>
            <select id="rtr" className="mono" value={rtrCmd} onChange={(e) => setRtrCmd(e.target.value)}>
              {RTR_TEMPLATES.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="reason">Action reason</label>
            <input id="reason" value={actionReason} onChange={(e) => setActionReason(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="dryrun">
              <input id="dryrun" type="checkbox" checked={dryRun} onChange={(e) => setDryRun(e.target.checked)} />
              {' '}Dry-run
            </label>
          </div>
        </div>
        <DataTable
          rows={agents.data || []}
          columns={[
            { key: 'hostname', label: 'Host', render: (r) => <span className="mono">{r.hostname}</span> },
            { key: 'provider', label: 'Provider' },
            { key: 'status', label: 'Status' },
            { key: 'hostGroup', label: 'Group', render: (r) => r.hostGroup || '—' },
            {
              key: 'contained',
              label: 'Contained',
              render: (r) => (r.contained ? <span className="badge FAILED">yes</span> : <span className="muted">no</span>),
            },
            {
              key: 'actions',
              label: '',
              render: (r) => (
                <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                  <button className="btn" type="button" disabled={busy || r.contained} onClick={() => wrap(async () => {
                    const res = await EdrApi.contain(r.id, actionOpts())
                    setMsg(res.mode === 'dry-run' ? `Dry-run contain ${r.hostname}` : `Contained ${r.hostname}`)
                    agents.reload(); overview.reload(); coverage.reload()
                  })}>
                    Contain
                  </button>
                  <button className="btn" type="button" disabled={busy || !r.contained} onClick={() => wrap(async () => {
                    const res = await EdrApi.lift(r.id, actionOpts())
                    setMsg(res.mode === 'dry-run' ? `Dry-run lift ${r.hostname}` : `Lifted ${r.hostname}`)
                    agents.reload(); overview.reload(); coverage.reload()
                  })}>
                    Lift
                  </button>
                  <button className="btn" type="button" disabled={busy} onClick={() => wrap(async () => {
                    const res = await EdrApi.rtr(r.id, rtrCmd, actionOpts())
                    setMsg(`RTR ${res.mode}: ${res.accepted ? 'accepted' : 'rejected'} · ${res.message || res.command || ''}`)
                  })}>
                    RTR
                  </button>
                </div>
              ),
            },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Ingest</h2>
          <p>CrowdStrike / Defender / generic JSON</p>
        </div>
        <form onSubmit={(e) => { e.preventDefault(); wrap(async () => {
          const res = await EdrApi.ingest(payload, format)
          setMsg(`Alerts ${res.alertsCreated ?? 0} · agents ${res.agentsUpserted ?? 0}`)
          reloadAll()
        })}}>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="fmt">Format</label>
              <select id="fmt" value={format} onChange={(e) => setFormat(e.target.value)}>
                <option value="auto">auto</option>
                <option value="crowdstrike">crowdstrike</option>
                <option value="defender">defender</option>
                <option value="generic">generic</option>
              </select>
            </div>
          </div>
          <div className="field">
            <label htmlFor="edr-json">Payload</label>
            <textarea id="edr-json" className="mono" rows={6} value={payload} onChange={(e) => setPayload(e.target.value)} />
          </div>
          <button className="btn btn-primary" type="submit" disabled={busy} style={{ marginTop: '0.75rem' }}>Ingest</button>
        </form>
      </section>
    </>
  )
}
