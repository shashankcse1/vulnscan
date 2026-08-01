import { Link } from 'react-router-dom'
import { CnappApi, PoliciesApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'

// Reads an "armed" boolean defensively across the shapes the backend has used for continuous
// EDR/SBOM status: current `envVars.VULNSCAN_CONTINUOUS_EDR.armed` (ContinuousCnappService), or a
// flatter top-level `edrArmed`/`sbomArmed` some older/alternate builds may expose. Returns null
// (unknown) rather than guessing when neither shape is present.
function armedStatus(continuousData, envVarKey, flatKeys) {
  if (!continuousData) return null
  const entry = continuousData.envVars?.[envVarKey]
  if (entry && typeof entry === 'object' && 'armed' in entry) return !!entry.armed
  for (const key of flatKeys) {
    if (continuousData[key] != null) return !!continuousData[key]
  }
  return null
}

function ArmedChip({ label, armed }) {
  const cls = armed == null ? 'PENDING' : armed ? 'OPEN' : 'CANCELLED'
  const text = armed == null ? 'unknown' : armed ? 'armed' : 'off'
  return <span className={`badge ${cls}`}>{label}: {text}</span>
}

export function ZeroTrustPage() {
  const { data, error, reload } = useAsync(() => CnappApi.zeroTrustSummary(), [])
  const continuous = useAsync(() => CnappApi.continuousStatus().catch(() => null), [])
  const agentPolicies = useAsync(() => PoliciesApi.agents().catch(() => null), [])
  const byControl = data?.byControl || {}
  const edrArmed = armedStatus(continuous.data, 'VULNSCAN_CONTINUOUS_EDR', ['edrArmed'])
  const sbomArmed = armedStatus(continuous.data, 'VULNSCAN_CONTINUOUS_SBOM', ['sbomArmed'])

  return (
    <>
      <PageHeader
        title="Zero Trust"
        subtitle="OpenAPI, Ingress, Gateway API, and Istio control gaps from ZERO_TRUST scans."
        actions={(
          <div className="toolbar">
            <Link className="btn" to="/scans">Run ZERO_TRUST scan</Link>
            <button className="btn" type="button" onClick={reload}>Refresh</button>
          </div>
        )}
      />
      <ErrorBanner error={error} />
      <MetricRow
        items={[
          { label: 'Open gaps', value: data?.openGaps ?? '—' },
          { label: 'Critical', value: data?.criticalGaps ?? '—' },
          { label: 'Intentional public', value: data?.intentionalPublic ?? '—' },
          { label: 'Engine', value: data?.engine || '—' },
          { label: 'Continuous jobs', value: continuous.data?.scheduleCount ?? '—' },
          { label: 'Agent policy packs', value: agentPolicies.data?.packs?.length ?? '—' },
        ]}
      />
      <div className="toolbar" style={{ marginBottom: '1rem' }}>
        <ArmedChip label="Continuous EDR" armed={edrArmed} />
        <ArmedChip label="Continuous SBOM" armed={sbomArmed} />
      </div>
      <section className="panel">
        <div className="panel-head">
          <h2>By control class</h2>
          <p>Aggregated from open ZERO_TRUST findings</p>
        </div>
        <div className="graph">
          {Object.entries(byControl).map(([k, v]) => (
            <div key={k} className="node">
              <strong>{k}</strong>
              <div className="muted">{v}</div>
            </div>
          ))}
          {!Object.keys(byControl).length ? <span className="muted">No ZT findings yet — run a ZERO_TRUST scan.</span> : null}
        </div>
      </section>
      <DataTable
        rows={data?.topGaps || []}
        columns={[
          { key: 'severity', label: 'Sev' },
          { key: 'control', label: 'Control' },
          { key: 'title', label: 'Gap' },
          { key: 'location', label: 'Location', render: (r) => <span className="mono">{truncate(r.location, 48)}</span> },
          {
            key: 'link',
            label: '',
            render: () => <Link to="/findings?category=ZERO_TRUST">Findings</Link>,
          },
        ]}
      />
    </>
  )
}

function truncate(s, n) {
  if (!s) return '—'
  return s.length <= n ? s : `${s.slice(0, n)}…`
}
