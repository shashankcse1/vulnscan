import { useState } from 'react'
import { Link } from 'react-router-dom'
import { RegistryProjectsApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'

/** Wave 31+35+49+64+85 — Harbor-lite, product, vuln ops, allowlist/webhooks, retention. */
export function RegistriesPage() {
  const projects = useAsync(() => RegistryProjectsApi.list(), [])
  const product = useAsync(() => RegistryProjectsApi.product(), [])
  const overview = useAsync(() => RegistryProjectsApi.vulnOverview().catch(() => null), [])
  const retention = useAsync(() => RegistryProjectsApi.retentionSummary().catch(() => null), [])
  const [name, setName] = useState('')
  const [host, setHost] = useState('docker.io')
  const [path, setPath] = useState('')
  const [tags, setTags] = useState('latest')
  const [busy, setBusy] = useState(false)
  const [actionErr, setActionErr] = useState(null)
  const [msg, setMsg] = useState(null)
  const [detail, setDetail] = useState(null)
  const [productDetail, setProductDetail] = useState(null)
  const [vulnDetail, setVulnDetail] = useState(null)
  const [wave64Detail, setWave64Detail] = useState(null)
  const [wave85Detail, setWave85Detail] = useState(null)

  const rows = projects.data || []
  const ov = overview.data || {}

  async function createProject(e) {
    e.preventDefault()
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      await RegistryProjectsApi.create({
        name,
        registryHost: host,
        projectPath: path || name,
        tags,
      })
      setName('')
      setPath('')
      setMsg('Registry project created')
      projects.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function scanProject(id) {
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      const result = await RegistryProjectsApi.scan(id, { wait: true, tags })
      setMsg(`Scan ${result.scanId?.slice?.(0, 8) || result.scanId} · ${result.status} · findings=${result.findingCount ?? 0}`)
      projects.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function showImages(id) {
    setBusy(true)
    setActionErr(null)
    try {
      setDetail(await RegistryProjectsApi.images(id))
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function showVulnOps(id) {
    setBusy(true)
    setActionErr(null)
    try {
      const [metrics, byImage, delta] = await Promise.all([
        RegistryProjectsApi.vulnMetrics(id),
        RegistryProjectsApi.vulnByImage(id),
        RegistryProjectsApi.vulnDelta(id),
      ])
      setVulnDetail({ metrics, byImage, delta })
      setMsg(`Vuln ops risk=${metrics.riskScore} new=${delta.newCount} fixed=${delta.fixedCount}`)
      overview.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function harborActions(id) {
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      const robot = await RegistryProjectsApi.createRobot(id, { name: `robot-${Date.now() % 10000}`, scopes: 'pull' })
      const tokenOnce = robot.token
      delete robot.token
      const policy = await RegistryProjectsApi.createReplication(id, {
        name: `repl-${Date.now() % 10000}`,
        destRegistry: 'mirror.example.com',
        destProject: 'backup',
      })
      const run = await RegistryProjectsApi.runReplication(policy.id)
      const gc = await RegistryProjectsApi.runGc(id, { dryRun: true })
      setProductDetail({
        projectId: id,
        robot,
        tokenOnce,
        policy,
        run,
        gc,
        robots: await RegistryProjectsApi.listRobots(id),
      })
      setMsg('Harbor product: robot + replication + GC dry-run (token shown once in panel)')
      product.reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function wave64Actions(id) {
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      const allowlist = await RegistryProjectsApi.putCveAllowlist(id, {
        cveIds: ['CVE-2024-2222'],
        reason: 'Wave 64 lab allowlist',
      })
      const preview = await RegistryProjectsApi.previewCveAllowlist(id)
      const metrics = await RegistryProjectsApi.vulnMetrics(id)
      const webhook = await RegistryProjectsApi.createWebhook(id, {
        name: `wh-${Date.now() % 10000}`,
        targetUrl: 'https://example.com/harbor-hook',
        events: 'registry.scan.completed,registry.cve.high',
        minSeverity: 'HIGH',
      })
      const notify = await RegistryProjectsApi.notifyWebhooks(id, { dryRun: true })
      setWave64Detail({ projectId: id, allowlist, preview, metrics, webhook, notify })
      setMsg(
        `Wave 64: allowlist=${allowlist.count ?? 0} effectiveOpen=${preview.effectiveOpen ?? 0}` +
          ` webhooks notify dry-run deliveries=${(notify.deliveries || []).length}`,
      )
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function wave85Actions(id) {
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      const policy = await RegistryProjectsApi.putRetentionPolicy(id, {
        name: 'keep-recent',
        keepLastN: 2,
        keepDays: 30,
        tagPattern: '.*',
        alwaysKeepLatest: true,
        enabled: true,
      })
      const immutable = await RegistryProjectsApi.addImmutableTag(id, {
        tagPattern: 'release-.*',
        reason: 'Wave 85 prod releases',
      })
      const evalTag = await RegistryProjectsApi.evaluateImmutableTag(id, 'release-1.0.0')
      const preview = await RegistryProjectsApi.previewRetention(id)
      setWave85Detail({ projectId: id, policy, immutable, evalTag, preview })
      retention.reload()
      setMsg(
        `Wave 85: retention wouldDelete=${preview.wouldDelete ?? 0} protected=${preview.protected ?? 0}` +
          ` · immutable=${evalTag.immutable}`,
      )
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Registries"
        subtitle="Harbor control plane — projects, allowlist/webhooks, retention/immutable tags, robots/repl/GC (no blob daemon)"
        actions={
          <button className="btn" type="button" onClick={() => { projects.reload(); product.reload(); retention.reload() }}>Refresh</button>
        }
      />
      <ErrorBanner error={projects.error || product.error || actionErr} />
      {msg ? <p className="muted">{msg}</p> : null}

      <MetricRow
        items={[
          { label: 'Projects', value: rows.length, tone: 'high' },
          { label: 'Affected', value: ov.affectedProjects ?? 0, tone: (ov.affectedProjects || 0) > 0 ? 'crit' : 'ok' },
          { label: 'Open CVEs', value: ov.open ?? 0, tone: (ov.open || 0) > 0 ? 'crit' : 'ok' },
          { label: 'KEV', value: ov.kev ?? 0, tone: (ov.kev || 0) > 0 ? 'crit' : 'ok' },
          { label: 'Robots', value: product.data?.robots ?? 0 },
          { label: 'Retention policies', value: retention.data?.policies ?? 0 },
          { label: 'Immutable rules', value: retention.data?.immutableRules ?? 0 },
        ]}
      />

      <section className="panel">
        <div className="panel-head">
          <h2>New project</h2>
          <p>Maps to registryHost/projectPath for crane+trivy / builtin-registry</p>
        </div>
        <form className="form-grid" onSubmit={createProject}>
          <label>
            Name
            <input value={name} onChange={(e) => setName(e.target.value)} required />
          </label>
          <label>
            Registry host
            <input value={host} onChange={(e) => setHost(e.target.value)} required />
          </label>
          <label>
            Project path
            <input value={path} onChange={(e) => setPath(e.target.value)} placeholder="library/alpine" />
          </label>
          <label>
            Tags
            <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="latest,v1" />
          </label>
          <button className="btn" type="submit" disabled={busy}>Create</button>
        </form>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Projects</h2>
          <p>{rows.length} registered</p>
        </div>
        <DataTable
          rows={rows}
          empty="No registry projects yet"
          columns={[
            { key: 'name', label: 'Name' },
            { key: 'target', label: 'Target', render: (r) => <span className="mono">{r.target}</span> },
            { key: 'tags', label: 'Tags' },
            {
              key: 'lastScanId',
              label: 'Last scan',
              render: (r) => r.lastScanId
                ? <Link to={`/scans/${r.lastScanId}`}>{String(r.lastScanId).slice(0, 8)}</Link>
                : '—',
            },
            {
              key: 'actions',
              label: '',
              render: (r) => (
                <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                  <button className="btn" type="button" disabled={busy} onClick={() => scanProject(r.id)}>Scan</button>
                  <button className="btn" type="button" disabled={busy} onClick={() => showImages(r.id)}>Images</button>
                  <button className="btn" type="button" disabled={busy} onClick={() => showVulnOps(r.id)}>Vulns</button>
                  <button className="btn" type="button" disabled={busy} onClick={() => wave64Actions(r.id)}>Allowlist</button>
                  <button className="btn" type="button" disabled={busy} onClick={() => wave85Actions(r.id)}>Retention</button>
                  <button className="btn" type="button" disabled={busy} onClick={() => harborActions(r.id)}>Harbor</button>
                </div>
              ),
            },
          ]}
        />
      </section>

      {wave85Detail ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Retention / immutable</h2>
            <p>Wave 85 Harbor tag retention preview (catalog only)</p>
          </div>
          <pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: '0.85rem' }}>
            {JSON.stringify(wave85Detail, null, 2)}
          </pre>
        </section>
      ) : null}

      {wave64Detail ? (
        <section className="panel">
          <div className="panel-head">
            <h2>CVE allowlist + webhooks</h2>
            <p>Wave 64 — Harbor project allowlist + IMAGE SCAN COMPLETED lite</p>
          </div>
          <pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: '0.8rem' }}>
            {JSON.stringify(wave64Detail, null, 2)}
          </pre>
        </section>
      ) : null}

      {vulnDetail ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Vulnerability ops</h2>
            <p>Wave 49 — metrics / by-image / delta</p>
          </div>
          <pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: '0.8rem' }}>
            {JSON.stringify(vulnDetail, null, 2)}
          </pre>
        </section>
      ) : null}

      {detail ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Images</h2>
            <p>{detail.cue}</p>
          </div>
          <pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: '0.8rem' }}>
            {JSON.stringify(detail.images || [], null, 2)}
          </pre>
        </section>
      ) : null}

      {productDetail ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Harbor product</h2>
            <p>Project {String(productDetail.projectId || '').slice(0, 8)} — robots / replication / GC</p>
          </div>
          <pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: '0.8rem' }}>
            {JSON.stringify(productDetail, null, 2)}
          </pre>
        </section>
      ) : null}
    </>
  )
}
