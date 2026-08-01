import { useState } from 'react'
import { CnappApi, InventoryApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { MetricRow } from '../components/MetricRow'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'
import { BarList } from '../components/BarList'

export function InventoryPage() {
  const graph = useAsync(() => InventoryApi.graph(), [])
  const coverage = useAsync(() => InventoryApi.coverage(), [])
  const images = useAsync(() => CnappApi.imageAgentlessSummary(), [])
  const snaps = useAsync(() => CnappApi.snapshotAgentlessSummary(), [])
  const mounts = useAsync(() => CnappApi.snapshotMounts().catch(() => null), [])
  const [qType, setQType] = useState('s3')
  const [qPublic, setQPublic] = useState(true)
  const [qRelation, setQRelation] = useState('can-access')
  const [qPathFrom, setQPathFrom] = useState('')
  const [queryRes, setQueryRes] = useState(null)
  const [qBusy, setQBusy] = useState(false)
  const [qErr, setQErr] = useState(null)
  const [imgDetail, setImgDetail] = useState(null)
  const [diskDetail, setDiskDetail] = useState(null)
  const [ingestJson, setIngestJson] = useState('')
  const [ingestBusy, setIngestBusy] = useState(false)
  const [ingestErr, setIngestErr] = useState(null)
  const [ingestMsg, setIngestMsg] = useState(null)
  const [fixtureBusy, setFixtureBusy] = useState(false)
  const [fixtureNote, setFixtureNote] = useState(null)
  const [fsMountPath, setFsMountPath] = useState('')
  const [fsBindAsset, setFsBindAsset] = useState('')
  const [fsBusy, setFsBusy] = useState(false)
  const [fsErr, setFsErr] = useState(null)
  const [fsResult, setFsResult] = useState(null)
  const [ownerAssetId, setOwnerAssetId] = useState('')
  const [ownerValue, setOwnerValue] = useState('')
  const [ownerBusy, setOwnerBusy] = useState(false)
  const [ownerErr, setOwnerErr] = useState(null)
  const [ownerMsg, setOwnerMsg] = useState(null)
  const g = graph.data || {}
  const c = coverage.data || {}
  const img = images.data || {}
  const snap = snaps.data || {}
  const assets = g.assets || g.nodes || []
  const edges = g.edges || []
  const byProvider = g.byProvider || {}
  const byType = g.byType || {}
  if (!Object.keys(byProvider).length) {
    for (const a of assets) {
      const p = a.provider || 'unknown'
      byProvider[p] = (byProvider[p] || 0) + 1
    }
  }
  const exposurePaths = c.attackPaths || g.attackPaths || g.exposurePaths || []
  const publicCount = g.publicAssets ?? assets.filter((a) => a.publicExposure).length

  async function openImage(digest) {
    setQBusy(true)
    setQErr(null)
    try {
      setImgDetail(await CnappApi.imageAgentlessDetail(digest))
    } catch (err) {
      setQErr(err)
    } finally {
      setQBusy(false)
    }
  }

  async function openDisk(id) {
    setQBusy(true)
    setQErr(null)
    try {
      setDiskDetail(await CnappApi.snapshotAgentlessDetail(id))
    } catch (err) {
      setQErr(err)
    } finally {
      setQBusy(false)
    }
  }

  async function runQuery(e) {
    e.preventDefault()
    setQBusy(true)
    setQErr(null)
    try {
      const res = await InventoryApi.graphQuery({
        type: qType || undefined,
        publicOnly: qPublic ? 'true' : undefined,
        relation: qRelation || undefined,
        pathFrom: qPathFrom || undefined,
        depth: '3',
      })
      setQueryRes(res)
    } catch (err) {
      setQErr(err)
    } finally {
      setQBusy(false)
    }
  }

  async function loadFixture() {
    setFixtureBusy(true)
    setFixtureNote(null)
    try {
      const res = await fetch('/samples/cloud/inventory-fixture.json')
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const body = await res.json()
      setIngestJson(JSON.stringify(body, null, 2))
      setFixtureNote('Loaded samples/cloud/inventory-fixture.json — review then click Ingest.')
    } catch {
      setFixtureNote('Could not fetch the bundled fixture — use the demo script (samples/poc/cnapp-demo.sh) or paste JSON manually.')
    } finally {
      setFixtureBusy(false)
    }
  }

  async function runIngest(e) {
    e.preventDefault()
    setIngestBusy(true)
    setIngestErr(null)
    setIngestMsg(null)
    try {
      const body = JSON.parse(ingestJson)
      const res = await InventoryApi.ingest(body)
      setIngestMsg(`Ingested ${res.assetsUpserted ?? 0} assets, ${res.edgesAdded ?? 0} edges`)
      graph.reload()
      coverage.reload()
    } catch (err) {
      setIngestErr(err)
    } finally {
      setIngestBusy(false)
    }
  }

  async function runScanFs(e) {
    e.preventDefault()
    setFsBusy(true)
    setFsErr(null)
    try {
      const res = await CnappApi.snapshotScanFs({
        mountPath: fsMountPath,
        bindAsset: fsBindAsset || undefined,
      })
      setFsResult(res)
      snaps.reload()
    } catch (err) {
      setFsErr(err)
    } finally {
      setFsBusy(false)
    }
  }

  async function saveOwner(e) {
    e.preventDefault()
    setOwnerBusy(true)
    setOwnerErr(null)
    setOwnerMsg(null)
    try {
      await InventoryApi.setOwners(ownerAssetId, [ownerValue])
      setOwnerMsg(`Owner set on ${ownerAssetId.slice(0, 8)}… → ${ownerValue}`)
      graph.reload()
    } catch (err) {
      setOwnerErr(err)
    } finally {
      setOwnerBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Cloud inventory"
        subtitle="Wiz-class asset graph, Cypher-lite query, agent coverage, and multi-hop exposure paths."
        actions={<button className="btn" type="button" onClick={() => { graph.reload(); coverage.reload(); images.reload(); snaps.reload() }}>Refresh</button>}
      />
      <ErrorBanner error={graph.error || coverage.error || images.error || snaps.error || qErr} />
      <MetricRow
        items={[
          { label: 'Assets', value: g.assetCount ?? assets.length },
          { label: 'Edges', value: edges.length },
          { label: 'Public', value: publicCount, tone: 'crit' },
          { label: 'EDR coverage', value: `${c.coveragePercent ?? '—'}%`, tone: (c.coveragePercent ?? 100) < 80 ? 'crit' : 'ok' },
          { label: 'Bare public', value: c.barePublicCompute ?? 0, tone: 'crit' },
          { label: 'Images', value: img.containerImages ?? c.containerImages ?? 0 },
          { label: 'Disks', value: snap.volumes ?? c.diskVolumes ?? 0 },
          { label: 'Snapshots', value: snap.snapshots ?? c.snapshotAssets ?? 0 },
          { label: 'Unencrypted disks', value: snap.unencryptedVolumes ?? 0, tone: 'crit' },
        ]}
      />
      <section className="panel">
        <div className="panel-head">
          <h2>Graph query</h2>
          <p>Filter nodes / relations and traverse paths (Security Graph)</p>
        </div>
        <p className="muted" style={{ marginTop: '-0.5rem' }}>
          Note: this is a filter/BFS query over the asset graph — not full Cypher.
        </p>
        <form className="form-grid" onSubmit={runQuery}>
          <div className="field">
            <label htmlFor="qtype">Type contains</label>
            <input id="qtype" value={qType} onChange={(e) => setQType(e.target.value)} placeholder="s3, ec2, iam-role" />
          </div>
          <div className="field">
            <label htmlFor="qrel">Relation</label>
            <input id="qrel" value={qRelation} onChange={(e) => setQRelation(e.target.value)} placeholder="can-access" />
          </div>
          <div className="field">
            <label htmlFor="qpath">Path from (asset id)</label>
            <input id="qpath" className="mono" value={qPathFrom} onChange={(e) => setQPathFrom(e.target.value)} placeholder="optional UUID" />
          </div>
          <div className="field">
            <label htmlFor="qpub">Public only</label>
            <select id="qpub" value={qPublic ? 'yes' : 'no'} onChange={(e) => setQPublic(e.target.value === 'yes')}>
              <option value="yes">Yes</option>
              <option value="no">No</option>
            </select>
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={qBusy}>Query</button>
          </div>
        </form>
        {queryRes ? (
          <>
            <MetricRow
              items={[
                { label: 'Matched nodes', value: queryRes.nodeCount },
                { label: 'Matched edges', value: queryRes.edgeCount },
                { label: 'Paths', value: (queryRes.paths || []).length },
              ]}
            />
            <DataTable
              rows={queryRes.nodes || []}
              empty="No nodes matched"
              columns={[
                { key: 'name', label: 'Name' },
                { key: 'type', label: 'Type' },
                { key: 'provider', label: 'Provider' },
                { key: 'public', label: 'Public', render: (r) => (r.public ? 'yes' : 'no') },
                { key: 'id', label: 'Id', render: (r) => <span className="mono">{String(r.id).slice(0, 8)}</span> },
              ]}
            />
            <DataTable
              rows={queryRes.edges || []}
              empty="No edges matched"
              columns={[
                { key: 'from', label: 'From', render: (r) => <span className="mono">{String(r.from || r.fromId || '').slice(0, 8)}</span> },
                { key: 'relation', label: 'Relation', render: (r) => <span className="mono">{r.relation}</span> },
                { key: 'to', label: 'To', render: (r) => <span className="mono">{String(r.to || r.toId || '').slice(0, 8)}</span> },
              ]}
            />
            {(queryRes.paths || []).length ? (
              <DataTable
                rows={queryRes.paths || []}
                columns={[
                  { key: 'hops', label: 'Hops' },
                  { key: 'path', label: 'Path', render: (r) => <span className="mono">{(r.path || []).join(' → ')}</span> },
                  { key: 'endPublic', label: 'Ends public', render: (r) => (r.endPublic ? 'yes' : 'no') },
                ]}
              />
            ) : null}
          </>
        ) : null}
      </section>
      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>Offline inventory ingest</h2>
            <p>Paste an ingest payload (assets + edges) — see samples/cloud/inventory-fixture.json</p>
          </div>
          <ErrorBanner error={ingestErr} />
          {ingestMsg ? <p className="muted">{ingestMsg}</p> : null}
          {fixtureNote ? <p className="muted">{fixtureNote}</p> : null}
          <form onSubmit={runIngest}>
            <div className="field">
              <label htmlFor="ingest-json">Ingest JSON</label>
              <textarea
                id="ingest-json"
                className="mono"
                rows={6}
                value={ingestJson}
                onChange={(e) => setIngestJson(e.target.value)}
                placeholder='{"enrich": true, "assets": [...], "edges": [...]}'
              />
            </div>
            <div className="toolbar">
              <button className="btn btn-primary" type="submit" disabled={ingestBusy || !ingestJson.trim()}>
                {ingestBusy ? 'Ingesting…' : 'Ingest'}
              </button>
              <button className="btn" type="button" disabled={fixtureBusy} onClick={loadFixture}>
                {fixtureBusy ? 'Loading…' : 'Load fixture'}
              </button>
            </div>
          </form>
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Snapshot FS worker</h2>
            <p>Read-only scan of an operator-mounted snapshot (no cloud snapshot create/attach)</p>
          </div>
          <ErrorBanner error={fsErr} />
          <DataTable
            rows={mounts.data?.mounts || []}
            empty={mounts.data?.mounts ? 'No vulnscan-snap-* mounts under base path' : 'No mounts discovered (or endpoint unavailable)'}
            columns={[
              { key: 'mountPath', label: 'Mount path', render: (r) => <span className="mono">{r.mountPath}</span> },
              { key: 'name', label: 'Name' },
              { key: 'readable', label: 'Readable', render: (r) => (r.readable ? 'yes' : 'no') },
              {
                key: 'actions',
                label: '',
                render: (r) => (
                  <button className="btn" type="button" onClick={() => setFsMountPath(r.mountPath)}>Use</button>
                ),
              },
            ]}
          />
          <form className="form-grid" style={{ marginTop: '0.75rem' }} onSubmit={runScanFs}>
            <div className="field">
              <label htmlFor="fs-mount">Mount path</label>
              <input id="fs-mount" className="mono" required value={fsMountPath}
                onChange={(e) => setFsMountPath(e.target.value)} placeholder="/mnt/vulnscan-snap-vol-1" />
            </div>
            <div className="field">
              <label htmlFor="fs-bind">Bind asset (optional)</label>
              <input id="fs-bind" className="mono" value={fsBindAsset}
                onChange={(e) => setFsBindAsset(e.target.value)} placeholder="asset id or external id" />
            </div>
            <div className="field" style={{ justifyContent: 'end' }}>
              <label>&nbsp;</label>
              <button className="btn" type="submit" disabled={fsBusy || !fsMountPath.trim()}>
                {fsBusy ? 'Scanning…' : 'Scan FS'}
              </button>
            </div>
          </form>
          {fsResult ? (
            <p className="muted" style={{ marginTop: '0.5rem' }}>
              {fsResult.fsScanned ? `Scanned ${fsResult.mountPath} · ${fsResult.findingCount ?? 0} findings (${fsResult.fsCves ?? 0} CVEs, ${fsResult.kev ?? 0} KEV)`
                : (fsResult.message || 'No result')}
            </p>
          ) : null}
        </section>
      </div>
      <section className="panel">
        <div className="panel-head">
          <h2>Asset owner edit</h2>
          <p>Assign an owner to a specific asset id</p>
        </div>
        <ErrorBanner error={ownerErr} />
        {ownerMsg ? <p className="muted">{ownerMsg}</p> : null}
        <form className="form-grid" onSubmit={saveOwner}>
          <div className="field">
            <label htmlFor="owner-asset">Asset</label>
            <select id="owner-asset" required value={ownerAssetId} onChange={(e) => setOwnerAssetId(e.target.value)}>
              <option value="">Select asset…</option>
              {assets.slice(0, 200).map((a) => (
                <option key={a.id} value={a.id}>{a.name || a.externalId || a.id}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="owner-value">Owner</label>
            <input id="owner-value" required value={ownerValue} onChange={(e) => setOwnerValue(e.target.value)} placeholder="team@example.com" />
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={ownerBusy || !ownerAssetId || !ownerValue.trim()}>
              Save owner
            </button>
          </div>
        </form>
      </section>
      <div className="split">
        <section className="panel">
          <div className="panel-head">
            <h2>By provider</h2>
            <p>Asset mix</p>
          </div>
          <BarList data={byProvider} empty="Run a CLOUD_INVENTORY scan to populate" />
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>By type</h2>
            <p>Compute, storage, identity, network</p>
          </div>
          <BarList data={byType} empty="No type breakdown yet" />
        </section>
      </div>
      <section className="panel">
        <div className="panel-head">
          <h2>Coverage gaps</h2>
          <p>Public compute without EDR agent</p>
        </div>
        <DataTable
          rows={c.gaps || []}
          empty="No bare-public compute gaps"
          columns={[
            { key: 'name', label: 'Asset' },
            { key: 'provider', label: 'Provider' },
            { key: 'type', label: 'Type' },
            { key: 'hostname', label: 'Host', render: (r) => <span className="mono">{r.hostname || '—'}</span> },
            { key: 'risk', label: 'Risk' },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Exposure / attack paths</h2>
          <p>Internet → control → workload → blind spot</p>
        </div>
        <DataTable
          rows={Array.isArray(exposurePaths) ? exposurePaths : []}
          empty="No public exposure paths — inventory clean or not synced"
          columns={[
            { key: 'asset', label: 'Asset', render: (r) => r.name || r.asset || '—' },
            { key: 'type', label: 'Type', render: (r) => r.type || r.assetType || '—' },
            { key: 'provider', label: 'Provider' },
            {
              key: 'path',
              label: 'Path',
              render: (r) => (
                <span className="mono">
                  {Array.isArray(r.path) ? r.path.join(' → ') : (r.path || 'internet → public')}
                </span>
              ),
            },
            { key: 'risk', label: 'Risk', render: (r) => r.risk || '—' },
            { key: 'rationale', label: 'Why', render: (r) => r.rationale || '—' },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Top risk assets</h2>
          <p>Scored from exposure × agent gap × host CVEs × findings</p>
        </div>
        <DataTable
          rows={c.topRiskAssets || []}
          columns={[
            { key: 'name', label: 'Name' },
            { key: 'provider', label: 'Provider' },
            { key: 'type', label: 'Type' },
            { key: 'public', label: 'Public', render: (r) => (r.public ? 'yes' : 'no') },
            { key: 'agentCovered', label: 'Agent', render: (r) => (r.agentCovered ? 'yes' : 'no') },
            { key: 'riskScore', label: 'Risk' },
          ]}
        />
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Image agentless</h2>
          <p>Registry digests × workload deployments × SBOM/CVE join (Phase B)</p>
        </div>
        <MetricRow
          items={[
            { label: 'Digests', value: img.uniqueDigests ?? 0 },
            { label: 'uses-image edges', value: img.usesImageEdges ?? 0 },
            { label: 'SBOMs w/ digest', value: img.sbomsWithDigest ?? 0 },
            { label: 'Public deployments', value: img.publicWorkloadImageEdges ?? 0, tone: 'crit' },
          ]}
        />
        <DataTable
          rows={img.topDeployedDigests || []}
          empty="Run image-agentless-sync after CLOUD_INVENTORY"
          columns={[
            {
              key: 'digest',
              label: 'Digest',
              render: (r) => (
                <button className="btn link mono" type="button" disabled={qBusy} onClick={() => openImage(r.digest)}>
                  {String(r.digest || '').slice(0, 19)}…
                </button>
              ),
            },
            { key: 'workloads', label: 'Workloads' },
          ]}
        />
        {imgDetail?.found ? (
          <div style={{ marginTop: '1rem' }}>
            <p className="muted">
              {imgDetail.name} · {imgDetail.workloadCount ?? 0} workloads · {(imgDetail.cves || []).length} CVEs · {(imgDetail.sboms || []).length} SBOMs
            </p>
            <DataTable
              rows={imgDetail.workloads || []}
              empty="No workloads use this digest"
              columns={[
                { key: 'name', label: 'Workload' },
                { key: 'type', label: 'Type' },
                { key: 'provider', label: 'Provider' },
                { key: 'public', label: 'Public', render: (r) => (r.public ? 'yes' : 'no') },
              ]}
            />
            <DataTable
              rows={imgDetail.cves || []}
              empty="No CVEs indexed for this digest"
              columns={[
                { key: 'cve', label: 'CVE' },
                { key: 'severity', label: 'Severity' },
                { key: 'product', label: 'Package' },
                { key: 'kev', label: 'KEV', render: (r) => (r.kev ? 'yes' : 'no') },
              ]}
            />
          </div>
        ) : null}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Snapshot / disk agentless</h2>
          <p>Read-only volume + snapshot inventory (Phase C) — no cloud snapshot create</p>
        </div>
        <MetricRow
          items={[
            { label: 'Volumes', value: snap.volumes ?? 0 },
            { label: 'Snapshots', value: snap.snapshots ?? 0 },
            { label: 'attached-to', value: snap.attachedEdges ?? 0 },
            { label: 'Unencrypted', value: snap.unencryptedVolumes ?? 0, tone: 'crit' },
            { label: 'Public + disk', value: snap.publicComputeWithDisk ?? 0, tone: 'crit' },
          ]}
        />
        <DataTable
          rows={(assets || []).filter((a) => {
            const t = (a.assetType || a.type || '').toLowerCase()
            return t.includes('ebs-volume') || t.includes('managed-disk') || t.includes('persistent-disk')
              || t.includes('snapshot')
          }).slice(0, 40)}
          empty="Run snapshot-agentless-sync after CLOUD_INVENTORY"
          columns={[
            {
              key: 'name',
              label: 'Disk / snapshot',
              render: (r) => (
                <button className="btn link mono" type="button" disabled={qBusy}
                  onClick={() => openDisk(r.externalId || r.id)}>
                  {r.name || r.externalId || r.id}
                </button>
              ),
            },
            { key: 'assetType', label: 'Type', render: (r) => r.assetType || r.type || '—' },
            { key: 'provider', label: 'Provider' },
            { key: 'region', label: 'Region' },
          ]}
        />
        {diskDetail?.found ? (
          <div style={{ marginTop: '1rem' }}>
            <p className="muted">
              {diskDetail.name} · {(diskDetail.attachedCompute || []).length} compute · {(diskDetail.cves || []).length} CVEs
            </p>
            <DataTable
              rows={diskDetail.attachedCompute || []}
              empty="No attached compute"
              columns={[
                { key: 'name', label: 'Compute' },
                { key: 'type', label: 'Type' },
                { key: 'public', label: 'Public', render: (r) => (r.public ? 'yes' : 'no') },
              ]}
            />
            <DataTable
              rows={diskDetail.cves || []}
              empty="No fs CVEs (optional: snapshot-agentless-sync --scanFilesystem true --mountPath /mnt/snap)"
              columns={[
                { key: 'cve', label: 'CVE' },
                { key: 'severity', label: 'Severity' },
                { key: 'product', label: 'Package' },
                { key: 'kev', label: 'KEV', render: (r) => (r.kev ? 'yes' : 'no') },
              ]}
            />
          </div>
        ) : null}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Assets</h2>
          <p>Full inventory table</p>
        </div>
        <DataTable
          rows={assets}
          columns={[
            { key: 'name', label: 'Name', render: (r) => r.name || r.externalId || r.id },
            { key: 'provider', label: 'Provider' },
            { key: 'assetType', label: 'Type', render: (r) => r.assetType || r.type || '—' },
            { key: 'region', label: 'Region', render: (r) => <span className="mono">{r.region || '—'}</span> },
            {
              key: 'publicExposure',
              label: 'Public',
              render: (r) => (r.publicExposure ? <span className="badge CRITICAL">yes</span> : <span className="muted">no</span>),
            },
          ]}
        />
      </section>
    </>
  )
}
