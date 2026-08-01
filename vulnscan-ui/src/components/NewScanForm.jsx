import { useState } from 'react'
import { ImportsApi, RegistriesApi, ScansApi } from '../api/client'

const TYPES = [
  'CODE', 'SECRETS', 'CONTAINER', 'REGISTRY', 'IAC', 'KUBERNETES', 'WEB_APP', 'API',
  'NETWORK', 'LICENSE', 'AGENT_GAP', 'ZERO_TRUST', 'CLOUD_ZT', 'REPOSITORY', 'SBOM',
  'PROVENANCE', 'IMPORT', 'CLOUD_INVENTORY', 'CIEM', 'AGENTLESS', 'IMAGE_AGENTLESS',
  'SNAPSHOT_AGENTLESS', 'DSPM', 'FIRMWARE', 'MOBILE', 'IAST',
]

// Matches the ImportScanner format switch (engine/scanner/ImportScanner.java) — these are the
// formats with a dedicated parser (SARIF has no dash; others use the "<tool>-json" convention).
const IMPORT_FORMATS = [
  { value: '', label: 'Auto-detect' },
  { value: 'sarif', label: 'SARIF' },
  { value: 'trivy-json', label: 'trivy-json' },
  { value: 'grype-json', label: 'grype-json' },
  { value: 'checkov', label: 'checkov' },
  { value: 'prowler', label: 'prowler' },
  { value: 'kube-bench', label: 'kube-bench' },
  { value: 'kube-hunter', label: 'kube-hunter' },
  { value: 'semgrep-json', label: 'semgrep-json' },
  { value: 'falco', label: 'falco' },
  { value: 'kubescape', label: 'kubescape' },
  { value: 'zap-json', label: 'zap-json' },
  { value: 'openvas', label: 'openvas/greenbone' },
  { value: 'openvas-xml', label: 'openvas-xml' },
]

const PRESETS = [
  { id: '', label: 'Custom…' },
  {
    id: 'import-prowler',
    label: 'IMPORT Prowler sample',
    targetType: 'IMPORT',
    target: 'samples/cloud/prowler-sample.json',
    options: { format: 'prowler' },
    hint: 'Offline CSPM findings — no AWS credentials needed.',
  },
  {
    id: 'import-falco',
    label: 'IMPORT Falco',
    targetType: 'IMPORT',
    target: 'samples/runtime/falco-events.json',
    options: { format: 'falco' },
    hint: 'Also feeds the Runtime page issue cues via the ingest path.',
  },
  {
    id: 'import-kube-hunter',
    label: 'IMPORT kube-hunter',
    targetType: 'IMPORT',
    target: 'samples/k8s/kube-hunter-sample.json',
    options: { format: 'kube-hunter' },
    hint: 'Parsed by the dedicated kube-hunter importer (options.format=kube-hunter) — attack-surface findings.',
  },
  {
    id: 'import-checkov',
    label: 'IMPORT Checkov',
    targetType: 'IMPORT',
    target: 'samples/iac/checkov-sample-report.json',
    options: { format: 'checkov' },
    hint: 'Terraform IaC misconfig findings from a pre-generated Checkov report.',
  },
  {
    id: 'import-sarif',
    label: 'IMPORT SARIF',
    targetType: 'IMPORT',
    target: 'samples/import/sarif-sample.json',
    options: { format: 'sarif' },
    hint: 'Generic SARIF 2.1.0 sample (e.g. from a SAST tool) — offline, maps to SAST findings.',
  },
  {
    id: 'import-semgrep',
    label: 'IMPORT Semgrep',
    targetType: 'IMPORT',
    target: 'samples/import/semgrep-sample.json',
    options: { format: 'semgrep' },
    hint: 'Semgrep JSON sample — offline SAST findings.',
  },
  {
    id: 'import-trivy',
    label: 'IMPORT Trivy',
    targetType: 'IMPORT',
    target: 'samples/import/trivy-sample.json',
    options: { format: 'trivy' },
    hint: 'Trivy image/fs JSON sample — offline SCA findings.',
  },
  {
    id: 'import-grype',
    label: 'IMPORT Grype',
    targetType: 'IMPORT',
    target: 'samples/import/grype-sample.json',
    options: { format: 'grype' },
    hint: 'Grype JSON sample — offline SCA findings.',
  },
  {
    id: 'k8s-kube-hunter',
    label: 'K8s + kube-hunter',
    targetType: 'KUBERNETES',
    target: 'current',
    options: { kubeHunter: 'true' },
    hint: 'Live cluster probe — kube-hunter is noisy and opt-in; see note below.',
  },
  {
    id: 'agent-gap-live',
    label: 'AGENT_GAP live current',
    targetType: 'AGENT_GAP',
    target: 'current',
    options: {},
    hint: 'Checks the current kubeconfig context for Falco/OTel DaemonSets via kubectl.',
  },
  {
    id: 'agent-gap-falco-daemonset',
    label: 'AGENT_GAP Falco DaemonSet manifest',
    targetType: 'AGENT_GAP',
    target: 'samples/agent-gap/falco-daemonset.yaml',
    options: {},
    hint: 'Offline manifest scan (no live cluster) — detects a healthy Falco DaemonSet.',
  },
  {
    id: 'agent-gap-ai-agent-deploy',
    label: 'AGENT_GAP AI agent manifest',
    targetType: 'AGENT_GAP',
    target: 'samples/agent-gap/ai-agent-deploy.yaml',
    options: {},
    hint: 'Offline manifest scan — flags AI agent posture gaps (shell/exec tools, no visible auth).',
  },
  {
    id: 'cloud-zt-aws',
    label: 'CLOUD_ZT aws',
    targetType: 'CLOUD_ZT',
    target: 'aws',
    options: { region: 'us-east-1' },
    ownedTarget: true,
    hint: 'Live AWS zero-trust posture (Prowler if installed). Requires ownedTarget + AWS credentials.',
  },
  {
    id: 'iac-cloud-zt',
    label: 'IAC samples/cloud-zt',
    targetType: 'IAC',
    target: 'samples/cloud-zt',
    options: {},
    hint: 'Offline Terraform sample — no cloud credentials needed.',
  },
  {
    id: 'code-diffbase',
    label: 'CODE PR diffBase (HEAD~1)',
    targetType: 'CODE',
    target: '.',
    options: { diffBase: 'HEAD~1' },
    hint: 'Wave 39 — scopes findings to git-changed files vs diffBase (PR/branch scan).',
  },
]

function optionsToText(options) {
  return Object.entries(options || {})
    .map(([k, v]) => `${k}=${v}`)
    .join('\n')
}

export function NewScanForm({ onCreated }) {
  const [preset, setPreset] = useState('')
  const [targetType, setTargetType] = useState('SECRETS')
  const [target, setTarget] = useState('')
  const [wait, setWait] = useState(true)
  const [ownedTarget, setOwnedTarget] = useState(false)
  const [extraOptions, setExtraOptions] = useState('')
  const [importFormat, setImportFormat] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  function applyPreset(id) {
    setPreset(id)
    const p = PRESETS.find((x) => x.id === id)
    if (!p || !id) return
    setTargetType(p.targetType)
    setTarget(p.target)
    setExtraOptions(optionsToText(p.options))
    setOwnedTarget(!!p.ownedTarget)
    setImportFormat(p.targetType === 'IMPORT' ? (p.options?.format || '') : '')
  }

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const options = {}
      if (ownedTarget) options.ownedTarget = 'true'
      if (extraOptions.trim()) {
        for (const line of extraOptions.split('\n')) {
          const idx = line.indexOf('=')
          if (idx > 0) options[line.slice(0, idx).trim()] = line.slice(idx + 1).trim()
        }
      }
      let job
      if (targetType === 'IMPORT') {
        // POST /api/v1/imports is the dedicated quick-start route (DESIGN §19.5 M5) — target,
        // wait, and an options object (format + anything else typed below) are forwarded.
        const format = importFormat || options.format || undefined
        job = await ImportsApi.create({ target, wait, format, options })
      } else if (targetType === 'REGISTRY') {
        // POST /api/v1/registries/scan is the dedicated quick-start route (DESIGN §19.5 M3) —
        // target, wait, and an options object are forwarded; options.tags feeds RegistryScanner's
        // tag list (e.g. tags=v1,v2 below) instead of a live `crane ls` tag crawl.
        job = await RegistriesApi.scan({ target, wait, tags: options.tags, options })
      } else {
        job = await ScansApi.create({ targetType, target, wait, options })
      }
      onCreated?.(job)
      setTarget('')
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  const activePreset = PRESETS.find((p) => p.id === preset)
  const kubeHunterSelected = /kubeHunter\s*=\s*true/i.test(extraOptions)

  return (
    <form onSubmit={submit}>
      {error ? <div className="err">{error.message}</div> : null}
      <div className="form-grid">
        <div className="field" style={{ gridColumn: '1 / -1' }}>
          <label htmlFor="scan-preset">Preset (fills type/target/options)</label>
          <select id="scan-preset" value={preset} onChange={(e) => applyPreset(e.target.value)}>
            {PRESETS.map((p) => (
              <option key={p.id || 'custom'} value={p.id}>{p.label}</option>
            ))}
          </select>
          {activePreset?.hint ? <p className="muted" style={{ margin: '0.35rem 0 0' }}>{activePreset.hint}</p> : null}
        </div>
        <div className="field">
          <label htmlFor="scan-type">Scan type</label>
          <select id="scan-type" value={targetType} onChange={(e) => { setTargetType(e.target.value); setPreset('') }}>
            {TYPES.map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="scan-target">Target</label>
          <input
            id="scan-target"
            required
            value={target}
            onChange={(e) => { setTarget(e.target.value); setPreset('') }}
            placeholder="/path, image ref, URL, or cloud target"
          />
        </div>
        {targetType === 'IMPORT' ? (
          <div className="field">
            <label htmlFor="import-format">Import format</label>
            <select id="import-format" value={importFormat} onChange={(e) => { setImportFormat(e.target.value); setPreset('') }}>
              {IMPORT_FORMATS.map((f) => (
                <option key={f.value || 'auto'} value={f.value}>{f.label}</option>
              ))}
            </select>
          </div>
        ) : null}
        <div className="field">
          <label htmlFor="scan-wait">Mode</label>
          <select id="scan-wait" value={wait ? 'wait' : 'async'} onChange={(e) => setWait(e.target.value === 'wait')}>
            <option value="wait">Wait for completion</option>
            <option value="async">Queue async</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="owned">Remote ownership</label>
          <select id="owned" value={ownedTarget ? 'yes' : 'no'} onChange={(e) => setOwnedTarget(e.target.value === 'yes')}>
            <option value="no">Local / default</option>
            <option value="yes">ownedTarget=true (remote/cloud)</option>
          </select>
        </div>
        <div className="field" style={{ gridColumn: '1 / -1' }}>
          <label htmlFor="opts">Extra options (key=value per line)</label>
          <textarea
            id="opts"
            value={extraOptions}
            onChange={(e) => { setExtraOptions(e.target.value); setPreset('') }}
            placeholder="profile=default&#10;requireBaselineAgents=true"
          />
        </div>
      </div>
      {(targetType === 'KUBERNETES' || kubeHunterSelected) ? (
        <p className="muted" style={{ marginTop: '-0.25rem' }}>
          kube-hunter (<code className="mono">options.kubeHunter=true</code>) runs live network probes against the
          cluster — it is noisy and opt-in, off by default on plain K8s scans.
        </p>
      ) : null}
      {targetType === 'IMPORT' ? (
        <p className="muted" style={{ marginTop: '-0.25rem' }}>
          Uses <code className="mono">POST /api/v1/imports</code> — <code className="mono">target</code>, wait mode,
          and an <code className="mono">options</code> object (<code className="mono">format</code> from the
          dropdown above, or a <code className="mono">format=</code> line below, plus anything else typed below) are
          all sent.
        </p>
      ) : null}
      {targetType === 'REGISTRY' ? (
        <p className="muted" style={{ marginTop: '-0.25rem' }}>
          Uses <code className="mono">POST /api/v1/registries/scan</code> — <code className="mono">target</code>,
          wait mode, and an <code className="mono">options</code> object are sent; add{' '}
          <code className="mono">tags=v1,v2</code> below to scan specific tags instead of a live crane tag crawl.
        </p>
      ) : null}
      <button className="btn btn-primary" type="submit" disabled={busy}>
        {busy ? 'Starting…' : 'Run scan'}
      </button>
    </form>
  )
}
