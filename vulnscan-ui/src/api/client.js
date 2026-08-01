const KEY = 'vulnscan.apiKey'
const TOKEN = 'vulnscan.bearer'
const TENANT = 'vulnscan.tenantId'
const SUBJECT = 'vulnscan.subject'
const ROLE = 'vulnscan.role'

const listeners = new Set()

export function onSessionChange(fn) {
  listeners.add(fn)
  return () => listeners.delete(fn)
}

function notify() {
  listeners.forEach((fn) => fn(getSession()))
}

export function getSession() {
  return {
    apiKey: localStorage.getItem(KEY) || '',
    bearer: localStorage.getItem(TOKEN) || '',
    tenantId: localStorage.getItem(TENANT) || '',
    subject: localStorage.getItem(SUBJECT) || '',
    role: localStorage.getItem(ROLE) || '',
  }
}

export function getApiKey() {
  return getSession().apiKey
}

export function setApiKey(value) {
  if (value) localStorage.setItem(KEY, value)
  else localStorage.removeItem(KEY)
  notify()
}

export function getBearer() {
  return getSession().bearer
}

export function setBearer(token, meta = {}) {
  if (token) localStorage.setItem(TOKEN, token)
  else localStorage.removeItem(TOKEN)
  if (meta.subject != null) {
    if (meta.subject) localStorage.setItem(SUBJECT, meta.subject)
    else localStorage.removeItem(SUBJECT)
  }
  if (meta.role != null) {
    if (meta.role) localStorage.setItem(ROLE, meta.role)
    else localStorage.removeItem(ROLE)
  }
  notify()
}

export function getTenantId() {
  return getSession().tenantId
}

export function setTenantId(value) {
  if (value) localStorage.setItem(TENANT, value)
  else localStorage.removeItem(TENANT)
  notify()
}

export function clearSession() {
  localStorage.removeItem(KEY)
  localStorage.removeItem(TOKEN)
  localStorage.removeItem(TENANT)
  localStorage.removeItem(SUBJECT)
  localStorage.removeItem(ROLE)
  notify()
}

export class ApiError extends Error {
  constructor(status, body) {
    super(typeof body === 'string' ? body : body?.error || body?.message || `HTTP ${status}`)
    this.status = status
    this.body = body
  }
}

export async function api(path, options = {}) {
  const headers = new Headers(options.headers || {})
  if (!headers.has('Content-Type') && options.body && !(options.body instanceof FormData)) {
    headers.set('Content-Type', 'application/json')
  }
  const { apiKey, bearer, tenantId } = getSession()
  if (apiKey) headers.set('X-API-Key', apiKey)
  if (bearer) headers.set('Authorization', `Bearer ${bearer}`)
  if (tenantId) headers.set('X-Tenant-Id', tenantId)

  const res = await fetch(path, { ...options, headers })
  const text = await res.text()
  let data = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }
  if (!res.ok) {
    const err = new ApiError(res.status, data)
    if (res.status === 401 && typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('vulnscan:unauthorized'))
    }
    throw err
  }
  return data
}

export const ScansApi = {
  list: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.targetType) q.set('targetType', params.targetType)
    if (params.includeDeleted) q.set('includeDeleted', 'true')
    const qs = q.toString()
    return api(`/api/v1/scans${qs ? `?${qs}` : ''}`)
  },
  get: (id) => api(`/api/v1/scans/${id}`),
  findings: (id, params = {}) => {
    const q = new URLSearchParams()
    if (params.severity) q.set('severity', params.severity)
    if (params.category) q.set('category', params.category)
    if (params.page != null) q.set('page', String(params.page))
    if (params.size || params.limit) q.set('size', String(params.size || params.limit))
    const qs = q.toString()
    return api(`/api/v1/scans/${id}/findings${qs ? `?${qs}` : ''}`)
  },
  create: (body) => api('/api/v1/scans', { method: 'POST', body: JSON.stringify(body) }),
  report: (id, format = 'json') => api(`/api/v1/scans/${id}/report?format=${format}`),
  coverage: (id) => api(`/api/v1/scans/${id}/coverage`),
  diff: (id, against) => api(`/api/v1/scans/${id}/diff?against=${against}`),
  reimportMerge: (id, against) =>
    api(`/api/v1/scans/${id}/reimport-merge?against=${encodeURIComponent(against)}`, { method: 'POST', body: '{}' }),
  attackPaths: (id) => api(`/api/v1/scans/${id}/attack-paths`),
  correlate: (id) => api(`/api/v1/scans/${id}/correlate`, { method: 'POST', body: '{}' }),
  fixPr: (id, body) => api(`/api/v1/scans/${id}/fix-pr`, { method: 'POST', body: JSON.stringify(body) }),
  // DESIGN §8.2: DELETE /scans/{id} cancels if running, else soft-deletes. Same call covers both UI actions.
  cancel: (id) => api(`/api/v1/scans/${id}`, { method: 'DELETE' }),
  delete: (id) => api(`/api/v1/scans/${id}`, { method: 'DELETE' }),
  gate: (id, { blockUnsignedImages, policy = 'release' } = {}) => {
    const q = new URLSearchParams({ policy })
    if (blockUnsignedImages != null) q.set('blockUnsignedImages', blockUnsignedImages ? 'true' : 'false')
    return api(`/api/v1/scans/${id}/gate?${q}`)
  },
  recordGate: (id, body = { policy: 'release' }) =>
    api(`/api/v1/scans/${id}/gate/evaluations`, { method: 'POST', body: JSON.stringify(body) }),
  gateHistory: (id, limit = 50) =>
    api(`/api/v1/scans/${id}/gate/history?limit=${limit}`),
  opaGate: (id, policy = 'release') =>
    api(`/api/v1/scans/${id}/gate/opa?policy=${encodeURIComponent(policy)}`),
  gateSarif: (id, policy = 'release') =>
    api(`/api/v1/scans/${id}/gate/sarif?policy=${encodeURIComponent(policy)}`),
  ciDecorate: (id, body = { dryRun: true }) =>
    api(`/api/v1/scans/${id}/ci/decorate`, { method: 'POST', body: JSON.stringify(body) }),
  sarifPreview: (id, policy = 'release') =>
    api(`/api/v1/scans/${id}/sarif/preview?policy=${encodeURIComponent(policy)}`),
  sarifBundle: (id, policy = 'release') =>
    api(`/api/v1/scans/${id}/sarif/bundle?policy=${encodeURIComponent(policy)}`),
  sarifPush: (id, body = { dryRun: true }) =>
    api(`/api/v1/scans/${id}/sarif/push`, { method: 'POST', body: JSON.stringify(body) }),
  sarifStatus: () => api('/api/v1/ci/sarif/status'),
  codeScanningAlerts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.state) q.set('state', params.state)
    if (params.severity) q.set('severity', params.severity)
    if (params.ownerRepo) q.set('ownerRepo', params.ownerRepo)
    if (params.tool) q.set('tool', params.tool)
    if (params.ruleId) q.set('ruleId', params.ruleId)
    if (params.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/ci/code-scanning/alerts${qs ? `?${qs}` : ''}`)
  },
  codeScanningAlertsSummary: () => api('/api/v1/ci/code-scanning/alerts/summary'),
  syncCodeScanningAlerts: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/ci/code-scanning/alerts/sync', { method: 'POST', body: JSON.stringify(body) }),
  dismissCodeScanningAlert: (id, body = { dismissedReason: "won't fix" }) =>
    api(`/api/v1/ci/code-scanning/alerts/${id}/dismiss`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  reopenCodeScanningAlert: (id, body = {}) =>
    api(`/api/v1/ci/code-scanning/alerts/${id}/reopen`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  linkCodeScanningAlertFindings: (id, body = { dryRun: true }) =>
    api(`/api/v1/ci/code-scanning/alerts/${id}/link-findings`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 69 — GitHub Secret Scanning alerts inbox */
  secretScanningAlerts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.state) q.set('state', params.state)
    if (params.secretType) q.set('secretType', params.secretType)
    if (params.validity) q.set('validity', params.validity)
    if (params.ownerRepo) q.set('ownerRepo', params.ownerRepo)
    if (params.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/ci/secret-scanning/alerts${qs ? `?${qs}` : ''}`)
  },
  secretScanningAlertsSummary: () => api('/api/v1/ci/secret-scanning/alerts/summary'),
  syncSecretScanningAlerts: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/ci/secret-scanning/alerts/sync', { method: 'POST', body: JSON.stringify(body) }),
  resolveSecretScanningAlert: (id, body = { resolution: 'revoked' }) =>
    api(`/api/v1/ci/secret-scanning/alerts/${id}/resolve`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  reopenSecretScanningAlert: (id, body = {}) =>
    api(`/api/v1/ci/secret-scanning/alerts/${id}/reopen`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  linkSecretScanningAlertFindings: (id, body = { dryRun: true }) =>
    api(`/api/v1/ci/secret-scanning/alerts/${id}/link-findings`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 72 — Sonar Security Hotspots inbox */
  securityHotspots: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.securityCategory) q.set('securityCategory', params.securityCategory)
    if (params.probability) q.set('probability', params.probability)
    if (params.projectKey) q.set('projectKey', params.projectKey)
    if (params.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/ci/security-hotspots${qs ? `?${qs}` : ''}`)
  },
  securityHotspotsSummary: () => api('/api/v1/ci/security-hotspots/summary'),
  syncSecurityHotspots: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/ci/security-hotspots/sync', { method: 'POST', body: JSON.stringify(body) }),
  reviewSecurityHotspot: (id, body = { resolution: 'SAFE' }) =>
    api(`/api/v1/ci/security-hotspots/${id}/review`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  reopenSecurityHotspot: (id, body = {}) =>
    api(`/api/v1/ci/security-hotspots/${id}/reopen`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  linkSecurityHotspotFindings: (id, body = { dryRun: true }) =>
    api(`/api/v1/ci/security-hotspots/${id}/link-findings`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 74 — Sonar Issues inbox */
  sonarIssues: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.issueType) q.set('issueType', params.issueType)
    if (params.severity) q.set('severity', params.severity)
    if (params.projectKey) q.set('projectKey', params.projectKey)
    if (params.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/ci/sonar-issues${qs ? `?${qs}` : ''}`)
  },
  sonarIssuesSummary: () => api('/api/v1/ci/sonar-issues/summary'),
  syncSonarIssues: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/ci/sonar-issues/sync', { method: 'POST', body: JSON.stringify(body) }),
  confirmSonarIssue: (id, body = {}) =>
    api(`/api/v1/ci/sonar-issues/${id}/confirm`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  resolveSonarIssue: (id, body = { resolution: 'FALSE_POSITIVE' }) =>
    api(`/api/v1/ci/sonar-issues/${id}/resolve`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  reopenSonarIssue: (id, body = {}) =>
    api(`/api/v1/ci/sonar-issues/${id}/reopen`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  linkSonarIssueFindings: (id, body = { dryRun: true }) =>
    api(`/api/v1/ci/sonar-issues/${id}/link-findings`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 70 — GitLab vulnerability findings inbox */
  gitlabVulnFindings: (params = {}) => {
    const q = new URLSearchParams()
    if (params.state) q.set('state', params.state)
    if (params.severity) q.set('severity', params.severity)
    if (params.reportType) q.set('reportType', params.reportType)
    if (params.projectPath) q.set('projectPath', params.projectPath)
    if (params.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/ci/gitlab/vulnerability-findings${qs ? `?${qs}` : ''}`)
  },
  gitlabVulnFindingsSummary: () => api('/api/v1/ci/gitlab/vulnerability-findings/summary'),
  syncGitlabVulnFindings: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/ci/gitlab/vulnerability-findings/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dismissGitlabVulnFinding: (id, body = { dismissedReason: 'acceptable_risk' }) =>
    api(`/api/v1/ci/gitlab/vulnerability-findings/${id}/dismiss`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  confirmGitlabVulnFinding: (id, body = {}) =>
    api(`/api/v1/ci/gitlab/vulnerability-findings/${id}/confirm`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  resolveGitlabVulnFinding: (id, body = {}) =>
    api(`/api/v1/ci/gitlab/vulnerability-findings/${id}/resolve`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  reopenGitlabVulnFinding: (id, body = {}) =>
    api(`/api/v1/ci/gitlab/vulnerability-findings/${id}/reopen`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  linkGitlabVulnFindings: (id, body = { dryRun: true }) =>
    api(`/api/v1/ci/gitlab/vulnerability-findings/${id}/link-findings`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}

// DESIGN §19.5 M5 Import/ASPM — client wrapper for the dedicated POST /api/v1/imports quick-start
// route (target + wait, plus a top-level `format` for back-compat and an `options` object —
// AgentPolicyController reads format from either place and forwards it into the scan job's
// options map). NewScanForm uses this for targetType=IMPORT; ScansApi.create({ targetType:
// 'IMPORT', ... }) still works too and accepts free-form options.
export const ImportsApi = {
  create: ({ target, wait, format, options } = {}) => {
    const body = { target, wait }
    const opts = { ...(options || {}) }
    if (format) opts.format = format
    if (Object.keys(opts).length) {
      body.options = opts
      if (opts.format) body.format = opts.format
    }
    return api('/api/v1/imports', { method: 'POST', body: JSON.stringify(body) })
  },
}

// DESIGN §19.5 M3 Registry — client wrapper for the dedicated POST /api/v1/registries/scan
// quick-start route (target + wait, plus an `options` object — e.g. `{ tags: 'v1,v2' }` —
// forwarded straight into RegistryScanner's `options.tags` tag list). NewScanForm uses this for
// targetType=REGISTRY; ScansApi.create({ targetType: 'REGISTRY', ... }) still works too.
export const RegistriesApi = {
  scan: ({ target, wait, tags, options } = {}) => {
    const body = { target, wait }
    const opts = { ...(options || {}) }
    if (tags) opts.tags = tags
    if (Object.keys(opts).length) body.options = opts
    return api('/api/v1/registries/scan', { method: 'POST', body: JSON.stringify(body) })
  },
}

/** Wave 32 — Dependency-Track BOM upload + project inventory. Wave 45 — pull sync. Wave 80 — project catalog. */
export const BomApi = {
  upload: (body) => api('/api/v1/bom', { method: 'PUT', body: JSON.stringify(body) }),
  projects: () => api('/api/v1/project'),
  pullExport: (limit = 20) => api(`/api/v1/bom/pull?limit=${limit}`),
  pull: (body = { dryRun: true }) =>
    api('/api/v1/bom/pull', { method: 'POST', body: JSON.stringify(body) }),
  dtCatalog: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/dependency-track/projects${qs ? `?${qs}` : ''}`)
  },
  dtCatalogSummary: () => api('/api/v1/integrations/dependency-track/projects/summary'),
  dtCatalogSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/dependency-track/projects/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dtCatalogBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/dependency-track/projects/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dtPullMapped: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/integrations/dependency-track/projects/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}

/** Wave 34 — OSS CI baselines, notifications, finding comments. Wave 58 — gate history + drift. */
export const BaselinesApi = {
  list: (appId) => api(`/api/v1/applications/${appId}/baselines`),
  lock: (appId, body) =>
    api(`/api/v1/applications/${appId}/baselines`, { method: 'POST', body: JSON.stringify(body) }),
  compare: (baselineId, scanId) =>
    api(`/api/v1/baselines/${baselineId}/compare?scanId=${encodeURIComponent(scanId)}`),
  gateHistory: (appId, limit = 50) =>
    api(`/api/v1/applications/${appId}/gate-history?limit=${limit}`),
  gateSummary: (appId) => api(`/api/v1/applications/${appId}/gate-history/summary`),
  drift: (appId, scanId, baselineId) => {
    const q = new URLSearchParams({ scanId })
    if (baselineId) q.set('baselineId', baselineId)
    return api(`/api/v1/applications/${appId}/baseline-drift?${q}`)
  },
  driftSummary: (appId) => api(`/api/v1/applications/${appId}/baseline-drift/summary`),
  driftAlert: (appId) => api(`/api/v1/applications/${appId}/baseline-drift/alerts`),
  upsertDriftAlert: (appId, body) =>
    api(`/api/v1/applications/${appId}/baseline-drift/alerts`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  driftCheck: (appId, body) =>
    api(`/api/v1/applications/${appId}/baseline-drift/check`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}

export const NotificationChannelsApi = {
  list: () => api('/api/v1/notification-channels'),
  create: (body) =>
    api('/api/v1/notification-channels', { method: 'POST', body: JSON.stringify(body) }),
  remove: (id) => api(`/api/v1/notification-channels/${id}`, { method: 'DELETE' }),
  runDigest: (kind = 'daily', body = {}) =>
    api(`/api/v1/digests/run?kind=${encodeURIComponent(kind)}`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}

/** Wave 31+35 — Harbor-lite registry projects + Harbor product control plane. */
export const RegistryProjectsApi = {
  list: () => api('/api/v1/registries/projects'),
  create: (body) => api('/api/v1/registries/projects', { method: 'POST', body: JSON.stringify(body) }),
  get: (id) => api(`/api/v1/registries/projects/${id}`),
  scan: (id, body = {}) =>
    api(`/api/v1/registries/projects/${id}/scan`, { method: 'POST', body: JSON.stringify(body) }),
  images: (id) => api(`/api/v1/registries/projects/${id}/images`),
  vulnerabilities: (id) => api(`/api/v1/registries/projects/${id}/vulnerabilities`),
  vulnerabilityTrend: (id) => api(`/api/v1/registries/projects/${id}/vulnerabilities/trend`),
  vulnOverview: () => api('/api/v1/registries/vulnerabilities/overview'),
  vulnMetrics: (id) => api(`/api/v1/registries/projects/${id}/vulnerabilities/metrics`),
  vulnByImage: (id) => api(`/api/v1/registries/projects/${id}/vulnerabilities/by-image`),
  vulnDelta: (id) => api(`/api/v1/registries/projects/${id}/vulnerabilities/delta`),
  vulnExport: (id, limit = 500) =>
    api(`/api/v1/registries/projects/${id}/vulnerabilities/export?format=csv&limit=${limit}`),
  product: () => api('/api/v1/registries/product'),
  listRobots: (id) => api(`/api/v1/registries/projects/${id}/robots`),
  createRobot: (id, body) =>
    api(`/api/v1/registries/projects/${id}/robots`, { method: 'POST', body: JSON.stringify(body) }),
  revokeRobot: (robotId) => api(`/api/v1/registries/robots/${robotId}`, { method: 'DELETE' }),
  listReplication: (id) => api(`/api/v1/registries/projects/${id}/replication`),
  createReplication: (id, body) =>
    api(`/api/v1/registries/projects/${id}/replication`, { method: 'POST', body: JSON.stringify(body) }),
  runReplication: (policyId) =>
    api(`/api/v1/registries/replication/${policyId}/run`, { method: 'POST', body: '{}' }),
  listGc: (id) => api(`/api/v1/registries/projects/${id}/gc`),
  runGc: (id, body = { dryRun: true }) =>
    api(`/api/v1/registries/projects/${id}/gc`, { method: 'POST', body: JSON.stringify(body) }),
  cveAllowlist: (id) => api(`/api/v1/registries/projects/${id}/cve-allowlist`),
  putCveAllowlist: (id, body) =>
    api(`/api/v1/registries/projects/${id}/cve-allowlist`, { method: 'PUT', body: JSON.stringify(body) }),
  addCveAllowlistItem: (id, body) =>
    api(`/api/v1/registries/projects/${id}/cve-allowlist/items`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  deleteCveAllowlistItem: (id, itemId) =>
    api(`/api/v1/registries/projects/${id}/cve-allowlist/items/${itemId}`, { method: 'DELETE' }),
  previewCveAllowlist: (id) =>
    api(`/api/v1/registries/projects/${id}/cve-allowlist/preview`, { method: 'POST', body: '{}' }),
  listWebhooks: (id) => api(`/api/v1/registries/projects/${id}/webhooks`),
  createWebhook: (id, body) =>
    api(`/api/v1/registries/projects/${id}/webhooks`, { method: 'POST', body: JSON.stringify(body) }),
  testWebhook: (id, webhookId, body = { dryRun: true }) =>
    api(`/api/v1/registries/projects/${id}/webhooks/${webhookId}/test`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  notifyWebhooks: (id, body = { dryRun: true }) =>
    api(`/api/v1/registries/projects/${id}/webhooks/notify`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}

/** Wave 35 — Neo4j + mTLS + IAST agents. */
export const PlatformDepthApi = {
  mtls: () => api('/api/v1/admin/mtls'),
  neo4jStatus: () => api('/api/v1/inventory/graph/neo4j/status'),
  neo4jSync: () => api('/api/v1/inventory/graph/neo4j/sync', { method: 'POST', body: '{}' }),
  cypher: (query, params = {}) =>
    api('/api/v1/inventory/graph/cypher', {
      method: 'POST',
      body: JSON.stringify({ query, params }),
    }),
  iastAgents: (language) =>
    api(`/api/v1/iast/agents${language ? `?language=${encodeURIComponent(language)}` : ''}`),
  iastAgentsSummary: () => api('/api/v1/iast/agents/summary'),
}

// DESIGN §8.6 — client wrapper for GET /api/v1/policies/agents (agent coverage policy packs).
export const PoliciesApi = {
  agents: () => api('/api/v1/policies/agents'),
  qualityGates: () => api('/api/v1/policies/quality-gates'),
  opa: () => api('/api/v1/policies/opa'),
  opaGallery: () => api('/api/v1/policies/opa/gallery'),
  rules: (family) =>
    api(`/api/v1/policies/rules${family ? `?family=${encodeURIComponent(family)}` : ''}`),
  ignores: () => api('/api/v1/policies/ignores'),
  addIgnore: (body) => api('/api/v1/policies/ignores', { method: 'PUT', body: JSON.stringify(body) }),
  previewIgnore: (body) =>
    api('/api/v1/policies/ignores/preview', { method: 'POST', body: JSON.stringify(body) }),
  expireIgnores: (body = { notify: false }) =>
    api('/api/v1/policies/ignores/expire-sweep', { method: 'POST', body: JSON.stringify(body) }),
  rulesHealth: () => api('/api/v1/policies/rules/health'),
  validateRule: (yaml) =>
    api('/api/v1/policies/rules/validate', { method: 'POST', body: typeof yaml === 'string' ? yaml : JSON.stringify(yaml), headers: { 'Content-Type': 'text/yaml' } }),
  testRules: (body = {}) =>
    api('/api/v1/policies/rules/test', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 67 — Semgrep project ruleset registry */
  rulesets: (params = {}) => {
    const q = new URLSearchParams()
    if (params.kind) q.set('kind', params.kind)
    if (params.enabled != null) q.set('enabled', String(params.enabled))
    const qs = q.toString()
    return api(`/api/v1/policies/rulesets${qs ? `?${qs}` : ''}`)
  },
  createRuleset: (body) =>
    api('/api/v1/policies/rulesets', { method: 'POST', body: JSON.stringify(body) }),
  updateRuleset: (id, body) =>
    api(`/api/v1/policies/rulesets/${id}`, { method: 'PUT', body: JSON.stringify(body) }),
  deleteRuleset: (id) =>
    api(`/api/v1/policies/rulesets/${id}`, { method: 'DELETE' }),
  validateRuleset: (body = {}) =>
    api('/api/v1/policies/rulesets/validate', { method: 'POST', body: JSON.stringify(body) }),
  resolveRuleset: (body = {}) =>
    api('/api/v1/policies/rulesets/resolve', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 68 — Sonar quality profiles lite */
  qualityProfiles: (params = {}) => {
    const q = new URLSearchParams()
    if (params.language) q.set('language', params.language)
    if (params.enabled != null) q.set('enabled', String(params.enabled))
    const qs = q.toString()
    return api(`/api/v1/policies/quality-profiles${qs ? `?${qs}` : ''}`)
  },
  createQualityProfile: (body) =>
    api('/api/v1/policies/quality-profiles', { method: 'POST', body: JSON.stringify(body) }),
  copyQualityProfile: (body) =>
    api('/api/v1/policies/quality-profiles/copy', { method: 'POST', body: JSON.stringify(body) }),
  resolveQualityProfile: (body = {}) =>
    api('/api/v1/policies/quality-profiles/resolve', { method: 'POST', body: JSON.stringify(body) }),
  validateQualityProfile: (body = {}) =>
    api('/api/v1/policies/quality-profiles/validate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 71 — Trivy/Checkov IaC ruleset registry */
  iacRulesets: (params = {}) => {
    const q = new URLSearchParams()
    if (params.engine) q.set('engine', params.engine)
    if (params.enabled != null) q.set('enabled', String(params.enabled))
    const qs = q.toString()
    return api(`/api/v1/policies/iac-rulesets${qs ? `?${qs}` : ''}`)
  },
  createIacRuleset: (body) =>
    api('/api/v1/policies/iac-rulesets', { method: 'POST', body: JSON.stringify(body) }),
  updateIacRuleset: (id, body) =>
    api(`/api/v1/policies/iac-rulesets/${id}`, { method: 'PUT', body: JSON.stringify(body) }),
  deleteIacRuleset: (id) =>
    api(`/api/v1/policies/iac-rulesets/${id}`, { method: 'DELETE' }),
  validateIacRuleset: (body = {}) =>
    api('/api/v1/policies/iac-rulesets/validate', { method: 'POST', body: JSON.stringify(body) }),
  resolveIacRuleset: (body = {}) =>
    api('/api/v1/policies/iac-rulesets/resolve', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 73 — Nuclei template registry */
  nucleiTemplatesets: (params = {}) => {
    const q = new URLSearchParams()
    if (params.enabled != null) q.set('enabled', String(params.enabled))
    const qs = q.toString()
    return api(`/api/v1/policies/nuclei-templatesets${qs ? `?${qs}` : ''}`)
  },
  createNucleiTemplateset: (body) =>
    api('/api/v1/policies/nuclei-templatesets', { method: 'POST', body: JSON.stringify(body) }),
  updateNucleiTemplateset: (id, body) =>
    api(`/api/v1/policies/nuclei-templatesets/${id}`, { method: 'PUT', body: JSON.stringify(body) }),
  deleteNucleiTemplateset: (id) =>
    api(`/api/v1/policies/nuclei-templatesets/${id}`, { method: 'DELETE' }),
  validateNucleiTemplateset: (body = {}) =>
    api('/api/v1/policies/nuclei-templatesets/validate', { method: 'POST', body: JSON.stringify(body) }),
  resolveNucleiTemplateset: (body = {}) =>
    api('/api/v1/policies/nuclei-templatesets/resolve', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 75 — OWASP ZAP policy registry */
  zapPolicies: (params = {}) => {
    const q = new URLSearchParams()
    if (params.scanMode) q.set('scanMode', params.scanMode)
    if (params.enabled != null) q.set('enabled', String(params.enabled))
    const qs = q.toString()
    return api(`/api/v1/policies/zap-policies${qs ? `?${qs}` : ''}`)
  },
  createZapPolicy: (body) =>
    api('/api/v1/policies/zap-policies', { method: 'POST', body: JSON.stringify(body) }),
  updateZapPolicy: (id, body) =>
    api(`/api/v1/policies/zap-policies/${id}`, { method: 'PUT', body: JSON.stringify(body) }),
  deleteZapPolicy: (id) =>
    api(`/api/v1/policies/zap-policies/${id}`, { method: 'DELETE' }),
  validateZapPolicy: (body = {}) =>
    api('/api/v1/policies/zap-policies/validate', { method: 'POST', body: JSON.stringify(body) }),
  resolveZapPolicy: (body = {}) =>
    api('/api/v1/policies/zap-policies/resolve', { method: 'POST', body: JSON.stringify(body) }),
}

/** Wave 37 — DT analysis policy + portfolio vulns + CI decorate. */
export const AnalysisApi = {
  policy: () => api('/api/v1/analysis/policy'),
  putPolicy: (body) => api('/api/v1/analysis/policy', { method: 'PUT', body: JSON.stringify(body) }),
  evaluate: (scanId, extra = {}) =>
    api('/api/v1/analysis/policy/evaluate', { method: 'POST', body: JSON.stringify({ scanId, ...extra }) }),
  attestations: (limit = 40) =>
    api(`/api/v1/supply-chain/attestations?limit=${encodeURIComponent(limit)}`),
  attestPolicy: () => api('/api/v1/supply-chain/attestations/policy'),
  attestBuilders: () => api('/api/v1/supply-chain/attestations/builders'),
  attestSubject: (digest) =>
    api(`/api/v1/supply-chain/attestations/subjects/${encodeURIComponent(digest)}`),
  attestVerify: (body) =>
    api('/api/v1/supply-chain/attestations/verify', { method: 'POST', body: JSON.stringify(body) }),
  attestVerifyBatch: (body) =>
    api('/api/v1/supply-chain/attestations/verify/batch', { method: 'POST', body: JSON.stringify(body) }),
  attestPolicyEvaluate: (body) =>
    api('/api/v1/supply-chain/attestations/policy/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  portfolioVulns: (id) => api(`/api/v1/portfolio/${id}/vulnerabilities`),
  assignRules: () => api('/api/v1/policies/assign-rules'),
  assignRuleTemplates: () => api('/api/v1/policies/assign-rules/templates'),
  installAssignTemplate: (templateId, body = {}) =>
    api(`/api/v1/policies/assign-rules/templates/${encodeURIComponent(templateId)}`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  createAssignRule: (body) =>
    api('/api/v1/policies/assign-rules', { method: 'POST', body: JSON.stringify(body) }),
  applyTriage: (body = { dryRun: true }) =>
    api('/api/v1/cnapp/program/auto-triage/apply', { method: 'POST', body: JSON.stringify(body) }),
  sbomDiff: (id, against) =>
    api(`/api/v1/sboms/${id}/diff?against=${encodeURIComponent(against)}`),
  licenses: (root) =>
    api(`/api/v1/licenses${root ? `?root=${encodeURIComponent(root)}` : ''}`),
  licenseSummary: (root) =>
    api(`/api/v1/licenses/summary${root ? `?root=${encodeURIComponent(root)}` : ''}`),
  licenseViolations: (limit = 100) =>
    api(`/api/v1/licenses/violations?limit=${limit}`),
  licenseEvaluate: (body = {}) =>
    api('/api/v1/licenses/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  licensePackages: (limit = 100) =>
    api(`/api/v1/licenses/packages?limit=${limit}`),
  licenseExport: (limit = 500) =>
    api(`/api/v1/licenses/export?format=csv&limit=${limit}`),
  /** Wave 77 — FOSSA-class license attribution graph */
  licenseGraph: (limit = 200) =>
    api(`/api/v1/licenses/graph?limit=${encodeURIComponent(limit)}`),
  licenseGraphQuery: (params = {}) => {
    const q = new URLSearchParams()
    if (params.license) q.set('license', params.license)
    if (params.packageName) q.set('packageName', params.packageName)
    if (params.applicationId) q.set('applicationId', params.applicationId)
    if (params.depth != null) q.set('depth', String(params.depth))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/licenses/graph/query${qs ? `?${qs}` : ''}`)
  },
  licenseAttribution: (params = {}) => {
    const q = new URLSearchParams()
    if (params.sbomId) q.set('sbomId', params.sbomId)
    if (params.applicationId) q.set('applicationId', params.applicationId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/licenses/attribution${qs ? `?${qs}` : ''}`)
  },
  licenseGraphRebuild: () =>
    api('/api/v1/licenses/graph/rebuild', { method: 'POST', body: '{}' }),
  licenseGraphSeed: (body = {}) =>
    api('/api/v1/licenses/graph/seed', { method: 'POST', body: JSON.stringify(body) }),
  licenseGraphExport: (limit = 500) =>
    api(`/api/v1/licenses/graph/export?format=csv&limit=${limit}`),
  riskWeights: () => api('/api/v1/risk/weights'),
  putRiskWeights: (body) =>
    api('/api/v1/risk/weights', { method: 'PUT', body: JSON.stringify(body) }),
  resetRiskWeights: () =>
    api('/api/v1/risk/weights/reset', { method: 'POST', body: '{}' }),
  riskWeightPresets: () => api('/api/v1/risk/weights/presets'),
  applyRiskWeightPreset: (id) =>
    api(`/api/v1/risk/weights/presets/${encodeURIComponent(id)}`, { method: 'POST', body: '{}' }),
  previewRiskWeights: (body = {}) =>
    api('/api/v1/risk/weights/preview', { method: 'POST', body: JSON.stringify(body) }),
  rescoreRiskWeights: (body = { dryRun: true, limit: 20 }) =>
    api('/api/v1/risk/weights/rescore', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 76 — OSV.dev feed / query cache */
  osvCacheSummary: () => api('/api/v1/osv/cache/summary'),
  osvCache: (limit = 50) => api(`/api/v1/osv/cache?limit=${encodeURIComponent(limit)}`),
  osvQuery: (body) =>
    api('/api/v1/osv/query', { method: 'POST', body: JSON.stringify(body) }),
  osvQueryBatch: (body) =>
    api('/api/v1/osv/querybatch', { method: 'POST', body: JSON.stringify(body) }),
  osvVuln: (id) => api(`/api/v1/osv/vulns/${encodeURIComponent(id)}`),
  osvWarmup: (body = {}) =>
    api('/api/v1/osv/cache/warmup', { method: 'POST', body: JSON.stringify(body) }),
  osvSeed: (body = {}) =>
    api('/api/v1/osv/cache/seed', { method: 'POST', body: JSON.stringify(body) }),
  osvPurge: (expiredOnly = false) =>
    api(`/api/v1/osv/cache/purge?expiredOnly=${expiredOnly ? 'true' : 'false'}`, {
      method: 'POST',
      body: '{}',
    }),
}

/** Wave 39 — scheduled auto-PRs + digests. */
export const ProgramOpsApi = {
  autoPrConfig: () => api('/api/v1/remediation/auto-prs/config'),
  putAutoPrConfig: (body) =>
    api('/api/v1/remediation/auto-prs/config', { method: 'PUT', body: JSON.stringify(body) }),
  autoPrStatus: () => api('/api/v1/remediation/auto-prs/status'),
  autoPrRun: () => api('/api/v1/remediation/auto-prs/run', { method: 'POST', body: '{}' }),
  autoPrPreview: (body = {}) =>
    api('/api/v1/remediation/auto-prs/preview', { method: 'POST', body: JSON.stringify(body) }),
  autoPrPreviewMulti: (body = {}) =>
    api('/api/v1/remediation/auto-prs/preview-multi', { method: 'POST', body: JSON.stringify(body) }),
  autoPrHistory: (limit = 20) => api(`/api/v1/remediation/auto-prs/history?limit=${limit}`),
  autoPrRuns: (limit = 20) => api(`/api/v1/remediation/auto-prs/runs?limit=${limit}`),
  autoPrPrs: (params = {}) => {
    const q = new URLSearchParams()
    if (params.state) q.set('state', params.state)
    if (params.ownerRepo) q.set('ownerRepo', params.ownerRepo)
    if (params.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/remediation/auto-prs/prs${qs ? `?${qs}` : ''}`)
  },
  autoPrLifecycle: () => api('/api/v1/remediation/auto-prs/lifecycle'),
  autoPrSync: (body = { dryRun: true }) =>
    api('/api/v1/remediation/auto-prs/sync', { method: 'POST', body: JSON.stringify(body) }),
  autoPrCloseFindings: (id, body = { dryRun: true }) =>
    api(`/api/v1/remediation/auto-prs/prs/${id}/close-findings`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  registerAutoPr: (body) =>
    api('/api/v1/remediation/auto-prs/prs', { method: 'POST', body: JSON.stringify(body) }),
  autoPrRepos: () => api('/api/v1/remediation/auto-prs/repos'),
  putAutoPrRepos: (repos) =>
    api('/api/v1/remediation/auto-prs/repos', { method: 'PUT', body: JSON.stringify({ repos }) }),
  addAutoPrRepo: (body) =>
    api('/api/v1/remediation/auto-prs/repos', { method: 'POST', body: JSON.stringify(body) }),
  removeAutoPrRepo: (ownerRepo) =>
    api(`/api/v1/remediation/auto-prs/repos?ownerRepo=${encodeURIComponent(ownerRepo)}`, {
      method: 'DELETE',
    }),
  discoverAutoPrRepos: (body = { dryRun: true, limit: 20 }) =>
    api('/api/v1/remediation/auto-prs/repos/discover', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 78 — Dependabot multi-org lite */
  autoPrOrgs: () => api('/api/v1/remediation/auto-prs/orgs'),
  putAutoPrOrgs: (orgs) =>
    api('/api/v1/remediation/auto-prs/orgs', { method: 'PUT', body: JSON.stringify({ orgs }) }),
  addAutoPrOrg: (body) =>
    api('/api/v1/remediation/auto-prs/orgs', { method: 'POST', body: JSON.stringify(body) }),
  removeAutoPrOrg: (orgLogin) =>
    api(`/api/v1/remediation/auto-prs/orgs?orgLogin=${encodeURIComponent(orgLogin)}`, {
      method: 'DELETE',
    }),
  syncAutoPrOrgs: (body = { forceSeed: true, dryRun: false, confirmAction: true, mergeRepos: true }) =>
    api('/api/v1/remediation/auto-prs/orgs/sync', { method: 'POST', body: JSON.stringify(body) }),
  autoPrPreviewByOrg: (body = {}) =>
    api('/api/v1/remediation/auto-prs/preview-by-org', { method: 'POST', body: JSON.stringify(body) }),
  digestStatus: () => api('/api/v1/digests/status'),
  runScheduledDigest: (kind = 'daily') =>
    api(`/api/v1/digests/run-scheduled?kind=${encodeURIComponent(kind)}`, { method: 'POST', body: '{}' }),
  expireSweep: () => api('/api/v1/exceptions/expire-sweep', { method: 'POST', body: '{}' }),
  renewSuppression: (id, body) =>
    api(`/api/v1/suppressions/${id}/renew`, { method: 'POST', body: JSON.stringify(body) }),
  securityAlerts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.state) q.set('state', params.state)
    if (params.severity) q.set('severity', params.severity)
    if (params.ownerRepo) q.set('ownerRepo', params.ownerRepo)
    if (params.org) q.set('org', params.org)
    if (params.ecosystem) q.set('ecosystem', params.ecosystem)
    if (params.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/remediation/security-alerts${qs ? `?${qs}` : ''}`)
  },
  securityAlertsSummary: () => api('/api/v1/remediation/security-alerts/summary'),
  syncSecurityAlerts: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/remediation/security-alerts/sync', { method: 'POST', body: JSON.stringify(body) }),
  dismissSecurityAlert: (id, body = { dismissedReason: 'tolerable_risk' }) =>
    api(`/api/v1/remediation/security-alerts/${id}/dismiss`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  reopenSecurityAlert: (id, body = {}) =>
    api(`/api/v1/remediation/security-alerts/${id}/reopen`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  linkSecurityAlertFindings: (id, body = { dryRun: true }) =>
    api(`/api/v1/remediation/security-alerts/${id}/link-findings`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}

/** Wave 66 — Jira custom-field maps + ticket field sync + attachment stubs. */
export const JiraFieldMapsApi = {
  list: () => api('/api/v1/integrations/jira/field-maps'),
  create: (body) =>
    api('/api/v1/integrations/jira/field-maps', { method: 'POST', body: JSON.stringify(body) }),
  get: (id) => api(`/api/v1/integrations/jira/field-maps/${id}`),
  update: (id, body) =>
    api(`/api/v1/integrations/jira/field-maps/${id}`, { method: 'PUT', body: JSON.stringify(body) }),
  remove: (id) =>
    api(`/api/v1/integrations/jira/field-maps/${id}`, { method: 'DELETE' }),
  preview: (body = {}) =>
    api('/api/v1/integrations/jira/field-maps/preview', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  syncFields: (key, body = { dryRun: true }) =>
    api(`/api/v1/integrations/tickets/${encodeURIComponent(key)}/fields`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  syncState: (key) =>
    api(`/api/v1/integrations/tickets/${encodeURIComponent(key)}/fields/sync-state`),
  attachments: (key) =>
    api(`/api/v1/integrations/tickets/${encodeURIComponent(key)}/attachments`),
  addAttachment: (key, body) =>
    api(`/api/v1/integrations/tickets/${encodeURIComponent(key)}/attachments`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getAttachment: (key, id) =>
    api(`/api/v1/integrations/tickets/${encodeURIComponent(key)}/attachments/${id}`),
  /** Wave 79 — field catalog */
  fieldCatalog: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.custom != null) q.set('custom', String(params.custom))
    if (params.type) q.set('type', params.type)
    if (params.projectKey) q.set('projectKey', params.projectKey)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/jira/field-catalog${qs ? `?${qs}` : ''}`)
  },
  syncFieldCatalog: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/jira/field-catalog/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  bindFieldMap: (id, body = {}) =>
    api(`/api/v1/integrations/jira/field-maps/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}

export const VexApi = {
  export: (source) =>
    api(source ? `/api/v1/vex?source=${encodeURIComponent(source)}` : '/api/v1/vex'),
  import: (body) => api('/api/v1/vex/import', { method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body) }),
  push: (body = { dryRun: true }) =>
    api('/api/v1/vex/push', { method: 'POST', body: JSON.stringify(body) }),
}

// Settings-page-safe webhook config view — never returns the raw URL, only a masked host.
export const WebhooksApi = {
  config: () => api('/api/v1/webhooks/config'),
}

export const FindingsApi = {
  feed: (params = {}) => {
    const q = new URLSearchParams()
    if (params.severity) q.set('severity', params.severity)
    if (params.category) q.set('category', params.category)
    if (params.reachable) q.set('reachable', 'true')
    if (params.status) q.set('status', params.status)
    if (params.q) q.set('q', params.q)
    if (params.limit) q.set('limit', String(params.limit))
    if (params.offset != null) q.set('offset', String(params.offset))
    else if (params.page != null) q.set('page', String(params.page))
    const qs = q.toString()
    return api(`/api/v1/findings${qs ? `?${qs}` : ''}`)
  },
  query: (q, limit = 100) =>
    api('/api/v1/findings/query', { method: 'POST', body: JSON.stringify({ q, limit }) }),
  rotate: (id, body = {}) =>
    api(`/api/v1/findings/${id}/rotate`, { method: 'POST', body: JSON.stringify(body) }),
  revoke: (id, body = {}) =>
    api(`/api/v1/findings/${id}/revoke`, { method: 'POST', body: JSON.stringify(body) }),
  ticket: (id, body = {}) =>
    api(`/api/v1/findings/${id}/ticket`, { method: 'POST', body: JSON.stringify(body) }),
  assign: (id, assignee) =>
    api(`/api/v1/findings/${id}/assign`, { method: 'POST', body: JSON.stringify({ assignee }) }),
  setStatus: (id, status) =>
    api(`/api/v1/findings/${id}/status`, { method: 'POST', body: JSON.stringify({ status }) }),
  bulkReopen: (ids, clearAssignee = false) =>
    api('/api/v1/findings/bulk-reopen', {
      method: 'POST',
      body: JSON.stringify({ ids, clearAssignee }),
    }),
  riskExplain: (id) => api(`/api/v1/findings/${id}/risk-explain`),
  retest: (id) => api(`/api/v1/findings/${id}/retest`, { method: 'POST', body: '{}' }),
  defectDojoExport: (body = {}) =>
    api('/api/v1/integrations/defectdojo/export', { method: 'POST', body: JSON.stringify(body) }),
  faradayExport: (body = {}) =>
    api('/api/v1/integrations/faraday/export', { method: 'POST', body: JSON.stringify(body) }),
  bulkAssign: (ids, assignee) =>
    api('/api/v1/findings/bulk-assign', { method: 'POST', body: JSON.stringify({ ids, assignee }) }),
  bulkStatus: (ids, status) =>
    api('/api/v1/findings/bulk-status', { method: 'POST', body: JSON.stringify({ ids, status }) }),
  exportCsv: ({ severity, status, limit = 500 } = {}) => {
    const q = new URLSearchParams({ limit: String(limit) })
    if (severity) q.set('severity', severity)
    if (status) q.set('status', status)
    return api(`/api/v1/findings/export.csv?${q}`)
  },
  duplicates: (limit = 50) => api(`/api/v1/findings/duplicates?limit=${limit}`),
  merge: (body) => api('/api/v1/findings/merge', { method: 'POST', body: JSON.stringify(body) }),
  comments: (id) => api(`/api/v1/findings/${id}/comments`),
  addComment: (id, body) =>
    api(`/api/v1/findings/${id}/comments`, { method: 'POST', body: JSON.stringify({ body }) }),
  activity: (id) => api(`/api/v1/findings/${id}/activity`),
}

export const MetricsApi = {
  overview: () => api('/api/v1/metrics/overview'),
  scanners: () => api('/api/v1/scanners'),
}

export const ReposApi = {
  list: () => api('/api/v1/repositories'),
  discover: (target) =>
    api('/api/v1/repositories/discover', { method: 'POST', body: JSON.stringify({ target }) }),
  discoverGitHub: (body) =>
    api('/api/v1/repositories/discover/github', { method: 'POST', body: JSON.stringify(body) }),
  discoverGitLab: (body) =>
    api('/api/v1/repositories/discover/gitlab', { method: 'POST', body: JSON.stringify(body) }),
  discoverBitbucket: (body) =>
    api('/api/v1/repositories/discover/bitbucket', { method: 'POST', body: JSON.stringify(body) }),
  discoverAzure: (body) =>
    api('/api/v1/repositories/discover/azure-devops', { method: 'POST', body: JSON.stringify(body) }),
  scan: (id, body = {}) =>
    api(`/api/v1/repositories/${id}/scan`, { method: 'POST', body: JSON.stringify(body) }),
  setOwners: (id, owners) =>
    api(`/api/v1/repositories/${id}/owners`, { method: 'POST', body: JSON.stringify({ owners }) }),
}

export const TeamApi = {
  tenants: () => api('/api/v1/tenants'),
  createTenant: (body) => api('/api/v1/tenants', { method: 'POST', body: JSON.stringify(body) }),
  members: (id) => api(`/api/v1/tenants/${id}/members`),
  addMember: (id, body) =>
    api(`/api/v1/tenants/${id}/members`, { method: 'POST', body: JSON.stringify(body) }),
  usage: (id) => api(`/api/v1/tenants/${id}/usage`),
  setQuota: (id, scanQuota) =>
    api(`/api/v1/tenants/${id}/quota`, { method: 'POST', body: JSON.stringify({ scanQuota }) }),
  checkout: (id, body) =>
    api(`/api/v1/tenants/${id}/billing/checkout`, { method: 'POST', body: JSON.stringify(body) }),
  invoices: (id) => api(`/api/v1/tenants/${id}/invoices`),
}

export const AppsApi = {
  list: () => api('/api/v1/applications'),
  get: (id) => api(`/api/v1/applications/${id}`),
  create: (body) => api('/api/v1/applications', { method: 'POST', body: JSON.stringify(body) }),
  recompute: (id) => api(`/api/v1/applications/${id}/recompute`, { method: 'POST', body: '{}' }),
  sboms: (id) => api(`/api/v1/applications/${id}/sboms`),
  linkSbom: (id, sbomId) =>
    api(`/api/v1/applications/${id}/sboms/${sbomId}`, { method: 'POST', body: '{}' }),
  unlinkSbom: (id, sbomId) =>
    api(`/api/v1/applications/${id}/sboms/${sbomId}`, { method: 'DELETE' }),
  rulesets: (id) => api(`/api/v1/applications/${id}/rulesets`),
  bindRulesets: (id, body) =>
    api(`/api/v1/applications/${id}/rulesets`, { method: 'PUT', body: JSON.stringify(body) }),
  previewRulesets: (id, body = {}) =>
    api(`/api/v1/applications/${id}/rulesets/preview`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  qualityProfiles: (id) => api(`/api/v1/applications/${id}/quality-profiles`),
  bindQualityProfiles: (id, body) =>
    api(`/api/v1/applications/${id}/quality-profiles`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  previewQualityProfiles: (id, body = {}) =>
    api(`/api/v1/applications/${id}/quality-profiles/preview`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  iacRulesets: (id) => api(`/api/v1/applications/${id}/iac-rulesets`),
  bindIacRulesets: (id, body) =>
    api(`/api/v1/applications/${id}/iac-rulesets`, { method: 'PUT', body: JSON.stringify(body) }),
  previewIacRulesets: (id, body = {}) =>
    api(`/api/v1/applications/${id}/iac-rulesets/preview`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nucleiTemplatesets: (id) => api(`/api/v1/applications/${id}/nuclei-templatesets`),
  bindNucleiTemplatesets: (id, body) =>
    api(`/api/v1/applications/${id}/nuclei-templatesets`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  previewNucleiTemplatesets: (id, body = {}) =>
    api(`/api/v1/applications/${id}/nuclei-templatesets/preview`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  zapPolicies: (id) => api(`/api/v1/applications/${id}/zap-policies`),
  bindZapPolicies: (id, body) =>
    api(`/api/v1/applications/${id}/zap-policies`, { method: 'PUT', body: JSON.stringify(body) }),
  previewZapPolicies: (id, body = {}) =>
    api(`/api/v1/applications/${id}/zap-policies/preview`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}

/** Wave 30 — Dependency-Track-style portfolio + DefectDojo engagements + API tokens. */
export const PortfolioApi = {
  summary: () => api('/api/v1/portfolio'),
  health: () => api('/api/v1/portfolio/health'),
  appHealth: (id) => api(`/api/v1/portfolio/${id}/health`),
  components: (q = '', limit = 100) => {
    const params = new URLSearchParams({ limit: String(limit) })
    if (q) params.set('q', q)
    return api(`/api/v1/portfolio/components?${params}`)
  },
  analysisSummary: () => api('/api/v1/portfolio/analysis/summary'),
  cveImpact: (cveId) => api(`/api/v1/portfolio/cves/${encodeURIComponent(cveId)}`),
  componentVulns: (component, limit = 50) =>
    api(`/api/v1/portfolio/analysis/component-vulns?component=${encodeURIComponent(component)}&limit=${limit}`),
  appComponents: (id, limit = 100) =>
    api(`/api/v1/portfolio/${id}/components?limit=${limit}`),
  vulnMetrics: (id) => api(`/api/v1/portfolio/${id}/vulnerabilities/metrics`),
  vulnTrend: (id, days = 30) =>
    api(`/api/v1/portfolio/${id}/vulnerabilities/trend?days=${days}`),
  vulnSnapshot: (id) =>
    api(`/api/v1/portfolio/${id}/vulnerabilities/snapshot`, { method: 'POST', body: '{}' }),
  evaluatePortfolio: (body = {}) =>
    api('/api/v1/analysis/policy/evaluate/portfolio', { method: 'POST', body: JSON.stringify(body) }),
  analysisStates: (params = {}) => {
    const q = new URLSearchParams()
    if (params.applicationId) q.set('applicationId', params.applicationId)
    if (params.cveId) q.set('cveId', params.cveId)
    if (params.component) q.set('component', params.component)
    if (params.state) q.set('state', params.state)
    if (params.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/portfolio/analysis/states${qs ? `?${qs}` : ''}`)
  },
  analysisRollup: () => api('/api/v1/portfolio/analysis/states/rollup'),
  upsertAnalysisState: (body) =>
    api('/api/v1/portfolio/analysis/states', { method: 'PUT', body: JSON.stringify(body) }),
  bulkAnalysisStates: (items) =>
    api('/api/v1/portfolio/analysis/states/bulk', {
      method: 'POST',
      body: JSON.stringify({ items }),
    }),
  applyAnalysisVex: (id, body = { dryRun: true }) =>
    api(`/api/v1/portfolio/analysis/states/${id}/apply-vex`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}

export const EngagementsApi = {
  list: (applicationId) => {
    const q = applicationId ? `?applicationId=${encodeURIComponent(applicationId)}` : ''
    return api(`/api/v1/engagements${q}`)
  },
  get: (id) => api(`/api/v1/engagements/${id}`),
  create: (body) => api('/api/v1/engagements', { method: 'POST', body: JSON.stringify(body) }),
  addFindings: (id, findingIds) =>
    api(`/api/v1/engagements/${id}/findings`, {
      method: 'POST',
      body: JSON.stringify({ findingIds }),
    }),
  tree: (id) => api(`/api/v1/engagements/${id}/tree`),
  health: (id) => api(`/api/v1/engagements/${id}/health`),
  metrics: (id) => api(`/api/v1/engagements/${id}/metrics`),
  retest: (id) => api(`/api/v1/engagements/${id}/retest`, { method: 'POST', body: '{}' }),
  transition: (id, body) =>
    api(`/api/v1/engagements/${id}/transition`, { method: 'POST', body: JSON.stringify(body) }),
  reopen: (id, body = {}) =>
    api(`/api/v1/engagements/${id}/reopen`, { method: 'POST', body: JSON.stringify(body) }),
  checklist: (id) => api(`/api/v1/engagements/${id}/checklist`),
  addChecklist: (id, body) =>
    api(`/api/v1/engagements/${id}/checklist`, { method: 'POST', body: JSON.stringify(body) }),
  completeChecklist: (id, itemId) =>
    api(`/api/v1/engagements/${id}/checklist/${itemId}/complete`, { method: 'POST', body: '{}' }),
  reopenChecklist: (id, itemId) =>
    api(`/api/v1/engagements/${id}/checklist/${itemId}/reopen`, { method: 'POST', body: '{}' }),
  notes: (id, limit = 50) => api(`/api/v1/engagements/${id}/notes?limit=${limit}`),
  addNote: (id, body) =>
    api(`/api/v1/engagements/${id}/notes`, { method: 'POST', body: JSON.stringify(body) }),
  testFindings: (id, testId, limit = 100) =>
    api(`/api/v1/engagements/${id}/tests/${testId}/findings?limit=${limit}`),
  bindTestFindings: (id, testId, findingIds) =>
    api(`/api/v1/engagements/${id}/tests/${testId}/findings`, {
      method: 'POST',
      body: JSON.stringify({ findingIds }),
    }),
  importTestFromScan: (id, testId, body = {}) =>
    api(`/api/v1/engagements/${id}/tests/${testId}/import-from-scan`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  campaignSla: (id) => api(`/api/v1/campaigns/${id}/sla`),
  campaignNotify: (id, body = { dryRun: true }) =>
    api(`/api/v1/campaigns/${id}/notify`, { method: 'POST', body: JSON.stringify(body) }),
  addTest: (id, body) =>
    api(`/api/v1/engagements/${id}/tests`, { method: 'POST', body: JSON.stringify(body) }),
  addEndpoint: (id, body) =>
    api(`/api/v1/engagements/${id}/endpoints`, { method: 'POST', body: JSON.stringify(body) }),
  deriveEndpoints: (id, body = {}) =>
    api(`/api/v1/engagements/${id}/endpoints/derive`, { method: 'POST', body: JSON.stringify(body) }),
  endpointFindings: (id, endpointId, limit = 100) =>
    api(`/api/v1/engagements/${id}/endpoints/${endpointId}/findings?limit=${limit}`),
  bindEndpointFindings: (id, endpointId, findingIds) =>
    api(`/api/v1/engagements/${id}/endpoints/${endpointId}/findings`, {
      method: 'POST',
      body: JSON.stringify({ findingIds }),
    }),
  bindEndpointFromScan: (id, endpointId, body = {}) =>
    api(`/api/v1/engagements/${id}/endpoints/${endpointId}/bind-from-scan`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  findingsReport: (id, format = 'json') =>
    api(`/api/v1/engagements/${id}/findings/report?format=${encodeURIComponent(format)}`),
}

export const ApiTokensApi = {
  list: () => api('/api/v1/api-tokens'),
  create: (body) => api('/api/v1/api-tokens', { method: 'POST', body: JSON.stringify(body) }),
  revoke: (id) => api(`/api/v1/api-tokens/${id}`, { method: 'DELETE' }),
  rotate: (id) => api(`/api/v1/api-tokens/${id}/rotate`, { method: 'POST', body: '{}' }),
}

export const OpsApi = {
  schedules: () => api('/api/v1/schedules'),
  createSchedule: (body) =>
    api('/api/v1/schedules', { method: 'POST', body: JSON.stringify(body) }),
  updateSchedule: (id, body) =>
    api(`/api/v1/schedules/${id}`, { method: 'PUT', body: JSON.stringify(body) }),
  runScheduleNow: (id) =>
    api(`/api/v1/schedules/${id}/run-now`, { method: 'POST', body: '{}' }),
  deleteSchedule: (id) => api(`/api/v1/schedules/${id}`, { method: 'DELETE' }),
  watchlists: () => api('/api/v1/watchlists'),
  createWatchlist: (body) =>
    api('/api/v1/watchlists', { method: 'POST', body: JSON.stringify(body) }),
  deleteWatchlist: (id) => api(`/api/v1/watchlists/${id}`, { method: 'DELETE' }),
  watchlistMatches: (limit = 50) =>
    api(`/api/v1/watchlists/matches?limit=${encodeURIComponent(limit)}`),
  suppressions: () => api('/api/v1/suppressions'),
  createSuppression: (body) =>
    api('/api/v1/suppressions', { method: 'POST', body: JSON.stringify(body) }),
  deleteSuppression: (id) =>
    api(`/api/v1/suppressions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  deleteSuppressionByFingerprint: (fingerprint) =>
    api(`/api/v1/suppressions?fingerprint=${encodeURIComponent(fingerprint)}`, { method: 'DELETE' }),
  pendingSuppressions: () => api('/api/v1/suppressions/pending'),
  approveSuppression: (id) =>
    api(`/api/v1/suppressions/${id}/approve`, { method: 'POST', body: '{}' }),
  rejectSuppression: (id) =>
    api(`/api/v1/suppressions/${id}/reject`, { method: 'POST', body: '{}' }),
  accessControls: () => api('/api/v1/admin/access-controls'),
  retentionPolicy: () => api('/api/v1/admin/retention'),
  retentionPurge: (dryRun = true) =>
    api(`/api/v1/admin/retention/purge?dryRun=${dryRun ? 'true' : 'false'}`, { method: 'POST', body: '{}' }),
  tenantExport: (id) => api(`/api/v1/tenants/${id}/export`),
  exceptions: () => api('/api/v1/exceptions'),
  audit: () => api('/api/v1/audit'),
  auditExport: ({ limit = 1000, since } = {}) => {
    const q = new URLSearchParams({ limit: String(limit) })
    if (since) q.set('since', since)
    return api(`/api/v1/audit/export?${q}`)
  },
  sboms: (limit = 50) => api(`/api/v1/sboms?limit=${limit}`),
  sbomReeval: (id) => api(`/api/v1/sboms/${id}/reeval`, { method: 'POST', body: '{}' }),
  sbomReevalAll: (limit = 25) =>
    api(`/api/v1/sboms/reeval-all?limit=${limit}`, { method: 'POST', body: '{}' }),
  sbomFreshness: (limit = 50) => api(`/api/v1/sboms/freshness?limit=${limit}`),
  sbomStale: (limit = 50) => api(`/api/v1/sboms/stale?limit=${limit}`),
  sbomFreshnessOne: (id) => api(`/api/v1/sboms/${id}/freshness`),
  sbomReevalStale: (limit = 25) =>
    api(`/api/v1/sboms/reeval-stale?limit=${limit}`, { method: 'POST', body: '{}' }),
  sbomReevalCompare: (id) =>
    api(`/api/v1/sboms/${id}/reeval/compare`, { method: 'POST', body: '{}' }),
  webhookTest: () => api('/api/v1/webhooks/test', { method: 'POST', body: '{}' }),
}

export const RuntimeApi = {
  falcoIngest: (body) =>
    api('/api/v1/runtime/falco/ingest', { method: 'POST', body: JSON.stringify(body) }),
  osqueryIngest: (body) =>
    api('/api/v1/runtime/osquery/ingest', { method: 'POST', body: JSON.stringify(body) }),
  summary: () => api('/api/v1/runtime/summary'),
}

export const EdrApi = {
  overview: () => api('/api/v1/edr/overview'),
  agents: () => api('/api/v1/edr/agents'),
  alerts: () => api('/api/v1/edr/alerts'),
  incidents: () => api('/api/v1/edr/incidents'),
  iocs: () => api('/api/v1/edr/iocs'),
  hostVulns: () => api('/api/v1/edr/host-vulns'),
  policies: () => api('/api/v1/edr/policies'),
  assets: (kind) =>
    api(`/api/v1/edr/assets${kind ? `?kind=${encodeURIComponent(kind)}` : ''}`),
  coverage: () => api('/api/v1/edr/coverage'),
  ingest: (json, format = 'auto') =>
    api(`/api/v1/edr/ingest?format=${encodeURIComponent(format)}`, {
      method: 'POST',
      body: typeof json === 'string' ? json : JSON.stringify(json),
      headers: { 'Content-Type': 'application/json' },
    }),
  sync: (provider = 'auto') =>
    api(`/api/v1/edr/sync?provider=${encodeURIComponent(provider)}`, {
      method: 'POST',
      body: '{}',
    }),
  syncDeep: (provider = 'auto') =>
    api(`/api/v1/edr/sync/deep?provider=${encodeURIComponent(provider)}`, {
      method: 'POST',
      body: '{}',
    }),
  triage: (id, status) =>
    api(`/api/v1/edr/alerts/${id}/triage`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    }),
  triageIncident: (id, status) =>
    api(`/api/v1/edr/incidents/${id}/triage`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    }),
  contain: (id, { reason, dryRun = true } = {}) =>
    api(`/api/v1/edr/agents/${id}/contain`, {
      method: 'POST',
      body: JSON.stringify({ confirmAction: true, reason: reason || 'ui-contain', dryRun }),
    }),
  lift: (id, { reason, dryRun = true } = {}) =>
    api(`/api/v1/edr/agents/${id}/lift`, {
      method: 'POST',
      body: JSON.stringify({ confirmAction: true, reason: reason || 'ui-lift', dryRun }),
    }),
  rtr: (id, command, { reason, dryRun = true } = {}) =>
    api(`/api/v1/edr/agents/${id}/rtr`, {
      method: 'POST',
      body: JSON.stringify({
        command,
        confirmAction: true,
        reason: reason || 'ui-rtr',
        dryRun,
      }),
    }),
}

export const InventoryApi = {
  graph: () => api('/api/v1/inventory/graph'),
  coverage: () => api('/api/v1/inventory/coverage'),
  graphQuery: (params = {}) => {
    const q = new URLSearchParams()
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).length) q.set(k, String(v))
    })
    const qs = q.toString()
    return api(`/api/v1/inventory/graph/query${qs ? `?${qs}` : ''}`)
  },
  ingest: (body) => api('/api/v1/inventory/ingest', { method: 'POST', body: JSON.stringify(body) }),
  setOwners: (id, owners) =>
    api(`/api/v1/inventory/assets/${id}/owners`, {
      method: 'POST',
      body: JSON.stringify({ owners: Array.isArray(owners) ? owners : [owners] }),
    }),
}

export const ComplianceApi = {
  summary: () => api('/api/v1/compliance/summary'),
  pack: (id) => api(`/api/v1/compliance/${encodeURIComponent(id)}`),
  prowler: (body = {}) =>
    api('/api/v1/compliance/prowler', { method: 'POST', body: JSON.stringify(body) }),
}

export const CnappApi = {
  issues: () => api('/api/v1/cnapp/issues'),
  // DESIGN §19 continuous jobs — exposes VULNSCAN_CONTINUOUS_* env-var arm status + schedule count.
  // Lives on InventoryEdrIastController server-side but grouped here with the other CNAPP wrappers.
  continuousStatus: () => api('/api/v1/cnapp/continuous/status'),
  zeroTrustSummary: () => api('/api/v1/cnapp/zero-trust/summary'),
  attackPaths: (limit = 25) => api(`/api/v1/cnapp/attack-paths?limit=${encodeURIComponent(limit)}`),
  ciemEntitlements: (principal) =>
    api(`/api/v1/cnapp/ciem/entitlements?principal=${encodeURIComponent(principal)}`),
  ciemRiskyPrincipals: (limit = 25) =>
    api(`/api/v1/cnapp/ciem/risky-principals?limit=${encodeURIComponent(limit)}`),
  dspmSummary: (limit = 25) =>
    api(`/api/v1/cnapp/dspm/summary?limit=${encodeURIComponent(limit)}`),
  uncoveredCompute: (limit = 50) =>
    api(`/api/v1/cnapp/edr/uncovered-compute?limit=${encodeURIComponent(limit)}`),
  codeToCloud: () => api('/api/v1/cnapp/code-to-cloud'),
  agentlessSummary: () => api('/api/v1/cnapp/agentless/summary'),
  imageAgentlessSummary: () => api('/api/v1/cnapp/image-agentless/summary'),
  imageAgentlessDetail: (digestOrId) =>
    api(`/api/v1/cnapp/image-agentless/images/${encodeURIComponent(digestOrId)}`),
  snapshotAgentlessSummary: () => api('/api/v1/cnapp/snapshot-agentless/summary'),
  snapshotAgentlessDetail: (idOrExternal) =>
    api(`/api/v1/cnapp/snapshot-agentless/disks/${encodeURIComponent(idOrExternal)}`),
  snapshotMounts: (base) =>
    api(`/api/v1/cnapp/snapshot-agentless/mounts${base ? `?base=${encodeURIComponent(base)}` : ''}`),
  snapshotScanFs: (body) =>
    api('/api/v1/cnapp/snapshot-agentless/scan-fs', { method: 'POST', body: JSON.stringify(body) }),
  evaluateToxicPaths: () =>
    api('/api/v1/cnapp/toxic-paths/evaluate', { method: 'POST', body: '{}' }),
  k8sToCloud: () => api('/api/v1/cnapp/k8s-to-cloud'),
  sla: () => api('/api/v1/cnapp/sla'),
  slaPolicy: () => api('/api/v1/cnapp/sla/policy'),
  putSlaPolicy: (body) =>
    api('/api/v1/cnapp/sla/policy', { method: 'PUT', body: JSON.stringify(body) }),
  playbooks: () => api('/api/v1/cnapp/playbooks'),
  playbookMatch: ({ findingId, category, subCategory } = {}) => {
    const q = new URLSearchParams()
    if (findingId) q.set('findingId', findingId)
    if (category) q.set('category', category)
    if (subCategory) q.set('subCategory', subCategory)
    const qs = q.toString()
    return api(`/api/v1/cnapp/playbooks/match${qs ? `?${qs}` : ''}`)
  },
  enrichGraph: () => api('/api/v1/inventory/graph/enrich', { method: 'POST', body: '{}' }),
  ingestInventory: (body) =>
    api('/api/v1/inventory/ingest', { method: 'POST', body: JSON.stringify(body) }),
  setAssetOwners: (id, owners) =>
    api(`/api/v1/inventory/assets/${id}/owners`, {
      method: 'POST',
      body: JSON.stringify({ owners: Array.isArray(owners) ? owners : [owners] }),
    }),
  blastRadius: (id, depth = 2) =>
    api(`/api/v1/inventory/assets/${id}/blast-radius?depth=${encodeURIComponent(depth)}`),
  // Access Graph (Wiz+Veza-inspired authorization view over inventory CIEM edges) — task #access-ui.
  accessSummary: () => api('/api/v1/cnapp/access/summary'),
  accessWhoCan: ({ resource, limit } = {}) => {
    const q = new URLSearchParams()
    if (resource) q.set('resource', resource)
    if (limit) q.set('limit', String(limit))
    const qs = q.toString()
    return api(`/api/v1/cnapp/access/who-can${qs ? `?${qs}` : ''}`)
  },
  accessPaths: ({ from, to, limit } = {}) => {
    const q = new URLSearchParams()
    if (from) q.set('from', from)
    if (to) q.set('to', to)
    if (limit) q.set('limit', String(limit))
    const qs = q.toString()
    return api(`/api/v1/cnapp/access/paths${qs ? `?${qs}` : ''}`)
  },
  ciemNhi: (limit = 25) => api(`/api/v1/cnapp/ciem/nhi?limit=${encodeURIComponent(limit)}`),
  ciemQuery: (params = {}) => {
    const q = new URLSearchParams()
    if (params.action) q.set('action', params.action)
    if (params.resource) q.set('resource', params.resource)
    if (params.adminOnly) q.set('adminOnly', 'true')
    if (params.unusedOnly) q.set('unusedOnly', 'true')
    if (params.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/cnapp/ciem/query${qs ? `?${qs}` : ''}`)
  },
  ciemTrusts: (limit = 25) => api(`/api/v1/cnapp/ciem/trusts?limit=${encodeURIComponent(limit)}`),
  dspmAccess: ({ assetId, limit } = {}) => {
    const q = new URLSearchParams()
    if (assetId) q.set('assetId', assetId)
    if (limit) q.set('limit', String(limit))
    const qs = q.toString()
    return api(`/api/v1/cnapp/dspm/access${qs ? `?${qs}` : ''}`)
  },
  accessIssues: (limit = 25) => api(`/api/v1/cnapp/access/issues?limit=${encodeURIComponent(limit)}`),
  // Wave 9 — Identity depth
  sodConflicts: (limit = 25) =>
    api(`/api/v1/cnapp/identity/sod-conflicts?limit=${encodeURIComponent(limit)}`),
  standingVsJit: (limit = 40) =>
    api(`/api/v1/cnapp/identity/standing-vs-jit?limit=${encodeURIComponent(limit)}`),
  accessReview: () => api('/api/v1/cnapp/identity/access-review'),
  trustPathViz: (limit = 20) =>
    api(`/api/v1/cnapp/identity/trust-paths?limit=${encodeURIComponent(limit)}`),
  // Wave 10 — ASM depth
  asmRanked: (limit = 25) =>
    api(`/api/v1/cnapp/asm/ranked?limit=${encodeURIComponent(limit)}`),
  asmPortTaxonomy: () => api('/api/v1/cnapp/asm/port-taxonomy'),
  asmExposureFeed: (days = 14, limit = 40) =>
    api(`/api/v1/cnapp/asm/exposure-feed?days=${encodeURIComponent(days)}&limit=${encodeURIComponent(limit)}`),
  asmSnapshot: () => api('/api/v1/cnapp/asm/snapshot', { method: 'POST' }),
  asmHistory: (days = 14, limit = 40) =>
    api(`/api/v1/cnapp/asm/history?days=${encodeURIComponent(days)}&limit=${encodeURIComponent(limit)}`),
  // Wave 23 — ASM analytics lite
  asmTimeline: (days = 90) =>
    api(`/api/v1/cnapp/asm/timeline?days=${encodeURIComponent(days)}`),
  asmPrune: (retentionDays) =>
    api(`/api/v1/cnapp/asm/prune${retentionDays != null ? `?retentionDays=${encodeURIComponent(retentionDays)}` : ''}`, {
      method: 'POST',
    }),
  // Wiz/Falcon competitive pack (10 control-plane capabilities)
  postureScore: () => api('/api/v1/cnapp/posture/score'),
  attackSurface: (limit = 25) =>
    api(`/api/v1/cnapp/asm/exposure?limit=${encodeURIComponent(limit)}`),
  aiSpmSummary: (limit = 25) =>
    api(`/api/v1/cnapp/ai-spm/summary?limit=${encodeURIComponent(limit)}`),
  threatIntelMatches: (limit = 25) =>
    api(`/api/v1/cnapp/threat-intel/matches?limit=${encodeURIComponent(limit)}`),
  lateralMovement: (limit = 25) =>
    api(`/api/v1/cnapp/lateral-movement?limit=${encodeURIComponent(limit)}`),
  secretBlastRadius: (limit = 25) =>
    api(`/api/v1/cnapp/secrets/blast-radius?limit=${encodeURIComponent(limit)}`),
  vulnsPrioritized: (limit = 25) =>
    api(`/api/v1/cnapp/vulns/prioritized?limit=${encodeURIComponent(limit)}`),
  cdrDetections: (limit = 25) =>
    api(`/api/v1/cnapp/cdr/detections?limit=${encodeURIComponent(limit)}`),
  identityRisk: (limit = 25) =>
    api(`/api/v1/cnapp/identity/risk?limit=${encodeURIComponent(limit)}`),
  executiveBrief: () => api('/api/v1/cnapp/executive/brief'),
  // Advanced pack (20+ capabilities)
  advancedBrief: () => api('/api/v1/cnapp/advanced/brief'),
  // Wave 19 — Forty Pack
  fortyBrief: () => api('/api/v1/cnapp/forty/brief'),
  fortyCapability: (path, limit = 25) =>
    api(`/api/v1/cnapp/forty${path}?limit=${encodeURIComponent(limit)}`),
  // Wave 24 — Twenty Pack
  twentyBrief: () => api('/api/v1/cnapp/twenty/brief'),
  twentyCapability: (path, limit = 25) =>
    api(`/api/v1/cnapp/twenty${path}?limit=${encodeURIComponent(limit)}`),
  // Wave 25 — Next-20 Pack
  next20Brief: () => api('/api/v1/cnapp/next20/brief'),
  next20Capability: (path, limit = 25) =>
    api(`/api/v1/cnapp/next20${path}?limit=${encodeURIComponent(limit)}`),
  // Wave 26 — Plus-20 Pack
  plus20Brief: () => api('/api/v1/cnapp/plus20/brief'),
  plus20Capability: (path, limit = 25) =>
    api(`/api/v1/cnapp/plus20${path}?limit=${encodeURIComponent(limit)}`),
  // Wave 27 — Leadership Scorecard
  leadershipBrief: () => api('/api/v1/cnapp/leadership/brief'),
  leadershipScorecard: () => api('/api/v1/cnapp/leadership/scorecard'),
  leadershipCoverage: () => api('/api/v1/cnapp/leadership/coverage-completeness'),
  leadershipRiskPriorities: (limit = 10) =>
    api(`/api/v1/cnapp/leadership/risk-priorities?limit=${encodeURIComponent(limit)}`),
  leadershipAttackPaths: () => api('/api/v1/cnapp/leadership/attack-path-summary'),
  leadershipCompliance: () => api('/api/v1/cnapp/leadership/compliance-maturity'),
  leadershipBoardPack: () => api('/api/v1/cnapp/leadership/board-pack'),
  leadershipHonestGaps: () => api('/api/v1/cnapp/leadership/honest-gaps'),
  // Wave 28 — Leaders Depth
  leadershipDepthBrief: () => api('/api/v1/cnapp/leadership/depth-brief'),
  leadershipBusinessContext: (limit = 10) =>
    api(`/api/v1/cnapp/leadership/business-context-risk?limit=${encodeURIComponent(limit)}`),
  leadershipSnapshot: () =>
    api('/api/v1/cnapp/leadership/scorecard/snapshot', { method: 'POST' }),
  leadershipTrends: (days = 30) =>
    api(`/api/v1/cnapp/leadership/scorecard/trends?days=${encodeURIComponent(days)}`),
  leadershipCodeCloudRuntime: () => api('/api/v1/cnapp/leadership/code-cloud-runtime'),
  leadershipEvidencePack: () => api('/api/v1/cnapp/leadership/evidence-pack'),
  leadershipPlatformCompleteness: () => api('/api/v1/cnapp/leadership/platform-completeness'),
  staleAssets: (days = 30, limit = 25) =>
    api(`/api/v1/cnapp/hygiene/stale-assets?days=${encodeURIComponent(days)}&limit=${encodeURIComponent(limit)}`),
  shadowIt: (limit = 25) =>
    api(`/api/v1/cnapp/hygiene/shadow-it?limit=${encodeURIComponent(limit)}`),
  sensorHealth: (limit = 25) =>
    api(`/api/v1/cnapp/hygiene/sensor-health?limit=${encodeURIComponent(limit)}`),
  policyCoverage: (limit = 25) =>
    api(`/api/v1/cnapp/hygiene/policy-coverage?limit=${encodeURIComponent(limit)}`),
  multiCloud: () => api('/api/v1/cnapp/hygiene/multi-cloud'),
  networkSegmentation: (limit = 25) =>
    api(`/api/v1/cnapp/network/segmentation?limit=${encodeURIComponent(limit)}`),
  encryptionPosture: (limit = 25) =>
    api(`/api/v1/cnapp/network/encryption?limit=${encodeURIComponent(limit)}`),
  backupResilience: (limit = 25) =>
    api(`/api/v1/cnapp/network/backup?limit=${encodeURIComponent(limit)}`),
  dataExfiltration: (limit = 25) =>
    api(`/api/v1/cnapp/network/exfiltration?limit=${encodeURIComponent(limit)}`),
  recentExposure: (days = 14, limit = 25) =>
    api(`/api/v1/cnapp/network/recent-exposure?days=${encodeURIComponent(days)}&limit=${encodeURIComponent(limit)}`),
  privilegeEscalation: (limit = 25) =>
    api(`/api/v1/cnapp/identity/privilege-escalation?limit=${encodeURIComponent(limit)}`),
  crossAccountTrusts: (limit = 25) =>
    api(`/api/v1/cnapp/identity/cross-account?limit=${encodeURIComponent(limit)}`),
  orphanedIdentities: (limit = 25) =>
    api(`/api/v1/cnapp/identity/orphaned?limit=${encodeURIComponent(limit)}`),
  containerEscape: (limit = 25) =>
    api(`/api/v1/cnapp/workload/container-escape?limit=${encodeURIComponent(limit)}`),
  k8sAdmission: (limit = 25) =>
    api(`/api/v1/cnapp/workload/k8s-admission?limit=${encodeURIComponent(limit)}`),
  remediationCampaigns: (limit = 25) =>
    api(`/api/v1/cnapp/program/campaigns?limit=${encodeURIComponent(limit)}`),
  mttrTrend: () => api('/api/v1/cnapp/program/mttr'),
  findingClusters: (limit = 25) =>
    api(`/api/v1/cnapp/program/clusters?limit=${encodeURIComponent(limit)}`),
  autoTriage: (limit = 25) =>
    api(`/api/v1/cnapp/program/auto-triage?limit=${encodeURIComponent(limit)}`),
  criticalityHeatmap: () => api('/api/v1/cnapp/program/heatmap'),
  toxicComboFeed: (limit = 25) =>
    api(`/api/v1/cnapp/program/toxic-feed?limit=${encodeURIComponent(limit)}`),
  supplyChainRisk: (limit = 25) =>
    api(`/api/v1/cnapp/program/supply-chain?limit=${encodeURIComponent(limit)}`),
  complianceDrift: () => api('/api/v1/cnapp/program/compliance-drift'),
  webhookAlertPreview: (limit = 25) =>
    api(`/api/v1/cnapp/program/webhook-preview?limit=${encodeURIComponent(limit)}`),
  // Wave 7 — Detection → Path → Fix (30-day roadmap days 1–3)
  detectTimeline: (limit = 50) =>
    api(`/api/v1/cnapp/detect/timeline?limit=${encodeURIComponent(limit)}`),
  detectMitre: (limit = 25) =>
    api(`/api/v1/cnapp/detect/mitre?limit=${encodeURIComponent(limit)}`),
  pathEvidence: (limit = 15) =>
    api(`/api/v1/cnapp/detect/path-evidence?limit=${encodeURIComponent(limit)}`),
  ownerCoverage: () => api('/api/v1/cnapp/detect/owner-coverage'),
  toxicScoreboard: (limit = 25) =>
    api(`/api/v1/cnapp/detect/toxic-scoreboard?limit=${encodeURIComponent(limit)}`),
  sensorDrift: (limit = 25) =>
    api(`/api/v1/cnapp/detect/sensor-drift?limit=${encodeURIComponent(limit)}`),
  detectCampaigns: (limit = 25) =>
    api(`/api/v1/cnapp/detect/campaigns?limit=${encodeURIComponent(limit)}`),
  createCampaign: (body) =>
    api('/api/v1/cnapp/detect/campaigns', { method: 'POST', body: JSON.stringify(body || {}) }),
  updateCampaign: (id, body) =>
    api(`/api/v1/cnapp/detect/campaigns/${id}`, { method: 'POST', body: JSON.stringify(body || {}) }),
  unusedEntitlements: (limit = 25) =>
    api(`/api/v1/cnapp/detect/unused-entitlements?limit=${encodeURIComponent(limit)}`),
  imageFanOut: (limit = 25) =>
    api(`/api/v1/cnapp/detect/image-fanout?limit=${encodeURIComponent(limit)}`),
  dailyDigest: () => api('/api/v1/cnapp/digest/daily'),
  detectContinuousStatus: () => api('/api/v1/cnapp/detect/continuous/status'),
  detectContinuousRun: () =>
    api('/api/v1/cnapp/detect/continuous/run', { method: 'POST', body: '{}' }),
  ticketCampaign: (id, body) =>
    api(`/api/v1/cnapp/detect/campaigns/${id}/ticket`, { method: 'POST', body: JSON.stringify(body || {}) }),
  getCampaign: (id) => api(`/api/v1/cnapp/detect/campaigns/${id}`),
  // Wave 12
  runtimePathJoins: (limit = 25) =>
    api(`/api/v1/cnapp/runtime/path-joins?limit=${encodeURIComponent(limit)}`),
  runtimeMitre: (limit = 50) =>
    api(`/api/v1/cnapp/runtime/mitre?limit=${encodeURIComponent(limit)}`),
  osqueryPublicToxic: (limit = 25) =>
    api(`/api/v1/cnapp/runtime/osquery-public-toxic?limit=${encodeURIComponent(limit)}`),
  // Wave 13
  boardDigest: () => api('/api/v1/cnapp/board/digest'),
  slaBurndown: (days = 30) =>
    api(`/api/v1/cnapp/sla/burndown?days=${encodeURIComponent(days)}`),
  complianceDriftDeltas: () =>
    api('/api/v1/cnapp/compliance/drift-deltas', { method: 'POST', body: '{}' }),
  complianceDriftHistory: (limit = 50) =>
    api(`/api/v1/cnapp/compliance/drift-history?limit=${encodeURIComponent(limit)}`),
}

export const IastApi = {
  list: () => api('/api/v1/iast/events'),
  ingest: (events) =>
    api('/api/v1/iast/events', { method: 'POST', body: JSON.stringify(events) }),
}

export const AuthApi = {
  sso: () => api('/api/v1/auth/sso'),
  notifications: () => api('/api/v1/notifications/status'),
}
