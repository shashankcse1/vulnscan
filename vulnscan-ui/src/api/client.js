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
  const skipAuth = options.skipAuth === true
  const { apiKey, bearer, tenantId } = getSession()
  if (!skipAuth) {
    if (apiKey) headers.set('X-API-Key', apiKey)
    if (bearer) headers.set('Authorization', `Bearer ${bearer}`)
    if (tenantId) headers.set('X-Tenant-Id', tenantId)
  }

  const { skipAuth: _skip, ...fetchOptions } = options
  const res = await fetch(path, { ...fetchOptions, headers })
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
  /** Wave 90 — scan OPA gate via catalog pack + decision log */
  opaGateCatalog: (id, body = {}) =>
    api(`/api/v1/scans/${id}/gate/opa/catalog`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),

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
  /** Wave 82 — GHAS custom patterns + push protection */
  secretScanningPatterns: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.enabled != null) q.set('enabled', String(params.enabled))
    if (params.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/ci/secret-scanning/patterns${qs ? `?${qs}` : ''}`)
  },
  secretScanningPatternsSummary: () => api('/api/v1/ci/secret-scanning/patterns/summary'),
  syncSecretScanningPatterns: (body = { forceSeed: true, dryRun: false, org: 'acme' }) =>
    api('/api/v1/ci/secret-scanning/patterns/sync', { method: 'POST', body: JSON.stringify(body) }),
  bindSecretScanningPattern: (id, body = {}) =>
    api(`/api/v1/ci/secret-scanning/patterns/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  pushProtectionPolicies: (limit = 50) =>
    api(`/api/v1/ci/secret-scanning/push-protection?limit=${limit}`),
  upsertPushProtection: (body) =>
    api('/api/v1/ci/secret-scanning/push-protection', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  pushProtectionPreview: (body = { dryRun: true }) =>
    api('/api/v1/ci/secret-scanning/push-protection/preview', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  pushProtectionEvaluate: (body) =>
    api('/api/v1/ci/secret-scanning/push-protection/evaluate', {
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
  /** Wave 98 — GitLab Security Dashboard rollups */
  gitlabSecurityDashboardSummary: () => api('/api/v1/ci/gitlab/security-dashboard/summary'),
  gitlabSecurityDashboardProjects: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.groupPath) q.set('groupPath', params.groupPath)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/ci/gitlab/security-dashboard/projects${qs ? `?${qs}` : ''}`)
  },
  gitlabSecurityDashboardRollups: (params = {}) => {
    const q = new URLSearchParams()
    if (params.dimension) q.set('dimension', params.dimension)
    if (params.groupPath) q.set('groupPath', params.groupPath)
    const qs = q.toString()
    return api(`/api/v1/ci/gitlab/security-dashboard/rollups${qs ? `?${qs}` : ''}`)
  },
  gitlabSecurityDashboardSync: (body = { forceSeed: true, dryRun: false, groupPath: 'acme' }) =>
    api('/api/v1/ci/gitlab/security-dashboard/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gitlabSecurityDashboardBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/ci/gitlab/security-dashboard/projects/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gitlabSecurityDashboardExport: (format = 'csv', limit = 50) =>
    api(`/api/v1/ci/gitlab/security-dashboard/export?format=${encodeURIComponent(format)}&limit=${limit}`),
  /** Wave 102 — Sonar Hotspots + Issues Security Dashboard rollups */
  sonarSecurityDashboardSummary: () => api('/api/v1/ci/sonar/security-dashboard/summary'),
  sonarSecurityDashboardProjects: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/ci/sonar/security-dashboard/projects${qs ? `?${qs}` : ''}`)
  },
  sonarSecurityDashboardRollups: (params = {}) => {
    const q = new URLSearchParams()
    if (params.dimension) q.set('dimension', params.dimension)
    if (params.projectKey) q.set('projectKey', params.projectKey)
    const qs = q.toString()
    return api(`/api/v1/ci/sonar/security-dashboard/rollups${qs ? `?${qs}` : ''}`)
  },
  sonarSecurityDashboardSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/ci/sonar/security-dashboard/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarSecurityDashboardBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/ci/sonar/security-dashboard/projects/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarSecurityDashboardExport: (format = 'csv', limit = 50) =>
    api(`/api/v1/ci/sonar/security-dashboard/export?format=${encodeURIComponent(format)}&limit=${limit}`),
  /** Wave 104 — GitHub Security Overview / GHAS trilogy rollups */
  githubSecurityOverviewSummary: () => api('/api/v1/ci/github/security-overview/summary'),
  githubSecurityOverviewRepos: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/ci/github/security-overview/repos${qs ? `?${qs}` : ''}`)
  },
  githubSecurityOverviewRollups: (params = {}) => {
    const q = new URLSearchParams()
    if (params.dimension) q.set('dimension', params.dimension)
    if (params.ownerRepo) q.set('ownerRepo', params.ownerRepo)
    const qs = q.toString()
    return api(`/api/v1/ci/github/security-overview/rollups${qs ? `?${qs}` : ''}`)
  },
  githubSecurityOverviewSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/ci/github/security-overview/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  githubSecurityOverviewBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/ci/github/security-overview/repos/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  githubSecurityOverviewExport: (format = 'csv', limit = 50) =>
    api(`/api/v1/ci/github/security-overview/export?format=${encodeURIComponent(format)}&limit=${limit}`),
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

/** Wave 32 — Dependency-Track BOM upload + project inventory. Wave 45 — pull sync. Wave 80 — project catalog. Wave 81 — teams/ACL/notifications. */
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
  dtTeams: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/dependency-track/teams${qs ? `?${qs}` : ''}`)
  },
  dtTeamsSummary: () => api('/api/v1/integrations/dependency-track/teams/summary'),
  dtTeamsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/dependency-track/teams/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dtTeamBind: (id, body = {}) =>
    api(`/api/v1/integrations/dependency-track/teams/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dtNotificationsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/dependency-track/notifications/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dtNotificationsPreview: (body = { dryRun: true }) =>
    api('/api/v1/integrations/dependency-track/notifications/preview', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dtAclSeed: (body = { dryRun: false }) =>
    api('/api/v1/integrations/dependency-track/acl/seed', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dtProjectAcl: (id) => api(`/api/v1/integrations/dependency-track/projects/${id}/acl`),
  dtProjectAclPut: (id, body) =>
    api(`/api/v1/integrations/dependency-track/projects/${id}/acl`, {
      method: 'PUT',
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
  /** Wave 85 — Harbor retention + immutable tags */
  retentionSummary: () => api('/api/v1/registries/retention/summary'),
  retentionPolicy: (id) => api(`/api/v1/registries/projects/${id}/retention-policy`),
  putRetentionPolicy: (id, body) =>
    api(`/api/v1/registries/projects/${id}/retention-policy`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  previewRetention: (id) =>
    api(`/api/v1/registries/projects/${id}/retention-policy/preview`, {
      method: 'POST',
      body: '{}',
    }),
  executeRetention: (id, body = { dryRun: true }) =>
    api(`/api/v1/registries/projects/${id}/retention-policy/execute`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  retentionRuns: (id, limit = 20) =>
    api(`/api/v1/registries/projects/${id}/retention-policy/runs?limit=${limit}`),
  immutableTags: (id) => api(`/api/v1/registries/projects/${id}/immutable-tags`),
  addImmutableTag: (id, body) =>
    api(`/api/v1/registries/projects/${id}/immutable-tags`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  deleteImmutableTag: (id, ruleId) =>
    api(`/api/v1/registries/projects/${id}/immutable-tags/${ruleId}`, { method: 'DELETE' }),
  evaluateImmutableTag: (id, tag) =>
    api(`/api/v1/registries/projects/${id}/immutable-tags/evaluate`, {
      method: 'POST',
      body: JSON.stringify({ tag }),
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
  /** Wave 90 — OPA control-plane deepen (pack catalog / bind / decisions) */
  opaPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/policies/opa/packs${qs ? `?${qs}` : ''}`)
  },
  opaPacksSummary: () => api('/api/v1/policies/opa/packs/summary'),
  opaPacksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/policies/opa/packs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  opaPackBind: (id, body) =>
    api(`/api/v1/policies/opa/packs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  opaPackEvaluate: (id, body = {}) =>
    api(`/api/v1/policies/opa/packs/${id}/evaluate`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  opaDecisions: (params = {}) => {
    const q = new URLSearchParams()
    if (params.applicationId) q.set('applicationId', params.applicationId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/policies/opa/decisions${qs ? `?${qs}` : ''}`)
  },
  appOpaPack: (appId) => api(`/api/v1/applications/${appId}/opa-pack`),
  putAppOpaPack: (appId, body) =>
    api(`/api/v1/applications/${appId}/opa-pack`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),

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
  /** Wave 86 — Semgrep App project / policy catalog sync */
  semgrepAppProjects: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/semgrep/projects${qs ? `?${qs}` : ''}`)
  },
  semgrepAppSummary: () => api('/api/v1/integrations/semgrep/projects/summary'),
  semgrepAppProjectsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/semgrep/projects/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  semgrepAppPoliciesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/semgrep/policies/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  semgrepAppProjectBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/semgrep/projects/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  semgrepAppPolicies: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.pulled != null) q.set('pulled', String(params.pulled))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/semgrep/policies${qs ? `?${qs}` : ''}`)
  },
  semgrepAppPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/semgrep/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 99 — Nuclei / ProjectDiscovery Cloud templateset sync */
  nucleiCloudTemplatesets: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/nuclei/templatesets${qs ? `?${qs}` : ''}`)
  },
  nucleiCloudSummary: () => api('/api/v1/integrations/nuclei/templatesets/summary'),
  nucleiCloudTemplatesetsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/nuclei/templatesets/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nucleiCloudTemplatesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/nuclei/templates/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nucleiCloudTemplatesetBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/nuclei/templatesets/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nucleiCloudTemplates: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.templatesetId) q.set('templatesetId', params.templatesetId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/nuclei/templates${qs ? `?${qs}` : ''}`)
  },
  nucleiCloudPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/nuclei/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 100 — ZAP AF / Hub plan catalog sync */
  zapAfPlans: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/zap/plans${qs ? `?${qs}` : ''}`)
  },
  zapAfSummary: () => api('/api/v1/integrations/zap/plans/summary'),
  zapAfPlansSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/zap/plans/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  zapAfContextsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/zap/contexts/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  zapAfPlanBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/zap/plans/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  zapAfContexts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.planId) q.set('planId', params.planId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/zap/contexts${qs ? `?${qs}` : ''}`)
  },
  zapAfPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/zap/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 101 — Checkov / Bridgecrew policy pack catalog sync */
  checkovCloudPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/checkov/packs${qs ? `?${qs}` : ''}`)
  },
  checkovCloudSummary: () => api('/api/v1/integrations/checkov/packs/summary'),
  checkovCloudPacksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/checkov/packs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  checkovCloudPoliciesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/checkov/policies/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  checkovCloudPackBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/checkov/packs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  checkovCloudPolicies: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.packId) q.set('packId', params.packId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/checkov/policies${qs ? `?${qs}` : ''}`)
  },
  checkovCloudPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/checkov/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 103 — OSV ecosystem feed / mirror catalog sync */
  osvFeedEcosystems: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/osv/ecosystems${qs ? `?${qs}` : ''}`)
  },
  osvFeedSummary: () => api('/api/v1/integrations/osv/ecosystems/summary'),
  osvFeedEcosystemsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/osv/ecosystems/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  osvFeedAdvisoriesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/osv/advisories/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  osvFeedEcosystemBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/osv/ecosystems/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  osvFeedAdvisories: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.ecosystemId) q.set('ecosystemId', params.ecosystemId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/osv/advisories${qs ? `?${qs}` : ''}`)
  },
  osvFeedPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/osv/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 105 — EPSS / CISA KEV threat-intel feed catalog sync */
  threatIntelFeeds: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/threat-intel/feeds${qs ? `?${qs}` : ''}`)
  },
  threatIntelSummary: () => api('/api/v1/integrations/threat-intel/feeds/summary'),
  threatIntelFeedsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/threat-intel/feeds/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  threatIntelEntriesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/threat-intel/entries/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  threatIntelFeedBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/threat-intel/feeds/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  threatIntelEntries: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.feedId) q.set('feedId', params.feedId)
    if (params.kev != null) q.set('kev', String(params.kev))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/threat-intel/entries${qs ? `?${qs}` : ''}`)
  },
  threatIntelPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/threat-intel/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 106 — OpenVEX document catalog sync */
  openVexDocuments: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/openvex/documents${qs ? `?${qs}` : ''}`)
  },
  openVexSummary: () => api('/api/v1/integrations/openvex/documents/summary'),
  openVexDocumentsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/openvex/documents/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  openVexStatementsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/openvex/statements/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  openVexDocumentBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/openvex/documents/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  openVexStatements: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.documentId) q.set('documentId', params.documentId)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/openvex/statements${qs ? `?${qs}` : ''}`)
  },
  openVexPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/openvex/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 341 — OpenVEX evaluate → CRA Art.20 */
  openVexEvaluate: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/integrations/openvex/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  openVexArt20Evidence: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/compliance/cra/art20/evidence/from-openvex', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 107 — SPDX License List catalog sync */
  spdxLists: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/spdx/lists${qs ? `?${qs}` : ''}`)
  },
  spdxSummary: () => api('/api/v1/integrations/spdx/lists/summary'),
  spdxListsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/spdx/lists/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  spdxLicensesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/spdx/licenses/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  spdxListBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/spdx/lists/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  spdxLicenses: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.listId) q.set('listId', params.listId)
    if (params.osi != null) q.set('osi', String(params.osi))
    if (params.deprecated != null) q.set('deprecated', String(params.deprecated))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/spdx/licenses${qs ? `?${qs}` : ''}`)
  },
  spdxPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/spdx/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 108 — Trivy vulnerability DB catalog sync */
  trivyMirrors: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/trivy/mirrors${qs ? `?${qs}` : ''}`)
  },
  trivySummary: () => api('/api/v1/integrations/trivy/mirrors/summary'),
  trivyMirrorsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/trivy/mirrors/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  trivyAdvisoriesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/trivy/advisories/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  trivyMirrorBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/trivy/mirrors/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  trivyAdvisories: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.mirrorId) q.set('mirrorId', params.mirrorId)
    if (params.ecosystem) q.set('ecosystem', params.ecosystem)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/trivy/advisories${qs ? `?${qs}` : ''}`)
  },
  trivyPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/trivy/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  trivyCacheLookup: (vulnId, packageName) => {
    const q = new URLSearchParams({ vulnId })
    if (packageName) q.set('packageName', packageName)
    return api(`/api/v1/integrations/trivy/cache/lookup?${q}`)
  },
  /** Wave 136 — EUVD / EU-sovereign vulnerability feed catalog sync */
  euvdFeeds: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/euvd/feeds${qs ? `?${qs}` : ''}`)
  },
  euvdSummary: () => api('/api/v1/integrations/euvd/feeds/summary'),
  euvdFeedsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/euvd/feeds/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euvdAdvisoriesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/euvd/advisories/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euvdFeedBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/euvd/feeds/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euvdAdvisories: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.feedId) q.set('feedId', params.feedId)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/euvd/advisories${qs ? `?${qs}` : ''}`)
  },
  euvdPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/euvd/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euvdCacheLookup: (vulnId, cve) => {
    const q = new URLSearchParams()
    if (vulnId) q.set('vulnId', vulnId)
    if (cve) q.set('cve', cve)
    return api(`/api/v1/integrations/euvd/cache/lookup?${q}`)
  },
  /** Wave 153 — EUVD ↔ finding enrichment bridge lite */
  euvdEnrichments: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.q) q.set('q', params.q)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/euvd/enrichments${qs ? `?${qs}` : ''}`)
  },
  euvdEnrichmentSummary: () => api('/api/v1/integrations/euvd/enrichments/summary'),
  euvdEnrichmentReadiness: () => api('/api/v1/integrations/euvd/enrichments/readiness'),
  euvdEnrichmentByFinding: (findingId) =>
    api(`/api/v1/integrations/euvd/enrichments/by-finding/${findingId}`),
  euvdEnrichmentsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/euvd/enrichments/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euvdEnrichFindings: (body = { dryRun: false, limit: 50 }) =>
    api('/api/v1/integrations/euvd/enrichments/enrich', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euvdEnrichmentsPullMapped: (body = { dryRun: false, forceSeed: true }) =>
    api('/api/v1/integrations/euvd/enrichments/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 109 — Grype / Anchore vulnerability DB catalog sync */
  grypeMirrors: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/grype/mirrors${qs ? `?${qs}` : ''}`)
  },
  grypeSummary: () => api('/api/v1/integrations/grype/mirrors/summary'),
  grypeMirrorsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/grype/mirrors/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  grypeAdvisoriesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/grype/advisories/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  grypeMirrorBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/grype/mirrors/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  grypeAdvisories: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.mirrorId) q.set('mirrorId', params.mirrorId)
    if (params.ecosystem) q.set('ecosystem', params.ecosystem)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/grype/advisories${qs ? `?${qs}` : ''}`)
  },
  grypePullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/grype/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  grypeCacheLookup: (vulnId, packageName) => {
    const q = new URLSearchParams({ vulnId })
    if (packageName) q.set('packageName', packageName)
    return api(`/api/v1/integrations/grype/cache/lookup?${q}`)
  },
  /** Wave 110 — Gitleaks config / rules catalog sync */
  gitleaksConfigs: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/gitleaks/configs${qs ? `?${qs}` : ''}`)
  },
  gitleaksSummary: () => api('/api/v1/integrations/gitleaks/configs/summary'),
  gitleaksConfigsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/gitleaks/configs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gitleaksRulesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/gitleaks/rules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gitleaksConfigBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/gitleaks/configs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gitleaksRules: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.configId) q.set('configId', params.configId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/gitleaks/rules${qs ? `?${qs}` : ''}`)
  },
  gitleaksPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/gitleaks/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gitleaksCacheLookup: (ruleId, pathFilter) => {
    const q = new URLSearchParams({ ruleId })
    if (pathFilter) q.set('pathFilter', pathFilter)
    return api(`/api/v1/integrations/gitleaks/cache/lookup?${q}`)
  },
  /** Wave 111 — TruffleHog detector / source catalog sync */
  trufflehogSources: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/trufflehog/sources${qs ? `?${qs}` : ''}`)
  },
  trufflehogSummary: () => api('/api/v1/integrations/trufflehog/sources/summary'),
  trufflehogSourcesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/trufflehog/sources/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  trufflehogDetectorsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/trufflehog/detectors/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  trufflehogSourceBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/trufflehog/sources/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  trufflehogDetectors: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.sourceId) q.set('sourceId', params.sourceId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/trufflehog/detectors${qs ? `?${qs}` : ''}`)
  },
  trufflehogPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/trufflehog/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  trufflehogCacheLookup: (detectorId, includeFilter) => {
    const q = new URLSearchParams({ detectorId })
    if (includeFilter) q.set('includeFilter', includeFilter)
    return api(`/api/v1/integrations/trufflehog/cache/lookup?${q}`)
  },
  /** Wave 112 — Syft SBOM / package catalog sync */
  syftCatalogs: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/syft/catalogs${qs ? `?${qs}` : ''}`)
  },
  syftSummary: () => api('/api/v1/integrations/syft/catalogs/summary'),
  syftCatalogsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/syft/catalogs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  syftPackagesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/syft/packages/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  syftCatalogBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/syft/catalogs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  syftPackages: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.catalogId) q.set('catalogId', params.catalogId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/syft/packages${qs ? `?${qs}` : ''}`)
  },
  syftPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/syft/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  syftCacheLookup: (packageId, purl) => {
    const q = new URLSearchParams({ packageId })
    if (purl) q.set('purl', purl)
    return api(`/api/v1/integrations/syft/cache/lookup?${q}`)
  },
  /** Wave 120 — Chainguard / minimal base-image catalog sync */
  chainguardCatalogs: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/chainguard/catalogs${qs ? `?${qs}` : ''}`)
  },
  chainguardSummary: () => api('/api/v1/integrations/chainguard/catalogs/summary'),
  chainguardCatalogsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/chainguard/catalogs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  chainguardImagesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/chainguard/images/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  chainguardCatalogBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/chainguard/catalogs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  chainguardImages: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.catalogId) q.set('catalogId', params.catalogId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/chainguard/images${qs ? `?${qs}` : ''}`)
  },
  chainguardPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/chainguard/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  chainguardCacheLookup: (imageRef, replaces) => {
    const q = new URLSearchParams({ imageRef })
    if (replaces) q.set('replaces', replaces)
    return api(`/api/v1/integrations/chainguard/cache/lookup?${q}`)
  },
  /** Wave 113 — kube-bench CIS benchmark / control catalog sync */
  kubeBenchBenchmarks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/kube-bench/benchmarks${qs ? `?${qs}` : ''}`)
  },
  kubeBenchSummary: () => api('/api/v1/integrations/kube-bench/benchmarks/summary'),
  kubeBenchBenchmarksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/kube-bench/benchmarks/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubeBenchControlsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/kube-bench/controls/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubeBenchBenchmarkBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/kube-bench/benchmarks/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubeBenchControls: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.benchmarkId) q.set('benchmarkId', params.benchmarkId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/kube-bench/controls${qs ? `?${qs}` : ''}`)
  },
  kubeBenchPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/kube-bench/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubeBenchCacheLookup: (controlId, section) => {
    const q = new URLSearchParams({ controlId })
    if (section) q.set('section', section)
    return api(`/api/v1/integrations/kube-bench/cache/lookup?${q}`)
  },
  /** Wave 118 — kube-hunter suite / vuln catalog sync */
  kubeHunterSuites: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/kube-hunter/suites${qs ? `?${qs}` : ''}`)
  },
  kubeHunterSummary: () => api('/api/v1/integrations/kube-hunter/suites/summary'),
  kubeHunterSuitesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/kube-hunter/suites/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubeHunterVulnsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/kube-hunter/vulns/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubeHunterSuiteBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/kube-hunter/suites/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubeHunterVulns: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.suiteId) q.set('suiteId', params.suiteId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/kube-hunter/vulns${qs ? `?${qs}` : ''}`)
  },
  kubeHunterPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/kube-hunter/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubeHunterCacheLookup: (vid, category) => {
    const q = new URLSearchParams({ vid })
    if (category) q.set('category', category)
    return api(`/api/v1/integrations/kube-hunter/cache/lookup?${q}`)
  },
  /** Wave 336 — kube-hunter evaluate → NIS2 Art.21 */
  kubeHunterEvaluate: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/integrations/kube-hunter/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubeHunterArt21Evidence: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/compliance/nis2/art21/evidence/from-kube-hunter', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 114 — Prowler CSPM provider / check catalog sync */
  prowlerProviders: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/prowler/providers${qs ? `?${qs}` : ''}`)
  },
  prowlerSummary: () => api('/api/v1/integrations/prowler/providers/summary'),
  prowlerProvidersSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/prowler/providers/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  prowlerChecksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/prowler/checks/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  prowlerProviderBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/prowler/providers/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  prowlerChecks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.providerId) q.set('providerId', params.providerId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/prowler/checks${qs ? `?${qs}` : ''}`)
  },
  prowlerPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/prowler/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  prowlerCacheLookup: (checkId, cloudService) => {
    const q = new URLSearchParams({ checkId })
    if (cloudService) q.set('cloudService', cloudService)
    return api(`/api/v1/integrations/prowler/cache/lookup?${q}`)
  },
  /** Wave 115 — Cosign trust-policy / key catalog sync */
  cosignPolicies: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/cosign/policies${qs ? `?${qs}` : ''}`)
  },
  cosignSummary: () => api('/api/v1/integrations/cosign/policies/summary'),
  cosignPoliciesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/cosign/policies/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cosignKeysSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/cosign/keys/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cosignPolicyBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/cosign/policies/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cosignKeys: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.policyId) q.set('policyId', params.policyId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/cosign/keys${qs ? `?${qs}` : ''}`)
  },
  cosignPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/cosign/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cosignCacheLookup: (keyId, identity) => {
    const q = new URLSearchParams({ keyId })
    if (identity) q.set('identity', identity)
    return api(`/api/v1/integrations/cosign/cache/lookup?${q}`)
  },
  /** Wave 116 — Falco rule-pack / rule catalog sync */
  falcoPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/falco/packs${qs ? `?${qs}` : ''}`)
  },
  falcoSummary: () => api('/api/v1/integrations/falco/packs/summary'),
  falcoPacksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/falco/packs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  falcoRulesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/falco/rules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  falcoPackBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/falco/packs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  falcoRules: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.packId) q.set('packId', params.packId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/falco/rules${qs ? `?${qs}` : ''}`)
  },
  falcoPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/falco/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  falcoCacheLookup: (ruleId, mitre) => {
    const q = new URLSearchParams({ ruleId })
    if (mitre) q.set('mitre', mitre)
    return api(`/api/v1/integrations/falco/cache/lookup?${q}`)
  },
  /** Wave 340 — Falco evaluate → NIS2 Art.21 */
  falcoEvaluate: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/integrations/falco/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  falcoArt21Evidence: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/compliance/nis2/art21/evidence/from-falco', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 121 — Kyverno / Gatekeeper policy catalog sync */
  kyvernoPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/kyverno/packs${qs ? `?${qs}` : ''}`)
  },
  kyvernoSummary: () => api('/api/v1/integrations/kyverno/packs/summary'),
  kyvernoPacksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/kyverno/packs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kyvernoRulesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/kyverno/rules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kyvernoPackBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/kyverno/packs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kyvernoRules: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.packId) q.set('packId', params.packId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/kyverno/rules${qs ? `?${qs}` : ''}`)
  },
  kyvernoPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/kyverno/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kyvernoCacheLookup: (policyName, kind) => {
    const q = new URLSearchParams({ policyName })
    if (kind) q.set('kind', kind)
    return api(`/api/v1/integrations/kyverno/cache/lookup?${q}`)
  },
  /** Wave 122 — Hadolint Dockerfile rule catalog sync */
  hadolintConfigs: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/hadolint/configs${qs ? `?${qs}` : ''}`)
  },
  hadolintSummary: () => api('/api/v1/integrations/hadolint/configs/summary'),
  hadolintConfigsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/hadolint/configs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  hadolintRulesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/hadolint/rules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  hadolintConfigBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/hadolint/configs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  hadolintRules: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.configId) q.set('configId', params.configId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/hadolint/rules${qs ? `?${qs}` : ''}`)
  },
  hadolintPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/hadolint/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  hadolintCacheLookup: (ruleId, severity) => {
    const q = new URLSearchParams({ ruleId })
    if (severity) q.set('severity', severity)
    return api(`/api/v1/integrations/hadolint/cache/lookup?${q}`)
  },
  /** Wave 124 — Terrascan / tfsec IaC policy catalog sync */
  terrascanPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/terrascan/packs${qs ? `?${qs}` : ''}`)
  },
  terrascanSummary: () => api('/api/v1/integrations/terrascan/packs/summary'),
  terrascanPacksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/terrascan/packs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  terrascanPoliciesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/terrascan/policies/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  terrascanPackBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/terrascan/packs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  terrascanPolicies: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.packId) q.set('packId', params.packId)
    if (params.category) q.set('category', params.category)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/terrascan/policies${qs ? `?${qs}` : ''}`)
  },
  terrascanPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/terrascan/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  terrascanCacheLookup: (policyId, category) => {
    const q = new URLSearchParams({ policyId })
    if (category) q.set('category', category)
    return api(`/api/v1/integrations/terrascan/cache/lookup?${q}`)
  },
  /** Wave 123 — Dockle CIS Docker image best-practice catalog sync */
  dockleBenchmarks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/dockle/benchmarks${qs ? `?${qs}` : ''}`)
  },
  dockleSummary: () => api('/api/v1/integrations/dockle/benchmarks/summary'),
  dockleBenchmarksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/dockle/benchmarks/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dockleChecksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/dockle/checks/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dockleBenchmarkBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/dockle/benchmarks/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dockleChecks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.benchmarkId) q.set('benchmarkId', params.benchmarkId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/dockle/checks${qs ? `?${qs}` : ''}`)
  },
  docklePullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/dockle/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  dockleCacheLookup: (checkId, severity) => {
    const q = new URLSearchParams({ checkId })
    if (severity) q.set('severity', severity)
    return api(`/api/v1/integrations/dockle/cache/lookup?${q}`)
  },
  /** Wave 125 — KICS query catalog sync */
  kicsPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/kics/packs${qs ? `?${qs}` : ''}`)
  },
  kicsSummary: () => api('/api/v1/integrations/kics/packs/summary'),
  kicsPacksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/kics/packs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kicsQueriesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/kics/queries/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kicsPackBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/kics/packs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kicsQueries: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.packId) q.set('packId', params.packId)
    if (params.platform) q.set('platform', params.platform)
    if (params.category) q.set('category', params.category)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/kics/queries${qs ? `?${qs}` : ''}`)
  },
  kicsPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/kics/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kicsCacheLookup: (queryId, platform) => {
    const q = new URLSearchParams({ queryId })
    if (platform) q.set('platform', platform)
    return api(`/api/v1/integrations/kics/cache/lookup?${q}`)
  },
  /** Wave 126 — Kubescape framework / control catalog sync */
  kubescapeFrameworks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/kubescape/frameworks${qs ? `?${qs}` : ''}`)
  },
  kubescapeSummary: () => api('/api/v1/integrations/kubescape/frameworks/summary'),
  kubescapeFrameworksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/kubescape/frameworks/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubescapeControlsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/kubescape/controls/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubescapeFrameworkBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/kubescape/frameworks/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubescapeControls: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.frameworkId) q.set('frameworkId', params.frameworkId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/kubescape/controls${qs ? `?${qs}` : ''}`)
  },
  kubescapePullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/kubescape/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  kubescapeCacheLookup: (controlId, category) => {
    const q = new URLSearchParams({ controlId })
    if (category) q.set('category', category)
    return api(`/api/v1/integrations/kubescape/cache/lookup?${q}`)
  },
  /** Wave 127 — EU CRA / NIS2 product-security evidence pack lite */
  craProducts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/cra/products${qs ? `?${qs}` : ''}`)
  },
  craSummary: () => api('/api/v1/compliance/cra/products/summary'),
  craProductsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/products/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craObligationsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/obligations/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craObligationsEvaluate: (body = {}) =>
    api('/api/v1/compliance/cra/obligations/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craProductBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/compliance/cra/products/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craEvidenceGenerate: (body = { packType: 'AUDITOR', dryRun: false }) =>
    api('/api/v1/compliance/cra/evidence-packs/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craEvidencePacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.productId) q.set('productId', params.productId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/cra/evidence-packs${qs ? `?${qs}` : ''}`)
  },
  craEvidenceExport: (id) => api(`/api/v1/compliance/cra/evidence-packs/${id}/export`),
  craReadiness: () => api('/api/v1/compliance/cra/readiness'),
  /** Wave 139 — CRA Art.13/14 public transparency pages lite */
  craTransparencySync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/transparency/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craTransparencyConfig: () => api('/api/v1/compliance/cra/transparency/config'),
  craTransparencyConfigUpdate: (body) =>
    api('/api/v1/compliance/cra/transparency/config', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  craTransparencyPublicProducts: () => api('/api/v1/public/cra/products', { skipAuth: true }),
  craTransparencyDisclosurePolicy: () =>
    api('/api/v1/public/cra/disclosure-policy', { skipAuth: true }),
  craTransparencySummary: () => api('/api/v1/public/cra/summary', { skipAuth: true }),
  /** Wave 141 — CRA Annex VII technical documentation dossier lite */
  craDossiers: (params = {}) => {
    const q = new URLSearchParams()
    if (params.productId) q.set('productId', params.productId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/cra/dossiers${qs ? `?${qs}` : ''}`)
  },
  craDossierSummary: () => api('/api/v1/compliance/cra/dossiers/summary'),
  craDossierSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/dossiers/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craDossierGenerate: (body = { dryRun: false }) =>
    api('/api/v1/compliance/cra/dossiers/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craDossierExport: (id) => api(`/api/v1/compliance/cra/dossiers/${id}/export`),
  craDossierReadiness: () => api('/api/v1/compliance/cra/dossiers/readiness'),
  craDossierPullMapped: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/dossiers/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 146 — CRA EU Declaration of Conformity (DoC) lite */
  craDocs: (params = {}) => {
    const q = new URLSearchParams()
    if (params.productRemoteId) q.set('productRemoteId', params.productRemoteId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/cra/docs${qs ? `?${qs}` : ''}`)
  },
  craDocSummary: () => api('/api/v1/compliance/cra/docs/summary'),
  craDocSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/docs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craDocGenerate: (body = { dryRun: false }) =>
    api('/api/v1/compliance/cra/docs/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craDocSign: (id, body = { dryRun: false }) =>
    api(`/api/v1/compliance/cra/docs/${encodeURIComponent(id)}/sign`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craDocExport: (id) => api(`/api/v1/compliance/cra/docs/${encodeURIComponent(id)}/export`),
  craDocReadiness: () => api('/api/v1/compliance/cra/docs/readiness'),
  craDocPullMapped: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/docs/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 143 — CRA Art.20 public product SBOM download lite */
  craPublicSbomSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/public-sboms/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicSbomPublish: (body = { dryRun: false }) =>
    api('/api/v1/compliance/cra/public-sboms/publish', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicSbomSummary: () => api('/api/v1/compliance/cra/public-sboms/summary'),
  craPublicSbomList: () => api('/api/v1/public/cra/sboms', { skipAuth: true }),
  craPublicSbomDocument: (productRemoteId) =>
    api(`/api/v1/public/cra/sboms/${encodeURIComponent(productRemoteId)}`, { skipAuth: true }),
  /** Wave 151 — CRA public Declaration of Conformity (DoC) download lite */
  craPublicDocSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/public-docs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicDocPublish: (body = { dryRun: false }) =>
    api('/api/v1/compliance/cra/public-docs/publish', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicDocSummary: () => api('/api/v1/compliance/cra/public-docs/summary'),
  /** Wave 166 — CRA public risk-class transparency lite */
  craPublicRiskClassSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/public-risk-classes/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicRiskClassPublish: (body = { dryRun: false }) =>
    api('/api/v1/compliance/cra/public-risk-classes/publish', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicRiskClassSummary: () => api('/api/v1/compliance/cra/public-risk-classes/summary'),
  craPublicRiskClassList: () => api('/api/v1/public/cra/risk-classes', { skipAuth: true }),
  craPublicRiskClassProduct: (productRemoteId) =>
    api(`/api/v1/public/cra/risk-classes/${encodeURIComponent(productRemoteId)}`, { skipAuth: true }),
  craPublicDocList: () => api('/api/v1/public/cra/docs', { skipAuth: true }),
  craPublicDocDocument: (productRemoteId) =>
    api(`/api/v1/public/cra/docs/${encodeURIComponent(productRemoteId)}`, { skipAuth: true }),
  /** Wave 147 — CRA support-period expiry watch lite */
  craSupportWatchList: (params = {}) => {
    const qs = new URLSearchParams(params).toString()
    return api(`/api/v1/compliance/cra/support-watches${qs ? `?${qs}` : ''}`)
  },
  craSupportWatchSummary: () => api('/api/v1/compliance/cra/support-watches/summary'),
  craSupportWatchReadiness: () => api('/api/v1/compliance/cra/support-watches/readiness'),
  craSupportWatchEvaluate: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/support-watches/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craSupportWatchAck: (id, body = {}) =>
    api(`/api/v1/compliance/cra/support-watches/${encodeURIComponent(id)}/ack`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craSupportWatchDigest: (body = { dryRun: true }) =>
    api('/api/v1/compliance/cra/support-watches/digest', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craSupportWatchSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/support-watches/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 149 — CRA public Annex VII dossier section excerpts lite */
  craPublicDossierExcerptSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/public-dossiers/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicDossierExcerptPublish: (body = { dryRun: false }) =>
    api('/api/v1/compliance/cra/public-dossiers/publish', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicDossierExcerptSummary: () => api('/api/v1/compliance/cra/public-dossiers/summary'),
  craPublicDossierExcerptList: () => api('/api/v1/public/cra/dossiers', { skipAuth: true }),
  craPublicDossierExcerptProduct: (productRemoteId) =>
    api(`/api/v1/public/cra/dossiers/${encodeURIComponent(productRemoteId)}`, { skipAuth: true }),
  /** Wave 156 — CRA public DoC + SBOM combined transparency index */
  craPublicIndexSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/public-index/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicIndexSummary: () => api('/api/v1/compliance/cra/public-index/summary'),
  craPublicIndexReadiness: () => api('/api/v1/compliance/cra/public-index/readiness'),
  craPublicIndexList: () => api('/api/v1/public/cra/index', { skipAuth: true }),
  /** Wave 172 — CRA public manufacturer portal meta pack lite */
  craPublicPortalSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/portal/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicPortalSummary: () => api('/api/v1/compliance/cra/portal/summary'),
  craPublicPortalMeta: () => api('/api/v1/public/cra/portal', { skipAuth: true }),
  /** Wave 157 — CRA support-watch digest deepen */
  craSupportWatchDigestDeepenSummary: () =>
    api('/api/v1/compliance/cra/support-watches/digest-deepen/summary'),
  craSupportWatchDigestDeepenReadiness: () =>
    api('/api/v1/compliance/cra/support-watches/digest-deepen/readiness'),
  craSupportWatchDigestDeepen: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/support-watches/digest-deepen', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 161 — CRA product risk-class / CE marking cue catalog */
  craRiskClassList: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/cra/risk-classes${qs ? `?${qs}` : ''}`)
  },
  craRiskClassSummary: () => api('/api/v1/compliance/cra/risk-classes/summary'),
  craRiskClassReadiness: () => api('/api/v1/compliance/cra/risk-classes/readiness'),
  craRiskClassSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/risk-classes/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craRiskClassClassify: (id, body = { dryRun: false }) =>
    api(`/api/v1/compliance/cra/risk-classes/${id}/classify`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craRiskClassPullMapped: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/risk-classes/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 159 — NIS2 authority pack → evidence capsule bridge */
  nis2AuthorityCapsuleSummary: () => api('/api/v1/compliance/nis2/authority-capsules/summary'),
  nis2AuthorityCapsuleReadiness: () => api('/api/v1/compliance/nis2/authority-capsules/readiness'),
  nis2AuthorityCapsuleSeal: (body = { dryRun: false }) =>
    api('/api/v1/compliance/nis2/authority-capsules/seal', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nis2AuthorityCapsuleSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/nis2/authority-capsules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 128 — Air-gap catalog appliance bundle sync */
  airgapManifest: () => api('/api/v1/integrations/airgap/manifest'),
  airgapSummary: () => api('/api/v1/integrations/airgap/summary'),
  airgapBundlePlan: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/integrations/airgap/bundle/plan', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  airgapBundleSync: (body = { dryRun: false, forceSeed: true }) =>
    api('/api/v1/integrations/airgap/bundle/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  airgapBundleExport: () =>
    api('/api/v1/integrations/airgap/bundle/export', { method: 'POST' }),
  airgapBundleImport: (body) =>
    api('/api/v1/integrations/airgap/bundle/import', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  airgapRuns: (limit = 20) =>
    api(`/api/v1/integrations/airgap/runs?limit=${encodeURIComponent(limit)}`),
  /** Wave 186 — Ed25519-signed air-gap bundles */
  airgapBundleExportSigned: () =>
    api('/api/v1/integrations/airgap/bundle/export-signed', { method: 'POST' }),
  airgapBundleImportSigned: (body) =>
    api('/api/v1/integrations/airgap/bundle/import-signed', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  airgapSignedBundles: (limit = 20) =>
    api(`/api/v1/integrations/airgap/bundle/signed?limit=${encodeURIComponent(limit)}`),
  /** Wave 187 — catalog freshness SLA */
  airgapFreshness: () => api('/api/v1/integrations/airgap/freshness'),
  /** Wave 188 — dark-site readiness */
  airgapDarkSitePlan: () => api('/api/v1/integrations/airgap/dark-site/plan'),
  airgapDarkSiteValidate: (body = {}) =>
    api('/api/v1/integrations/airgap/dark-site/validate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 189 — signed bundle warehouse */
  airgapWarehouseStore: () =>
    api('/api/v1/integrations/airgap/warehouse/store', { method: 'POST' }),
  airgapWarehouseList: (limit = 20) =>
    api(`/api/v1/integrations/airgap/warehouse/list?limit=${encodeURIComponent(limit)}`),
  airgapWarehouseDiff: () => api('/api/v1/integrations/airgap/warehouse/diff'),
  airgapWarehouseRollback: (body = { dryRun: true }) =>
    api('/api/v1/integrations/airgap/warehouse/rollback', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 129 — Local LLM fix assist (Ollama) */
  llmStatus: () => api('/api/v1/remediation/llm/status'),
  llmSummary: () => api('/api/v1/remediation/llm/summary'),
  llmSuggest: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/remediation/llm/suggest', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  llmBatch: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/remediation/llm/suggest/batch', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  llmApply: (body = { dryRun: true }) =>
    api('/api/v1/remediation/llm/apply', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 130 — firmware / supplier SBOM merge + CRA evidence lite */
  firmwareSbomDevices: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/supply-chain/firmware-sbom/devices${qs ? `?${qs}` : ''}`)
  },
  firmwareSbomSummary: () => api('/api/v1/supply-chain/firmware-sbom/devices/summary'),
  firmwareSbomDevicesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/supply-chain/firmware-sbom/devices/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  firmwareSbomDeviceBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/supply-chain/firmware-sbom/devices/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  firmwareSbomSuppliers: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/supply-chain/firmware-sbom/suppliers${qs ? `?${qs}` : ''}`)
  },
  firmwareSbomSuppliersSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/supply-chain/firmware-sbom/suppliers/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  firmwareSbomMerge: (body) =>
    api('/api/v1/supply-chain/firmware-sbom/merge', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  firmwareSbomPullMapped: (body = { forceSeed: true, dryRun: false, bindApps: true }) =>
    api('/api/v1/supply-chain/firmware-sbom/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  firmwareSbomMerges: (params = {}) => {
    const q = new URLSearchParams()
    if (params.firmwareSbomId) q.set('firmwareSbomId', params.firmwareSbomId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/supply-chain/firmware-sbom/merges${qs ? `?${qs}` : ''}`)
  },
  firmwareSbomMergeGet: (id) => api(`/api/v1/supply-chain/firmware-sbom/merges/${id}`),
  firmwareSbomCacheLookup: (params = {}) => {
    const q = new URLSearchParams()
    if (params.deviceModel) q.set('deviceModel', params.deviceModel)
    if (params.name) q.set('name', params.name)
    const qs = q.toString()
    return api(`/api/v1/supply-chain/firmware-sbom/cache/lookup${qs ? `?${qs}` : ''}`)
  },
  firmwareSbomEvidence: () => api('/api/v1/supply-chain/firmware-sbom/evidence'),
  /** Wave 131 — CSAF 2.0 advisory export lite (CRA Art.10) */
  csafAdvisories: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.status) q.set('status', params.status)
    if (params.category) q.set('category', params.category)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/csaf/advisories${qs ? `?${qs}` : ''}`)
  },
  csafSummary: () => api('/api/v1/compliance/csaf/advisories/summary'),
  csafAdvisoriesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/csaf/advisories/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  csafAdvisoryGenerate: (body = { category: 'CSAF_VEX', dryRun: false }) =>
    api('/api/v1/compliance/csaf/advisories/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  csafAdvisoryPublish: (id, body = { dryRun: true }) =>
    api(`/api/v1/compliance/csaf/advisories/${id}/publish`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  csafAdvisoryExport: (id) => api(`/api/v1/compliance/csaf/advisories/${id}/export`),
  csafProviderMetadata: () => api('/api/v1/compliance/csaf/provider-metadata'),
  csafPullMapped: (body = { forceSeed: true, dryRun: false, publishDryRun: true }) =>
    api('/api/v1/compliance/csaf/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 132 — MSSP multi-tenant evidence pack export lite */
  msspCustomers: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/mssp/customers${qs ? `?${qs}` : ''}`)
  },
  msspSummary: () => api('/api/v1/mssp/customers/summary'),
  msspCustomersSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/mssp/customers/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  msspCustomerBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/mssp/customers/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  msspPackGenerate: (body = { packType: 'FULL', dryRun: false }) =>
    api('/api/v1/mssp/packs/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  msspPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.customerId) q.set('customerId', params.customerId)
    if (params.packType) q.set('packType', params.packType)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/mssp/packs${qs ? `?${qs}` : ''}`)
  },
  msspPackExport: (id) => api(`/api/v1/mssp/packs/${id}/export`),
  msspPackDeliver: (id, body = { dryRun: true }) =>
    api(`/api/v1/mssp/packs/${id}/deliver`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  msspPullMapped: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/mssp/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  msspReadiness: () => api('/api/v1/mssp/readiness'),
  /** Wave 154 — MSSP per-customer EU compliance scorecard lite */
  msspEuScorecards: (params = {}) => {
    const q = new URLSearchParams()
    if (params.customerId) q.set('customerId', params.customerId)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/mssp/eu-scorecards${qs ? `?${qs}` : ''}`)
  },
  msspEuScorecardSummary: () => api('/api/v1/mssp/eu-scorecards/summary'),
  msspEuScorecardReadiness: () => api('/api/v1/mssp/eu-scorecards/readiness'),
  msspEuScorecardSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/mssp/eu-scorecards/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  msspEuScorecardGenerate: (body = { dryRun: false }) =>
    api('/api/v1/mssp/eu-scorecards/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  msspEuScorecardExport: (id) => api(`/api/v1/mssp/eu-scorecards/${id}/export`),
  msspEuScorecardPullMapped: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/mssp/eu-scorecards/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 173 — MSSP EU scorecard → evidence capsule seal bridge lite */
  msspEuCapsuleSummary: () => api('/api/v1/mssp/eu-scorecard-capsules/summary'),
  msspEuCapsuleReadiness: () => api('/api/v1/mssp/eu-scorecard-capsules/readiness'),
  msspEuCapsuleLinks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/mssp/eu-scorecard-capsules/links${qs ? `?${qs}` : ''}`)
  },
  msspEuCapsuleSeal: (body = { dryRun: false }) =>
    api('/api/v1/mssp/eu-scorecard-capsules/seal', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  msspEuCapsuleSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/mssp/eu-scorecard-capsules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 133 — CRA coordinated vulnerability disclosure (CVD) workflow lite */
  cvdCases: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/cvd/cases${qs ? `?${qs}` : ''}`)
  },
  cvdSummary: () => api('/api/v1/compliance/cvd/cases/summary'),
  cvdCasesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cvd/cases/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cvdCaseCreate: (body) =>
    api('/api/v1/compliance/cvd/cases', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cvdCaseTransition: (id, body) =>
    api(`/api/v1/compliance/cvd/cases/${id}/transition`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cvdCaseLinkCsaf: (id, body = { dryRun: true }) =>
    api(`/api/v1/compliance/cvd/cases/${id}/link-csaf`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cvdEvaluateSla: (body = {}) =>
    api('/api/v1/compliance/cvd/cases/evaluate-sla', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cvdCaseTimeline: (id) => api(`/api/v1/compliance/cvd/cases/${id}/timeline`),
  cvdPolicy: () => api('/api/v1/compliance/cvd/policy'),
  cvdPullMapped: (body = { forceSeed: true, dryRun: false, csafDryRun: true }) =>
    api('/api/v1/compliance/cvd/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cvdReadiness: () => api('/api/v1/compliance/cvd/readiness'),
  /** Wave 144 — CVD reporter intake lite (public form API) */
  cvdIntakeMeta: () => api('/api/v1/public/cra/report/meta', { skipAuth: true }),
  cvdIntakeReport: (body, { skipAuth = true } = {}) =>
    api('/api/v1/public/cra/report', {
      method: 'POST',
      body: JSON.stringify(body),
      skipAuth,
    }),
  cvdIntakeList: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/cvd/intake${qs ? `?${qs}` : ''}`)
  },
  cvdIntakeSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cvd/intake/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cvdIntakeAccept: (id) =>
    api(`/api/v1/compliance/cvd/intake/${id}/accept`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  /** Wave 162 — CVD reporter intake triage / abuse cues lite */
  cvdTriageSummary: () => api('/api/v1/compliance/cvd/intake/triage/summary'),
  cvdTriageEvaluate: (body = { dryRun: false }) =>
    api('/api/v1/compliance/cvd/intake/triage/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cvdTriageSpam: (id) =>
    api(`/api/v1/compliance/cvd/intake/triage/${id}/spam`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  cvdTriageUnspam: (id) =>
    api(`/api/v1/compliance/cvd/intake/triage/${id}/unspam`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  /** Wave 138 — NIS2 Art.23 incident notification workflow lite */
  nis2Incidents: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/nis2/incidents${qs ? `?${qs}` : ''}`)
  },
  nis2Summary: () => api('/api/v1/compliance/nis2/incidents/summary'),
  nis2IncidentsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/nis2/incidents/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nis2EvaluateSla: (body = {}) =>
    api('/api/v1/compliance/nis2/incidents/evaluate-sla', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nis2Readiness: () => api('/api/v1/compliance/nis2/readiness'),
  /** Wave 150 — NIS2 competent-authority notification pack lite */
  nis2AuthorityPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.packType) q.set('packType', params.packType)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/nis2/authority-packs${qs ? `?${qs}` : ''}`)
  },
  nis2AuthorityPackSummary: () => api('/api/v1/compliance/nis2/authority-packs/summary'),
  nis2AuthorityPacksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/nis2/authority-packs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nis2AuthorityPackGenerate: (body = { packType: 'FULL', dryRun: false }) =>
    api('/api/v1/compliance/nis2/authority-packs/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nis2AuthorityPackExport: (id) =>
    api(`/api/v1/compliance/nis2/authority-packs/${id}/export`),
  nis2AuthorityPackDeliver: (id, body = { dryRun: true }) =>
    api(`/api/v1/compliance/nis2/authority-packs/${id}/deliver`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nis2AuthorityPackPullMapped: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/nis2/authority-packs/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  nis2AuthorityPackReadiness: () => api('/api/v1/compliance/nis2/authority-packs/readiness'),
  /** Wave 134 — DORA Register of Information (RoI) lite */
  doraRoiEntries: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/dora/roi${qs ? `?${qs}` : ''}`)
  },
  doraRoiSummary: () => api('/api/v1/compliance/dora/roi/summary'),
  doraRoiSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/dora/roi/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraRoiBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/compliance/dora/roi/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraRoiEvaluate: (body = {}) =>
    api('/api/v1/compliance/dora/roi/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraRoiPackGenerate: (body = { dryRun: false }) =>
    api('/api/v1/compliance/dora/packs/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraRoiPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/dora/packs${qs ? `?${qs}` : ''}`)
  },
  doraRoiPackExport: (id) => api(`/api/v1/compliance/dora/packs/${id}/export`),
  doraRoiPullMapped: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/dora/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraRoiReadiness: () => api('/api/v1/compliance/dora/readiness'),
  /** Wave 152 — DORA RoI supervisory export pack deepen lite */
  doraSupervisoryPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.packType) q.set('packType', params.packType)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/dora/supervisory-packs${qs ? `?${qs}` : ''}`)
  },
  doraSupervisorySummary: () => api('/api/v1/compliance/dora/supervisory-packs/summary'),
  doraSupervisorySync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/dora/supervisory-packs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraSupervisoryGenerate: (body = { packType: 'FULL', dryRun: false }) =>
    api('/api/v1/compliance/dora/supervisory-packs/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraSupervisoryExport: (id) =>
    api(`/api/v1/compliance/dora/supervisory-packs/${id}/export`),
  doraSupervisoryDeliver: (id, body = { dryRun: true }) =>
    api(`/api/v1/compliance/dora/supervisory-packs/${id}/deliver`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraSupervisoryPullMapped: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/dora/supervisory-packs/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraSupervisorySeal: (body = { dryRun: true }) =>
    api('/api/v1/compliance/dora/supervisory-packs/seal', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraSupervisoryReadiness: () => api('/api/v1/compliance/dora/supervisory-packs/readiness'),
  /** Wave 163 — DORA supervisory pack → evidence capsule bridge */
  doraCapsuleSummary: () => api('/api/v1/compliance/dora/supervisory-capsules/summary'),
  doraCapsuleReadiness: () => api('/api/v1/compliance/dora/supervisory-capsules/readiness'),
  doraCapsuleLinks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/dora/supervisory-capsules/links${qs ? `?${qs}` : ''}`)
  },
  doraCapsuleList: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/dora/supervisory-capsules${qs ? `?${qs}` : ''}`)
  },
  doraCapsuleSeal: (body = { dryRun: false }) =>
    api('/api/v1/compliance/dora/supervisory-capsules/seal', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraCapsuleSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/dora/supervisory-capsules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  doraCapsulePullMapped: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/dora/supervisory-capsules/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 135 — unified EU compliance readiness control plane lite */
  euComplianceReadiness: () => api('/api/v1/compliance/eu/readiness'),
  euComplianceModules: () => api('/api/v1/compliance/eu/modules'),
  euComplianceSummary: () => api('/api/v1/compliance/eu/summary'),
  euComplianceSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euComplianceSnapshot: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/snapshot', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euComplianceSnapshots: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/snapshots${qs ? `?${qs}` : ''}`)
  },
  euComplianceSnapshotGet: (id) => api(`/api/v1/compliance/eu/snapshots/${id}`),
  euComplianceExport: () => api('/api/v1/compliance/eu/export'),
  euCompliancePullMapped: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 164 — unified EU auditor sneakernet bundle lite */
  euAuditorBundles: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/bundles${qs ? `?${qs}` : ''}`)
  },
  euAuditorBundleSummary: () => api('/api/v1/compliance/eu/bundles/summary'),
  euAuditorBundleGenerate: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/bundles/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euAuditorBundleExport: (id) => api(`/api/v1/compliance/eu/bundles/${id}/export`),
  euAuditorBundleSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/bundles/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 166 — CRA public risk-class transparency lite */
  craPublicRiskClassSummary: () => api('/api/v1/compliance/cra/public-risk-classes/summary'),
  craPublicRiskClassSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/public-risk-classes/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  craPublicRiskClasses: () => api('/api/v1/public/cra/risk-classes'),
  craPublicRiskClass: (productRemoteId) => api(`/api/v1/public/cra/risk-classes/${encodeURIComponent(productRemoteId)}`),
  /** Wave 167 — EU auditor bundle → evidence capsule seal bridge lite */
  euBundleCapsuleSummary: () => api('/api/v1/compliance/eu/bundle-capsules/summary'),
  euBundleCapsuleReadiness: () => api('/api/v1/compliance/eu/bundle-capsules/readiness'),
  euBundleCapsuleLinks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/bundle-capsules/links${qs ? `?${qs}` : ''}`)
  },
  euBundleCapsuleSeal: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/bundle-capsules/seal', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euBundleCapsuleSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/bundle-capsules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 168 — continuous EU SLA operations board lite */
  euSlaBoardSummary: () => api('/api/v1/compliance/eu/sla-board/summary'),
  euSlaBoardReadiness: () => api('/api/v1/compliance/eu/sla-board/readiness'),
  euSlaBoard: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/sla-board${qs ? `?${qs}` : ''}`)
  },
  euSlaBoardRefresh: (body = { forceSeed: false, dryRun: false }) =>
    api('/api/v1/compliance/eu/sla-board/refresh', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 171 — EU SLA board → grade-alert / digest bridge lite */
  euSlaAlerts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/sla-board/alerts${qs ? `?${qs}` : ''}`)
  },
  euSlaAlertsSummary: () => api('/api/v1/compliance/eu/sla-board/alerts/summary'),
  euSlaAlertsReadiness: () => api('/api/v1/compliance/eu/sla-board/alerts/readiness'),
  euSlaAlertsEvaluate: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/sla-board/alerts/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euSlaAlertsAck: (id, body = {}) =>
    api(`/api/v1/compliance/eu/sla-board/alerts/${encodeURIComponent(id)}/ack`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euSlaAlertsDigest: (body = {}) =>
    api('/api/v1/compliance/eu/sla-board/alerts/digest', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euSlaAlertsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/sla-board/alerts/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 174 — EU readiness historical trend board lite */
  euTrendsSummary: () => api('/api/v1/compliance/eu/trends/summary'),
  euTrendsReadiness: () => api('/api/v1/compliance/eu/trends/readiness'),
  euTrends: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/trends${qs ? `?${qs}` : ''}`)
  },
  euTrendsRefresh: (body = { forceSeed: true, dryRun: false, limit: 12 }) =>
    api('/api/v1/compliance/eu/trends/refresh', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euTrendsExport: () => api('/api/v1/compliance/eu/trends/export'),
  /** Wave 176 — EU SLA board alert → evidence capsule seal bridge lite */
  euSlaCapsule: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/sla-board/capsules${qs ? `?${qs}` : ''}`)
  },
  euSlaCapsuleSummary: () => api('/api/v1/compliance/eu/sla-board/capsules/summary'),
  euSlaCapsuleReadiness: () => api('/api/v1/compliance/eu/sla-board/capsules/readiness'),
  euSlaCapsuleLinks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/sla-board/capsules/links${qs ? `?${qs}` : ''}`)
  },
  euSlaCapsuleSeal: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/sla-board/capsules/seal', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euSlaCapsuleSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/sla-board/capsules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 177 — EU readiness trend → alert bridge lite */
  euTrendAlerts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/trends/alerts${qs ? `?${qs}` : ''}`)
  },
  euTrendAlertsSummary: () => api('/api/v1/compliance/eu/trends/alerts/summary'),
  euTrendAlertsReadiness: () => api('/api/v1/compliance/eu/trends/alerts/readiness'),
  euTrendAlertsEvaluate: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/trends/alerts/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euTrendAlertsAck: (id, body = {}) =>
    api(`/api/v1/compliance/eu/trends/alerts/${encodeURIComponent(id)}/ack`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euTrendAlertsDigest: (body = {}) =>
    api('/api/v1/compliance/eu/trends/alerts/digest', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euTrendAlertsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/trends/alerts/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 178 — CRA public portal readiness trend cue lite */
  portalTrendCueSummary: () => api('/api/v1/compliance/cra/portal/trends/summary'),
  portalTrendCueReadiness: () => api('/api/v1/compliance/cra/portal/trends/readiness'),
  portalTrendCueSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/cra/portal/trends/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 179 — EU auditor bundle SLA/trend enrichment deepen lite */
  euBundleEnrichment: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/bundles/enrichment${qs ? `?${qs}` : ''}`)
  },
  euBundleEnrichmentSummary: () => api('/api/v1/compliance/eu/bundles/enrichment/summary'),
  euBundleEnrichmentReadiness: () => api('/api/v1/compliance/eu/bundles/enrichment/readiness'),
  euBundleEnrichmentEnrich: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/bundles/enrichment/enrich', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euBundleEnrichmentSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/bundles/enrichment/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 181/182 — EU article traceability registry + evidence-completeness engine lite */
  euArticles: (params = {}) => {
    const q = new URLSearchParams()
    if (params.framework) q.set('framework', params.framework)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/articles${qs ? `?${qs}` : ''}`)
  },
  euArticlesSummary: () => api('/api/v1/compliance/eu/articles/summary'),
  euArticlesReadiness: () => api('/api/v1/compliance/eu/articles/readiness'),
  euArticlesExport: () => api('/api/v1/compliance/eu/articles/export'),
  euArticlesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/articles/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 183 — counsel-ready language pack lite (DISCLAIMER: not legal advice) */
  euCounselPack: () => api('/api/v1/compliance/eu/counsel-pack'),
  euCounselPackExport: () => api('/api/v1/compliance/eu/counsel-pack/export'),
  /** Wave 191/193/194 — EU golden path orchestrator lite (not a GRC workflow engine) */
  euPathStatus: (params = {}) => {
    const q = new URLSearchParams()
    if (params.role) q.set('role', String(params.role))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/path/status${qs ? `?${qs}` : ''}`)
  },
  euPathSummary: () => api('/api/v1/compliance/eu/path/summary'),
  euPathReadiness: () => api('/api/v1/compliance/eu/path/readiness'),
  euPathAdvance: (body = { dryRun: true }) =>
    api('/api/v1/compliance/eu/path/advance', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euPathWeeklyDigest: (body = { dryRun: true }) =>
    api('/api/v1/compliance/eu/path/weekly-digest', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euPathWeekOpsClose: (body = { dryRun: true, role: 'manufacturer' }) =>
    api('/api/v1/compliance/eu/path/week-ops-close', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euPathEvaluatorBrief: () => api('/api/v1/compliance/eu/path/evaluator-brief'),
  /** Wave 202 — anonymized evaluator evidence pack */
  euPathReferenceExport: () =>
    api('/api/v1/compliance/eu/path/reference-export', { method: 'POST', body: '{}' }),
  /** Wave 203–208 — leadership proof dashboard + ops */
  euProof: () => api('/api/v1/compliance/eu/proof'),
  euProofSummary: () => api('/api/v1/compliance/eu/proof/summary'),
  euProofReadiness: () => api('/api/v1/compliance/eu/proof/readiness'),
  euProofHistory: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/proof/history${qs ? `?${qs}` : ''}`)
  },
  euProofSnapshot: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/proof/snapshot', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euProofGate: (params = {}) => {
    const q = new URLSearchParams()
    q.set('role', params.role || 'manufacturer')
    return api(`/api/v1/compliance/eu/proof/gate?${q}`)
  },
  euProofAlerts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/proof/alerts${qs ? `?${qs}` : ''}`)
  },
  euProofAlertsSummary: () => api('/api/v1/compliance/eu/proof/alerts/summary'),
  euProofAlertsEvaluate: (body = { dryRun: true, forceSeed: false }) =>
    api('/api/v1/compliance/eu/proof/alerts/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euProofAlertsDigest: (body = { dryRun: true }) =>
    api('/api/v1/compliance/eu/proof/alerts/digest', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euProofAlertsSync: (body = { dryRun: false, forceSeed: true }) =>
    api('/api/v1/compliance/eu/proof/alerts/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euProofCapsuleSummary: () => api('/api/v1/compliance/eu/proof/capsules/summary'),
  euProofCapsuleSeal: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/proof/capsules/seal', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euProofCapsuleSync: (body = { dryRun: false, forceSnapshot: true }) =>
    api('/api/v1/compliance/eu/proof/capsules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 213 — reference deployment acceptance */
  euProofReferenceAcceptance: (body = { dryRun: false, role: 'manufacturer', runIsolationDrill: true }) =>
    api('/api/v1/compliance/eu/proof/reference-acceptance', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 210 — air-gap trust roots + transfer receipts */
  airGapTrustRoots: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/airgap/trust-roots${qs ? `?${qs}` : ''}`)
  },
  airGapTrustRootsSummary: () => api('/api/v1/integrations/airgap/trust-roots/summary'),
  airGapTrustRootsPinSession: () =>
    api('/api/v1/integrations/airgap/trust-roots/pin-session', { method: 'POST', body: '{}' }),
  airGapTransferReceipt: (body = { dryRun: false, forceExport: true }) =>
    api('/api/v1/integrations/airgap/transfer-receipts', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  airGapTransferReceipts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/airgap/transfer-receipts${qs ? `?${qs}` : ''}`)
  },
  /** Wave 220 — evaluator share pack */
  euProofEvaluatorShare: (body = { dryRun: false, role: 'manufacturer', runIsolationDrill: false }) =>
    api('/api/v1/compliance/eu/proof/evaluator-share', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euProofEvaluatorShares: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/proof/evaluator-shares${qs ? `?${qs}` : ''}`)
  },
  /** Wave 214 — QES return receipt */
  euQesHandoffMarkSent: (id, body = {}) =>
    api(`/api/v1/compliance/eu/qes-handoff/${encodeURIComponent(id)}/mark-sent`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euQesHandoffReturn: (id, body = {}) =>
    api(`/api/v1/compliance/eu/qes-handoff/${encodeURIComponent(id)}/return`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 212 — MSSP isolation drill */
  msspIsolationDrill: (body = { dryRun: false }) =>
    api('/api/v1/mssp/portal/isolation-drill', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  msspIsolationDrillLatest: () => api('/api/v1/mssp/portal/isolation-drill/latest'),
  /** Wave 198/199 — MSSP portal lite */
  msspPortalSummary: () => api('/api/v1/mssp/portal/summary'),
  msspPortalReadiness: () => api('/api/v1/mssp/portal/readiness'),
  msspPortalCustomers: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/mssp/portal/customers${qs ? `?${qs}` : ''}`)
  },
  msspPortalHandoff: (body = { dryRun: true }) =>
    api('/api/v1/mssp/portal/handoff', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 184 — external QES handoff pack lite (not eIDAS QES / not TSP product) */
  euQesHandoff: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/qes-handoff${qs ? `?${qs}` : ''}`)
  },
  euQesHandoffSummary: () => api('/api/v1/compliance/eu/qes-handoff/summary'),
  euQesHandoffReadiness: () => api('/api/v1/compliance/eu/qes-handoff/readiness'),
  euQesHandoffPrepare: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/qes-handoff/prepare', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euQesHandoffExport: (id) =>
    api(`/api/v1/compliance/eu/qes-handoff/${encodeURIComponent(id)}/export`),
  /** Wave 169 — CSAF public advisory index deepen lite */
  csafPublicIndexSummary: () => api('/api/v1/compliance/csaf/public-index/summary'),
  csafPublicIndexSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/csaf/public-index/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  csafPublicAdvisories: () => api('/api/v1/public/cra/advisories', { skipAuth: true }),
  csafPublicAdvisory: (remoteId) =>
    api(`/api/v1/public/cra/advisories/${encodeURIComponent(remoteId)}`, { skipAuth: true }),
  /** Wave 140 — continuous EU compliance detect lite */
  euContinuousStatus: () => api('/api/v1/compliance/eu/continuous/status'),
  euContinuousRun: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/continuous/run', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euContinuousRuns: (params = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/continuous/runs${qs ? `?${qs}` : ''}`)
  },
  /** Wave 142 — EU compliance grade-drop alerts / digest lite */
  euAlerts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/alerts${qs ? `?${qs}` : ''}`)
  },
  euAlertsSummary: () => api('/api/v1/compliance/eu/alerts/summary'),
  euAlertsReadiness: () => api('/api/v1/compliance/eu/alerts/readiness'),
  euAlertsEvaluate: (body = { forceSeedSnapshots: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/alerts/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euAlertsDigest: (body = { dryRun: true }) =>
    api('/api/v1/compliance/eu/alerts/digest', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euAlertsAck: (id, body = {}) =>
    api(`/api/v1/compliance/eu/alerts/${id}/ack`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euAlertsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/alerts/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 137 — signed auditor evidence capsules lite */
  evidenceCapsuleKeys: () => api('/api/v1/compliance/capsules/keys'),
  evidenceCapsuleEnsureKey: () =>
    api('/api/v1/compliance/capsules/keys/ensure', {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  evidenceCapsules: (params = {}) => {
    const q = new URLSearchParams()
    if (params.capsuleType) q.set('capsuleType', params.capsuleType)
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/capsules${qs ? `?${qs}` : ''}`)
  },
  evidenceCapsuleSummary: () => api('/api/v1/compliance/capsules/summary'),
  evidenceCapsuleSeal: (body = { capsuleType: 'EU_READINESS', dryRun: false }) =>
    api('/api/v1/compliance/capsules/seal', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  evidenceCapsuleVerify: (body) =>
    api('/api/v1/compliance/capsules/verify', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  evidenceCapsuleExport: (id) => api(`/api/v1/compliance/capsules/${id}/export`),
  evidenceCapsuleSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/capsules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  evidenceCapsulePullMapped: (body = { dryRun: false }) =>
    api('/api/v1/compliance/capsules/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  evidenceCapsuleReadiness: () => api('/api/v1/compliance/capsules/readiness'),
  /** Wave 148 — EU grade-alert → evidence capsule seal bridge lite */
  euAlertCapsules: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/alert-capsules${qs ? `?${qs}` : ''}`)
  },
  euAlertCapsuleSummary: () => api('/api/v1/compliance/eu/alert-capsules/summary'),
  euAlertCapsuleReadiness: () => api('/api/v1/compliance/eu/alert-capsules/readiness'),
  euAlertCapsuleLinks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/compliance/eu/alert-capsules/links${qs ? `?${qs}` : ''}`)
  },
  euAlertCapsuleSeal: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/alert-capsules/seal', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euAlertCapsuleSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/compliance/eu/alert-capsules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  euAlertCapsulePullMapped: (body = { dryRun: false }) =>
    api('/api/v1/compliance/eu/alert-capsules/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 117 — osquery pack / query catalog sync */
  osqueryPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/osquery/packs${qs ? `?${qs}` : ''}`)
  },
  osquerySummary: () => api('/api/v1/integrations/osquery/packs/summary'),
  osqueryPacksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/osquery/packs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  osqueryQueriesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/osquery/queries/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  osqueryPackBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/osquery/packs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  osqueryQueries: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.packId) q.set('packId', params.packId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/osquery/queries${qs ? `?${qs}` : ''}`)
  },
  osqueryPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/osquery/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  osqueryCacheLookup: (queryName, platform) => {
    const q = new URLSearchParams({ queryName })
    if (platform) q.set('platform', platform)
    return api(`/api/v1/integrations/osquery/cache/lookup?${q}`)
  },
  /** Wave 337 — osquery evaluate → NIS2 Art.21 */
  osqueryEvaluate: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/integrations/osquery/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  osqueryArt21Evidence: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/compliance/nis2/art21/evidence/from-osquery', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 119 — Wazuh rule-pack / rule catalog sync */
  wazuhPacks: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/wazuh/packs${qs ? `?${qs}` : ''}`)
  },
  wazuhSummary: () => api('/api/v1/integrations/wazuh/packs/summary'),
  wazuhPacksSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/wazuh/packs/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  wazuhRulesSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/wazuh/rules/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  wazuhPackBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/wazuh/packs/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  wazuhRules: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.packId) q.set('packId', params.packId)
    if (params.tags) q.set('tags', params.tags)
    if (params.severity) q.set('severity', params.severity)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/wazuh/rules${qs ? `?${qs}` : ''}`)
  },
  wazuhPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/wazuh/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  wazuhCacheLookup: (ruleId, mitre) => {
    const q = new URLSearchParams({ ruleId })
    if (mitre) q.set('mitre', mitre)
    return api(`/api/v1/integrations/wazuh/cache/lookup?${q}`)
  },
  /** Wave 338 — Wazuh → NIS2 Art.23 early-warning */
  wazuhNis2EarlyWarning: (body = { forceSeed: true, dryRun: true }) =>
    api('/api/v1/compliance/nis2/incidents/from-wazuh', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 306/318/332/339/355 — EU evidence gap CI gate */
  euEvidenceGapGateEvaluate: (body = { failOn: ['CRA', 'NIS2'], maxGaps: 0, dryRun: true }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 350 — BOM inventory */
  bomInventory: (body = { limit: 50 }) =>
    api('/api/v1/sboms/inventory', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 351 — VDR export */
  vdrExport: (body = { dryRun: true }) =>
    api('/api/v1/compliance/vdr/export', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 352 — CSAF VEX export */
  csafVexExport: (body = { dryRun: true }) =>
    api('/api/v1/vex/csaf/export', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 353 — SBOM hash integrity */
  sbomHashIntegrity: (body = { dryRun: true, minCoveragePercent: 0 }) =>
    api('/api/v1/sboms/hash-integrity/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 355 — gate failOn SBOM+VEX */
  euEvidenceGateSbomVex: (body = {
    failOn: ['SBOM', 'VEX'], maxGaps: 999, dryRun: true, maxStaleSboms: 999, minVexStatements: 0,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 357 — license groups */
  licenseGroups: () => api('/api/v1/licenses/groups'),
  licenseGroupsClassify: (body = { dryRun: true }) =>
    api('/api/v1/licenses/groups/classify', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 359 — freshness SLO */
  sbomFreshnessSlo: (body = { dryRun: true, minFreshnessPercent: 0, maxStale: 999 }) =>
    api('/api/v1/sboms/freshness-slo/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 361 — SBOM explorer */
  sbomExplore: (body = { limit: 50 }) =>
    api('/api/v1/sboms/explore', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 362 — gate failOn LICENSE */
  euEvidenceGateLicense: (body = {
    failOn: ['LICENSE'], maxGaps: 999, dryRun: true, maxDeniedLicenses: 999,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 364 — GUAC collector lite */
  guacCollect: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/supply-chain/guac/collect', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 365 — OpenSSF Scorecard */
  openssfScorecardEvaluate: (body = { dryRun: true, forceSeed: true, minScore: 5 }) =>
    api('/api/v1/integrations/openssf-scorecard/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 366 — AllStar */
  allStarEvaluate: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/integrations/allstar/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 367 — SLSA level board */
  slsaLevelBoard: (body = { minLevel: 2 }) =>
    api('/api/v1/supply-chain/slsa/level-tracker/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 369 — release checklist */
  releaseChecklist: (body = { dryRun: true, maxFailedChecks: 99, minScore: 0, minSlsaLevel: 0 }) =>
    api('/api/v1/supply-chain/release-checklist/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 371 — Chainguard→Art.13 board */
  chainguardArt13Board: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/integrations/chainguard/art13/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 372 — zizmor GHA evaluate */
  zizmorEvaluate: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/integrations/zizmor/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 373 — attack-path canvas */
  attackPathCanvas: (body = { limit: 10 }) =>
    api('/api/v1/cnapp/attack-paths/canvas', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 374 — Scorecard→Art.13 design tags */
  designTagsFromScorecard: (body = { dryRun: true, forceSeed: true, minScore: 5 }) =>
    api('/api/v1/compliance/cra/design-tags/from-scorecard', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 375 — GUAC blast-radius */
  guacBlastRadius: (body = { forceSeed: true, maxHops: 3, seed: 'portfolio:default' }) =>
    api('/api/v1/supply-chain/guac/blast-radius', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 376 — gate failOn SCORECARD|SLSA|RELEASE */
  euEvidenceGateScorecardSlsaRelease: (body = {
    failOn: ['SCORECARD', 'SLSA', 'RELEASE'], maxGaps: 999, dryRun: true,
    maxScorecardFailures: 999, maxSlsaBelowMin: 999, maxFailedChecks: 99, minScore: 0, minSlsaLevel: 0,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 378 — Scout Suite evaluate */
  scoutSuiteEvaluate: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/integrations/scoutsuite/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 379 — Steampipe query */
  steampipeQuery: (body = { dryRun: true, forceSeed: true, queryId: 'aws_public_s3' }) =>
    api('/api/v1/integrations/steampipe/query', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 380 — OpenSCAP ingest */
  openScapIngest: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/integrations/openscap/ingest', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 381 — Prowler LIVE */
  prowlerEvaluateLive: (body = { dryRun: true, forceSeed: true, mode: 'LIVE' }) =>
    api('/api/v1/integrations/prowler/evaluate/live', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 382 — Kubescape LIVE */
  kubescapeEvaluateLive: (body = { dryRun: true, forceSeed: true, mode: 'LIVE' }) =>
    api('/api/v1/integrations/kubescape/evaluate/live', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 388 — CSPM evidence board */
  cspmBoard: (body = { dryRun: true }) =>
    api('/api/v1/cnapp/cspm/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 390 — gate failOn CSPM|KSPM */
  euEvidenceGateCspmKspm: (body = {
    failOn: ['CSPM', 'KSPM'], maxGaps: 999, dryRun: true, maxCspmFails: 999, minCspmSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 392 — Wazuh evaluate */
  wazuhEvaluate: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/integrations/wazuh/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 393 — Falco CI gate */
  falcoCiGate: (body = { dryRun: true, maxCritical: 999, maxHigh: 999 }) =>
    api('/api/v1/integrations/falco/ci-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 403 — runtime evidence board */
  runtimeBoard: (body = { dryRun: true }) =>
    api('/api/v1/cnapp/runtime/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 404 — gate failOn RUNTIME|CDR|FALCO */
  euEvidenceGateRuntimeCdr: (body = {
    failOn: ['RUNTIME', 'CDR', 'FALCO'], maxGaps: 999, dryRun: true,
    maxRuntimeFails: 999, minRuntimeSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 406 — CI pipeline plan */
  ciPipelinePlan: (body = { dryRun: true, forge: 'github' }) =>
    api('/api/v1/ci/pipeline/plan', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 408 — PR annotate */
  ciPrAnnotate: (body = { dryRun: true }) =>
    api('/api/v1/ci/pr/annotate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 418 — CI/DX evidence board */
  ciDxBoard: (body = { dryRun: true }) =>
    api('/api/v1/ci/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 418 — gate failOn CI|DX|PIPELINE */
  euEvidenceGateCiDx: (body = {
    failOn: ['CI', 'DX', 'PIPELINE'], maxGaps: 999, dryRun: true,
    maxCiFails: 999, minCiSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 420 — EU evidence completeness */
  euEvidenceCompleteness: (body = { dryRun: true }) =>
    api('/api/v1/compliance/eu/evidence/completeness', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 421 — EU evidence wizard */
  euEvidenceWizard: (body = { dryRun: true, role: 'manufacturer' }) =>
    api('/api/v1/compliance/eu/evidence/wizard', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 431 — EU productization board */
  euProductizationBoard: (body = { dryRun: true }) =>
    api('/api/v1/compliance/eu/productization/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 432 — gate failOn DOC|PORTAL|AUTHORITY|TLPT */
  euEvidenceGateProductization: (body = {
    failOn: ['DOC', 'PORTAL', 'AUTHORITY', 'TLPT'], maxGaps: 999, dryRun: true,
    maxProductizationFails: 999, minProductizationSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 434 — findings scale suite plan */
  findingsScaleSuitePlan: (body = { dryRun: true, labCap: 10000 }) =>
    api('/api/v1/scale/findings/suite/plan', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 445 — scale/polish board */
  scalePolishBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/scale-polish/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 446 — gate failOn SCALE|BACKUP|HEALTH|EXPORT */
  euEvidenceGateScalePolish: (body = {
    failOn: ['SCALE', 'BACKUP', 'HEALTH', 'EXPORT'], maxGaps: 999, dryRun: true,
    maxScalePolishFails: 999, minScalePolishSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 448 — reference kit self-check */
  referenceKitSelfCheck: (body = { dryRun: true }) =>
    api('/api/v1/ops/reference-kit/self-check', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 459 — operator evidence board */
  operatorBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/operator/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 460 — gate failOn OPS|AIRGAP|ISOLATION|METRICS */
  euEvidenceGateOperator: (body = {
    failOn: ['OPS', 'AIRGAP', 'ISOLATION', 'METRICS'], maxGaps: 999, dryRun: true,
    maxOperatorFails: 999, minOperatorSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 462 — connector health */
  connectorHealth: (body = { dryRun: true }) =>
    api('/api/v1/ops/connectors/health', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 473 — integration health board */
  integrationHealthBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/integration-health/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 474 — gate failOn CONNECTOR|RETENTION|RBAC|UPGRADE */
  euEvidenceGateIntegration: (body = {
    failOn: ['CONNECTOR', 'RETENTION', 'RBAC', 'UPGRADE'], maxGaps: 999, dryRun: true,
    maxIntegrationFails: 999, minIntegrationSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 476 — data residency */
  dataResidencyEvaluate: (body = { dryRun: true }) =>
    api('/api/v1/compliance/eu/residency/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 487 — sovereign trust board */
  sovereignTrustBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/sovereign-trust/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 488 — gate failOn RESIDENCY|BOUNDARY|WEBHOOK|ASPM */
  euEvidenceGateSovereign: (body = {
    failOn: ['RESIDENCY', 'BOUNDARY', 'WEBHOOK', 'ASPM'], maxGaps: 999, dryRun: true,
    maxSovereignFails: 999, minSovereignSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 490 — continuous assurance pulse */
  continuousAssurancePulse: (body = { dryRun: true }) =>
    api('/api/v1/compliance/eu/continuous/assurance-pulse', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 501 — continuous assurance board */
  continuousAssuranceBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/continuous-assurance/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 502 — gate failOn ASSURANCE|COUNSEL|HANDOFF|TREND */
  euEvidenceGateAssurance: (body = {
    failOn: ['ASSURANCE', 'COUNSEL', 'HANDOFF', 'TREND'], maxGaps: 999, dryRun: true,
    maxAssuranceFails: 999, minAssuranceSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 504 — CRA Art.13 checklist */
  craArt13Checklist: (body = { dryRun: true }) =>
    api('/api/v1/compliance/cra/art13/checklist', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 515 — CRA manufacturer board */
  craManufacturerBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/cra-manufacturer/board', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 516 — gate failOn ART13|CVD|DOCSHELL|SUPPORT */
  euEvidenceGateCraMfg: (body = {
    failOn: ['ART13', 'CVD', 'DOCSHELL', 'SUPPORT'], maxGaps: 999, dryRun: true,
    maxCraMfgFails: 999, minCraMfgSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 518 — enhancement catalog sync (1000) */
  enhancementCatalogSync: (body = { dryRun: true }) =>
    api('/api/v1/enhancements/catalog/sync', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 529 — enhancement backlog board (2000) */
  enhancementBacklogBoard: (body = { dryRun: true, from: 1, to: 8000 }) =>
    api('/api/v1/ops/enhancements/board', { method: 'POST', body: JSON.stringify(body) }),
  doraIctRiskRegister: (body = { dryRun: true }) =>
    api('/api/v1/compliance/dora/ict/risk-register', { method: 'POST', body: JSON.stringify(body) }),
  doraTppConcentrationBoard: (body = { dryRun: true }) =>
    api('/api/v1/compliance/dora/tpp/concentration-board', { method: 'POST', body: JSON.stringify(body) }),
  doraMajorIncidentPack: (body = { dryRun: true }) =>
    api('/api/v1/compliance/dora/incident/major-pack', { method: 'POST', body: JSON.stringify(body) }),
  doraTlptReadinessScorer: (body = { dryRun: true }) =>
    api('/api/v1/compliance/dora/tlpt/readiness-scorer', { method: 'POST', body: JSON.stringify(body) }),
  doraIctContinuityBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/dora-ict/board', { method: 'POST', body: JSON.stringify(body) }),
  euEvidenceGateDoraIct: (body = {
    failOn: ['ICTREG', 'TPP', 'MAJOR', 'RESIL'], maxGaps: 999, dryRun: true,
    maxDoraIctFails: 999, minDoraIctSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  sovereignResidencyPolicyDsl: (body = { dryRun: true }) =>
    api('/api/v1/compliance/sovereign/residency/policy-dsl', { method: 'POST', body: JSON.stringify(body) }),
  sovereignTransferImpactWizard: (body = { dryRun: true }) =>
    api('/api/v1/compliance/sovereign/tia/wizard', { method: 'POST', body: JSON.stringify(body) }),
  sovereignAirGapUsbManifest: (body = { dryRun: true }) =>
    api('/api/v1/compliance/sovereign/airgap/usb-manifest', { method: 'POST', body: JSON.stringify(body) }),
  sovereignOfflineCveFreshness: (body = { dryRun: true }) =>
    api('/api/v1/compliance/sovereign/offline/cve-freshness', { method: 'POST', body: JSON.stringify(body) }),
  sovereignContinuityBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/sovereign/board', { method: 'POST', body: JSON.stringify(body) }),
  euEvidenceGateSovereign: (body = {
    failOn: ['LOCALITY', 'SCHREMS', 'EGRESS', 'OFFFEED'], maxGaps: 999, dryRun: true,
    maxSovereignFails: 999, minSovereignSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  aspmUniversalParserSpi: (body = { dryRun: true }) =>
    api('/api/v1/compliance/aspm/parser/universal-spi', { method: 'POST', body: JSON.stringify(body) }),
  aspmFingerprintV2: (body = { dryRun: true }) =>
    api('/api/v1/compliance/aspm/fingerprint/v2', { method: 'POST', body: JSON.stringify(body) }),
  aspmFindingSlaClocks: (body = { dryRun: true }) =>
    api('/api/v1/compliance/aspm/sla/clocks', { method: 'POST', body: JSON.stringify(body) }),
  aspmAutoTriagePlaybooks: (body = { dryRun: true }) =>
    api('/api/v1/compliance/aspm/triage/playbooks', { method: 'POST', body: JSON.stringify(body) }),
  aspmFindingLifecycleBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/aspm-lifecycle/board', { method: 'POST', body: JSON.stringify(body) }),
  euEvidenceGateAspmLifecycle: (body = {
    failOn: ['TRIAGE', 'DEDUPE', 'OWNR', 'FSLA'], maxGaps: 999, dryRun: true,
    maxAspmLifecycleFails: 999, minAspmLifecycleSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  sbomBomInventoryGraph: (body = { dryRun: true }) =>
    api('/api/v1/compliance/sbom/inventory/graph', { method: 'POST', body: JSON.stringify(body) }),
  sbomCyclonedxVdrAuthoring: (body = { dryRun: true }) =>
    api('/api/v1/compliance/sbom/vdr/cyclonedx-author', { method: 'POST', body: JSON.stringify(body) }),
  sbomCsafVexRoundTrip: (body = { dryRun: true }) =>
    api('/api/v1/compliance/sbom/vex/csaf-roundtrip', { method: 'POST', body: JSON.stringify(body) }),
  sbomOpenVexAuthorPreview: (body = { dryRun: true }) =>
    api('/api/v1/compliance/sbom/vex/openvex-preview', { method: 'POST', body: JSON.stringify(body) }),
  sbomVexContinuityBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/sbom-vex/board', { method: 'POST', body: JSON.stringify(body) }),
  euEvidenceGateSbomVex: (body = {
    failOn: ['BOMINV', 'VDR', 'CSAF', 'CELIC'], maxGaps: 999, dryRun: true,
    maxSbomVexFails: 999, minSbomVexSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  supplyGuacCollectorAdapter: (body = { dryRun: true }) =>
    api('/api/v1/compliance/supply/guac/collector-adapter', { method: 'POST', body: JSON.stringify(body) }),
  supplyBlastRadiusQuery: (body = { dryRun: true }) =>
    api('/api/v1/compliance/supply/blast-radius/query', { method: 'POST', body: JSON.stringify(body) }),
  supplyAllStarPostureSync: (body = { dryRun: true }) =>
    api('/api/v1/compliance/supply/allstar/posture-sync', { method: 'POST', body: JSON.stringify(body) }),
  supplyZizmorActionsBridge: (body = { dryRun: true }) =>
    api('/api/v1/compliance/supply/zizmor/actions-bridge', { method: 'POST', body: JSON.stringify(body) }),
  supplyChainContinuityBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/supply-chain/board', { method: 'POST', body: JSON.stringify(body) }),
  euEvidenceGateSupply: (body = {
    failOn: ['GUAC', 'BLAST', 'ALLSTAR', 'ZIZMOR'], maxGaps: 999, dryRun: true,
    maxSupplyFails: 999, minSupplySensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  cspmScoutSuiteImport: (body = { dryRun: true }) =>
    api('/api/v1/compliance/cspm/scout/import', { method: 'POST', body: JSON.stringify(body) }),
  cspmSteampipeSqlLibrary: (body = { dryRun: true }) =>
    api('/api/v1/compliance/cspm/steampipe/sql-library', { method: 'POST', body: JSON.stringify(body) }),
  cspmToxicComboLibrary: (body = { dryRun: true }) =>
    api('/api/v1/compliance/cspm/toxic-combo/library', { method: 'POST', body: JSON.stringify(body) }),
  kspmAdmissionReportOnly: (body = { dryRun: true }) =>
    api('/api/v1/compliance/kspm/admission/report-only', { method: 'POST', body: JSON.stringify(body) }),
  cspmKspmContinuityBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/cspm-kspm/board', { method: 'POST', body: JSON.stringify(body) }),
  euEvidenceGateCspmKspm: (body = {
    failOn: ['SCOUT', 'STEAM', 'TOXIC', 'ADMITR'], maxGaps: 999, dryRun: true,
    maxCspmKspmFails: 999, minCspmKspmSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  runtimeWazuhArt21Bridge: (body = { dryRun: true }) =>
    api('/api/v1/compliance/runtime/wazuh/art21-bridge', { method: 'POST', body: JSON.stringify(body) }),
  runtimeMitreAttackHeatmap: (body = { dryRun: true }) =>
    api('/api/v1/compliance/runtime/mitre/attack-heatmap', { method: 'POST', body: JSON.stringify(body) }),
  runtimeContainerDriftSbom: (body = { dryRun: true }) =>
    api('/api/v1/compliance/runtime/drift/container-sbom', { method: 'POST', body: JSON.stringify(body) }),
  runtimeCdrPlaybookTemplates: (body = { dryRun: true }) =>
    api('/api/v1/compliance/runtime/cdr/playbook-templates', { method: 'POST', body: JSON.stringify(body) }),
  runtimeCdrContinuityBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/runtime-cdr/board', { method: 'POST', body: JSON.stringify(body) }),
  euEvidenceGateRuntimeCdr: (body = {
    failOn: ['WAZUH', 'OSQUERY', 'ATTCK', 'DRIFT'], maxGaps: 999, dryRun: true,
    maxRuntimeCdrFails: 999, minRuntimeCdrSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  nis2EntityClassifierWizard: (body = { dryRun: true }) =>
    api('/api/v1/compliance/nis2/entity/classifier-wizard', { method: 'POST', body: JSON.stringify(body) }),
  nis2Art23SlaHeatmaps: (body = { dryRun: true }) =>
    api('/api/v1/compliance/nis2/art23/sla-heatmaps', { method: 'POST', body: JSON.stringify(body) }),
  nis2CsirtDirectoryImport: (body = { dryRun: true }) =>
    api('/api/v1/compliance/nis2/csirt/directory-import', { method: 'POST', body: JSON.stringify(body) }),
  nis2CrossBorderEntityRollup: (body = { dryRun: true }) =>
    api('/api/v1/compliance/nis2/entity/cross-border-rollup', { method: 'POST', body: JSON.stringify(body) }),
  nis2EntityContinuityBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/nis2-entity/board', { method: 'POST', body: JSON.stringify(body) }),
  euEvidenceGateNis2Entity: (body = {
    failOn: ['CLASSIF', 'ART23', 'CSIRT', 'XBORDER'], maxGaps: 999, dryRun: true,
    maxNis2EntityFails: 999, minNis2EntitySensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  enhancementEvalCompetitiveMatrix: (body = { dryRun: true }) =>
    api('/api/v1/enhancements/eval/competitive-matrix', { method: 'POST', body: JSON.stringify(body) }),
  enhancementEvalBuyerDiligence: (body = { dryRun: true }) =>
    api('/api/v1/enhancements/eval/buyer-diligence', { method: 'POST', body: JSON.stringify(body) }),
  enhancementEvalRoiCalculator: (body = { dryRun: true }) =>
    api('/api/v1/enhancements/eval/roi-calculator', { method: 'POST', body: JSON.stringify(body) }),
  enhancementEvalPocChecklist: (body = { dryRun: true }) =>
    api('/api/v1/enhancements/eval/poc-checklist', { method: 'POST', body: JSON.stringify(body) }),
  enhancementGaReadiness: (body = { dryRun: true }) =>
    api('/api/v1/enhancements/ga/readiness', { method: 'POST', body: JSON.stringify(body) }),
  enhancementEvalBuyerBoard: (body = { dryRun: true }) =>
    api('/api/v1/ops/enhancements/eval-buyer/board', { method: 'POST', body: JSON.stringify(body) }),
  euEvidenceGateEvalBuyer: (body = {
    failOn: ['EVAL', 'BUYER'], maxGaps: 999, dryRun: true,
    maxEvalFails: 999, minEvalSensors: 1,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  enhancementBatchEnhanceAll: (body = { dryRun: true, from: 1, to: 8000, batchSize: 250 }) =>
    api('/api/v1/enhancements/batch/enhance-all', { method: 'POST', body: JSON.stringify(body) }),
  enhancementBatchStatus: (body = { dryRun: true }) =>
    api('/api/v1/enhancements/batch/status', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 530 — gate failOn ENH (8000 catalog) */
  euEvidenceGateEnh: (body = {
    failOn: ['ENH'], maxGaps: 999, dryRun: true,
    maxEnhFails: 999, minEnhSensors: 1, enhFrom: 1, enhTo: 8000,
  }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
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
  /** Wave 88 — Sonar QP / rule DB catalog sync */
  sonarQpCatalog: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.language) q.set('language', params.language)
    if (params.pulled != null) q.set('pulled', String(params.pulled))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/sonar/quality-profiles${qs ? `?${qs}` : ''}`)
  },
  sonarQpSummary: () => api('/api/v1/integrations/sonar/quality-profiles/summary'),
  sonarQpSync: (body = { forceSeed: true, dryRun: false, syncActivations: true }) =>
    api('/api/v1/integrations/sonar/quality-profiles/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarQpActivationsSync: (id, body = { forceSeed: true, dryRun: false }) =>
    api(`/api/v1/integrations/sonar/quality-profiles/${id}/activations/sync`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarQpBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/sonar/quality-profiles/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarQpPullMapped: (body = { dryRun: true, forceSeed: true, bindApps: true }) =>
    api('/api/v1/integrations/sonar/quality-profiles/pull-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 91 — Sonar Quality Gate catalog + project-status sync */
  sonarQgCatalog: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/sonar/quality-gates${qs ? `?${qs}` : ''}`)
  },
  sonarQgSummary: () => api('/api/v1/integrations/sonar/quality-gates/summary'),
  sonarQgSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/sonar/quality-gates/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarQgBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/sonar/quality-gates/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarQgEvaluate: (id, body = {}) =>
    api(`/api/v1/integrations/sonar/quality-gates/${id}/evaluate`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarQgStatusSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/sonar/quality-gates/status/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarQgObservations: (params = {}) => {
    const q = new URLSearchParams()
    if (params.applicationId) q.set('applicationId', params.applicationId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/sonar/quality-gates/observations${qs ? `?${qs}` : ''}`)
  },
  sonarQgExport: (params = {}) => {
    const q = new URLSearchParams()
    if (params.format) q.set('format', params.format)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/sonar/quality-gates/export${qs ? `?${qs}` : ''}`)
  },
  /** Wave 94 — Sonar QG branch/PR ref-status */
  sonarQgRefs: (params = {}) => {
    const q = new URLSearchParams()
    if (params.refType) q.set('refType', params.refType)
    if (params.q) q.set('q', params.q)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/sonar/quality-gates/refs${qs ? `?${qs}` : ''}`)
  },
  sonarQgRefsSummary: () => api('/api/v1/integrations/sonar/quality-gates/refs/summary'),
  sonarQgRefsStatusSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/sonar/quality-gates/refs/status/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarQgRefBind: (id, body) =>
    api(`/api/v1/integrations/sonar/quality-gates/${id}/refs/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarQgRefEvaluate: (id, body) =>
    api(`/api/v1/integrations/sonar/quality-gates/${id}/refs/evaluate`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sonarQgRefsExport: (params = {}) => {
    const q = new URLSearchParams()
    if (params.format) q.set('format', params.format)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/sonar/quality-gates/refs/export${qs ? `?${qs}` : ''}`)
  },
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
  /** Wave 92 — Sigstore/SLSA provenance control-plane */
  sigstoreCatalog: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.passed != null) q.set('passed', String(params.passed))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/supply-chain/sigstore/catalog${qs ? `?${qs}` : ''}`)
  },
  sigstoreSummary: () => api('/api/v1/supply-chain/sigstore/summary'),
  sigstoreSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/supply-chain/sigstore/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sigstoreBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/supply-chain/sigstore/catalog/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sigstoreEvaluate: (id, body = {}) =>
    api(`/api/v1/supply-chain/sigstore/catalog/${id}/evaluate`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  sigstoreEvaluations: (params = {}) => {
    const q = new URLSearchParams()
    if (params.applicationId) q.set('applicationId', params.applicationId)
    if (params.catalogId) q.set('catalogId', params.catalogId)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/supply-chain/sigstore/evaluations${qs ? `?${qs}` : ''}`)
  },
  sigstoreExport: (params = {}) => {
    const q = new URLSearchParams()
    if (params.format) q.set('format', params.format)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/supply-chain/sigstore/export${qs ? `?${qs}` : ''}`)
  },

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

/** Wave 87 — ServiceNow field catalog + thin maps */
export const ServiceNowFieldMapsApi = {
  fieldCatalog: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.custom != null) q.set('custom', String(params.custom))
    if (params.type) q.set('type', params.type)
    if (params.tableName) q.set('tableName', params.tableName)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/servicenow/field-catalog${qs ? `?${qs}` : ''}`)
  },
  syncFieldCatalog: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/integrations/servicenow/field-catalog/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  list: () => api('/api/v1/integrations/servicenow/field-maps'),
  create: (body) =>
    api('/api/v1/integrations/servicenow/field-maps', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  preview: (body = {}) =>
    api('/api/v1/integrations/servicenow/field-maps/preview', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  bindFieldMap: (id, body = {}) =>
    api(`/api/v1/integrations/servicenow/field-maps/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  syncFields: (key, body = { dryRun: true }) =>
    api(`/api/v1/integrations/servicenow/tickets/${encodeURIComponent(key)}/fields`, {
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
  /** Wave 83 — Faraday workspace / host catalog */
  faradayWorkspaces: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.bound != null) q.set('bound', String(params.bound))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/faraday/workspaces${qs ? `?${qs}` : ''}`)
  },
  faradayWorkspacesSummary: () => api('/api/v1/integrations/faraday/workspaces/summary'),
  faradayWorkspacesSync: (body = { forceSeed: true, dryRun: false, syncHosts: true }) =>
    api('/api/v1/integrations/faraday/workspaces/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  faradayWorkspaceBind: (id, body = { autoCreate: true }) =>
    api(`/api/v1/integrations/faraday/workspaces/${id}/bind`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  faradayHosts: (params = {}) => {
    const q = new URLSearchParams()
    if (params.workspaceId) q.set('workspaceId', params.workspaceId)
    if (params.q) q.set('q', params.q)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/integrations/faraday/hosts${qs ? `?${qs}` : ''}`)
  },
  faradayExportMapped: (body = { dryRun: true }) =>
    api('/api/v1/integrations/faraday/export-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  faradayImportMapped: (body = { dryRun: true, forceSeed: true }) =>
    api('/api/v1/integrations/faraday/import-mapped', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Wave 97 — Faraday workspace ACL */
  faradayWorkspaceAclSeed: (body = { dryRun: false, forceSeed: true }) =>
    api('/api/v1/integrations/faraday/workspaces/acl/seed', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  faradayWorkspaceAclSummary: () => api('/api/v1/integrations/faraday/workspaces/acl/summary'),
  faradayWorkspaceMembers: (id) => api(`/api/v1/integrations/faraday/workspaces/${id}/members`),
  faradayWorkspaceAclEvaluate: (id, body) =>
    api(`/api/v1/integrations/faraday/workspaces/${id}/acl/evaluate`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  faradayWorkspaceAclExport: (id, format = 'csv', limit = 50) =>
    api(`/api/v1/integrations/faraday/workspaces/${id}/acl/export?format=${encodeURIComponent(format)}&limit=${limit}`),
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
  /** Wave 343 — auto-resolve fixed findings on reimport */
  autoResolve: (body = { dryRun: true }) =>
    api('/api/v1/findings/auto-resolve', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 344 — expire accepted-risk waivers and reopen ACCEPTED findings */
  expireAndReopen: (body = { dryRun: true, reopenFindings: true }) =>
    api('/api/v1/suppressions/expire-and-reopen', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 345 — list findings by branch / projectVersion scope */
  byScope: (body = {}) =>
    api('/api/v1/findings/by-scope', { method: 'POST', body: JSON.stringify(body) }),
  tagScanScope: (scanId, body = {}) =>
    api(`/api/v1/scans/${scanId}/scope`, { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 346 — author OpenVEX statement from a finding */
  authorVex: (body = { dryRun: true }) =>
    api('/api/v1/vex/author', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 347 — SBOM delta threshold alerts */
  sbomDeltaAlert: (body = { dryRun: true }) =>
    api('/api/v1/sboms/delta-alert/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  sbomDeltaRecent: (limit = 20) =>
    api(`/api/v1/sboms/delta-alert/recent?limit=${limit}`),
  /** Wave 348 — import parser SPI registry */
  importParsers: () => api('/api/v1/imports/parsers'),
  /** Wave 355 — CVE/package blast radius */
  blastRadius: (body = {}) =>
    api('/api/v1/findings/blast-radius', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 360 — multi-feed provenance */
  multiFeedProvenance: (body = { dryRun: true, minEngines: 2 }) =>
    api('/api/v1/findings/multi-feed-provenance', { method: 'POST', body: JSON.stringify(body) }),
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

/** Wave 84 — DefectDojo Product Type hierarchy */
export const ProductTypesApi = {
  list: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.active != null) q.set('active', String(params.active))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/product-types${qs ? `?${qs}` : ''}`)
  },
  summary: () => api('/api/v1/product-types/summary'),
  hierarchy: (limit = 50) => api(`/api/v1/product-types/hierarchy?limit=${limit}`),
  seed: (body = { dryRun: false, bindExisting: true }) =>
    api('/api/v1/product-types/seed', { method: 'POST', body: JSON.stringify(body) }),
  create: (body) => api('/api/v1/product-types', { method: 'POST', body: JSON.stringify(body) }),
  get: (id) => api(`/api/v1/product-types/${id}`),
  update: (id, body) =>
    api(`/api/v1/product-types/${id}`, { method: 'PUT', body: JSON.stringify(body) }),
  products: (id) => api(`/api/v1/product-types/${id}/products`),
  tree: (id) => api(`/api/v1/product-types/${id}/tree`),
  bindProducts: (id, applicationIds) =>
    api(`/api/v1/product-types/${id}/bind-products`, {
      method: 'POST',
      body: JSON.stringify({ applicationIds }),
    }),
  unbindProduct: (id, applicationId) =>
    api(`/api/v1/product-types/${id}/unbind-product`, {
      method: 'POST',
      body: JSON.stringify({ applicationId }),
    }),
  /** Wave 95 — Product Type ACL */
  members: (id) => api(`/api/v1/product-types/${id}/members`),
  addMember: (id, body) =>
    api(`/api/v1/product-types/${id}/members`, { method: 'POST', body: JSON.stringify(body) }),
  setMemberRole: (id, memberId, body) =>
    api(`/api/v1/product-types/${id}/members/${memberId}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  deleteMember: (id, memberId) =>
    api(`/api/v1/product-types/${id}/members/${memberId}`, { method: 'DELETE' }),
  aclSeed: (body = { dryRun: false, forceSeed: true }) =>
    api('/api/v1/product-types/acl/seed', { method: 'POST', body: JSON.stringify(body) }),
  aclSeedType: (id, body = { dryRun: false, forceSeed: true }) =>
    api(`/api/v1/product-types/${id}/acl/seed`, { method: 'POST', body: JSON.stringify(body) }),
  aclSummary: (id) => api(`/api/v1/product-types/${id}/acl/summary`),
  aclEvaluate: (id, body) =>
    api(`/api/v1/product-types/${id}/acl/evaluate`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  aclEvaluations: (id, limit = 50) =>
    api(`/api/v1/product-types/${id}/acl/evaluations?limit=${limit}`),
  aclExport: (id, format = 'json', limit = 100) =>
    api(`/api/v1/product-types/${id}/acl/export?format=${encodeURIComponent(format)}&limit=${limit}`),
  aclEffective: (applicationId, subject) => {
    const q = new URLSearchParams({ applicationId })
    if (subject) q.set('subject', subject)
    return api(`/api/v1/product-types/acl/effective?${q}`)
  },
  /** Wave 96 — SSO group → Product Type ACL */
  ssoGroups: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/product-types/sso-groups${qs ? `?${qs}` : ''}`)
  },
  ssoGroupsSummary: () => api('/api/v1/product-types/sso-groups/summary'),
  ssoGroupsSync: (body = { forceSeed: true, dryRun: false, autoBind: true }) =>
    api('/api/v1/product-types/sso-groups/sync', { method: 'POST', body: JSON.stringify(body) }),
  ssoGroupsApply: (body = { dryRun: false }) =>
    api('/api/v1/product-types/sso-groups/apply', { method: 'POST', body: JSON.stringify(body) }),
  ssoGroupsExport: (format = 'csv', limit = 50) =>
    api(`/api/v1/product-types/sso-groups/export?format=${encodeURIComponent(format)}&limit=${limit}`),
  ssoGroupBindings: (id) => api(`/api/v1/product-types/${id}/sso-groups`),
  ssoGroupBind: (id, body) =>
    api(`/api/v1/product-types/${id}/sso-groups/bind`, {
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
  /** Wave 350 — continuous BOM inventory */
  bomInventory: (body = { limit: 50 }) =>
    api('/api/v1/sboms/inventory', { method: 'POST', body: JSON.stringify(body) }),
  spdxExport: (id) => api(`/api/v1/sboms/${id}/export/spdx`),
  /** Wave 353 — hash integrity */
  sbomHashIntegrity: (body = { dryRun: true, minCoveragePercent: 0 }) =>
    api('/api/v1/sboms/hash-integrity/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 354 — component policy CEL-lite */
  componentPolicy: (body = { dryRun: true }) =>
    api('/api/v1/sboms/component-policy/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  webhookTest: () => api('/api/v1/webhooks/test', { method: 'POST', body: '{}' }),
}

/** Wave 350–355 — SBOM/SCA Phase 1 helpers */
export const SbomPhase1Api = {
  inventory: (body = { limit: 50 }) =>
    api('/api/v1/sboms/inventory', { method: 'POST', body: JSON.stringify(body) }),
  spdxExport: (id) => api(`/api/v1/sboms/${id}/export/spdx`),
  vdrExport: (body = { dryRun: true }) =>
    api('/api/v1/compliance/vdr/export', { method: 'POST', body: JSON.stringify(body) }),
  csafVexImport: (body = { dryRun: true }) =>
    api('/api/v1/vex/csaf/import', { method: 'POST', body: JSON.stringify(body) }),
  csafVexExport: (body = { dryRun: true }) =>
    api('/api/v1/vex/csaf/export', { method: 'POST', body: JSON.stringify(body) }),
  hashIntegrity: (body = { dryRun: true, minCoveragePercent: 0 }) =>
    api('/api/v1/sboms/hash-integrity/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  componentPolicy: (body = { dryRun: true }) =>
    api('/api/v1/sboms/component-policy/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  evidenceGateSbomVex: (body = { failOn: ['SBOM', 'VEX'], maxGaps: 999, dryRun: true, maxStaleSboms: 999, minVexStatements: 0 }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  /** Wave 357–361 Phase 1b */
  licenseGroups: () => api('/api/v1/licenses/groups'),
  licenseGroupsClassify: (body = { dryRun: true }) =>
    api('/api/v1/licenses/groups/classify', { method: 'POST', body: JSON.stringify(body) }),
  sbomConvert: (body = { dryRun: true }) =>
    api('/api/v1/sboms/convert', { method: 'POST', body: JSON.stringify(body) }),
  freshnessSlo: (body = { dryRun: true, minFreshnessPercent: 0, maxStale: 999 }) =>
    api('/api/v1/sboms/freshness-slo/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  multiFeedProvenance: (body = { dryRun: true, minEngines: 2 }) =>
    api('/api/v1/findings/multi-feed-provenance', { method: 'POST', body: JSON.stringify(body) }),
  sbomExplore: (body = { limit: 50 }) =>
    api('/api/v1/sboms/explore', { method: 'POST', body: JSON.stringify(body) }),
  evidenceGateLicense: (body = { failOn: ['LICENSE'], maxGaps: 999, dryRun: true, maxDeniedLicenses: 999 }) =>
    api('/api/v1/compliance/eu/evidence-gap-gate/evaluate', { method: 'POST', body: JSON.stringify(body) }),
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
  nhiGovernance: (limit = 50) =>
    api(`/api/v1/cnapp/ciem/nhi/governance?limit=${encodeURIComponent(limit)}`),
  nhiChallenges: () => api('/api/v1/cnapp/ciem/nhi/challenges'),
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
  /** Wave 89 — ASM warehouse deepen lite */
  asmWarehouseSummary: () => api('/api/v1/cnapp/asm/warehouse/summary'),
  asmWarehouseAssets: (params = {}) => {
    const q = new URLSearchParams()
    if (params.q) q.set('q', params.q)
    if (params.provider) q.set('provider', params.provider)
    if (params.tag) q.set('tag', params.tag)
    if (params.publicOnly != null) q.set('publicOnly', String(params.publicOnly))
    if (params.minRisk != null) q.set('minRisk', String(params.minRisk))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/cnapp/asm/warehouse/assets${qs ? `?${qs}` : ''}`)
  },
  asmWarehouseRollups: (params = {}) => {
    const q = new URLSearchParams()
    if (params.by) q.set('by', params.by)
    if (params.days != null) q.set('days', String(params.days))
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/cnapp/asm/warehouse/rollups${qs ? `?${qs}` : ''}`)
  },
  asmWarehouseExport: (params = {}) => {
    const q = new URLSearchParams()
    q.set('format', params.format || 'csv')
    if (params.days != null) q.set('days', String(params.days))
    if (params.limit != null) q.set('limit', String(params.limit))
    return api(`/api/v1/cnapp/asm/warehouse/export?${q}`)
  },
  asmWarehouseSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/cnapp/asm/warehouse/sync', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  asmWarehouseRetention: () => api('/api/v1/cnapp/asm/warehouse/retention-policy'),
  asmWarehouseRetentionPut: (body) =>
    api('/api/v1/cnapp/asm/warehouse/retention-policy', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  asmWarehouseRetentionExecute: (body = { dryRun: true }) =>
    api('/api/v1/cnapp/asm/warehouse/retention-policy/execute', {
      method: 'POST',
      body: JSON.stringify(body),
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
  /** Wave 128 — Executive blind-spot coverage scorecard */
  blindSpotSummary: () => api('/api/v1/cnapp/blind-spot/summary'),
  blindSpotDrivers: () => api('/api/v1/cnapp/blind-spot/drivers'),
  blindSpotExport: () => api('/api/v1/cnapp/blind-spot/export'),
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
  /** Wave 93 — IdP session control-plane lite */
  session: () => api('/api/v1/auth/session'),
  logout: () => api('/api/v1/auth/session/logout', { method: 'POST', body: '{}' }),
  sessions: (params = {}) => {
    const q = new URLSearchParams()
    if (params.active != null) q.set('active', String(params.active))
    if (params.protocol) q.set('protocol', params.protocol)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/auth/sessions${qs ? `?${qs}` : ''}`)
  },
  sessionsSummary: () => api('/api/v1/auth/sessions/summary'),
  sessionsSync: (body = { forceSeed: true, dryRun: false }) =>
    api('/api/v1/auth/sessions/sync', { method: 'POST', body: JSON.stringify(body) }),
  sessionRevoke: (id, body) =>
    api(`/api/v1/auth/sessions/${id}/revoke`, { method: 'POST', body: JSON.stringify(body) }),
  sessionsEvents: (limit = 20) =>
    api(`/api/v1/auth/sessions/events?limit=${encodeURIComponent(limit)}`),
  sessionsExport: (params = {}) => {
    const q = new URLSearchParams()
    if (params.format) q.set('format', params.format)
    if (params.limit != null) q.set('limit', String(params.limit))
    const qs = q.toString()
    return api(`/api/v1/auth/sessions/export${qs ? `?${qs}` : ''}`)
  },
}
