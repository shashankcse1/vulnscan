import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import {
  AnalysisApi,
  ApiTokensApi,
  AuthApi,
  BomApi,
  JiraFieldMapsApi,
  NotificationChannelsApi,
  OpsApi,
  PoliciesApi,
  ProgramOpsApi,
  ScansApi,
  VexApi,
  WebhooksApi,
  clearSession,
  getSession,
  setApiKey,
  setBearer,
  setTenantId,
} from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { ErrorBanner } from '../components/ErrorBanner'

export function SettingsPage() {
  const [params, setParams] = useSearchParams()
  const session = getSession()
  const [apiKey, setKey] = useState(session.apiKey)
  const [bearer, setTok] = useState(session.bearer)
  const [tenantId, setTenant] = useState(session.tenantId)
  const [saved, setSaved] = useState(false)
  const [webhookMsg, setWebhookMsg] = useState(null)
  const [webhookBusy, setWebhookBusy] = useState(false)
  const sso = useAsync(() => AuthApi.sso().catch(() => null), [])
  const notify = useAsync(() => AuthApi.notifications().catch(() => null), [])
  const webhookConfig = useAsync(() => WebhooksApi.config().catch(() => null), [])
  const agentPolicies = useAsync(() => PoliciesApi.agents().catch(() => null), [])
  const analysisPolicy = useAsync(() => AnalysisApi.policy().catch(() => null), [])
  const rulePacks = useAsync(() => PoliciesApi.rules().catch(() => null), [])
  const channels = useAsync(() => NotificationChannelsApi.list().catch(() => []), [])
  const ignores = useAsync(() => PoliciesApi.ignores().catch(() => null), [])
  const autoPr = useAsync(() => ProgramOpsApi.autoPrConfig().catch(() => null), [])
  const digests = useAsync(() => ProgramOpsApi.digestStatus().catch(() => null), [])
  const licenses = useAsync(() => AnalysisApi.licenses().catch(() => null), [])
  const tokens = useAsync(() => ApiTokensApi.list().catch(() => []), [])
  const access = useAsync(() => OpsApi.accessControls().catch(() => null), [])
  const [tokenName, setTokenName] = useState('ci-bot')
  const [tokenRole, setTokenRole] = useState('ANALYST')
  const [tokenBusy, setTokenBusy] = useState(false)
  const [tokenMsg, setTokenMsg] = useState(null)
  const [newToken, setNewToken] = useState(null)
  const [enterpriseMsg, setEnterpriseMsg] = useState(null)

  useEffect(() => {
    const token = params.get('token')
    if (!token) return
    setBearer(token, {
      subject: params.get('subject') || '',
      role: params.get('role') || '',
    })
    setTok(token)
    setSaved(true)
    params.delete('token')
    params.delete('subject')
    params.delete('role')
    setParams(params, { replace: true })
  }, [params, setParams])

  function save(e) {
    e.preventDefault()
    setApiKey(apiKey.trim())
    setBearer(bearer.trim(), {
      subject: session.subject,
      role: session.role,
    })
    setTenantId(tenantId.trim())
    setSaved(true)
  }

  return (
    <>
      <PageHeader
        title="Settings"
        subtitle="API key or SSO Bearer for this browser session. SAML ACS redirects here with ?token=."
      />
      <ErrorBanner error={sso.error || notify.error} />
      <section className="panel">
        <form onSubmit={save} className="form-grid">
          <div className="field">
            <label htmlFor="api-key">API key</label>
            <input
              id="api-key"
              className="mono"
              value={apiKey}
              onChange={(e) => { setKey(e.target.value); setSaved(false) }}
              placeholder="X-API-Key value"
              autoComplete="off"
            />
          </div>
          <div className="field">
            <label htmlFor="bearer">SSO / Bearer token</label>
            <input
              id="bearer"
              className="mono"
              value={bearer}
              onChange={(e) => { setTok(e.target.value); setSaved(false) }}
              placeholder="sso_… or OIDC JWT"
              autoComplete="off"
            />
          </div>
          <div className="field">
            <label htmlFor="tenant">Tenant id (optional)</label>
            <input
              id="tenant"
              className="mono"
              value={tenantId}
              onChange={(e) => { setTenant(e.target.value); setSaved(false) }}
              placeholder="UUID for X-Tenant-Id"
            />
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <div className="toolbar">
              <button className="btn btn-primary" type="submit">Save session</button>
              <button className="btn" type="button" onClick={() => { clearSession(); setKey(''); setTok(''); setTenant(''); setSaved(false) }}>
                Clear
              </button>
            </div>
          </div>
        </form>
        {saved ? <p className="muted">Session saved in this browser.</p> : null}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>API tokens</h2>
          <p>Wave 30 — hashed multi-token CRUD (env VULNSCAN_API_KEY remains bootstrap ops key)</p>
        </div>
        <form
          className="form-grid"
          onSubmit={async (e) => {
            e.preventDefault()
            setTokenBusy(true)
            setTokenMsg(null)
            setNewToken(null)
            try {
              const res = await ApiTokensApi.create({ name: tokenName, role: tokenRole })
              setNewToken(res.token)
              setTokenMsg(res.cue || 'Token created')
              tokens.reload?.()
            } catch (err) {
              setTokenMsg(err.message || String(err))
            } finally {
              setTokenBusy(false)
            }
          }}
        >
          <div className="field">
            <label htmlFor="tok-name">Name</label>
            <input id="tok-name" required value={tokenName} onChange={(e) => setTokenName(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="tok-role">Role</label>
            <select id="tok-role" value={tokenRole} onChange={(e) => setTokenRole(e.target.value)}>
              <option value="VIEWER">VIEWER</option>
              <option value="ANALYST">ANALYST</option>
              <option value="ADMIN">ADMIN</option>
            </select>
          </div>
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={tokenBusy}>Create token</button>
          </div>
        </form>
        {newToken ? (
          <p className="mono" style={{ wordBreak: 'break-all' }}>
            Secret (copy once): <strong>{newToken}</strong>
          </p>
        ) : null}
        {tokenMsg ? <p className="muted">{tokenMsg}</p> : null}
        <ul style={{ margin: '0.75rem 0 0', paddingLeft: '1.25rem' }}>
          {(tokens.data || []).map((t) => (
            <li key={t.id} className="muted" style={{ marginBottom: '0.35rem' }}>
              <strong>{t.name}</strong> · {t.role} · <code className="mono">{t.prefix}…</code>
              {t.revoked ? ' · revoked' : ''}
              {' '}
              {!t.revoked ? (
                <>
                  <button
                    className="btn"
                    type="button"
                    style={{ marginLeft: '0.35rem' }}
                    disabled={tokenBusy}
                    onClick={async () => {
                      setTokenBusy(true)
                      try {
                        const res = await ApiTokensApi.rotate(t.id)
                        setNewToken(res.token)
                        setTokenMsg(res.cue || 'Rotated')
                        tokens.reload?.()
                      } catch (err) {
                        setTokenMsg(err.message || String(err))
                      } finally {
                        setTokenBusy(false)
                      }
                    }}
                  >
                    Rotate
                  </button>
                  <button
                    className="btn"
                    type="button"
                    style={{ marginLeft: '0.35rem' }}
                    disabled={tokenBusy}
                    onClick={async () => {
                      setTokenBusy(true)
                      try {
                        await ApiTokensApi.revoke(t.id)
                        setTokenMsg('Revoked')
                        tokens.reload?.()
                      } catch (err) {
                        setTokenMsg(err.message || String(err))
                      } finally {
                        setTokenBusy(false)
                      }
                    }}
                  >
                    Revoke
                  </button>
                </>
              ) : null}
            </li>
          ))}
        </ul>
        {!(tokens.data || []).length ? <p className="muted">No DB tokens yet (ADMIN session required).</p> : null}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Enterprise access controls</h2>
          <p>Wave 33 — CIDR allowlist, API rate limit, dual-control suppressions, retention</p>
        </div>
        {access.data ? (
          <>
            <p className="muted">
              Allowlist: <strong>{access.data.allowlistArmed ? `${access.data.allowedCidrCount} CIDR(s)` : 'off'}</strong>
              {' · '}rate limit: <strong>{access.data.apiRateLimitPerMinute || 'off'}</strong>/min
              {' · '}dual-control: <strong>{String(access.data.suppressionDualControl)}</strong>
            </p>
            <p className="muted">
              Retention findings/audit/scans days:{' '}
              <code className="mono">
                {(access.data.retention?.findingsDays ?? 0)}/
                {(access.data.retention?.auditDays ?? 0)}/
                {(access.data.retention?.completedScansDays ?? 0)}
              </code>
              {' · '}set via{' '}
              <code className="mono">VULNSCAN_ALLOWED_CIDRS</code>,{' '}
              <code className="mono">VULNSCAN_API_RATE_LIMIT</code>,{' '}
              <code className="mono">VULNSCAN_SUPPRESSION_REQUIRE_APPROVAL</code>
            </p>
            <div className="toolbar">
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    const r = await OpsApi.retentionPurge(true)
                    setEnterpriseMsg(`Dry-run purge: findings=${r.findingsDeleted} audit=${r.auditDeleted} scans=${r.scansDeleted}`)
                  } catch (err) {
                    setEnterpriseMsg(err.message || String(err))
                  }
                }}
              >
                Retention dry-run
              </button>
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  if (!tenantId.trim()) {
                    setEnterpriseMsg('Set tenant id above first')
                    return
                  }
                  try {
                    const body = await OpsApi.tenantExport(tenantId.trim())
                    const blob = new Blob([typeof body === 'string' ? body : JSON.stringify(body)], {
                      type: 'application/x-ndjson',
                    })
                    const a = document.createElement('a')
                    a.href = URL.createObjectURL(blob)
                    a.download = `tenant-${tenantId.trim().slice(0, 8)}.ndjson`
                    a.click()
                    URL.revokeObjectURL(a.href)
                    setEnterpriseMsg('Tenant export downloaded')
                  } catch (err) {
                    setEnterpriseMsg(err.message || String(err))
                  }
                }}
              >
                Export tenant
              </button>
            </div>
            {enterpriseMsg ? <p className="muted">{enterpriseMsg}</p> : null}
          </>
        ) : (
          <p className="muted">Access controls unavailable (ADMIN session required).</p>
        )}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>OpenVEX</h2>
          <p>Wave 31 — export/import vulnerability exceptions (Dependency-Track supply-chain parity)</p>
        </div>
        <div className="toolbar">
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const doc = await VexApi.export()
                const blob = new Blob([typeof doc === 'string' ? doc : JSON.stringify(doc, null, 2)], {
                  type: 'application/json',
                })
                const a = document.createElement('a')
                a.href = URL.createObjectURL(blob)
                a.download = 'vulnscan.openvex.json'
                a.click()
                URL.revokeObjectURL(a.href)
              } catch (err) {
                setTokenMsg(err.message || String(err))
              }
            }}
          >
            Export OpenVEX
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              const raw = window.prompt('Paste OpenVEX JSON to import as suppressions')
              if (!raw) return
              try {
                const res = await VexApi.import(raw)
                setTokenMsg(`VEX import: created=${res.created} skipped=${res.skipped}`)
              } catch (err) {
                setTokenMsg(err.message || String(err))
              }
            }}
          >
            Import OpenVEX
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const doc = await VexApi.export('analysis')
                const blob = new Blob([typeof doc === 'string' ? doc : JSON.stringify(doc, null, 2)], {
                  type: 'application/json',
                })
                const a = document.createElement('a')
                a.href = URL.createObjectURL(blob)
                a.download = 'vulnscan.analysis.openvex.json'
                a.click()
                URL.revokeObjectURL(a.href)
                setTokenMsg('Exported OpenVEX from DT analysis states')
              } catch (err) {
                setTokenMsg(err.message || String(err))
              }
            }}
          >
            Export from analysis
          </button>
        </div>
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>SLSA verifier lite</h2>
          <p>Wave 57 — provenance policy evaluate, builders, structural verify (not full Sigstore)</p>
        </div>
        <div className="toolbar" style={{ gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.attestPolicy()
                setTokenMsg(
                  `SLSA policy minLevel=${r.minLevelCue} requireSubject=${r.requireSubjectDigest} trusted=${(r.trustedBuilders || []).length}`,
                )
              } catch (err) {
                setTokenMsg(err.message || String(err))
              }
            }}
          >
            SLSA policy
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.attestations(20)
                setTokenMsg(
                  `Attestations unsigned=${r.unsignedCount} slsaCue=${r.slsaCueCount} builders=${(r.builders || []).length}`,
                )
              } catch (err) {
                setTokenMsg(err.message || String(err))
              }
            }}
          >
            Attestation summary
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sample = {
                  image: 'ghcr.io/acme/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                  requireSubjectDigest: true,
                  requireSlsaPredicate: true,
                  trustedBuilders: ['https://github.com/actions/runner'],
                  minLevelCue: 2,
                  attestationJson: JSON.stringify({
                    _type: 'https://in-toto.io/Statement/v0.1',
                    predicateType: 'https://slsa.dev/provenance/v1',
                    subject: [{
                      name: 'pkg:oci/app',
                      digest: { sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' },
                    }],
                    predicate: {
                      buildDefinition: { buildType: 'https://github.com/actions/workflow' },
                      runDetails: { builder: { id: 'https://github.com/actions/runner' } },
                    },
                  }),
                }
                const r = await AnalysisApi.attestVerify(sample)
                setTokenMsg(`SLSA verify passed=${r.passed} violations=${(r.violations || []).length}`)
              } catch (err) {
                setTokenMsg(err.message || String(err))
              }
            }}
          >
            Verify sample
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.attestBuilders()
                setTokenMsg(`Builders=${r.count} trustedHits=${r.trustedHits} untrusted=${r.untrustedHits}`)
              } catch (err) {
                setTokenMsg(err.message || String(err))
              }
            }}
          >
            Builders
          </button>
        </div>
        {tokenMsg ? <p className="muted">{tokenMsg}</p> : null}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Notifications</h2>
          <p>Webhooks for scan.completed, sla.breached, finding.accepted</p>
        </div>
        {notify.data ? (
          <>
            <p className="muted">
              Configured: <strong>{String(notify.data.configured)}</strong>
              {' · '}format: <code className="mono">{notify.data.format || 'generic'}</code>
              {' · '}set <code className="mono">VULNSCAN_WEBHOOK_URL</code>
              {' '}and optional <code className="mono">VULNSCAN_WEBHOOK_FORMAT=slack</code>
            </p>
            <p className="muted">Events: {(notify.data.events || []).join(', ') || '—'}</p>
            {webhookConfig.data ? (
              <p className="muted">
                Config source: <code className="mono">{webhookConfig.data.source}</code>
                {webhookConfig.data.urlConfigured
                  ? <>{' · '}masked host: <code className="mono">{webhookConfig.data.maskedHost}</code></>
                  : <>{' · '}no URL configured</>}
                {' · '}HMAC: <strong>{String(!!webhookConfig.data.hmacEnabled)}</strong>
                {' · '}retries: <code className="mono">{webhookConfig.data.maxRetries ?? 3}</code>
                {' · '}set <code className="mono">VULNSCAN_WEBHOOK_SECRET</code>
              </p>
            ) : null}
            <button
              className="btn"
              type="button"
              disabled={webhookBusy}
              onClick={async () => {
                setWebhookBusy(true)
                setWebhookMsg(null)
                try {
                  const res = await OpsApi.webhookTest()
                  setWebhookMsg(res.delivered
                    ? `Test delivered (HTTP ${res.statusCode})`
                    : `Test failed: ${res.error || 'not configured'}`)
                  notify.reload?.()
                } catch (err) {
                  setWebhookMsg(err.message || String(err))
                } finally {
                  setWebhookBusy(false)
                }
              }}
            >
              Send test webhook
            </button>
            {webhookMsg ? <p className="muted">{webhookMsg}</p> : null}
          </>
        ) : (
          <p className="muted">Notification status unavailable (authenticate first).</p>
        )}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>SSO</h2>
          <p>Identity provider configuration for the team</p>
        </div>
        {sso.data ? (
          <>
            <p className="muted">
              SAML ACS redirects to <code className="mono">{sso.data.spaCallback || '/settings'}</code>.
              Signature validation: <strong>{String(sso.data.samlSignatureValidation)}</strong>.
              Set <code className="mono">VULNSCAN_SAML_CERT_PEM</code> for XMLDSig, or
              <code className="mono"> VULNSCAN_SAML_ALLOW_UNSIGNED=true</code> for lab only.
            </p>
            {sso.data.authCodeEnabled ? (
              <p style={{ marginBottom: '0.75rem' }}>
                <a className="btn btn-primary" href="/api/v1/auth/oidc/login?redirect=/settings">
                  Sign in with OIDC
                </a>
                <span className="muted" style={{ marginLeft: '0.75rem' }}>
                  Auth-code → <code className="mono">sso_*</code> session (same as SAML).
                </span>
              </p>
            ) : sso.data.oidcEnabled ? (
              <p className="muted">
                OIDC JWT Bearer is enabled. Set <code className="mono">VULNSCAN_OIDC_CLIENT_ID</code> for browser auth-code login.
              </p>
            ) : null}
            <pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: '0.85rem' }}>
              {JSON.stringify(sso.data, null, 2)}
            </pre>
          </>
        ) : (
          <p className="muted">SSO metadata unavailable.</p>
        )}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Analysis policy &amp; ignores</h2>
          <p>Wave 37 — DT-style BOM policy + Trivy-ignore rules</p>
        </div>
        {analysisPolicy.data ? (
          <>
            <pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: '0.85rem' }}>
              {JSON.stringify(analysisPolicy.data, null, 2)}
            </pre>
            <button
              className="btn"
              type="button"
              onClick={async () => {
                try {
                  await AnalysisApi.putPolicy({
                    maxCritical: 0,
                    maxHigh: 10,
                    forbiddenLicenses: 'GPL-3.0,AGPL-3.0',
                    blockEpssAbove: 0.7,
                  })
                  analysisPolicy.reload()
                  setEnterpriseMsg('Analysis policy saved (maxCritical=0, deny GPL/AGPL, EPSS>0.7)')
                } catch (e) {
                  setEnterpriseMsg(String(e.message || e))
                }
              }}
            >
              Save strict analysis policy
            </button>
            <div className="toolbar" style={{ marginTop: '0.5rem', gap: '0.5rem', flexWrap: 'wrap' }}>
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    const r = await BomApi.dtCatalogSync({ forceSeed: true, dryRun: false })
                    setEnterpriseMsg(`DT catalog sync mode=${r.mode} upserted=${r.upserted ?? 0}`)
                  } catch (e) {
                    setEnterpriseMsg(String(e.message || e))
                  }
                }}
              >
                Sync DT projects
              </button>
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    const s = await BomApi.dtCatalogSummary()
                    setEnterpriseMsg(
                      `DT catalog: projects=${s.projects} bound=${s.bound} pulled=${s.pulled}`,
                    )
                  } catch (e) {
                    setEnterpriseMsg(String(e.message || e))
                  }
                }}
              >
                DT catalog summary
              </button>
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    await BomApi.dtCatalogSync({ forceSeed: true, dryRun: false })
                    const listed = await BomApi.dtCatalog({ limit: 5 })
                    const first = (listed.items || [])[0]
                    if (!first) {
                      setEnterpriseMsg('No DT catalog projects')
                      return
                    }
                    await BomApi.dtCatalogBind(first.id, { autoCreate: true })
                    const pull = await BomApi.dtPullMapped({
                      dryRun: false,
                      forceSeed: true,
                      limit: 3,
                    })
                    setEnterpriseMsg(
                      `Bound ${first.name} · pull-mapped pulled=${pull.pulled ?? 0}`,
                    )
                  } catch (e) {
                    setEnterpriseMsg(String(e.message || e))
                  }
                }}
              >
                Bind + pull mapped
              </button>
            </div>
          </>
        ) : (
          <p className="muted">Analysis policy unavailable.</p>
        )}
        {ignores.data ? (
          <p className="muted">
            Ignore rules: {(ignores.data.rules || []).length}
            {' · '}expired={(ignores.data.rules || []).filter((r) => r.expired).length}
          </p>
        ) : null}
        {rulePacks.data ? (
          <p className="muted">
            Rule packs — sast {(rulePacks.data.sast || []).length}
            {' · '}secrets {(rulePacks.data.secrets || []).length}
            {' · '}iac {(rulePacks.data.iac || []).length}
          </p>
        ) : null}
        <div className="toolbar" style={{ marginTop: '0.75rem', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const h = await PoliciesApi.rulesHealth()
                setEnterpriseMsg(`Rule health rules=${h.ruleCount} errors=${h.parseErrors} healthy=${h.healthy}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Rule pack health
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await PoliciesApi.rulesets()
                const r = await PoliciesApi.resolveRuleset({ semgrepConfig: 'p/ci' })
                setEnterpriseMsg(
                  `Rulesets=${listed.count ?? 0} bundled=${(listed.bundled || []).length}` +
                    ` · resolve ${r.source}=${(r.configs || []).join(',')}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Semgrep rulesets
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await PoliciesApi.qualityProfiles({ language: 'java' })
                const sample = (listed.profiles || []).find((p) => p.bundled) || (listed.profiles || [])[0]
                const r = sample
                  ? await PoliciesApi.resolveQualityProfile({ profileId: sample.id })
                  : { filtering: false, activeRules: [] }
                setEnterpriseMsg(
                  `Quality profiles java=${listed.count ?? 0}` +
                    (sample ? ` · ${sample.name} active=${(r.activeRules || []).length}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Quality profiles
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await PoliciesApi.qualityProfiles({ language: 'java' })
                const src = (listed.profiles || []).find((p) => p.bundled && p.name.includes('Sonar'))
                  || (listed.profiles || [])[0]
                if (!src) {
                  setEnterpriseMsg('No quality profiles to copy')
                  return
                }
                const r = await PoliciesApi.copyQualityProfile({
                  sourceId: src.id,
                  name: `Lab Java ${Date.now().toString(36)}`,
                })
                setEnterpriseMsg(`Copied profile ${r.name} activations=${r.activationCount ?? 0}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Copy Sonar Way lite
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await PoliciesApi.createRuleset({
                  name: `lab-${Date.now().toString(36)}`,
                  configs: ['p/ci', 'p/security-audit'],
                  description: 'Wave 67 lab',
                })
                setEnterpriseMsg(`Created ruleset ${r.name}: ${(r.configs || []).join(',')}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Create Semgrep ruleset
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await PoliciesApi.iacRulesets()
                const r = await PoliciesApi.resolveIacRuleset({ frameworks: ['terraform'], severity: 'MEDIUM' })
                setEnterpriseMsg(
                  `IaC rulesets=${listed.count ?? 0} bundled=${(listed.bundled || []).length}` +
                    ` · resolve ${r.source} checkov=${(r.checkovArgs || []).join(' ')}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            IaC rulesets
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await PoliciesApi.createIacRuleset({
                  name: `iac-lab-${Date.now().toString(36)}`,
                  frameworks: ['terraform', 'kubernetes'],
                  severity: 'HIGH',
                  engine: 'BOTH',
                  description: 'Wave 71 lab',
                })
                setEnterpriseMsg(
                  `Created IaC ruleset ${r.name}: frameworks=${(r.frameworks || []).join(',')}` +
                    ` severity=${r.severity}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Create IaC ruleset
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await PoliciesApi.nucleiTemplatesets()
                const r = await PoliciesApi.resolveNucleiTemplateset({
                  tags: ['cve'],
                  severities: ['critical', 'high'],
                })
                setEnterpriseMsg(
                  `Nuclei sets=${listed.count ?? 0} bundled=${(listed.bundled || []).length}` +
                    ` · resolve ${r.source} args=${(r.nucleiArgs || []).join(' ')}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Nuclei templatesets
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await PoliciesApi.createNucleiTemplateset({
                  name: `nuclei-lab-${Date.now().toString(36)}`,
                  tags: ['exposure', 'panel'],
                  severities: ['critical', 'high', 'medium'],
                  description: 'Wave 73 lab',
                })
                setEnterpriseMsg(
                  `Created Nuclei set ${r.name}: tags=${(r.tags || []).join(',')}` +
                    ` sev=${(r.severities || []).join(',')}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Create Nuclei templateset
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await PoliciesApi.zapPolicies()
                const r = await PoliciesApi.resolveZapPolicy({
                  scanMode: 'BASELINE',
                  alertThreshold: 'MEDIUM',
                  maxDurationMin: 5,
                })
                setEnterpriseMsg(
                  `ZAP policies=${listed.count ?? 0} bundled=${(listed.bundled || []).length}` +
                    ` · resolve ${r.source} args=${(r.zapArgs || []).join(' ')}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            ZAP policies
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await PoliciesApi.createZapPolicy({
                  name: `zap-lab-${Date.now().toString(36)}`,
                  scanMode: 'BASELINE',
                  ajaxSpider: true,
                  alertThreshold: 'LOW',
                  maxDurationMin: 8,
                  description: 'Wave 75 lab',
                })
                setEnterpriseMsg(
                  `Created ZAP policy ${r.name}: mode=${r.scanMode} threshold=${r.alertThreshold}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Create ZAP policy
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await AnalysisApi.osvSeed({})
                const q = await AnalysisApi.osvQuery({
                  ecosystem: 'Maven',
                  package: 'org.apache.logging.log4j:log4j-core',
                  version: '2.14.1',
                })
                const s = await AnalysisApi.osvCacheSummary()
                setEnterpriseMsg(
                  `OSV cache: entries=${s.queryEntries} hits=${s.totalHits}` +
                    ` · log4j hit=${q.cacheHit} vulns=${q.vulnCount}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            OSV cache seed+query
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const s = await AnalysisApi.osvCacheSummary()
                setEnterpriseMsg(
                  `OSV summary: packages=${s.queryEntries} fresh=${s.queryFresh}` +
                    ` withVulns=${s.packagesWithVulns} advisories=${s.advisories} airGap=${s.airGap}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            OSV cache summary
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await PoliciesApi.testRules({ family: 'sast' })
                setEnterpriseMsg(`Rule test hits=${r.hitCount} tested=${r.rulesTested}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Test SAST rules
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await PoliciesApi.expireIgnores({ notify: false })
                ignores.reload()
                setEnterpriseMsg(`Ignore expire-sweep expired=${r.expired ?? 0}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Expire ignores
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              const assignee = window.prompt('Default assignee for CRITICAL unassigned', 'appsec-oncall')
              if (!assignee) return
              try {
                await AnalysisApi.createAssignRule({
                  name: 'critical-unassigned',
                  matchSeverity: 'CRITICAL',
                  matchUnassigned: true,
                  assignee,
                  priority: 10,
                })
                setEnterpriseMsg(`Assign rule → ${assignee}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Add CRITICAL assign rule
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.applyTriage({ dryRun: true, limit: 20 })
                setEnterpriseMsg(`Auto-assign dry-run planned=${r.planned}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Preview auto-assign
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              const name = window.prompt('Channel name', 'ops-slack')
              const url = window.prompt('Webhook URL', 'https://hooks.example/services/demo')
              if (!name || !url) return
              try {
                await NotificationChannelsApi.create({
                  name, type: 'slack', url, events: 'digest.weekly,scan.completed',
                })
                channels.reload()
                setEnterpriseMsg(`Channel ${name} created`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Add Slack channel
          </button>
        </div>
        {(channels.data || []).length ? (
          <p className="muted">Notification channels: {channels.data.length}</p>
        ) : (
          <p className="muted">No notification channels yet.</p>
        )}
        {enterpriseMsg ? <p className="muted">{enterpriseMsg}</p> : null}
        <div className="panel-head" style={{ marginTop: '1rem' }}>
          <h3>Program ops (Wave 39)</h3>
          <p>Scheduled auto-PRs, digests, license inventory</p>
        </div>
        {autoPr.data ? (
          <p className="muted">
            Auto-PRs enabled={String(autoPr.data.enabled)} dryRun={String(autoPr.data.dryRun)}
            {' · '}ecosystems={(autoPr.data.ecosystems || []).join(',') || 'any'}
            {' · '}groups={(autoPr.data.groupRules || []).length}
            {' · '}repos={autoPr.data.repoCount ?? (autoPr.data.repos || []).length}
            {' · '}envArmed={String(autoPr.data.envArmed)}
          </p>
        ) : null}
        <div className="toolbar" style={{ gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await ProgramOpsApi.putAutoPrConfig({
                  enabled: true,
                  dryRun: true,
                  maxPrsPerTick: 6,
                  ecosystems: ['npm', 'maven', 'pip', 'go'],
                  groupRules: [
                    { name: 'npm-prod', ecosystem: 'npm', dependencyType: 'production', maxMembers: 10 },
                    { name: 'maven-all', ecosystem: 'maven', dependencyType: 'all', maxMembers: 8 },
                  ],
                })
                autoPr.reload()
                setEnterpriseMsg('Grouped multi-ecosystem auto-PR schedule enabled (dry-run)')
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Enable auto-PR schedule
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.autoPrPreview({})
                setEnterpriseMsg(`Grouped preview groups=${r.groupCount ?? 0} packages=${r.packageCandidates ?? 0}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Preview grouped PRs
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.autoPrRun()
                setEnterpriseMsg(`Auto-PR tick planned=${r.planned} groups=${r.groupCount ?? 0}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Run auto-PR tick
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.autoPrHistory(5)
                setEnterpriseMsg(`Auto-PR history count=${r.count ?? 0}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Auto-PR history
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await ProgramOpsApi.putAutoPrRepos([
                  { ownerRepo: 'acme/frontend', baseBranch: 'main', ecosystems: ['npm'] },
                  { ownerRepo: 'acme/backend', baseBranch: 'main', ecosystems: ['maven'] },
                ])
                autoPr.reload()
                setEnterpriseMsg('Multi-repo targets set (acme/frontend, acme/backend)')
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Set multi-repo targets
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.autoPrPreviewMulti({})
                setEnterpriseMsg(`Multi-repo preview repos=${r.repoCount ?? 0} groups=${r.totalGroups ?? 0}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Preview multi-repo
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.discoverAutoPrRepos({ dryRun: true, limit: 20 })
                setEnterpriseMsg(`Discover candidates=${r.count ?? 0} (dry-run)`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Discover repos
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.syncAutoPrOrgs({
                  orgs: ['acme', 'widgets'],
                  forceSeed: true,
                  dryRun: false,
                  confirmAction: true,
                  mergeRepos: true,
                })
                setEnterpriseMsg(
                  `Multi-org sync: orgs=${r.synced ?? r.count ?? 0} reposMerged=${r.reposMerged ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync multi-org
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.autoPrPreviewByOrg({})
                setEnterpriseMsg(
                  `Preview by org: orgs=${r.orgCount ?? 0} repos=${r.repoCount ?? 0} groups=${r.totalGroups ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Preview by org
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const s = await ProgramOpsApi.securityAlertsSummary()
                const listed = await ProgramOpsApi.securityAlerts({ org: 'acme', limit: 5 })
                setEnterpriseMsg(
                  `Alerts byOrg=${JSON.stringify(s.byOrg || {})} · acme inbox=${listed.count ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Alerts by org
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.autoPrLifecycle()
                setEnterpriseMsg(
                  `Lifecycle runs=${r.runCount ?? 0} prs=${r.prCount ?? 0} open=${r.byState?.OPEN ?? 0} merged=${r.byState?.MERGED ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Fix-PR lifecycle
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.autoPrSync({ dryRun: true })
                setEnterpriseMsg(`Sync dry-run checked=${r.checked ?? 0} wouldUpdate=${(r.transitions || []).filter((t) => t.changed).length}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Fix-PRs (dry-run)
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await ProgramOpsApi.autoPrPrs({ limit: 20 })
                const merged = (listed.items || []).find((p) => p.state === 'MERGED')
                  || (listed.items || [])[0]
                if (!merged) {
                  setEnterpriseMsg('No tracked Fix-PRs yet — run a tick or open a Fix PR')
                  return
                }
                const r = await ProgramOpsApi.autoPrCloseFindings(merged.id, {
                  dryRun: true,
                  force: merged.state !== 'MERGED',
                })
                setEnterpriseMsg(`Close findings dry-run on ${merged.state}: wouldClose=${r.wouldClose ?? 0}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Close findings (dry-run)
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.syncSecurityAlerts({
                  dryRun: false,
                  forceSeed: true,
                  ownerRepo: 'acme/demo',
                  limit: 6,
                })
                setEnterpriseMsg(
                  `Security alerts sync mode=${r.mode} upserted=${r.upserted ?? 0} checked=${r.checked ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync security alerts (seed)
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const s = await ProgramOpsApi.securityAlertsSummary()
                const listed = await ProgramOpsApi.securityAlerts({ state: 'OPEN', limit: 5 })
                const sample = (listed.items || [])[0]
                setEnterpriseMsg(
                  `Alerts open=${s.open ?? 0} total=${s.total ?? 0}` +
                    (sample ? ` · top=${sample.packageName || sample.cveId} (${sample.severity})` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Security alerts inbox
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await ProgramOpsApi.securityAlerts({ state: 'OPEN', limit: 20 })
                const alert = (listed.items || [])[0]
                if (!alert) {
                  setEnterpriseMsg('No OPEN alerts — sync seed first')
                  return
                }
                const r = await ProgramOpsApi.dismissSecurityAlert(alert.id, {
                  dismissedReason: 'tolerable_risk',
                  dismissedComment: 'Wave 63 lab dismiss',
                })
                setEnterpriseMsg(`Dismissed ${alert.packageName || alert.id}: state=${r.state}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Dismiss alert
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ScansApi.syncCodeScanningAlerts({
                  dryRun: false,
                  forceSeed: true,
                  ownerRepo: 'acme/demo',
                  limit: 6,
                })
                setEnterpriseMsg(
                  `Code Scanning sync mode=${r.mode} upserted=${r.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Code Scanning (seed)
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const s = await ScansApi.codeScanningAlertsSummary()
                const listed = await ScansApi.codeScanningAlerts({ state: 'OPEN', limit: 5 })
                const sample = (listed.items || [])[0]
                setEnterpriseMsg(
                  `Code Scanning open=${s.open ?? 0} total=${s.total ?? 0}` +
                    (sample ? ` · ${sample.ruleId} (${sample.severity})` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Code Scanning inbox
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await ScansApi.codeScanningAlerts({ state: 'OPEN', limit: 20 })
                const alert = (listed.items || [])[0]
                if (!alert) {
                  setEnterpriseMsg('No OPEN Code Scanning alerts — sync seed first')
                  return
                }
                const r = await ScansApi.dismissCodeScanningAlert(alert.id, {
                  dismissedReason: "won't fix",
                  dismissedComment: 'Wave 65 lab dismiss',
                })
                setEnterpriseMsg(`Dismissed ${alert.ruleId || alert.id}: state=${r.state}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Dismiss CS alert
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ScansApi.syncSecretScanningAlerts({
                  dryRun: false,
                  forceSeed: true,
                  ownerRepo: 'acme/demo',
                  limit: 6,
                })
                setEnterpriseMsg(
                  `Secret Scanning sync mode=${r.mode} upserted=${r.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Secret Scanning (seed)
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const s = await ScansApi.secretScanningAlertsSummary()
                const listed = await ScansApi.secretScanningAlerts({ state: 'OPEN', limit: 5 })
                const sample = (listed.items || [])[0]
                setEnterpriseMsg(
                  `Secret Scanning open=${s.open ?? 0} total=${s.total ?? 0}` +
                    (sample ? ` · ${sample.secretType} (${sample.validity})` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Secret Scanning inbox
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await ScansApi.secretScanningAlerts({ state: 'OPEN', limit: 20 })
                const alert = (listed.items || [])[0]
                if (!alert) {
                  setEnterpriseMsg('No OPEN Secret Scanning alerts — sync seed first')
                  return
                }
                const r = await ScansApi.resolveSecretScanningAlert(alert.id, {
                  resolution: 'revoked',
                  resolvedComment: 'Wave 69 lab resolve',
                })
                setEnterpriseMsg(`Resolved ${alert.secretType || alert.id}: state=${r.state}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Resolve SS alert
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ScansApi.syncGitlabVulnFindings({
                  dryRun: false,
                  forceSeed: true,
                  projectPath: 'acme/demo',
                  limit: 6,
                })
                setEnterpriseMsg(
                  `GitLab vulns sync mode=${r.mode} upserted=${r.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync GitLab vulns (seed)
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const s = await ScansApi.gitlabVulnFindingsSummary()
                const listed = await ScansApi.gitlabVulnFindings({ state: 'DETECTED', limit: 5 })
                const sample = (listed.items || [])[0]
                setEnterpriseMsg(
                  `GitLab vulns detected=${s.detected ?? 0} total=${s.total ?? 0}` +
                    (sample ? ` · ${sample.title} (${sample.severity})` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            GitLab vulns inbox
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await ScansApi.gitlabVulnFindings({ state: 'DETECTED', limit: 20 })
                const alert = (listed.items || [])[0]
                if (!alert) {
                  setEnterpriseMsg('No DETECTED GitLab findings — sync seed first')
                  return
                }
                const r = await ScansApi.dismissGitlabVulnFinding(alert.id, {
                  dismissedReason: 'acceptable_risk',
                  dismissedComment: 'Wave 70 lab dismiss',
                })
                setEnterpriseMsg(`Dismissed ${alert.title || alert.id}: state=${r.state}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Dismiss GL vuln
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ScansApi.syncSecurityHotspots({
                  dryRun: false,
                  forceSeed: true,
                  projectKey: 'acme/demo',
                  limit: 6,
                })
                setEnterpriseMsg(
                  `Security Hotspots sync mode=${r.mode} upserted=${r.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Hotspots (seed)
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const s = await ScansApi.securityHotspotsSummary()
                const listed = await ScansApi.securityHotspots({ status: 'TO_REVIEW', limit: 5 })
                const sample = (listed.items || [])[0]
                setEnterpriseMsg(
                  `Hotspots toReview=${s.toReview ?? 0} total=${s.total ?? 0}` +
                    (sample ? ` · ${sample.ruleKey} (${sample.securityCategory})` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Hotspots inbox
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await ScansApi.securityHotspots({ status: 'TO_REVIEW', limit: 20 })
                const hotspot = (listed.items || [])[0]
                if (!hotspot) {
                  setEnterpriseMsg('No TO_REVIEW hotspots — sync seed first')
                  return
                }
                const r = await ScansApi.reviewSecurityHotspot(hotspot.id, {
                  resolution: 'SAFE',
                  comment: 'Wave 72 lab review',
                })
                setEnterpriseMsg(`Reviewed ${hotspot.ruleKey || hotspot.id}: status=${r.status} ${r.resolution}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Review hotspot SAFE
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ScansApi.syncSonarIssues({
                  dryRun: false,
                  forceSeed: true,
                  projectKey: 'acme/demo',
                  limit: 6,
                })
                setEnterpriseMsg(
                  `Sonar Issues sync mode=${r.mode} upserted=${r.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Sonar Issues (seed)
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const s = await ScansApi.sonarIssuesSummary()
                const listed = await ScansApi.sonarIssues({ status: 'OPEN', limit: 5 })
                const sample = (listed.items || [])[0]
                setEnterpriseMsg(
                  `Sonar Issues open=${s.open ?? 0} total=${s.total ?? 0}` +
                    (sample ? ` · ${sample.ruleKey} (${sample.issueType}/${sample.severity})` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sonar Issues inbox
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await ScansApi.sonarIssues({ status: 'OPEN', limit: 20 })
                const issue = (listed.items || [])[0]
                if (!issue) {
                  setEnterpriseMsg('No OPEN Sonar issues — sync seed first')
                  return
                }
                const r = await ScansApi.resolveSonarIssue(issue.id, {
                  resolution: 'FALSE_POSITIVE',
                  comment: 'Wave 74 lab resolve',
                })
                setEnterpriseMsg(`Resolved ${issue.ruleKey || issue.id}: status=${r.status} ${r.resolution}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Resolve Sonar issue FP
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await NotificationChannelsApi.runDigest('daily', { title: 'Manual daily' })
                digests.reload()
                setEnterpriseMsg(`Digest sent=${r.sent ?? 0}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Run daily digest
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ProgramOpsApi.expireSweep()
                setEnterpriseMsg(`Expire-sweep expired=${r.expired ?? 0} notified=${r.notified ?? 0}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Exception expire-sweep
          </button>
        </div>
        {digests.data ? (
          <p className="muted">Digests armed={String(digests.data.armed)}</p>
        ) : null}
        {licenses.data ? (
          <p className="muted">
            Licenses inventory: {licenses.data.count} ({licenses.data.deniedCount} denied)
          </p>
        ) : null}
        <div className="toolbar" style={{ marginTop: '0.5rem', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.licenseSummary()
                setEnterpriseMsg(`License summary risk=${r.risk} denied=${r.denied} review=${r.review}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            License summary
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.licenseViolations(25)
                setEnterpriseMsg(`License violations=${r.count ?? 0}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            License violations
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.licenseEvaluate({ licenses: ['MIT', 'GPL-3.0', 'SSPL-1.0'] })
                setEnterpriseMsg(`License evaluate passed=${r.passed} denied=${r.denied}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Evaluate sample licenses
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await AnalysisApi.licenseGraphSeed({})
                const g = await AnalysisApi.licenseGraph()
                setEnterpriseMsg(
                  `License graph: nodes=${g.nodeCount} edges=${g.edgeCount}` +
                    ` deps=${g.dependsOn} attrs=${g.attributedTo}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            License graph seed
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const a = await AnalysisApi.licenseAttribution({ limit: 50 })
                const q = await AnalysisApi.licenseGraphQuery({ license: 'GPL-3.0', depth: 2 })
                setEnterpriseMsg(
                  `Attribution=${a.count ?? 0} · GPL subgraph nodes=${q.nodeCount ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            License attribution
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.licenseGraphRebuild()
                setEnterpriseMsg(
                  `Graph rebuild: sboms=${r.sbomsParsed} packages=${r.packagesIndexed}` +
                    ` attrs=${r.attributionEdges}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Rebuild license graph
          </button>
        </div>
        <div className="toolbar" style={{ marginTop: '0.5rem', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.riskWeights()
                const w = r.weights || {}
                setEnterpriseMsg(
                  `Risk weights customized=${r.customized} kev=${w.kevBoost} public=${w.exposurePublic}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Risk weights
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.previewRiskWeights({
                  severity: 'HIGH',
                  exposure: 'PUBLIC',
                  kev: true,
                })
                setEnterpriseMsg(
                  `Risk preview proposed=${r.scoreProposed} current=${r.scoreCurrent} defaults=${r.scoreDefaults}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Risk weight preview
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.applyRiskWeightPreset('exploitFirst')
                setEnterpriseMsg(`Applied exploitFirst kev=${r.weights?.kevBoost}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Apply exploitFirst
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AnalysisApi.rescoreRiskWeights({ dryRun: true, limit: 20 })
                setEnterpriseMsg(`Rescore dry-run n=${r.count} raised=${r.raised} lowered=${r.lowered}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Rescore sample
          </button>
        </div>
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Agent policy packs</h2>
          <p>Installed EDR/agent coverage requirement packs (§8.6)</p>
        </div>
        {agentPolicies.data ? (
          <>
            <p className="muted">
              Policy dir: <code className="mono">{agentPolicies.data.policyDir}</code>
              {' · '}default pack: <code className="mono">{agentPolicies.data.defaultPack || '—'}</code>
            </p>
            {(agentPolicies.data.packs || []).length ? (
              <ul style={{ margin: 0, paddingLeft: '1.25rem' }}>
                {agentPolicies.data.packs.map((p) => (
                  <li key={p.name} className="muted">
                    <strong>{p.name}</strong> — {p.description || 'no description'}
                    {' '}({p.agentCount} agent{p.agentCount === 1 ? '' : 's'}, {(p.requiredAgents || []).length} required)
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted">No agent policy packs found on disk or classpath.</p>
            )}
          </>
        ) : (
          <p className="muted">Agent policy packs unavailable (authenticate first).</p>
        )}
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Ticketing</h2>
          <p>
            Jira / ServiceNow / local ticket refs from Findings → Ticket.
            Wave 24: inbound webhooks sync status + comment + assignee;
            outbound <code className="mono">POST /api/v1/integrations/tickets/&#123;key&#125;/comment</code>.
            Wave 66: custom-field maps (<code className="mono">finding.severity</code> →{' '}
            <code className="mono">customfield_XXXXX</code>), field sync dry-run, attachment stubs.
          </p>
        </div>
        <p className="muted">
          Optional env: <code className="mono">JIRA_URL</code>, <code className="mono">JIRA_USER</code>,
          <code className="mono"> JIRA_TOKEN</code>, <code className="mono">JIRA_PROJECT</code>
          {' · '}
          <code className="mono">SERVICENOW_INSTANCE</code>, <code className="mono">SERVICENOW_USER</code>,
          <code className="mono"> SERVICENOW_PASSWORD</code>
        </p>
        <div className="toolbar" style={{ marginTop: '0.5rem', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await JiraFieldMapsApi.create({
                  name: 'Severity → Jira',
                  sourcePath: 'finding.severity',
                  jiraFieldId: 'customfield_10010',
                  valueTransform: 'SEVERITY_TO_JIRA',
                  direction: 'BOTH',
                })
                setEnterpriseMsg(`Field map created ${r.id}: ${r.sourcePath} → ${r.jiraFieldId}`)
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Create field map
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await JiraFieldMapsApi.list()
                const preview = await JiraFieldMapsApi.preview({
                  values: { 'finding.severity': 'HIGH', 'finding.cveId': 'CVE-2024-0001' },
                })
                setEnterpriseMsg(
                  `Maps=${listed.count ?? 0} preview fields=${Object.keys(preview.fields || {}).length}` +
                    (preview.fields?.customfield_10010
                      ? ` · severity→${preview.fields.customfield_10010}`
                      : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            List / preview maps
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await JiraFieldMapsApi.syncFields('VS-DEMO66', {
                  dryRun: true,
                  values: { 'finding.severity': 'CRITICAL' },
                })
                setEnterpriseMsg(
                  `Field sync dry-run key=${r.ticketKey} fields=${Object.keys(r.fields || {}).length}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync fields (dry-run)
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await JiraFieldMapsApi.addAttachment('VS-DEMO66', {
                  filename: 'evidence-wave66.txt',
                  contentType: 'text/plain',
                  sizeBytes: 128,
                })
                setEnterpriseMsg(
                  `Attachment stub ${r.filename} mode=${r.mode} cue=${r.downloadCue || 'n/a'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Attachment stub
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await JiraFieldMapsApi.syncFieldCatalog({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `Field catalog sync mode=${r.mode} upserted=${r.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync field catalog
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const cat = await JiraFieldMapsApi.fieldCatalog({ q: 'severity', custom: true })
                setEnterpriseMsg(
                  `Catalog search: ${cat.count ?? 0} hits (custom=${cat.customCount ?? 0} system=${cat.systemCount ?? 0})`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Search field catalog
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await JiraFieldMapsApi.syncFieldCatalog({ forceSeed: true, dryRun: false })
                const maps = await JiraFieldMapsApi.list()
                const map = (maps.items || []).find((m) => m.jiraFieldId === 'customfield_10010')
                  || (maps.items || [])[0]
                if (!map) {
                  setEnterpriseMsg('No field maps — create one first')
                  return
                }
                const r = await JiraFieldMapsApi.bindFieldMap(map.id, {
                  jiraFieldId: map.jiraFieldId || 'customfield_10010',
                })
                setEnterpriseMsg(
                  `Bound map ${r.name}: ${r.jiraFieldId} ← ${r.catalogName} (${r.fieldType})`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Bind map→catalog
          </button>
        </div>
        {enterpriseMsg ? <p className="muted">{enterpriseMsg}</p> : null}
      </section>
    </>
  )
}
