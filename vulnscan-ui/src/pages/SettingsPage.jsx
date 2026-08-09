import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import {
  AnalysisApi,
  ApiTokensApi,
  AuthApi,
  BomApi,
  CnappApi,
  FindingsApi,
  JiraFieldMapsApi,
  ServiceNowFieldMapsApi,
  NotificationChannelsApi,
  OpsApi,
  PoliciesApi,
  ProgramOpsApi,
  RegistryProjectsApi,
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
  const [sessionMsg, setSessionMsg] = useState(null)
  const [currentSession, setCurrentSession] = useState(null)

  useEffect(() => {
    const token = params.get('token')
    if (!token) return
    // One-time callback handoff → storage, then strip query (Wave 93)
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

  useEffect(() => {
    if (!getSession().bearer?.startsWith('sso_')) {
      setCurrentSession(null)
      return
    }
    AuthApi.session()
      .then(setCurrentSession)
      .catch(() => setCurrentSession(null))
  }, [bearer, saved])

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
        subtitle="API key or SSO Bearer for this browser session. SSO callback handoff strips ?token= from the URL."
      />
      <ErrorBanner error={sso.error || notify.error} />
      <section className="panel">
        <div className="panel-head">
          <h2>Current SSO session</h2>
          <p>Wave 93 — relying-party session controls (not a full IdP product)</p>
        </div>
        {currentSession?.authenticated ? (
          <p className="muted">
            {currentSession.subject} · {currentSession.role} · {currentSession.protocol}
            {currentSession.expiresAt ? ` · expires ${currentSession.expiresAt}` : ''}
            {currentSession.fingerprint ? ` · ${currentSession.fingerprint}` : ''}
          </p>
        ) : (
          <p className="muted">No active <code className="mono">sso_*</code> session in this browser.</p>
        )}
        {sessionMsg ? <p className="muted">{sessionMsg}</p> : null}
        <div className="toolbar" style={{ gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await AuthApi.session()
                setCurrentSession(r)
                setSessionMsg(r.authenticated
                  ? `Session ok — ${r.subject} (${r.protocol})`
                  : 'No SSO session')
              } catch (e) {
                setSessionMsg(String(e.message || e))
              }
            }}
          >
            Refresh session
          </button>
          <button
            className="btn"
            type="button"
            disabled={!bearer?.startsWith('sso_')}
            onClick={async () => {
              try {
                await AuthApi.logout()
                setBearer('', { subject: '', role: '' })
                setTok('')
                setCurrentSession(null)
                setSessionMsg('Signed out — SSO session revoked')
              } catch (e) {
                setSessionMsg(String(e.message || e))
              }
            }}
          >
            Sign out
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await AuthApi.sessionsSync({ forceSeed: true, dryRun: false })
                const s = await AuthApi.sessionsSummary()
                setSessionMsg(
                  `SSO seed upserted=${sync.upserted}` +
                    ` · active=${s.active} revoked=${s.revoked} oidc=${s.oidc} saml=${s.saml}`,
                )
              } catch (e) {
                setSessionMsg(String(e.message || e))
              }
            }}
          >
            Seed SSO sessions
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await AuthApi.sessions({ active: true, limit: 10 })
                const first = (listed.items || []).find((i) => i.active)
                if (first) {
                  await AuthApi.sessionRevoke(first.id, { reason: 'settings-ui-revoke' })
                }
                const exp = await AuthApi.sessionsExport({ format: 'csv', limit: 5 })
                setSessionMsg(
                  `SSO sessions active listed=${listed.count}` +
                    (first ? ` · revoked ${first.subject}` : '') +
                    ` · export rows=${exp.count}`,
                )
              } catch (e) {
                setSessionMsg(String(e.message || e))
              }
            }}
          >
            SSO sessions
          </button>
        </div>
      </section>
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
          <p>Wave 57 + Wave 92 catalog — structural verify / persisted provenance (not Rekor/Fulcio)</p>
        </div>
        <div className="toolbar" style={{ gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await AnalysisApi.sigstoreSync({ forceSeed: true, dryRun: false })
                const listed = await AnalysisApi.sigstoreCatalog({ limit: 5 })
                const trusted = (listed.items || []).find((i) => i.name === 'trusted-gha')
                if (trusted) {
                  await AnalysisApi.sigstoreBind(trusted.id, { autoCreate: true })
                  await AnalysisApi.sigstoreEvaluate(trusted.id, {})
                }
                const s = await AnalysisApi.sigstoreSummary()
                setTokenMsg(
                  `Sigstore sync upserted=${sync.upserted}` +
                    ` · attestations=${s.attestations} runs=${s.verificationRuns}` +
                    ` pass=${s.lastPassed} fail=${s.lastFailed}`,
                )
              } catch (err) {
                setTokenMsg(err.message || String(err))
              }
            }}
          >
            Sync Sigstore catalog
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const exp = await AnalysisApi.sigstoreExport({ format: 'csv', limit: 10 })
                const evals = await AnalysisApi.sigstoreEvaluations({ limit: 5 })
                setTokenMsg(
                  `Sigstore export rows=${exp.count} · evaluations=${evals.count}`,
                )
              } catch (err) {
                setTokenMsg(err.message || String(err))
              }
            }}
          >
            Sigstore export
          </button>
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
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    const r = await BomApi.dtTeamsSync({ forceSeed: true, dryRun: false })
                    const listed = await BomApi.dtTeams({ limit: 1 })
                    const first = (listed.items || [])[0]
                    if (first) {
                      await BomApi.dtTeamBind(first.id, { localGroup: 'appsec-reviewers' })
                    }
                    const acl = await BomApi.dtAclSeed({ dryRun: false })
                    setEnterpriseMsg(
                      `DT teams upserted=${r.upserted ?? 0} · ACL seeded=${acl.upserted ?? 0}`,
                    )
                  } catch (e) {
                    setEnterpriseMsg(String(e.message || e))
                  }
                }}
              >
                Sync DT teams + ACL
              </button>
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    await BomApi.dtNotificationsSync({ forceSeed: true, dryRun: false })
                    const p = await BomApi.dtNotificationsPreview({ dryRun: true, limit: 5 })
                    const s = await BomApi.dtTeamsSummary()
                    setEnterpriseMsg(
                      `DT notify preview=${p.previewed ?? 0} · teams=${s.teams} aclProjects=${s.projectsWithAcl} rules=${s.notificationRules}`,
                    )
                  } catch (e) {
                    setEnterpriseMsg(String(e.message || e))
                  }
                }}
              >
                DT notify preview
              </button>
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    const r = await FindingsApi.faradayWorkspacesSync({
                      forceSeed: true,
                      dryRun: false,
                      syncHosts: true,
                    })
                    const listed = await FindingsApi.faradayWorkspaces({ limit: 1 })
                    const first = (listed.items || [])[0]
                    if (first) {
                      await FindingsApi.faradayWorkspaceBind(first.id, { autoCreate: true })
                    }
                    setEnterpriseMsg(
                      `Faraday workspaces upserted=${r.upserted ?? 0}` +
                        (first ? ` · bound ${first.name}` : ''),
                    )
                  } catch (e) {
                    setEnterpriseMsg(String(e.message || e))
                  }
                }}
              >
                Sync Faraday workspaces
              </button>
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    const exp = await FindingsApi.faradayExportMapped({ dryRun: false, limit: 5 })
                    const imp = await FindingsApi.faradayImportMapped({
                      dryRun: false,
                      forceSeed: true,
                      limit: 5,
                    })
                    const s = await FindingsApi.faradayWorkspacesSummary()
                    setEnterpriseMsg(
                      `Faraday export=${exp.exported ?? 0} import=${imp.imported ?? 0}` +
                        ` · ws=${s.workspaces} hosts=${s.hosts} bound=${s.bound}`,
                    )
                  } catch (e) {
                    setEnterpriseMsg(String(e.message || e))
                  }
                }}
              >
                Faraday export/import mapped
              </button>
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    await FindingsApi.faradayWorkspacesSync({
                      forceSeed: true,
                      dryRun: false,
                      syncHosts: false,
                    })
                    const seed = await FindingsApi.faradayWorkspaceAclSeed({
                      dryRun: false,
                      forceSeed: true,
                    })
                    const listed = await FindingsApi.faradayWorkspaces({ limit: 1 })
                    const first = (listed.items || [])[0]
                    let evalMsg = ''
                    if (first) {
                      const allow = await FindingsApi.faradayWorkspaceAclEvaluate(first.id, {
                        subject: 'faraday-lead',
                        action: 'MANAGE',
                      })
                      const deny = await FindingsApi.faradayWorkspaceAclEvaluate(first.id, {
                        subject: 'observer',
                        action: 'MANAGE',
                      })
                      evalMsg = ` · eval ${allow.decision}/${deny.decision}`
                    }
                    const s = await FindingsApi.faradayWorkspaceAclSummary()
                    setEnterpriseMsg(
                      `Faraday ACL seeded=${seed.upserted ?? 0} members=${s.members ?? 0}` +
                        ` withAcl=${s.withAcl ?? 0}${evalMsg}`,
                    )
                  } catch (e) {
                    setEnterpriseMsg(String(e.message || e))
                  }
                }}
              >
                Faraday workspace ACL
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
                const sync = await PoliciesApi.opaPacksSync({ forceSeed: true, dryRun: false })
                const listed = await PoliciesApi.opaPacks({ limit: 10 })
                const s = await PoliciesApi.opaPacksSummary()
                setEnterpriseMsg(
                  `OPA packs sync upserted=${sync.upserted} catalog=${listed.count}` +
                    ` · bound=${s.bound} decisions=${s.decisions}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync OPA packs
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const packs = await PoliciesApi.opaPacks({ limit: 5 })
                const first = (packs.items || [])[0]
                if (first?.id) {
                  await PoliciesApi.opaPackEvaluate(first.id, {
                    findings: [
                      { title: 'Lab CRITICAL', severity: 'CRITICAL', category: 'SAST' },
                    ],
                  })
                }
                const d = await PoliciesApi.opaDecisions({ limit: 5 })
                const s = await PoliciesApi.opaPacksSummary()
                setEnterpriseMsg(
                  `OPA decisions=${d.count} failed=${s.failed} passed=${s.passed}` +
                    ` · latest=${(d.items || [])[0]?.packName || 'n/a'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            OPA decisions
          </button>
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
                const proj = await PoliciesApi.semgrepAppProjectsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const pol = await PoliciesApi.semgrepAppPoliciesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.semgrepAppProjects({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.semgrepAppProjectBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Semgrep App projects=${proj.upserted ?? 0} policies=${pol.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Semgrep App
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.semgrepAppPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 5,
                  bindApps: true,
                })
                const s = await PoliciesApi.semgrepAppSummary()
                setEnterpriseMsg(
                  `Semgrep App pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · projects=${s.projects} policiesPulled=${s.policiesPulled}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Semgrep App pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ts = await PoliciesApi.nucleiCloudTemplatesetsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const tpl = await PoliciesApi.nucleiCloudTemplatesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.nucleiCloudTemplatesets({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.nucleiCloudTemplatesetBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Nuclei Cloud sets=${ts.upserted ?? 0} templates=${tpl.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Nuclei Cloud
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.nucleiCloudPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 5,
                  bindApps: true,
                })
                const s = await PoliciesApi.nucleiCloudSummary()
                setEnterpriseMsg(
                  `Nuclei Cloud pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · sets=${s.templatesets} localCloud=${s.localCloudSource}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Nuclei Cloud pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const plans = await PoliciesApi.zapAfPlansSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const ctx = await PoliciesApi.zapAfContextsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.zapAfPlans({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.zapAfPlanBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `ZAP Hub plans=${plans.upserted ?? 0} contexts=${ctx.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync ZAP Hub
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.zapAfPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 5,
                  bindApps: true,
                })
                const s = await PoliciesApi.zapAfSummary()
                setEnterpriseMsg(
                  `ZAP Hub pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · plans=${s.plans} localHub=${s.localZapHubSource}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            ZAP Hub pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const packs = await PoliciesApi.checkovCloudPacksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const pol = await PoliciesApi.checkovCloudPoliciesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.checkovCloudPacks({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.checkovCloudPackBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Checkov Cloud packs=${packs.upserted ?? 0} policies=${pol.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Checkov Cloud
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.checkovCloudPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 5,
                  bindApps: true,
                })
                const s = await PoliciesApi.checkovCloudSummary()
                setEnterpriseMsg(
                  `Checkov Cloud pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · packs=${s.packs} localBC=${s.localBridgecrewSource}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Checkov Cloud pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ecos = await PoliciesApi.osvFeedEcosystemsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const adv = await PoliciesApi.osvFeedAdvisoriesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.osvFeedEcosystems({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.osvFeedEcosystemBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `OSV feeds eco=${ecos.upserted ?? 0} advisories=${adv.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync OSV feeds
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.osvFeedPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 5,
                  bindApps: true,
                })
                const s = await PoliciesApi.osvFeedSummary()
                setEnterpriseMsg(
                  `OSV pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · eco=${s.ecosystems} cache=${s.localAdvisoryCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            OSV pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const feeds = await PoliciesApi.threatIntelFeedsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const entries = await PoliciesApi.threatIntelEntriesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.threatIntelFeeds({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.threatIntelFeedBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `EPSS/KEV feeds=${feeds.upserted ?? 0} entries=${entries.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync EPSS/KEV
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.threatIntelPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 8,
                  bindApps: true,
                })
                const s = await PoliciesApi.threatIntelSummary()
                setEnterpriseMsg(
                  `EPSS/KEV pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · kev=${s.kevEntries} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            EPSS/KEV pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const docs = await PoliciesApi.openVexDocumentsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const stmts = await PoliciesApi.openVexStatementsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.openVexDocuments({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.openVexDocumentBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `OpenVEX docs=${docs.upserted ?? 0} statements=${stmts.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync OpenVEX
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.openVexPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 5,
                  bindApps: true,
                })
                const s = await PoliciesApi.openVexSummary()
                setEnterpriseMsg(
                  `OpenVEX pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · docs=${s.documents} statements=${s.statements}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            OpenVEX pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ev = await PoliciesApi.openVexArt20Evidence({
                  forceSeed: true,
                  dryRun: true,
                })
                const e = ev.craArt20Evidence || ev
                setEnterpriseMsg(
                  `OpenVEX→Art.20 wave=${e.wave} mapped=${e.mappedObligations ?? 0}` +
                    ` statements=${e.actionableStatements ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            OpenVEX→Art.20
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const lists = await PoliciesApi.spdxListsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const licenses = await PoliciesApi.spdxLicensesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.spdxLists({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.spdxListBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `SPDX lists=${lists.upserted ?? 0} licenses=${licenses.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync SPDX licenses
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.spdxPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.spdxSummary()
                setEnterpriseMsg(
                  `SPDX pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · lists=${s.lists} licenses=${s.licenses} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            SPDX pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const mirrors = await PoliciesApi.trivyMirrorsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const advisories = await PoliciesApi.trivyAdvisoriesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.trivyMirrors({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.trivyMirrorBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Trivy DB mirrors=${mirrors.upserted ?? 0} advisories=${advisories.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Trivy DB
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.trivyPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.trivySummary()
                setEnterpriseMsg(
                  `Trivy DB pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · mirrors=${s.mirrors} advisories=${s.advisories} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Trivy DB pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const feeds = await PoliciesApi.euvdFeedsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const advisories = await PoliciesApi.euvdAdvisoriesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.euvdFeeds({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.euvdFeedBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `EUVD feeds=${feeds.upserted ?? 0} advisories=${advisories.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync EUVD
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.euvdPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.euvdSummary()
                setEnterpriseMsg(
                  `EUVD pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · feeds=${s.feeds} advisories=${s.advisories} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            EUVD pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const syncRaw = await PoliciesApi.euvdEnrichmentsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const sync = syncRaw.euvdEnrichment ?? syncRaw
                const sRaw = await PoliciesApi.euvdEnrichmentSummary()
                const s = sRaw.euvdEnrichment ?? sRaw
                setEnterpriseMsg(
                  `EUVD enrich sync matched=${sync.enrich?.matched ?? 0}` +
                    ` · total=${s.matched ?? 0} cache=${s.localCache ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync EUVD enrichments
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const enrichRaw = await PoliciesApi.euvdEnrichFindings({
                  dryRun: false,
                  limit: 50,
                })
                const enrich = enrichRaw.euvdEnrichment ?? enrichRaw
                const rRaw = await PoliciesApi.euvdEnrichmentReadiness()
                const r = rRaw.euvdEnrichment ?? rRaw
                setEnterpriseMsg(
                  `EUVD enrich matched=${enrich.matched ?? 0} scanned=${enrich.scanned ?? 0}` +
                    ` · ready=${r.ready ?? false}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Enrich findings with EUVD
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const mirrors = await PoliciesApi.grypeMirrorsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const advisories = await PoliciesApi.grypeAdvisoriesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.grypeMirrors({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.grypeMirrorBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Grype DB mirrors=${mirrors.upserted ?? 0} advisories=${advisories.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Grype DB
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.grypePullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.grypeSummary()
                setEnterpriseMsg(
                  `Grype DB pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · mirrors=${s.mirrors} advisories=${s.advisories} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Grype DB pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const configs = await PoliciesApi.gitleaksConfigsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const rules = await PoliciesApi.gitleaksRulesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.gitleaksConfigs({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.gitleaksConfigBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Gitleaks configs=${configs.upserted ?? 0} rules=${rules.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Gitleaks
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.gitleaksPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.gitleaksSummary()
                setEnterpriseMsg(
                  `Gitleaks pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · configs=${s.configs} rules=${s.rules} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Gitleaks pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sources = await PoliciesApi.trufflehogSourcesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const detectors = await PoliciesApi.trufflehogDetectorsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.trufflehogSources({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.trufflehogSourceBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `TruffleHog sources=${sources.upserted ?? 0} detectors=${detectors.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync TruffleHog
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.trufflehogPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.trufflehogSummary()
                setEnterpriseMsg(
                  `TruffleHog pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · sources=${s.sources} detectors=${s.detectors} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            TruffleHog pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const catalogs = await PoliciesApi.syftCatalogsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const packages = await PoliciesApi.syftPackagesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.syftCatalogs({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.syftCatalogBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Syft catalogs=${catalogs.upserted ?? 0} packages=${packages.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Syft
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.syftPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.syftSummary()
                setEnterpriseMsg(
                  `Syft pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · catalogs=${s.catalogs} packages=${s.packages} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Syft pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const catalogs = await PoliciesApi.chainguardCatalogsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const images = await PoliciesApi.chainguardImagesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.chainguardCatalogs({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.chainguardCatalogBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Chainguard catalogs=${catalogs.upserted ?? 0} images=${images.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Chainguard
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.chainguardPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.chainguardSummary()
                setEnterpriseMsg(
                  `Chainguard pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · catalogs=${s.catalogs} images=${s.images} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Chainguard pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const benchmarks = await PoliciesApi.kubeBenchBenchmarksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const controls = await PoliciesApi.kubeBenchControlsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.kubeBenchBenchmarks({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.kubeBenchBenchmarkBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `kube-bench benchmarks=${benchmarks.upserted ?? 0} controls=${controls.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync kube-bench
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.kubeBenchPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.kubeBenchSummary()
                setEnterpriseMsg(
                  `kube-bench pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · benchmarks=${s.benchmarks} controls=${s.controls} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            kube-bench pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const suites = await PoliciesApi.kubeHunterSuitesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const vulns = await PoliciesApi.kubeHunterVulnsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.kubeHunterSuites({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.kubeHunterSuiteBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `kube-hunter suites=${suites.upserted ?? 0} vulns=${vulns.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync kube-hunter
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.kubeHunterPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.kubeHunterSummary()
                setEnterpriseMsg(
                  `kube-hunter pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · suites=${s.suites} vulns=${s.vulns} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            kube-hunter pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ev = await PoliciesApi.kubeHunterArt21Evidence({
                  forceSeed: true,
                  dryRun: true,
                })
                const e = ev.nis2Art21Evidence || ev
                setEnterpriseMsg(
                  `kube-hunter→Art.21 wave=${e.wave} mapped=${e.mappedMeasures ?? 0}` +
                    ` failed=${e.failedControls ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            kube-hunter→Art.21
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const providers = await PoliciesApi.prowlerProvidersSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const checks = await PoliciesApi.prowlerChecksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.prowlerProviders({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.prowlerProviderBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Prowler providers=${providers.upserted ?? 0} checks=${checks.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Prowler
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.prowlerPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.prowlerSummary()
                setEnterpriseMsg(
                  `Prowler pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · providers=${s.providers} checks=${s.checks} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Prowler pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const policies = await PoliciesApi.cosignPoliciesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const keys = await PoliciesApi.cosignKeysSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.cosignPolicies({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.cosignPolicyBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Cosign policies=${policies.upserted ?? 0} keys=${keys.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Cosign
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.cosignPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.cosignSummary()
                setEnterpriseMsg(
                  `Cosign pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · policies=${s.policies} keys=${s.keys} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Cosign pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const packs = await PoliciesApi.falcoPacksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const rules = await PoliciesApi.falcoRulesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.falcoPacks({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.falcoPackBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Falco packs=${packs.upserted ?? 0} rules=${rules.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Falco
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.falcoPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.falcoSummary()
                setEnterpriseMsg(
                  `Falco pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · packs=${s.packs} rules=${s.rules} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Falco pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ev = await PoliciesApi.falcoArt21Evidence({
                  forceSeed: true,
                  dryRun: true,
                })
                const e = ev.nis2Art21Evidence || ev
                setEnterpriseMsg(
                  `Falco→Art.21 wave=${e.wave} mapped=${e.mappedMeasures ?? 0}` +
                    ` failed=${e.failedControls ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Falco→Art.21
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const packs = await PoliciesApi.kyvernoPacksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const rules = await PoliciesApi.kyvernoRulesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.kyvernoPacks({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.kyvernoPackBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Kyverno packs=${packs.upserted ?? 0} rules=${rules.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Kyverno
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.kyvernoPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.kyvernoSummary()
                setEnterpriseMsg(
                  `Kyverno pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · packs=${s.packs} rules=${s.rules} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Kyverno pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const configs = await PoliciesApi.hadolintConfigsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const rules = await PoliciesApi.hadolintRulesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.hadolintConfigs({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.hadolintConfigBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Hadolint configs=${configs.upserted ?? 0} rules=${rules.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Hadolint
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.hadolintPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.hadolintSummary()
                setEnterpriseMsg(
                  `Hadolint pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · configs=${s.configs} rules=${s.rules} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Hadolint pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const benchmarks = await PoliciesApi.dockleBenchmarksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const checks = await PoliciesApi.dockleChecksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.dockleBenchmarks({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.dockleBenchmarkBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Dockle benchmarks=${benchmarks.upserted ?? 0} checks=${checks.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Dockle
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.docklePullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.dockleSummary()
                setEnterpriseMsg(
                  `Dockle pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · benchmarks=${s.benchmarks} checks=${s.checks} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Dockle pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const packs = await PoliciesApi.terrascanPacksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const policies = await PoliciesApi.terrascanPoliciesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.terrascanPacks({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.terrascanPackBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Terrascan packs=${packs.upserted ?? 0} policies=${policies.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Terrascan
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.terrascanPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.terrascanSummary()
                setEnterpriseMsg(
                  `Terrascan pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · packs=${s.packs} policies=${s.policies} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Terrascan pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const packs = await PoliciesApi.kicsPacksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const queries = await PoliciesApi.kicsQueriesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.kicsPacks({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.kicsPackBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `KICS packs=${packs.upserted ?? 0} queries=${queries.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync KICS
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.kicsPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.kicsSummary()
                setEnterpriseMsg(
                  `KICS pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · packs=${s.packs} queries=${s.queries} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            KICS pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const fws = await PoliciesApi.kubescapeFrameworksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const ctrls = await PoliciesApi.kubescapeControlsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.kubescapeFrameworks({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.kubescapeFrameworkBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Kubescape frameworks=${fws.upserted ?? 0} controls=${ctrls.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Kubescape
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.kubescapePullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.kubescapeSummary()
                setEnterpriseMsg(
                  `Kubescape pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · frameworks=${s.frameworks} controls=${s.controls} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Kubescape pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const products = await PoliciesApi.craProductsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const obligations = await PoliciesApi.craObligationsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `CRA/NIS2 products=${products.upserted ?? 0} obligations=${obligations.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CRA/NIS2
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.nis2AuthorityPacksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `NIS2 authority packs upserted=${sync.authorityPack?.upserted ?? 0}` +
                    ` incidents=${sync.authorityPack?.incidentsEnsured ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync NIS2 authority packs
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const gen = await PoliciesApi.nis2AuthorityPackGenerate({
                  packType: 'FULL',
                  dryRun: false,
                })
                const r = await PoliciesApi.nis2AuthorityPackReadiness()
                setEnterpriseMsg(
                  `NIS2 authority packs generated=${gen.authorityPack?.generated ?? 0}` +
                    ` · readiness=${r.authorityPack?.scorePercent ?? '?'}%`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Generate NIS2 authority pack
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await PoliciesApi.craProducts({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.craProductBind(first.id, { autoCreate: true })
                  await PoliciesApi.craObligationsEvaluate({ productId: first.id })
                  await PoliciesApi.craEvidenceGenerate({
                    productId: first.id,
                    packType: 'AUDITOR',
                    dryRun: false,
                  })
                }
                const readiness = await PoliciesApi.craReadiness()
                setEnterpriseMsg(
                  `CRA readiness ${readiness.scorePercent ?? 0}%` +
                    (first ? ` · ${first.name}` : '') +
                    ` · gaps=${readiness.gapCount ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            CRA readiness / evidence
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craTransparencySync({
                  forceSeed: true,
                  dryRun: false,
                })
                const t = sync.transparency ?? sync
                setEnterpriseMsg(
                  `CRA transparency synced products=${t.productsUpserted ?? 0}` +
                    ` · org=${t.config?.orgName ?? '—'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CRA transparency
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const policy = await PoliciesApi.craTransparencyDisclosurePolicy()
                const t = policy.transparency ?? policy
                setEnterpriseMsg(
                  `CRA disclosure ${t.orgName ?? '—'} · ack=${t.acknowledgeHours ?? 24}h` +
                    ` · fix=${t.criticalFixHours ?? 72}h · channels=${(t.reporterChannels || []).length}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Show disclosure policy
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craDossierSync({ forceSeed: true, dryRun: false })
                const d = sync.dossier ?? sync
                setEnterpriseMsg(
                  `CRA dossiers synced upserted=${d.dossiersUpserted ?? 0}` +
                    ` · products=${d.productsUpserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CRA dossiers
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await PoliciesApi.craDossierSync({ forceSeed: true, dryRun: false })
                const gen = await PoliciesApi.craDossierGenerate({ dryRun: false })
                const ready = await PoliciesApi.craDossierReadiness()
                const g = gen.dossier ?? gen
                const r = ready.dossier ?? ready
                setEnterpriseMsg(
                  `CRA dossier generated=${g.generated ?? 0}` +
                    ` · readiness=${r.scorePercent ?? 0}% · gaps=${r.gapCount ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Generate CRA dossier
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craDocSync({ forceSeed: true, dryRun: false })
                const d = sync.doc ?? sync
                setEnterpriseMsg(
                  `CRA DoC synced upserted=${d.docsUpserted ?? 0}` +
                    ` · products=${d.productsUpserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CRA DoC
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const gen = await PoliciesApi.craDocGenerate({ dryRun: false })
                const ready = await PoliciesApi.craDocReadiness()
                const g = gen.doc ?? gen
                const r = ready.doc ?? ready
                setEnterpriseMsg(
                  `CRA DoC generated=${g.generated ?? 0}` +
                    ` · readiness=${r.scorePercent ?? 0}% · signed=${r.signed ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Generate CRA DoC
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craPublicDocSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.publicDoc ?? sync
                setEnterpriseMsg(
                  `Public DoCs synced upserted=${s.upserted ?? 0}` +
                    ` · products=${(s.seedProducts || []).join(', ') || '—'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync public DoCs
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pub = await PoliciesApi.craPublicDocPublish({ dryRun: false })
                const summary = await PoliciesApi.craPublicDocSummary()
                const p = pub.publicDoc ?? pub
                const sm = summary.publicDoc ?? summary
                setEnterpriseMsg(
                  `CRA DoC published=${p.published ?? 0}` +
                    ` · total=${sm.published ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Publish CRA DoC
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craPublicRiskClassSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.publicRiskClass ?? sync
                setEnterpriseMsg(
                  `Public risk-classes synced upserted=${s.upserted ?? 0}` +
                    ` · products=${(s.seedProducts || []).join(', ') || '—'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync public risk-classes
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pub = await PoliciesApi.craPublicRiskClassPublish({ dryRun: false })
                const summary = await PoliciesApi.craPublicRiskClassSummary()
                const p = pub.publicRiskClass ?? pub
                const sm = summary.publicRiskClass ?? summary
                setEnterpriseMsg(
                  `CRA risk-class published=${p.published ?? 0}` +
                    ` · total=${sm.published ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Publish CRA risk-class
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craPublicSbomSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.publicSbom ?? sync
                setEnterpriseMsg(
                  `Public SBOMs synced upserted=${s.upserted ?? 0}` +
                    ` · products=${(s.seedProducts || []).join(', ') || '—'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync public SBOMs
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pub = await PoliciesApi.craPublicSbomPublish({ dryRun: false })
                const summary = await PoliciesApi.craPublicSbomSummary()
                const p = pub.publicSbom ?? pub
                const sm = summary.publicSbom ?? summary
                setEnterpriseMsg(
                  `CRA SBOM published=${p.published ?? 0}` +
                    ` · total=${sm.published ?? 0} · components=${sm.totalComponents ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Publish CRA SBOM
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ev = await PoliciesApi.craSupportWatchEvaluate({
                  forceSeed: true,
                  dryRun: false,
                })
                const sw = ev.supportWatch ?? ev
                setEnterpriseMsg(
                  `CRA support watches evaluated=${sw.watchesCreated ?? 0}` +
                    ` · products=${sw.productsScanned ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Evaluate support watches
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const dig = await PoliciesApi.craSupportWatchDigest({ dryRun: true })
                const sw = dig.supportWatch ?? dig
                setEnterpriseMsg(
                  `Support watch digest (dry-run) open=${sw.openCount ?? 0}` +
                    ` · ${sw.digest?.subject ?? sw.cue ?? 'planned payload'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Support watch digest
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craPublicIndexSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.publicIndex ?? sync
                setEnterpriseMsg(
                  `Public transparency index indexed=${s.indexed ?? 0}` +
                    ` · sboms=${s.publishedSboms ?? 0} · docs=${s.publishedDocs ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync public transparency index
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craPublicPortalSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.publicPortal ?? sync
                setEnterpriseMsg(
                  `CRA public portal meta products=${s.counts?.products ?? 0}` +
                    ` · sboms=${s.counts?.publishedSboms ?? 0} · docs=${s.counts?.publishedDocs ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CRA public portal
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const deepen = await PoliciesApi.craSupportWatchDigestDeepen({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = deepen.supportWatchDigest ?? deepen
                setEnterpriseMsg(
                  `Support-watch digest deepen open=${s.digest?.openCount ?? 0}` +
                    ` · sent=${s.digest?.sent ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Support-watch digest deepen
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.nis2AuthorityCapsuleSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.authorityCapsule ?? sync
                setEnterpriseMsg(
                  `NIS2 authority capsule sync sealed=${s.sealed ?? 0}` +
                    ` · packs=${s.packsEnsured ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync NIS2 authority capsules
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craRiskClassSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.craRiskClass ?? sync
                setEnterpriseMsg(
                  `CRA risk-class sync upserted=${s.upserted ?? 0}` +
                    ` · classified=${s.classified ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CRA risk-class catalog
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await PoliciesApi.cvdIntakeSync({ forceSeed: true, dryRun: false })
                const evalRes = await PoliciesApi.cvdTriageEvaluate({ dryRun: false })
                const s = evalRes.cvdTriage ?? evalRes
                setEnterpriseMsg(
                  `CVD triage evaluated=${s.evaluated ?? 0}` +
                    ` · spam=${s.spamMarked ?? 0} · dup=${s.duplicateMarked ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Evaluate CVD intake triage
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.doraCapsuleSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.doraCapsule ?? sync
                setEnterpriseMsg(
                  `DORA capsule sync sealed=${s.sealed ?? 0}` +
                    ` · packs=${s.packsEnsured ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync DORA supervisory capsules
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const gen = await PoliciesApi.euAuditorBundleGenerate({ dryRun: false })
                const s = gen.euBundle ?? gen
                setEnterpriseMsg(
                  `EU auditor bundle ${String(s.remoteId || s.id || '').slice(0, 16)}` +
                    ` · status ${s.status ?? 'READY'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Generate EU auditor bundle
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craPublicRiskClassSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.publicRiskClass ?? sync
                setEnterpriseMsg(
                  `Public risk-classes published=${s.published ?? 0}` +
                    ` · upserted=${s.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync public risk-classes
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const seal = await PoliciesApi.euBundleCapsuleSeal({ dryRun: false })
                const s = seal.euBundleCapsule ?? seal
                setEnterpriseMsg(
                  `Bundle capsule sealed=${s.sealed ?? false}` +
                    ` · link ${s.link?.status ?? '—'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Seal EU bundle capsule
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const refresh = await PoliciesApi.euSlaBoardRefresh({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = refresh.euSlaBoard ?? refresh
                setEnterpriseMsg(
                  `SLA board refreshed · score ${s.scoreCue ?? '—'}` +
                    ` · snapshots=${s.snapshots ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Refresh EU SLA board
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ev = await PoliciesApi.euSlaAlertsEvaluate({
                  forceSeed: true,
                  dryRun: false,
                })
                const a = ev.euSlaAlerts ?? ev
                setEnterpriseMsg(
                  `SLA board alerts evaluated · created=${a.alertsCreated ?? 0}` +
                    ` · open=${a.items?.length ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Evaluate SLA board alerts
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.euSlaAlertsSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const a = sync.euSlaAlerts ?? sync
                setEnterpriseMsg(
                  `SLA board alerts synced · seeded=${a.seeded ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync SLA board alerts
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const dig = await PoliciesApi.euSlaAlertsDigest({})
                const d = dig.euSlaAlerts ?? dig
                setEnterpriseMsg(
                  `SLA board alerts digest · open=${d.openCount ?? 0}` +
                    ` · dryRun=${d.dryRun ?? true}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Digest SLA board alerts
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.csafPublicIndexSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.csafPublicIndex ?? sync
                setEnterpriseMsg(
                  `CSAF public index published=${s.published ?? 0}` +
                    ` · upserted=${s.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CSAF public advisories
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.craPublicDossierExcerptSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.publicDossierExcerpt ?? sync
                setEnterpriseMsg(
                  `Public dossier excerpts synced upserted=${s.upserted ?? 0}` +
                    ` · sections=${(s.sectionCodes || []).join(', ') || '—'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync public dossier excerpts
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pub = await PoliciesApi.craPublicDossierExcerptPublish({ dryRun: false })
                const summary = await PoliciesApi.craPublicDossierExcerptSummary()
                const p = pub.publicDossierExcerpt ?? pub
                const sm = summary.publicDossierExcerpt ?? summary
                setEnterpriseMsg(
                  `Public dossiers published=${p.published ?? 0}` +
                    ` · products=${sm.productsWithExcerpts ?? 0} · total=${sm.published ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Publish public dossiers
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const plan = await PoliciesApi.airgapBundlePlan({
                  dryRun: true,
                  forceSeed: true,
                })
                const sync = await PoliciesApi.airgapBundleSync({
                  dryRun: false,
                  forceSeed: true,
                  domains: ['kubescape', 'gitleaks', 'trivy-db'],
                })
                const exported = await PoliciesApi.airgapBundleExport()
                const s = await PoliciesApi.airgapSummary()
                setEnterpriseMsg(
                  `Air-gap plan=${plan.count ?? 0} sync ok=${sync.succeeded ?? 0}` +
                    ` fail=${sync.failed ?? 0} · ready=${s.ready ?? 0} missing=${s.missing ?? 0}` +
                    (exported.exportedAt ? ` · exported` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Air-gap bundle sync
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const signed = await PoliciesApi.airgapBundleExportSigned()
                const back = await PoliciesApi.airgapBundleImportSigned({
                  manifest: signed.manifest,
                  signature: signed.signature,
                  publicKeyPem: signed.publicKeyPem,
                  keyId: signed.keyId,
                })
                setEnterpriseMsg(
                  `Air-gap signed bundle ${signed.algorithm ?? 'ED25519'}` +
                    ` hash=${String(signed.manifestHash ?? '').slice(0, 12)}…` +
                    ` keyId=${signed.keyId ?? '?'} domains=${signed.domainCount ?? 0}` +
                    ` · re-import verified=${back.verified ? 'yes' : 'no'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Air-gap export signed bundle
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const f = await PoliciesApi.airgapFreshness()
                const stalest = (f.domains || [])
                  .filter((d) => d.freshnessStatus === 'STALE')
                  .map((d) => d.domain)
                  .slice(0, 3)
                setEnterpriseMsg(
                  `Air-gap freshness fresh=${f.freshCount ?? 0}` +
                    ` stale=${f.openStaleCount ?? 0} missing=${f.missingCount ?? 0}` +
                    (stalest.length ? ` · stale: ${stalest.join(', ')}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Air-gap freshness
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const v = await PoliciesApi.airgapDarkSiteValidate({})
                const failed = (v.stepResults || [])
                  .filter((s) => !s.ok)
                  .map((s) => s.id)
                setEnterpriseMsg(
                  `Dark-site validate passed=${v.passed ?? 0}/${(v.stepResults || []).length}` +
                    ` overall=${v.overallPass ? 'PASS' : 'FAIL'}` +
                    (failed.length ? ` · blocked: ${failed.join(', ')}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Air-gap dark-site validate
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const stored = await PoliciesApi.airgapWarehouseStore()
                const diff = await PoliciesApi.airgapWarehouseDiff()
                const rollback = diff.rollbackAvailable
                  ? await PoliciesApi.airgapWarehouseRollback({ dryRun: true })
                  : null
                setEnterpriseMsg(
                  `Warehouse stored hash=${String(stored.manifestHash ?? '').slice(0, 12)}…` +
                    ` · changed=${diff.hashChanged ? 'yes' : 'no'}` +
                    (rollback
                      ? ` · rollback dry-run to ${String(rollback.rolledBackTo ?? '').slice(0, 12)}…` +
                        ` verified=${rollback.verified ? 'yes' : 'no'}`
                      : ' · no previous bundle to roll back to'),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Air-gap warehouse rollback
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pin = await PoliciesApi.airGapTrustRootsPinSession()
                const roots = await PoliciesApi.airGapTrustRootsSummary()
                const receipt = await PoliciesApi.airGapTransferReceipt({ dryRun: false, forceExport: true })
                const list = await PoliciesApi.airGapTransferReceipts?.({ limit: 5 }).catch(() => null)
                setEnterpriseMsg(
                  `Air-gap trust pin keyId=${pin.keyId ?? '?'} registered=${pin.registered ? 'yes' : 'no'}` +
                    ` · roots active=${roots.active ?? roots.total ?? '—'}` +
                    ` · receipt recorded=${receipt.recorded ? 'yes' : 'no'}` +
                    ` hash=${String(receipt.manifestHash ?? '').slice(0, 12)}…` +
                    (list?.items ? ` · receipts=${list.items.length}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Air-gap trust pin + receipt
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const devices = await PoliciesApi.firmwareSbomDevicesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const suppliers = await PoliciesApi.firmwareSbomSuppliersSync({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `Firmware SBOMs devices=${devices.firmwareSbom?.upserted ?? 0}` +
                    ` suppliers=${suppliers.firmwareSbom?.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync firmware SBOMs
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.firmwareSbomPullMapped({
                  forceSeed: true,
                  dryRun: false,
                  bindApps: true,
                })
                const evidence = await PoliciesApi.firmwareSbomEvidence()
                const s = await PoliciesApi.firmwareSbomSummary()
                setEnterpriseMsg(
                  `Firmware merge merged=${pull.firmwareSbom?.merged ?? 0}` +
                    ` bound=${pull.firmwareSbom?.bound ?? 0}` +
                    ` · devices=${s.firmwareSbom?.devices ?? 0}` +
                    ` conflicts=${s.firmwareSbom?.conflicts ?? 0}` +
                    ` · evidence wave=${evidence.firmwareSbom?.wave ?? 130}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Merge supplier SBOMs
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.csafAdvisoriesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `CSAF sync upserted=${sync.csafExport?.upserted ?? 0}` +
                    ` · ${sync.csafExport?.mode ?? 'seed'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CSAF
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const gen = await PoliciesApi.csafAdvisoryGenerate({
                  category: 'CSAF_VEX',
                  cve: 'CVE-2024-3094',
                  dryRun: false,
                })
                const s = await PoliciesApi.csafSummary()
                setEnterpriseMsg(
                  `CSAF generated=${gen.csafExport?.generated ?? 0}` +
                    ` · total=${s.csafExport?.total ?? 0}` +
                    ` published=${s.csafExport?.published ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Generate CSAF advisory
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.msspCustomersSync({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `MSSP customers upserted=${sync.mssp?.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync MSSP customers
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const gen = await PoliciesApi.msspPackGenerate({
                  packType: 'FULL',
                  dryRun: false,
                })
                const r = await PoliciesApi.msspReadiness()
                setEnterpriseMsg(
                  `MSSP packs generated=${gen.mssp?.generated ?? 0}` +
                    ` · readiness=${r.mssp?.scorePercent ?? '?'}%`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Generate MSSP pack
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.msspEuScorecardSync({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `MSSP EU scorecards seeded=${sync.msspEuScorecard?.scorecardsSeeded ?? 0}` +
                    ` · customers=${sync.msspEuScorecard?.customersUpserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync MSSP EU scorecards
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const gen = await PoliciesApi.msspEuScorecardGenerate({
                  dryRun: false,
                })
                const r = await PoliciesApi.msspEuScorecardReadiness()
                setEnterpriseMsg(
                  `MSSP EU scorecards generated=${gen.msspEuScorecard?.generated ?? 0}` +
                    ` · portfolio=${r.msspEuScorecard?.scorePercent ?? '?'}%` +
                    ` grade=${r.msspEuScorecard?.grade ?? '?'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Generate MSSP EU scorecard
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const seal = await PoliciesApi.msspEuCapsuleSeal({ dryRun: false })
                const s = seal.msspEuCapsule ?? seal
                setEnterpriseMsg(
                  `MSSP EU scorecard capsule sealed=${s.sealed ?? false}` +
                    ` · link ${s.link?.status ?? '—'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Seal MSSP EU scorecard capsule
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.msspEuCapsuleSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = sync.msspEuCapsule ?? sync
                setEnterpriseMsg(
                  `MSSP EU scorecard capsule sync sealed=${s.sealed ?? 0}` +
                    ` · scorecards=${s.scorecardsEnsured ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync MSSP EU scorecard capsule
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const seal = await PoliciesApi.euSlaCapsuleSeal({ dryRun: false })
                const s = seal.euSlaCapsule ?? seal
                setEnterpriseMsg(
                  `SLA alert capsule sealed=${s.sealed ?? false}` +
                    ` · link ${s.link?.status ?? '—'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Seal SLA alert capsule
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ev = await PoliciesApi.euTrendAlertsEvaluate({
                  forceSeed: true,
                  dryRun: false,
                })
                const a = ev.euTrendAlerts ?? ev
                setEnterpriseMsg(
                  `EU trend alerts evaluated · created=${a.alertsCreated ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Evaluate EU trend alerts
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.portalTrendCueSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const p = sync.portalTrendCue ?? sync
                setEnterpriseMsg(
                  `Portal trend cue synced · direction=${p.trendDirection ?? '—'}` +
                    ` Δ=${p.scoreDelta ?? '—'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CRA portal trend cue
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.euBundleEnrichmentSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const e = sync.euBundleEnrichment ?? sync
                setEnterpriseMsg(
                  `Auditor bundle enrichments created=${e.enrichmentsCreated ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Enrich EU auditor bundle
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.cvdCasesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `CVD cases upserted=${sync.cvd?.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CVD cases
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ev = await PoliciesApi.cvdEvaluateSla({})
                const s = await PoliciesApi.cvdSummary()
                setEnterpriseMsg(
                  `CVD SLA triageOverdue=${ev.cvd?.triageOverdue ?? 0}` +
                    ` fixOverdue=${ev.cvd?.fixOverdue ?? 0}` +
                    ` · open=${s.cvd?.open ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            CVD SLA evaluate
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.cvdIntakeSync({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `CVD intake upserted=${sync.intake?.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync CVD intake
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const meta = await PoliciesApi.cvdIntakeMeta()
                setEnterpriseMsg(
                  `CVD intake meta severities=${(meta.intake?.allowedSeverities || []).length}` +
                    ` products=${meta.intake?.productsCount ?? 0}` +
                    ` policy=${meta.intake?.policyLink ?? '?'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Preview report meta
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.doraRoiSync({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `DORA RoI entries upserted=${sync.doraRoi?.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync DORA RoI
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await PoliciesApi.doraRoiEntries({ limit: 1 })
                const first = (listed.doraRoi?.items || [])[0]
                if (first) {
                  await PoliciesApi.doraRoiBind(first.id, { autoCreate: true })
                  await PoliciesApi.doraRoiEvaluate({})
                  await PoliciesApi.doraRoiPackGenerate({ dryRun: false })
                }
                const readiness = await PoliciesApi.doraRoiReadiness()
                setEnterpriseMsg(
                  `DORA readiness ${readiness.doraRoi?.scorePercent ?? 0}%` +
                    (first ? ` · ${first.providerName}` : '') +
                    ` · gaps=${readiness.doraRoi?.gapCount ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            DORA readiness pack
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.doraSupervisorySync({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `DORA supervisory packs upserted=${sync.doraSupervisory?.upserted ?? 0}` +
                    ` entries=${sync.doraSupervisory?.entriesEnsured ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync DORA supervisory packs
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const gen = await PoliciesApi.doraSupervisoryGenerate({
                  packType: 'FULL',
                  dryRun: false,
                })
                const r = await PoliciesApi.doraSupervisoryReadiness()
                setEnterpriseMsg(
                  `DORA supervisory generated=${gen.doraSupervisory?.generated ?? 0}` +
                    ` · readiness=${r.doraSupervisory?.scorePercent ?? '?'}%` +
                    ` · gaps=${r.doraSupervisory?.gapCount ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Generate DORA supervisory pack
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sync = await PoliciesApi.euComplianceSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const readiness = await PoliciesApi.euComplianceReadiness()
                setEnterpriseMsg(
                  `EU compliance synced=${sync.euCompliance?.modulesSynced ?? 0}` +
                    ` · score=${readiness.euCompliance?.scorePercent ?? 0}%` +
                    ` grade=${readiness.euCompliance?.grade ?? '?'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            EU compliance readiness
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await PoliciesApi.euCompliancePullMapped({
                  forceSeed: true,
                  dryRun: false,
                })
                const snap = await PoliciesApi.euComplianceSnapshot({ dryRun: false })
                const exp = await PoliciesApi.euComplianceExport()
                setEnterpriseMsg(
                  `EU snapshot grade=${snap.grade ?? snap.euCompliance?.grade ?? '?'}` +
                    ` · gaps=${exp.euCompliance?.export?.gapCount ?? exp.export?.gapCount ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            EU snapshot export
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const st = await PoliciesApi.euContinuousStatus()
                const eu = st.euContinuous ?? st
                setEnterpriseMsg(
                  `EU continuous ${eu.armed ? 'armed' : 'off'}` +
                    ` · set VULNSCAN_CONTINUOUS_EU=true to arm` +
                    (eu.lastRun?.at ? ` · last ${String(eu.lastRun.at).slice(0, 19)}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            EU continuous status
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const run = await PoliciesApi.euContinuousRun({ dryRun: false })
                const eu = run.euContinuous ?? run
                setEnterpriseMsg(
                  `EU detect grade=${eu.grade ?? '?'}` +
                    ` score=${eu.scorePercent ?? 0}%` +
                    ` modules=${eu.modulesTouched ?? '?'}` +
                    (eu.snapshotId ? ` · snap=${String(eu.snapshotId).slice(0, 8)}…` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Run EU detect
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ev = await PoliciesApi.euAlertsEvaluate({
                  forceSeedSnapshots: true,
                  dryRun: false,
                })
                const eu = ev.euAlerts ?? ev
                setEnterpriseMsg(
                  `EU alerts evaluate created=${eu.alertsCreated ?? 0}` +
                    ` grade ${eu.previousGrade ?? '?'}→${eu.currentGrade ?? '?'}` +
                    ` score ${eu.previousScore ?? '?'}→${eu.currentScore ?? '?'}%`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Evaluate EU grade alerts
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const dig = await PoliciesApi.euAlertsDigest({ dryRun: true })
                const eu = dig.euAlerts ?? dig
                setEnterpriseMsg(
                  `EU alerts digest (dry-run) open=${eu.openCount ?? 0}` +
                    ` · ${eu.digest?.subject ?? eu.cue ?? 'planned payload'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            EU alerts digest
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const sealed = await PoliciesApi.euAlertCapsuleSeal({ dryRun: false })
                const ac = sealed.alertCapsule ?? sealed
                setEnterpriseMsg(
                  `Alert capsule sealed alert=${ac.alertType ?? '?'}` +
                    ` hash=${(ac.payloadHash ?? '').slice(0, 12)}…` +
                    ` link=${ac.link?.status ?? '?'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Seal alert capsule
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const synced = await PoliciesApi.euAlertCapsuleSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const ac = synced.alertCapsule ?? synced
                setEnterpriseMsg(
                  `Alert-capsule bridge synced alerts=${ac.alertsCreated ?? 0}` +
                    ` sealed=${ac.sealed ?? 0}` +
                    ` mode=${ac.mode ?? '?'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync alert-capsule bridge
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await PoliciesApi.evidenceCapsuleEnsureKey()
                const sealed = await PoliciesApi.evidenceCapsuleSeal({
                  capsuleType: 'EU_READINESS',
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `Evidence capsule sealed type=${sealed.capsules?.capsuleType ?? '?'}` +
                    ` hash=${(sealed.capsules?.payloadHash ?? '').slice(0, 12)}…` +
                    ` alg=${sealed.capsules?.signatureAlg ?? '?'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Seal evidence capsule
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await PoliciesApi.evidenceCapsules({ limit: 1, status: 'SEALED' })
                const first = listed.capsules?.items?.[0]
                if (!first?.id) {
                  setEnterpriseMsg('No sealed capsule — run Seal evidence capsule first')
                  return
                }
                const verified = await PoliciesApi.evidenceCapsuleVerify({ capsuleId: first.id })
                setEnterpriseMsg(
                  `Capsule verify id=${first.id.slice(0, 8)}…` +
                    ` valid=${verified.capsules?.valid ? 'yes' : 'no'}` +
                    ` alg=${first.signatureAlg ?? '?'}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Verify capsule
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const listed = await PoliciesApi.evidenceCapsules({ limit: 1, status: 'SEALED' })
                const first = listed.capsules?.items?.[0]
                if (!first?.id) {
                  setEnterpriseMsg('No sealed capsule — run Seal evidence capsule first')
                  return
                }
                const exported = await PoliciesApi.evidenceCapsuleExport(first.id)
                const cap = exported.capsules || exported
                const verified = await PoliciesApi.evidenceCapsuleVerify({
                  payloadHash: cap.payloadHash,
                  signature: cap.signature || cap.signatureBase64,
                  publicKeyPem: cap.publicKeyPem,
                })
                setEnterpriseMsg(
                  `Offline PEM verify valid=${verified.capsules?.valid ? 'yes' : 'no'}` +
                    ` mode=${verified.capsules?.mode ?? '?'}` +
                    ` wave=${verified.capsules?.wave ?? 215}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Verify capsule (offline PEM)
          </button>
          <p className="muted" style={{ margin: '0.35rem 0 0.75rem', fontSize: '0.85rem' }}>
            Pure-local Ed25519 (no HTTP): <code>./samples/poc/capsule-verify.sh --local export.json</code>
            {' '}(requires <code>pip install cryptography</code>). Wave 234.
          </p>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const st = await PoliciesApi.llmStatus()
                const s = await PoliciesApi.llmSummary()
                setEnterpriseMsg(
                  `LLM assist ollama=${st.ollamaReachable ? 'up' : 'down'}` +
                    ` airGap=${st.airGap ? 'yes' : 'no'} model=${st.model ?? '?'}` +
                    ` · runs=${s.runs ?? 0} accepted=${s.accepted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            LLM fix assist (local)
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await PoliciesApi.llmSuggest({
                  title: 'lodash prototype pollution',
                  package: 'lodash',
                  cve: 'CVE-2024-9999',
                  remediation: 'Upgrade lodash to 4.17.21',
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `LLM suggest provider=${r.provider ?? '?'} chars=${r.responseChars ?? 0}` +
                    (r.suggestion ? ` · ${String(r.suggestion).slice(0, 80)}…` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            LLM suggest seed
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const bs = await CnappApi.blindSpotSummary()
                const dr = await CnappApi.blindSpotDrivers()
                setEnterpriseMsg(
                  `Blind-spot score=${bs.blindSpotScore ?? 0} grade=${bs.grade ?? '?'}` +
                    ` · drivers=${dr.count ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Blind-spot summary
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const packs = await PoliciesApi.osqueryPacksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const queries = await PoliciesApi.osqueryQueriesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.osqueryPacks({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.osqueryPackBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `osquery packs=${packs.upserted ?? 0} queries=${queries.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync osquery
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.osqueryPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.osquerySummary()
                setEnterpriseMsg(
                  `osquery pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · packs=${s.packs} queries=${s.queries} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            osquery pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ev = await PoliciesApi.osqueryArt21Evidence({
                  forceSeed: true,
                  dryRun: true,
                })
                const e = ev.nis2Art21Evidence || ev
                setEnterpriseMsg(
                  `osquery→Art.21 wave=${e.wave} mapped=${e.mappedMeasures ?? 0}` +
                    ` failed=${e.failedControls ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            osquery→Art.21
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const packs = await PoliciesApi.wazuhPacksSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const rules = await PoliciesApi.wazuhRulesSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await PoliciesApi.wazuhPacks({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.wazuhPackBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `wazuh packs=${packs.upserted ?? 0} rules=${rules.upserted ?? 0}` +
                    (first ? ` · bound ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Wazuh
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.wazuhPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 10,
                  bindApps: true,
                })
                const s = await PoliciesApi.wazuhSummary()
                setEnterpriseMsg(
                  `wazuh pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · packs=${s.packs} rules=${s.rules} cache=${s.localCache}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Wazuh pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const ev = await PoliciesApi.wazuhNis2EarlyWarning({
                  forceSeed: true,
                  dryRun: true,
                })
                const e = ev.nis2EarlyWarning || ev
                setEnterpriseMsg(
                  `Wazuh Art.23 early-warning wave=${e.wave}` +
                    ` warnings=${e.earlyWarningCount ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Wazuh→Art.23 early-warning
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
                const r = await PoliciesApi.sonarQpSync({
                  forceSeed: true,
                  dryRun: false,
                  syncActivations: true,
                })
                const listed = await PoliciesApi.sonarQpCatalog({ language: 'java', limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.sonarQpBind(first.id, { autoCreate: true })
                }
                setEnterpriseMsg(
                  `Sonar QP sync upserted=${r.upserted ?? 0}` +
                    (first ? ` · bound ${first.name} (${first.language})` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Sonar QPs
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const pull = await PoliciesApi.sonarQpPullMapped({
                  dryRun: false,
                  forceSeed: true,
                  limit: 5,
                  bindApps: true,
                })
                const s = await PoliciesApi.sonarQpSummary()
                setEnterpriseMsg(
                  `Sonar QP pull=${pull.pulled ?? 0} appBound=${pull.bound ?? 0}` +
                    ` · profiles=${s.profiles} rules=${s.ruleActivations}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sonar QP pull-mapped
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await PoliciesApi.sonarQgSync({ forceSeed: true, dryRun: false })
                const listed = await PoliciesApi.sonarQgCatalog({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await PoliciesApi.sonarQgBind(first.id, {
                    autoCreate: true,
                    sonarProjectKey: 'wave91-lab',
                  })
                  await PoliciesApi.sonarQgEvaluate(first.id, {
                    findings: [
                      { title: 'Lab CRITICAL', severity: 'CRITICAL', category: 'SAST' },
                    ],
                  })
                }
                setEnterpriseMsg(
                  `Sonar QG sync upserted=${r.upserted ?? 0}` +
                    (first ? ` · bound+eval ${first.name}` : ''),
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync Sonar QGs
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const st = await PoliciesApi.sonarQgStatusSync({ forceSeed: true, dryRun: false })
                const s = await PoliciesApi.sonarQgSummary()
                const exp = await PoliciesApi.sonarQgExport({ format: 'csv', limit: 5 })
                setEnterpriseMsg(
                  `Sonar QG status synced=${st.synced ?? 0}` +
                    ` · gates=${s.gates} bound=${s.bound} obs=${s.observations}` +
                    ` · export rows=${exp.count}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sonar QG status
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await PoliciesApi.sonarQgSync({ forceSeed: true, dryRun: false })
                const st = await PoliciesApi.sonarQgRefsStatusSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const s = await PoliciesApi.sonarQgRefsSummary()
                const exp = await PoliciesApi.sonarQgRefsExport({ format: 'csv', limit: 5 })
                setEnterpriseMsg(
                  `Sonar QG refs synced=${st.synced ?? 0}` +
                    ` · branch=${s.branch} pr=${s.pullRequest}` +
                    ` ok=${s.statusOk} err=${s.statusError}` +
                    ` · export=${exp.count}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sonar QG refs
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
                const r = await ScansApi.syncSecretScanningPatterns({
                  forceSeed: true,
                  dryRun: false,
                  org: 'acme',
                })
                const listed = await ScansApi.secretScanningPatterns({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await ScansApi.bindSecretScanningPattern(first.id, {
                    ownerRepo: 'acme/demo',
                    ownerOrg: 'acme',
                  })
                }
                await ScansApi.upsertPushProtection({
                  scope: 'REPO',
                  ownerRepo: 'acme/demo',
                  mode: 'BLOCK',
                  enabled: true,
                })
                setEnterpriseMsg(
                  `SS patterns upserted=${r.upserted ?? 0} · push-protection policy set`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync SS patterns + PP
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const e = await ScansApi.pushProtectionEvaluate({
                  ownerRepo: 'acme/demo',
                  ownerOrg: 'acme',
                  content: 'token=ACME_INTERNALTOKENVALUE1234567890',
                })
                const s = await ScansApi.secretScanningPatternsSummary()
                setEnterpriseMsg(
                  `Push protection blocked=${e.blocked} matches=${e.matchCount ?? 0}` +
                    ` · patterns=${s.patterns} policies=${s.policies}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Evaluate push protection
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
                await ScansApi.syncGitlabVulnFindings({
                  dryRun: false,
                  forceSeed: true,
                  projectPath: 'acme/demo',
                  limit: 4,
                })
                const sync = await ScansApi.gitlabSecurityDashboardSync({
                  forceSeed: true,
                  dryRun: false,
                  groupPath: 'acme',
                })
                const listed = await ScansApi.gitlabSecurityDashboardProjects({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await ScansApi.gitlabSecurityDashboardBind(first.id, { autoCreate: true })
                }
                const roll = await ScansApi.gitlabSecurityDashboardRollups({
                  dimension: 'severity',
                  groupPath: 'acme',
                })
                const s = await ScansApi.gitlabSecurityDashboardSummary()
                setEnterpriseMsg(
                  `GitLab SD projects=${sync.upserted ?? 0} open=${s.open ?? 0}` +
                    ` critical=${s.critical ?? 0} · rollup total=${roll.total ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            GitLab Security Dashboard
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
                await ScansApi.syncSecurityHotspots({
                  dryRun: false,
                  forceSeed: true,
                  projectKey: 'acme/demo',
                  limit: 4,
                })
                await ScansApi.syncSonarIssues({
                  dryRun: false,
                  forceSeed: true,
                  projectKey: 'acme/demo',
                  limit: 4,
                })
                const sync = await ScansApi.sonarSecurityDashboardSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await ScansApi.sonarSecurityDashboardProjects({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await ScansApi.sonarSecurityDashboardBind(first.id, { autoCreate: true })
                }
                const roll = await ScansApi.sonarSecurityDashboardRollups({
                  dimension: 'severity',
                })
                const s = await ScansApi.sonarSecurityDashboardSummary()
                setEnterpriseMsg(
                  `Sonar SD projects=${sync.upserted ?? 0} open=${s.issueOpen ?? 0}` +
                    ` toReview=${s.hotspotToReview ?? 0} · rollup total=${roll.total ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sonar Security Dashboard
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await ProgramOpsApi.syncSecurityAlerts({
                  dryRun: false,
                  forceSeed: true,
                  ownerRepo: 'acme/demo',
                  limit: 3,
                })
                await ScansApi.syncCodeScanningAlerts({
                  dryRun: false,
                  forceSeed: true,
                  ownerRepo: 'acme/demo',
                  limit: 3,
                })
                await ScansApi.syncSecretScanningAlerts({
                  dryRun: false,
                  forceSeed: true,
                  ownerRepo: 'acme/demo',
                  limit: 3,
                })
                const sync = await ScansApi.githubSecurityOverviewSync({
                  forceSeed: true,
                  dryRun: false,
                })
                const listed = await ScansApi.githubSecurityOverviewRepos({ limit: 1 })
                const first = (listed.items || [])[0]
                if (first) {
                  await ScansApi.githubSecurityOverviewBind(first.id, { autoCreate: true })
                }
                const roll = await ScansApi.githubSecurityOverviewRollups({
                  dimension: 'alertType',
                })
                const s = await ScansApi.githubSecurityOverviewSummary()
                setEnterpriseMsg(
                  `GHAS SO repos=${sync.upserted ?? 0} open=${s.openTotal ?? 0}` +
                    ` · rollup total=${roll.total ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            GitHub Security Overview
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
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const r = await ServiceNowFieldMapsApi.syncFieldCatalog({
                  forceSeed: true,
                  dryRun: false,
                })
                setEnterpriseMsg(
                  `SNOW catalog sync mode=${r.mode} upserted=${r.upserted ?? 0}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Sync SNOW catalog
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                const cat = await ServiceNowFieldMapsApi.fieldCatalog({
                  q: 'severity',
                  custom: true,
                })
                setEnterpriseMsg(
                  `SNOW catalog: ${cat.count ?? 0} hits (custom=${cat.customCount ?? 0} system=${cat.systemCount ?? 0})`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Search SNOW catalog
          </button>
          <button
            className="btn"
            type="button"
            onClick={async () => {
              try {
                await ServiceNowFieldMapsApi.syncFieldCatalog({
                  forceSeed: true,
                  dryRun: false,
                })
                let maps = await ServiceNowFieldMapsApi.list()
                let map = (maps.items || []).find((m) => m.snowFieldId === 'u_severity')
                if (!map) {
                  map = await ServiceNowFieldMapsApi.create({
                    name: `SNOW severity ${Date.now().toString(36)}`,
                    sourcePath: 'finding.severity',
                    snowFieldId: 'u_severity',
                    valueTransform: 'SEVERITY_TO_URGENCY',
                  })
                }
                const r = await ServiceNowFieldMapsApi.bindFieldMap(map.id, {
                  snowFieldId: 'u_severity',
                })
                const preview = await ServiceNowFieldMapsApi.preview({
                  values: { 'finding.severity': 'HIGH' },
                })
                setEnterpriseMsg(
                  `SNOW bound ${r.catalogName}: u_severity` +
                    ` · preview=${JSON.stringify(preview.fields || {})}`,
                )
              } catch (e) {
                setEnterpriseMsg(String(e.message || e))
              }
            }}
          >
            Bind SNOW map→catalog
          </button>
        </div>
        {enterpriseMsg ? <p className="muted">{enterpriseMsg}</p> : null}
      </section>
    </>
  )
}
