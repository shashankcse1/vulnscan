# VulnScan

Production-oriented vulnerability scanning platform (Spring Boot): code, containers, registries, IaC, **secret leak detection in repos**, Kubernetes, network/web/API, licenses, SBOM, provenance, agent gaps, and Zero Trust — with **external tools when present** and **real builtin engines when not**.

Secrets scanning finds credentials **hardcoded or printed/logged in source** (e.g. `System.out.println(password)`, `console.log(apiKey)`). It is **not** a vault/secret-management product.

### Who it’s for / not for

| Sell as | Do not sell as |
|---------|----------------|
| Self-hosted **AppSec control plane** in the customer VPC | Full **Wiz/CNAPP** replacement |
| Unified scans + team dashboard + air-gap builtins | **Snyk-class** SCA/SAST without Trivy/Semgrep/OSV |
| ASPM-lite (import SARIF) + secrets + Zero Trust gaps | **CrowdStrike/Falcon** endpoint protection |

PoCs should install preferred tools (Trivy, Semgrep/osv-scanner, Gitleaks). Builtins keep scans completing when tools are absent — they are not a substitute for commercial vuln databases alone. See `docs/DESIGN.md` §17.5.

## Security defaults

- API key auth via `VULNSCAN_API_KEY` / `X-API-Key` (required in `prod` profile)
- **Anonymous-ADMIN "open mode"**: if `VULNSCAN_API_KEY`, `VULNSCAN_OIDC_ISSUER`, and SAML are all unset, `ApiKeyAuthFilter` treats every request as `subject=anonymous`/`role=ADMIN` and logs a startup WARN. Intentional for local/dev/test (see `ApiKeyAuthFilterTest#openModeStillWorksWhenNoAuthConfigured`); `ProdSecurityValidator` fails startup under the `prod` profile if no auth is configured, so this mode can't silently reach production.
- Secret values **always redacted** before persistence
- SSRF guards for web/network scans (blocks metadata + private ranges; no redirect following)
- Remote scans require `ownedTarget=true`
- Filesystem scans block `/etc`, `/proc`, `/sys`, `~/.ssh`
- H2 console disabled; stack traces never returned to clients
- Security response headers on all API responses
- Concurrent scan limit (`vulnscan.scan.max-concurrent`)
- Audit log for scan/suppression/schedule/discover events
- Optional webhook on scan completion (`VULNSCAN_WEBHOOK_URL`, format `generic|slack`)
- Ticketing: Jira / ServiceNow / local refs (`POST /api/v1/findings/{id}/ticket`)

## Modules

| Module | Role |
|--------|------|
| `vulnscan-core` | Domain, JPA entities, scanner SPI |
| `vulnscan-engine` | ToolResolver, builtin/external scanners, correlation, reports |
| `vulnscan-server` | REST API + team SPA (static) |
| `vulnscan-cli` | Spring Shell CLI |
| `vulnscan-ui` | React component dashboard (Vite) — builds into server `/static` |
| `vulnscan-iast-agent` | Java IAST/RASP agent |

## Quality bar

- **No stubs** — every API runs real service logic; builtins never invent CVEs
- Secrets = **leak detection** in repo code (hardcoded + printed/logged), not vault management
- Agent gaps only when K8s inventory present (or `requireBaselineAgents=true`)
- Multi-cloud ZT/CSPM: live **AWS / Azure / GCP** CLIs + IaC offline
- External tools when present: Semgrep, osv-scanner, ZAP (+ builtins always)
- Live CISA KEV + FIRST EPSS enrichment (air-gap falls back to embedded KEV)
- Reachability heuristics on CODE SCA findings
- Fix PRs: dependency bumps + AI/heuristic source patches (`aiPatches`, optional `VULNSCAN_AI_API_KEY`)
- Optional enrichers: Semgrep, CodeQL, osv-scanner, Trivy fs, SpotBugs, TruffleHog, Nuclei, nmap, ZAP
- CNAPP attack-path graphs: `GET /api/v1/scans/{id}/attack-paths`
- EDR/XDR ingest on `AGENT_GAP` (CrowdStrike / Defender / generic JSON)
- Secret lifecycle: Vault / AWS SM rotate & revoke (`POST /api/v1/findings/{id}/rotate|revoke`)
- SaaS billing: Stripe checkout + invoices (`/tenants/{id}/billing/checkout`, `/billing/webhook`)
- Multi-cloud inventory + coverage + graph enrich/blast-radius: `CLOUD_INVENTORY`, `/inventory/*`
- Wiz-class scans: `AGENTLESS`, `DSPM`, `CIEM`; issues + code-to-cloud: `/api/v1/cnapp/*`
- Wiz/Falcon posture pack: score, ASM, AI-SPM, threat-intel, lateral, secret blast, VPR, CDR, identity risk, executive brief (`/api/v1/cnapp/posture/score`, … `/executive/brief`) + **Posture** UI
- Wiz/Falcon advanced pack (24): hygiene, network/data, identity/workload, program intel + **Advanced** UI
- Wiz/Falcon Wave 7 (10): detect timeline/MITRE/path-evidence/campaigns/owner-coverage/toxic-scoreboard/sensor-drift/unused-entitlements/image-fanout + daily digest (`/api/v1/cnapp/detect/*`, `/digest/daily`) + **Detect** UI
- Wave 8 continuous detect: `VULNSCAN_CONTINUOUS_DETECT` digest webhook ticks, Issues Wave7 cues, DB campaigns, CLI `daily-digest` / `detect-run`
- Wave 9 identity depth: SoD / standing-vs-JIT / access-review CSV / trust-path viz (`/api/v1/cnapp/identity/*`) + Access UI
- Wave 10 ASM depth: ranked surface, port taxonomy, exposure feed (`/api/v1/cnapp/asm/ranked|port-taxonomy|exposure-feed`) + **ASM** UI
- Wave 11 remediation ops: campaign→Jira/local ticket push, Fix-PR campaign package prefer (DefectDojo-style)
- Wave 12 runtime correlation: path-joins, MITRE tags, osquery×public toxic
- Wave 13 board digest HTML/JSON, SLA burndown, compliance drift deltas
- Wave 14 hardening: `CnappQueryLimits`, tenant isolation tests, golden fixture API test
- Wave 15: `samples/poc/wave15-demo.sh` + Day 31+ cut list in `docs/DESIGN.md`
- Wave 16: `CnappQueryLimits` on Advanced pack + Wave 9 + Access/CIEM GETs; `opens:*` self-loop ingest for ASM
- Wave 17: inbound Jira/ticket status webhooks (`/api/v1/integrations/jira/webhook`)
- Wave 18: ASM history snapshots + appeared/disappeared deltas (`/api/v1/cnapp/asm/snapshot|history`)
- Wave 19: **Forty Pack** — 40 new CNAPP cues at `/api/v1/cnapp/forty/*` + `/forty` UI + `samples/poc/wave19-forty-demo.sh`
- Wave 20: native board PDF at `/api/v1/cnapp/board/digest.pdf`
- Wave 21: browser OIDC auth-code lite (`GET /api/v1/auth/oidc/login` + callback → `sso_*`; Settings sign-in)
- Wave 22: non-Java IAST contract stub (`language` on events + `samples/iast/` polyglot fixtures)
- Wave 23: ASM analytics lite (`/cnapp/asm/timeline`, port CHANGED deltas, retention prune)
- Wave 24: **Twenty Pack** — 20 CNAPP cues at `/api/v1/cnapp/twenty/*` + `/twenty` UI; ticket comment/assignee sync lite
- Wave 25: **Next-20 Pack** — 20 more cues at `/api/v1/cnapp/next20/*` + `/next20` UI + `samples/poc/wave25-next20-demo.sh`
- Wave 26: **Plus-20 Pack** — 20 more cues at `/api/v1/cnapp/plus20/*` + `/plus20` UI + `samples/poc/wave26-plus20-demo.sh`
- Wave 27: **Leadership Scorecard** — maturity narrative at `/api/v1/cnapp/leadership/*` + `/leadership` UI + `samples/poc/wave27-leadership-demo.sh`
- Wave 28: **Leaders Depth** — business-context risk, scorecard trends, code→cloud→runtime, evidence pack, platform completeness at `/leadership/depth` + `samples/poc/wave28-leadership-depth-demo.sh`
- Wave 29: **OSS parity** — reimport-merge, Kubescape/ZAP/OpenVAS imports, suppression delete, SPDX-lite report + `samples/poc/wave29-oss-parity-demo.sh`
- Wave 30: **OSS leadership** — hashed API-token CRUD, Dependency-Track-style `/portfolio` + SBOM project links, DefectDojo engagement lite (`/engagements`) + UI `/portfolio` + `samples/poc/wave30-oss-leadership-demo.sh`
- Wave 31: **OSS program + DevEx/Registry** — YAML quality gates (`?policy=release|strict`), GH Action (`.github/actions/vulnscan-scan`), OpenVEX, findings CSV/bulk/merge, **Harbor-lite** `/registries/projects` + UI `/registries`, **DD Test/Endpoint** under engagements + demos `wave31-oss-program-demo.sh` / `wave31-oss-devex-demo.sh`
- Wave 32: **OSS ops** — Prometheus `/actuator/prometheus`, Dependency-Track **BOM upload** (`PUT /api/v1/bom`) + `GET /project`, Code Scanning SARIF in GH Action + `samples/poc/wave32-oss-ops-demo.sh`
- Wave 33: **Enterprise trust** — webhook HMAC + retries, API CIDR allowlist + rate limit, retention purge, suppression dual-control, tenant NDJSON export + `samples/poc/wave33-enterprise-trust-demo.sh`
- Wave 34: **OSS CI** — Sonar baselines + rich diff (regressed), multi-channel notifications + digests, finding comments/activity + `samples/poc/wave34-oss-ci-demo.sh`
- Wave 35: **Platform depth** — ingress mTLS, optional Neo4j Cypher, Harbor product (robots/replication/GC), polyglot IAST agents (`agents/`) + `samples/poc/wave35-platform-depth-demo.sh`
- Wave 36: **OSS policy & CI** — OPA/Rego gates (`/scans/{id}/gate/opa`), SAST/secrets/IaC rule packs, Faraday/Sonar/DefectDojo imports, GitLab CI Component, auto Fix-PR plan (`/remediation/auto-prs`) + `samples/poc/wave36-oss-policy-demo.sh`
- Wave 37: **OSS analysis** — builtins load rule packs, DT analysis policy + BOM `policyPassed`, ignore rules, CI decorate, Nuclei import, Harbor/portfolio CVE summaries, Jenkins/Azure samples + `samples/poc/wave37-oss-analysis-demo.sh`
- Wave 38: **Market lead** — analysis license/EPSS gates, auto-assign rules, findings query language, SBOM diff, program UX + `samples/poc/wave38-market-lead-demo.sh`
- Wave 39: **Program ops** — scheduled auto-PRs, license inventory/allow-list, digest scheduler, PR `diffBase` CODE scans + `samples/poc/wave39-program-ops-demo.sh`
- Wave 40: **OSS program depth** — multi-ecosystem auto-PRs, SLA policy CRUD, exception renew/expire-sweep, portfolio health, DefectDojo export + finding retest + `samples/poc/wave40-oss-program-depth-demo.sh` (2h plan: `docs/AGENT_2H_RUN_PLAN.md`)
- Wave 41: **Watch & schedule ops** — CVE/package watchlists, schedule PUT/run-now + lastRun UX + `samples/poc/wave41-watch-schedule-ops-demo.sh`
- Wave 42: **Supply-chain attest lite** — SLSA cues, SBOM freshness policy, registry CVE trend + `samples/poc/wave42-supply-chain-attest-demo.sh`
- Wave 43: **ASPM triage** — bulk reopen, risk explain, assign-rule templates + `samples/poc/wave43-aspm-triage-demo.sh`
- Wave 44: **CI decorate lead** — Bitbucket/Gitea decorate, OPA pack gallery (`ci`), gate SARIF + `samples/poc/wave44-ci-decorate-lead-demo.sh`
- Wave 45: **Export & sync** — DT BOM pull, Faraday export, OpenVEX push, findings CSV `license/epss/kev` + `samples/poc/wave45-export-sync-demo.sh`
- Wave 46: **Grouped auto-PRs** — Dependabot-style `groupRules`, preview, run groups, history + `samples/poc/wave46-grouped-auto-prs-demo.sh`
- Wave 47: **Policy governance** — rule health/validate/test, ignore expiry/scope/preview/expire-sweep + `samples/poc/wave47-policy-governance-demo.sh`
- Wave 48: **Remediation closure** — engagement health/retest, campaign SLA + notify + `samples/poc/wave48-remediation-closure-demo.sh`
- Wave 49: **Registry vuln ops** — overview, metrics, by-image, delta, CSV export + `samples/poc/wave49-registry-vuln-ops-demo.sh`
- Wave 50: **SBOM freshness ops** — freshness inventory, stale reeval, compare delta + `samples/poc/wave50-sbom-freshness-demo.sh`
- Wave 51: **License compliance** — summary, violations, evaluate, packages, CSV + `samples/poc/wave51-license-compliance-demo.sh`
- Wave 52: **SARIF Code Scanning push** — preview/bundle + dry-run/live GitHub upload + `samples/poc/wave52-sarif-push-demo.sh`
- Wave 53: **Risk weights** — configurable RiskScorer multipliers, presets, preview, rescore + `samples/poc/wave53-risk-weights-demo.sh`
- Wave 54: **Multi-repo auto-PRs** — Dependabot-style repo targets, discover, preview-multi + `samples/poc/wave54-multi-repo-auto-prs-demo.sh`
- Wave 55: **DT analysis depth** — portfolio summary, CVE/component drilldown, metrics/trend, policy evaluate + `samples/poc/wave55-dt-analysis-depth-demo.sh`
- Wave 56: **Engagement program** — lifecycle transition/reopen, metrics, checklist + `samples/poc/wave56-engagement-program-demo.sh`
- Wave 57: **SLSA verifier lite** — DSSE/subject/builder policy verify + `samples/poc/wave57-slsa-verifier-demo.sh`
- Wave 58: **Gate history + drift alerts** — persisted quality gate evals, baseline drift thresholds/check + `samples/poc/wave58-gate-history-drift-demo.sh`
- Wave 59: **DT analysis state + VEX bridge** — component×CVE triage, apply-vex, OpenVEX from analysis + `samples/poc/wave59-dt-analysis-state-demo.sh`
- Wave 60: **Fix-PR lifecycle** — persisted auto-PR runs/PRs, sync state, close findings on merge + `samples/poc/wave60-fix-pr-lifecycle-demo.sh`
- Wave 61: **DD Test↔Finding + Notes** — bind/import-from-scan, engagement notes, enriched tree + `samples/poc/wave61-engagement-test-findings-demo.sh`
- Wave 62: **DD Endpoint↔Finding + report** — bind/bind-from-scan, derive+bind, JSON/CSV findings report + `samples/poc/wave62-endpoint-findings-demo.sh`
- Wave 63: **Dependabot security-alerts inbox** — sync/list/dismiss/reopen/link-findings + `samples/poc/wave63-security-alerts-demo.sh`
- Wave 64: **Harbor CVE allowlist + webhooks** — project allowlist/preview, webhook CRUD/notify + `samples/poc/wave64-harbor-cve-webhooks-demo.sh`
- Wave 65: **Code Scanning alerts inbox** — sync/list/dismiss/reopen/link-findings + `samples/poc/wave65-code-scanning-alerts-demo.sh`
- Wave 66: **Jira custom-field sync** — field-map CRUD/preview, ticket field sync, inbound apply, attachment stubs + `samples/poc/wave66-jira-custom-field-sync-demo.sh`
- Wave 67: **Semgrep ruleset registry** — catalog/bind/resolve + CODE `--config` wiring + `samples/poc/wave67-semgrep-ruleset-demo.sh`
- Wave 68: **Sonar quality profiles** — Sonar Way lite, activate/severity, app bind + `samples/poc/wave68-sonar-quality-profiles-demo.sh`
- Wave 69: **Secret Scanning alerts inbox** — sync/list/resolve/reopen/link-findings + `samples/poc/wave69-secret-scanning-alerts-demo.sh`
- Wave 70: **GitLab vulnerability findings inbox** — sync/dismiss/confirm/resolve/reopen/link + `samples/poc/wave70-gitlab-vulnerability-findings-demo.sh`
- Wave 71: **IaC ruleset registry** — Checkov/Trivy catalog/bind/resolve + IAC CLI wiring + `samples/poc/wave71-iac-ruleset-demo.sh`
- Wave 72: **Security Hotspots inbox** — sync/review/reopen/link (SAFE|FIXED|ACKNOWLEDGED) + `samples/poc/wave72-security-hotspots-demo.sh`
- Wave 73: **Nuclei template registry** — catalog/bind/resolve + WEB_APP/NETWORK CLI wiring + `samples/poc/wave73-nuclei-templateset-demo.sh`
- Wave 74: **Sonar Issues inbox** — sync/confirm/resolve/reopen/link (BUG/VULNERABILITY/CODE_SMELL) + `samples/poc/wave74-sonar-issues-demo.sh`
- Wave 75: **ZAP policy registry** — catalog/bind/resolve + WEB_APP zap-baseline wiring + `samples/poc/wave75-zap-policy-demo.sh`
- Wave 76: **OSV.dev feed cache** — query/querybatch/advisory cache, seed/warmup/purge + `samples/poc/wave76-osv-feed-cache-demo.sh`
- Wave 77: **License attribution graph** — FOSSA-lite depends-on/attributed-to graph, query/rebuild/export + `samples/poc/wave77-license-attribution-graph-demo.sh`
- Wave 78: **Dependabot multi-org** — org catalog/sync, preview-by-org, alerts `byOrg` + `samples/poc/wave78-multi-org-auto-prs-demo.sh`
- Wave 79: **Jira field catalog** — sync/search/bind maps, attachment download cues + `samples/poc/wave79-jira-field-catalog-demo.sh`
- Wave 80: **DT project sync** — catalog/bind/pull-mapped for Dependency-Track + `samples/poc/wave80-dt-project-sync-demo.sh`
- Compliance: CIS + PCI/SOC2 lite at `/api/v1/compliance/*`; continuous via `VULNSCAN_CONTINUOUS_CLOUD`
- EDR console: CrowdStrike/Defender sync, incidents, IOCs, host vulns, policies, gated contain/lift/RTR (`/api/v1/edr/*`)
- IAST/RASP: `vulnscan-iast-agent` (`-javaagent:...`) + `POST /api/v1/iast/events` + `IAST` scans
- Firmware + mobile APK/IPA: `FIRMWARE`, `MOBILE`
- IDE plugins: `ide/vscode`, `ide/jetbrains`
- Auth: API key, OIDC JWT (iss/aud verified), or SAML ACS; tenants + RBAC + scan quotas
- On-prem SSO lab: Keycloak via `docker compose` + Dev Container (see `deploy/keycloak/`)
- Repo discovery: filesystem, GitHub, GitLab, Bitbucket, Azure DevOps
- In-cluster deploy: `deploy/k8s/` + `Dockerfile`
- Team dashboard SPA at `/` (Overview, Scans, Findings, Repos, Team, Apps, Portfolio, EDR, Inventory, Issues, Access, Posture, ASM, Advanced, Detect, Risk & SLA, Compliance, IAST, Schedules, Audit, Settings)
- Finding SLA + playbooks + CI gate: `/api/v1/cnapp/sla`, `/cnapp/playbooks`, `/scans/{id}/gate`
- `mvn verify` runs unit + service + API integration tests (Java 17)

## Quick start

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 17)

# Optional: rebuild the team UI into server static resources
cd vulnscan-ui && npm install && npm run build && cd ..
# Or: mvn -pl vulnscan-server -DskipUi=false package

# Build + full test suite (uses committed static UI; set -DskipUi=false to rebuild SPA)
mvn -q verify

# Server — open http://localhost:8080/ then set API key under Settings
export VULNSCAN_API_KEY='change-me'
mvn -pl vulnscan-server spring-boot:run

# Create scan (code)
curl -s -X POST http://localhost:8080/api/v1/scans \
  -H "Content-Type: application/json" \
  -H "X-API-Key: change-me" \
  -d '{"targetType":"CODE","target":"samples/vulnerable-app","wait":true}'

# CLI
mvn -pl vulnscan-cli spring-boot:run
# then: scan --type CODE --target samples/vulnerable-app
```

## Scan types

`CODE` `SECRETS` `CONTAINER` `REGISTRY` `IAC` `KUBERNETES` `WEB_APP` `API` `NETWORK` `LICENSE` `AGENT_GAP` `ZERO_TRUST` `CLOUD_ZT` `CLOUD_INVENTORY` `FIRMWARE` `MOBILE` `IAST` `REPOSITORY` `SBOM` `PROVENANCE` `IMPORT`

| Type | Target | Notes |
|------|--------|-------|
| `CODE` | filesystem path | SCA + SAST + secrets + optional OSV |
| `SBOM` | filesystem path | CycloneDX generation + OSV re-query |
| `API` | OpenAPI path | Zero Trust static checks; optional live `baseUrl` |
| `REGISTRY` | `registry/image` | Tag crawl (crane) + container scan |
| `PROVENANCE` | image ref | cosign verify or digest-pin fallback |
| `IMPORT` | SARIF/Trivy/Grype/Checkov/Prowler/kube-bench/kube-hunter/Semgrep/Falco JSON file | Normalize external findings (`POST /api/v1/imports` or `POST /scans` + `options.format`) — samples under `samples/import/`, `samples/cloud/prowler-sample.json`, `samples/k8s/kube-hunter-sample.json` |
| `ZERO_TRUST` | path | Unprotected APIs, open Ingress, public Services |
| `CLOUD_ZT` | IaC path **or** `aws\|azure\|gcp[:…]` | Cloud Zero Trust: IaC + live AWS/Azure/GCP (`ownedTarget=true`) |

### Cloud Zero Trust (`CLOUD_ZT`)

**IaC (no cloud credentials):**

```bash
curl -s -X POST http://localhost:8080/api/v1/scans \
  -H "Content-Type: application/json" \
  -H "X-API-Key: change-me" \
  -d '{"targetType":"CLOUD_ZT","target":"samples/cloud-zt","wait":true}'
```

**Live AWS** (read-only credentials in env/profile; requires ownership attestation):

```bash
curl -s -X POST http://localhost:8080/api/v1/scans \
  -H "Content-Type: application/json" \
  -H "X-API-Key: change-me" \
  -d '{"targetType":"CLOUD_ZT","target":"aws:us-east-1","wait":true,"options":{"ownedTarget":"true","profile":"readonly"}}'
```

Live targets: `aws[:region]`, `azure[:subscription]`, `gcp[:project]` (CLIs + `ownedTarget=true`).
Checks: open SG/NSG/firewall, unauthenticated API Gateway, public storage, internet-facing LBs/IPs.

### Zero Trust — open / unprotected APIs

```bash
curl -s -X POST http://localhost:8080/api/v1/scans \
  -H "Content-Type: application/json" \
  -H "X-API-Key: change-me" \
  -d '{"targetType":"ZERO_TRUST","target":"samples/zero-trust","wait":true}'
```

## REST API (v1)

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/api/v1/scans` | Create / run scan (`wait=true` for sync) |
| `GET` | `/api/v1/scans`, `/scans/{id}`, `/scans/{id}/findings` | Scan lifecycle |
| `GET` | `/api/v1/scans/{id}/report?format=json\|sarif\|html\|sbom` | Export |
| `GET` | `/api/v1/scans/{id}/coverage` | Agent gap / ZT coverage |
| `GET` | `/api/v1/scans/{id}/diff?against={id}` | Finding diff |
| `GET` | `/api/v1/scanners` | Adapter availability |
| `POST` | `/api/v1/repositories/discover` | Filesystem discovery (`autoScanCode`/`autoScanSecrets`) |
| `POST` | `/api/v1/repositories/discover/github\|gitlab\|bitbucket\|azure-devops` | Provider discovery |
| `POST` | `/api/v1/repositories/{id}/scan` | Enqueue CODE/SECRETS for localPath |
| `GET` | `/api/v1/auth/sso` | OIDC/SAML SSO config |
| `GET` | `/api/v1/tenants/{id}/usage` | Tenant scan metering |
| `GET` | `/api/v1/scans/{id}/attack-paths` | CNAPP attack-path graph |
| `POST` | `/api/v1/tenants/{id}/billing/checkout` | Stripe / local invoice checkout |
| `GET` | `/api/v1/tenants/{id}/invoices` | Invoice history |
| `POST` | `/api/v1/findings/{id}/rotate\|revoke` | Vault / AWS SM lifecycle |
| `GET/POST` | `/api/v1/suppressions` | Accept risk by fingerprint |
| `GET/POST` | `/api/v1/schedules` | Cron-scheduled scans |
| `GET/POST` | `/api/v1/applications` | App inventory + risk rollup |
| `GET` | `/api/v1/audit` | Recent audit events |
| `GET` | `/api/v1/audit/export` | NDJSON audit export for SIEM (`since`, `limit`) |
| `POST` | `/api/v1/sboms/{id}/reeval` | Re-query OSV for stored SBOM |
| `POST` | `/api/v1/scans/{id}/fix-pr` | Fix PR plan/create (`dryRun` default; live needs confirm + `GITHUB_TOKEN`) |
| `GET/POST` | `/api/v1/tenants`, `/tenants/{id}/members` | Multi-tenant RBAC |
| `GET` | `/`, `/dashboard`, `/scans`, `/findings`, `/team`, … | Team SPA dashboard |
| `GET` | `/api/v1/findings` | Cross-scan findings feed |
| `GET` | `/api/v1/tenants/{id}/members` | List tenant members |

## CLI commands

`scan` `status` `findings` `report` `coverage` `discover` `discover-github` `discover-gitlab` `discover-bitbucket` `discover-azure` `scanners` `metrics` `diff` `import-file` `policies-agents` `cnapp-refresh` `agentless-sync` `image-agentless-sync` `snapshot-agentless-sync` `edr-sync`

## Tool resolution

1. Prefer external (`trivy`, `gitleaks`, `semgrep`, `osv-scanner`, `zap`, `kubectl`, `docker`, `crane`, `cosign`, cloud CLIs) when installed  
2. Else run builtin engines (real analyzers — not demo stubs)  
3. Record `enginesUsed` on every scan  
4. Correlate toxic combinations (public + critical CVE + missing agent, unprotected API + secrets, …)  
5. Apply suppressions, redaction, risk scoring (KEV/EPSS-aware)

## On-prem SSO (Keycloak)

```bash
docker compose up -d keycloak          # http://localhost:8081  admin/admin
set -a; source deploy/keycloak/.env.sso; set +a
# run server with SPRING_PROFILES_ACTIVE=sso (or export vars above)
./deploy/keycloak/smoke-oidc.sh        # password-grant JWT → /api/v1/scanners
```

Users: `analyst`/`analyst` (ANALYST), `admin`/`admin` (ADMIN). Dev Container: `.devcontainer/` (Java + Keycloak). Details: `deploy/keycloak/README.md`.

## Production

```bash
export SPRING_PROFILES_ACTIVE=prod
export VULNSCAN_API_KEY='...'                                      # and/or OIDC below
export VULNSCAN_ALLOWED_PATHS='/var/lib/vulnscan/workspaces'       # required (comma-separated OK)
export VULNSCAN_DB_URL='jdbc:postgresql://...'
export VULNSCAN_DB_USER='vulnscan'
export VULNSCAN_DB_PASSWORD='...'
# EDR contain/RTR default OFF when profile=prod; set true only when ready
export VULNSCAN_EDR_ACTIONS=false
# Continuous pipelines (optional)
export VULNSCAN_CONTINUOUS_CLOUD='aws:us-east-1'   # inventory + agentless/DSPM/CIEM/…
export VULNSCAN_CONTINUOUS_EDR='auto'              # deep EDR sync on a timer (actions still gated)
# Soft tenancy: stamp/filter scans with X-Tenant-Id (members required for SSO users; API key may assume)
# Billing webhook: required in prod if Stripe checkout is enabled — handleWebhook fails closed
# (throws, refuses to process) when this is unset under the prod profile, so an unsigned payload
# can never flip billing status. Not required if you don't use Stripe checkout.
export STRIPE_WEBHOOK_SECRET='whsec_...'
# optional
export VULNSCAN_WEBHOOK_URL='https://hooks.example/vulnscan'
export GITHUB_TOKEN='...'
export VULNSCAN_OIDC_ISSUER='https://idp.example/realms/vulnscan'   # JWT auth (API key optional if set)
export VULNSCAN_OIDC_JWKS='https://idp.example/.../certs'          # optional override
export VULNSCAN_OIDC_AUDIENCE='vulnscan-api'                       # optional aud check
# Prefer VULNSCAN_SAML_CERT_PEM over VULNSCAN_SAML_ALLOW_UNSIGNED in prod
```

Prod uses PostgreSQL + Flyway (`ddl-auto=validate`). Startup fails if path roots are empty or neither API key nor OIDC/SAML is configured. K8s sample ConfigMap sets `VULNSCAN_EDR_ACTIONS=false` and `VULNSCAN_ALLOWED_PATHS`. PoC walkthrough: `samples/poc/README.md`.

See `docs/DESIGN.md` for architecture and competitive positioning.
