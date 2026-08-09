# VulnScan

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Production-oriented vulnerability scanning platform (Spring Boot): code, containers, registries, IaC, **secret leak detection in repos**, Kubernetes, network/web/API, licenses, SBOM, provenance, agent gaps, and Zero Trust — with **external tools when present** and **real builtin engines when not**.

Licensed under the [MIT License](LICENSE).

Secrets scanning finds credentials **hardcoded or printed/logged in source** (e.g. `System.out.println(password)`, `console.log(apiKey)`). It is **not** a vault/secret-management product.

### Community

| Resource | Link |
|----------|------|
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Code of conduct | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) |
| Security policy | [SECURITY.md](SECURITY.md) |
| License | [LICENSE](LICENSE) (MIT) |
| Continuity usage | [docs/CONTINUITY_USAGE.md](docs/CONTINUITY_USAGE.md) |

### Who it’s for / not for

| Sell as | Do not sell as |
|---------|----------------|
| Self-hosted **AppSec / EU evidence control plane** in the customer VPC | Commercial CNAPP SaaS replacement |
| Unified scans + team dashboard + air-gap builtins | Standalone SCA/SAST without preferred OSS tools on PATH |
| ASPM-lite (import SARIF) + secrets + Zero Trust gaps | Endpoint protection / EDR agent product |

PoCs should install preferred tools (Trivy, Semgrep/osv-scanner, Gitleaks). Builtins keep scans completing when tools are absent — they are not a substitute for commercial vuln databases alone. See `docs/DESIGN.md` §17.5.

**Continuity packs (Phases 17–24):** usage steps, gate aliases, and demos → [`docs/CONTINUITY_USAGE.md`](docs/CONTINUITY_USAGE.md). Enhancement catalog (8000) is complete — see `docs/ENHANCEMENTS_ALL.md`.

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
- Cloud posture scans: `AGENTLESS`, `DSPM`, `CIEM`; issues + code-to-cloud: `/api/v1/cnapp/*`
- Posture pack: score, ASM, AI-SPM, threat-intel, lateral, secret blast, VPR, CDR, identity risk, executive brief (`/api/v1/cnapp/posture/score`, … `/executive/brief`) + **Posture** UI
- Advanced pack (24): hygiene, network/data, identity/workload, program intel + **Advanced** UI
- Wave 7 (10): detect timeline/MITRE/path-evidence/campaigns/owner-coverage/toxic-scoreboard/sensor-drift/unused-entitlements/image-fanout + daily digest (`/api/v1/cnapp/detect/*`, `/digest/daily`) + **Detect** UI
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
- Wave 81: **DT teams/ACL/notifications** — team catalog, project ACL, notification rule sync/preview + `samples/poc/wave81-dt-teams-acl-demo.sh`
- Wave 82: **GHAS push protection** — custom patterns catalog + BLOCK/WARN evaluate (redacted) + `samples/poc/wave82-ghas-push-protection-demo.sh`
- Wave 83: **Faraday workspace sync** — workspace/host catalog, bind, export/import-mapped + `samples/poc/wave83-faraday-workspace-sync-demo.sh`
- Wave 84: **DD Product Types** — Product Type → Product → Engagement hierarchy + `samples/poc/wave84-product-type-hierarchy-demo.sh`
- Wave 85: **Harbor retention/immutable** — tag retention policies + immutable tag evaluate + `samples/poc/wave85-harbor-retention-demo.sh`
- Wave 86: **Semgrep App sync** — project/policy catalog, bind, pull-mapped → local rulesets + `samples/poc/wave86-semgrep-app-sync-demo.sh`
- Wave 87: **ServiceNow field catalog** — discover/bind maps, preview, incident field sync + `samples/poc/wave87-servicenow-field-catalog-demo.sh`
- Wave 88: **Sonar QP sync** — quality profile/rule catalog, activations sync, pull-mapped → local profiles + `samples/poc/wave88-sonar-quality-profile-sync-demo.sh`
- Wave 89: **ASM warehouse deepen** — asset catalog, rollups, CSV export, retention policy CRUD + `samples/poc/wave89-asm-warehouse-demo.sh`
- Wave 90: **OPA control-plane** — pack catalog sync/bind/evaluate, decision log, app opa-pack + `samples/poc/wave90-opa-control-plane-demo.sh`
- Wave 91: **Sonar Quality Gates** — gate catalog sync/bind/evaluate, project-status observations, CSV export + `samples/poc/wave91-sonar-quality-gate-demo.sh`
- Wave 92: **Sigstore provenance** — attestation catalog sync/bind/evaluate, verification log, evidence export + `samples/poc/wave92-sigstore-provenance-demo.sh`
- Wave 93: **SSO session control-plane** — persisted sessions, logout/revoke, inventory/export (not full IdP) + `samples/poc/wave93-sso-session-control-demo.sh`
- Wave 94: **Sonar QG refs** — branch/PR quality-gate status sync/evaluate/export + `samples/poc/wave94-sonar-qg-ref-status-demo.sh`
- Wave 95: **Product Type ACL** — members, evaluate ALLOW/DENY, summary/export (soft ACL) + `samples/poc/wave95-product-type-acl-demo.sh`
- Wave 96: **SSO group ACL** — IdP group catalog → Product Type role bind/apply + evaluate `groups[]` + `samples/poc/wave96-sso-group-acl-demo.sh`
- Wave 97: **Faraday workspace ACL** — members, evaluate ALLOW/DENY, summary/export (soft ACL) + `samples/poc/wave97-faraday-workspace-acl-demo.sh`
- Wave 98: **GitLab Security Dashboard** — project/group rollups, bind, severity export + `samples/poc/wave98-gitlab-security-dashboard-demo.sh`
- Wave 99: **Nuclei / ProjectDiscovery Cloud sync** — templateset/template catalog, bind, pull-mapped into local registry + `samples/poc/wave99-nuclei-cloud-sync-demo.sh`
- Wave 100: **ZAP AF / Hub plan sync** — Automation Framework plan/context catalog, bind, pull-mapped into local ZAP policies + `samples/poc/wave100-zap-af-hub-sync-demo.sh`
- Wave 101: **Checkov / Bridgecrew pack sync** — policy pack/check catalog, bind, pull-mapped into local IaC rulesets + `samples/poc/wave101-checkov-bridgecrew-sync-demo.sh`
- Wave 102: **Sonar Security Dashboard** — Hotspots + Issues project rollups, bind, severity/status export + `samples/poc/wave102-sonar-security-dashboard-demo.sh`
- Wave 103: **OSV feed / mirror sync** — ecosystem + advisory catalog, bind, pull-mapped into local advisory cache + `samples/poc/wave103-osv-feed-mirror-sync-demo.sh`
- Wave 104: **GitHub Security Overview** — GHAS trilogy (Dependabot + Code Scanning + Secret Scanning) repo rollups, bind, export + `samples/poc/wave104-github-security-overview-demo.sh`
- Wave 105: **EPSS / CISA KEV feed sync** — exploitability feed catalog, bind, pull-mapped into threat-intel cache + `samples/poc/wave105-epss-kev-feed-sync-demo.sh`
- Wave 106: **OpenVEX catalog sync** — VEX document/statement catalog, bind, pull-mapped into suppressions + `samples/poc/wave106-openvex-catalog-sync-demo.sh`
- Wave 107: **SPDX License List sync** — official license-list catalog, bind, pull-mapped into SPDX cache for compliance enrichment + `samples/poc/wave107-spdx-license-list-sync-demo.sh`
- Wave 108: **Trivy DB catalog sync** — vulnerability DB mirrors/advisories, bind, pull-mapped into Trivy DB cache + `samples/poc/wave108-trivy-db-catalog-sync-demo.sh`
- Wave 109: **Grype DB catalog sync** — Anchore Grype DB mirrors/advisories, bind, pull-mapped into Grype DB cache + `samples/poc/wave109-grype-db-catalog-sync-demo.sh`
- Wave 110: **Gitleaks catalog sync** — config/rules catalog, bind, pull-mapped into rule cache; SECRETS `--config` wiring + `samples/poc/wave110-gitleaks-catalog-sync-demo.sh`
- Wave 111: **TruffleHog catalog sync** — detector/source catalog, bind, pull-mapped into detector cache; SECRETS `--include-detectors` wiring + `samples/poc/wave111-trufflehog-catalog-sync-demo.sh`
- Wave 112: **Syft catalog sync** — SBOM/package catalog, bind, pull-mapped into package cache; SBOM `--source-name` wiring + `samples/poc/wave112-syft-catalog-sync-demo.sh`
- Wave 113: **kube-bench CIS catalog sync** — CIS benchmarks/controls, bind, pull-mapped into control cache; KUBERNETES `--benchmark` wiring + `samples/poc/wave113-kube-bench-catalog-sync-demo.sh`
- Wave 114: **Prowler CSPM catalog sync** — provider/check catalog, bind, pull-mapped into check cache; CLOUD_ZT `--checks` wiring + `samples/poc/wave114-prowler-catalog-sync-demo.sh`
- Wave 115: **Cosign trust catalog sync** — trust-policy/key catalog, bind, pull-mapped into key cache; PROVENANCE `--key`/`--certificate-identity` wiring + `samples/poc/wave115-cosign-catalog-sync-demo.sh`
- Wave 116: **Falco rules catalog sync** — rule-pack/rule catalog, bind, pull-mapped into rule cache; Falco ingest catalog enrichment + `samples/poc/wave116-falco-catalog-sync-demo.sh`
- Wave 117: **osquery pack catalog sync** — pack/query catalog, bind, pull-mapped into query cache; osquery ingest catalog enrichment + `samples/poc/wave117-osquery-catalog-sync-demo.sh`
- Wave 118: **kube-hunter catalog sync** — suite/vuln catalog, bind, pull-mapped into vuln cache; `kubeHunterActive` → `--active` + parse enrichment + `samples/poc/wave118-kube-hunter-catalog-sync-demo.sh`
- Wave 119: **Wazuh rules catalog sync** — rule-pack/rule catalog, bind, pull-mapped into rule cache; Wazuh ingest catalog enrichment + `samples/poc/wave119-wazuh-catalog-sync-demo.sh`
- Wave 120: **Chainguard base-image catalog sync** — catalog/image sync, pull-mapped cache, advisory minimal-base remediation hints + `samples/poc/wave120-chainguard-base-image-catalog-sync-demo.sh`
- Wave 121: **Kyverno / Gatekeeper policy catalog sync** — pack/rule sync, pull-mapped cache, admission-gap policy hints + `samples/poc/wave121-kyverno-gatekeeper-catalog-sync-demo.sh`
- Wave 122: **Hadolint Dockerfile rule catalog sync** — config/rule sync, pull-mapped cache, Checkov Dockerfile enrichment + `samples/poc/wave122-hadolint-dockerfile-catalog-sync-demo.sh`
- Wave 123: **Dockle CIS Docker image catalog sync** — benchmark/check sync, pull-mapped cache, BuiltinContainerEngine CIS-DI enrichment + `samples/poc/wave123-dockle-cis-docker-catalog-sync-demo.sh`
- Wave 124: **Terrascan / tfsec IaC policy catalog sync** — pack/policy sync, pull-mapped cache, Checkov AWS/K8s enrichment + `samples/poc/wave124-terrascan-tfsec-catalog-sync-demo.sh`
- Wave 125: **KICS query catalog sync** — pack/query sync, pull-mapped cache, Checkov IaC enrichment + `samples/poc/wave125-kics-query-catalog-sync-demo.sh`
- Wave 126: **Kubescape framework catalog sync** — framework/control sync, pull-mapped cache, import/kube-bench/admission enrichment + `samples/poc/wave126-kubescape-framework-catalog-sync-demo.sh`
- Wave 127: **EU CRA / NIS2 evidence pack lite** — product/obligation registry, heuristic evaluate, auditor evidence export, readiness score + `samples/poc/wave127-cra-nis2-evidence-pack-demo.sh`
- Wave 128: **Air-gap catalog appliance + blind-spot scorecard** — offline catalog bundle sync/export, executive blind-spot drivers + `samples/poc/wave128-airgap-catalog-appliance-demo.sh`
- Wave 130: **Firmware / supplier SBOM merge + evidence lite** — device+supplier SBOM seed/merge, CRA/VEX cues, portfolio bind + `samples/poc/wave130-firmware-supplier-sbom-demo.sh`
- Wave 132: **MSSP multi-tenant evidence pack export lite** — per-customer evidence bundles, portfolio readiness, CRA/blind-spot/leadership cues + `samples/poc/wave132-mssp-evidence-pack-demo.sh`
- Wave 154: **MSSP per-customer EU compliance scorecard lite** — per Wave 132 customer CRA/CVD/NIS2/DORA scorecard rows, generate/export, portfolio readiness + `samples/poc/wave154-mssp-eu-scorecard-demo.sh`
- Wave 134: **DORA Register of Information (RoI) lite** — ICT third-party register, gap heuristics, auditor register export, readiness score + `samples/poc/wave134-dora-register-of-information-demo.sh`
- Wave 136: **EUVD / EU-sovereign vuln feed catalog sync lite** — EUVD feeds/advisories, bind, pull-mapped into EUVD cache, CVE alias lookup + `samples/poc/wave136-euvd-catalog-sync-demo.sh`
- Wave 138: **NIS2 Art.23 incident notification workflow lite** — incident registry with 24h/72h/30d SLA clocks, status transitions, optional CVD link, readiness score + `samples/poc/wave138-nis2-incident-notification-demo.sh`
- Wave 139: **CRA public transparency endpoints lite** — anonymous support-period + disclosure-policy pages (Art.13/14), security.txt, admin sync/config + `samples/poc/wave139-cra-public-transparency-demo.sh`
- Wave 140: **Continuous EU compliance detect lite** — env-driven EU readiness refresh + optional NIS2/CVD SLA evaluate + snapshot on a timer + `samples/poc/wave140-continuous-eu-compliance-demo.sh`
- Wave 141: **CRA Annex VII technical documentation dossier lite** — manufacturer technical file sections (risk/SBOM/vuln-handling/support/conformity), generate/export/readiness + `samples/poc/wave141-cra-technical-dossier-demo.sh`
- Wave 142: **EU compliance grade-drop alerts / digest lite** — compare Wave 135 snapshots, alert on grade/score drop, digest fan-out via notification channels + `samples/poc/wave142-eu-compliance-alerts-demo.sh`
- Wave 143: **Public CRA product SBOM download lite** — anonymous CycloneDX/SPDX-ish SBOM JSON for ACTIVE products (Art.20), admin sync/publish + `samples/poc/wave143-cra-public-sbom-demo.sh`
- Wave 144: **CVD reporter intake lite** — public form API to open CVD cases (CRA Art.14), reporter email hashed, admin intake list/accept + `samples/poc/wave144-cvd-reporter-intake-demo.sh`
- Wave 145: **EU Compliance Control Center SPA** — leadership UI at `/eu-compliance` consolidating Waves 127–144 (readiness grade, modules, actions, SLA panels) + `samples/poc/wave145-eu-compliance-control-center-demo.sh`
- Wave 155: **EU Compliance Control Center deepen** — extends `/eu-compliance` with Waves 146–150 operator actions (DoC, support watches, alert-capsule bridge, public dossier excerpts, NIS2 authority packs) + summary panels + `samples/poc/wave155-eu-compliance-control-center-deepen-demo.sh`
- Wave 156: **Public CRA DoC + SBOM combined transparency index** — anonymous `GET /public/cra/index` + admin sync + `samples/poc/wave156-cra-public-transparency-index-demo.sh`
- Wave 157: **Support-watch digest deepen** — Wave 34 schedule cue + continuous EU hook + `samples/poc/wave157-cra-support-watch-digest-deepen-demo.sh`
- Wave 158: **EU readiness DOC + PUBLIC_TRANSPARENCY modules** — extends Wave 135 readiness composite + `samples/poc/wave158-eu-compliance-doc-transparency-module-demo.sh`
- Wave 159: **NIS2 authority pack → evidence capsule bridge** — seal Wave 150 packs into Wave 137 capsules + `samples/poc/wave159-nis2-authority-capsule-bridge-demo.sh`
- Wave 160: **EU Compliance Control Center deepen II** — extends `/eu-compliance` with Waves 151–159 actions/panels + `samples/poc/wave160-eu-compliance-control-center-deepen2-demo.sh`
- Wave 161: **CRA product risk-class / CE marking cue catalog** — Flyway V133 + `/api/v1/compliance/cra/risk-classes` + `samples/poc/wave161-cra-risk-class-catalog-demo.sh`
- Wave 162: **CVD reporter intake triage / abuse cues** — Flyway V134 + `/api/v1/compliance/cvd/intake/triage` + `samples/poc/wave162-cvd-intake-triage-demo.sh`
- Wave 163: **DORA supervisory pack → evidence capsule bridge** — Flyway V135 + `/api/v1/compliance/dora/supervisory-capsules` + `samples/poc/wave163-dora-supervisory-capsule-bridge-demo.sh`
- Wave 164: **Unified EU auditor sneakernet bundle** — Flyway V136 + `/api/v1/compliance/eu/bundles` + `samples/poc/wave164-eu-auditor-bundle-demo.sh`
- Wave 165: **EU Compliance Control Center deepen III** — extends `/eu-compliance` with Waves 161–164 panels + `samples/poc/wave165-eu-compliance-control-center-deepen3-demo.sh`
- Wave 166: **CRA public risk-class transparency lite** — Flyway V137, anonymous `GET /api/v1/public/cra/risk-classes` + `samples/poc/wave166-cra-public-risk-class-demo.sh`
- Wave 167: **EU auditor bundle → evidence capsule seal bridge lite** — Flyway V138 + `samples/poc/wave167-eu-bundle-capsule-bridge-demo.sh`
- Wave 168: **Continuous EU SLA operations board lite** — Flyway V139 + `samples/poc/wave168-eu-sla-operations-board-demo.sh`
- Wave 169: **CSAF public advisory index deepen lite** — Flyway V140 + `samples/poc/wave169-csaf-public-advisory-index-demo.sh`
- Wave 170: **EU Compliance Control Center deepen IV** — UI-only Waves 166–169 surfaces + `samples/poc/wave170-eu-compliance-control-center-deepen4-demo.sh`
- Wave 171: **EU SLA board → alerts/digest bridge lite** — Flyway V141 + `samples/poc/wave171-eu-sla-board-alerts-demo.sh`
- Wave 172: **CRA public manufacturer portal meta pack lite** — Flyway V142 + anonymous `GET /api/v1/public/cra/portal` + `samples/poc/wave172-cra-public-portal-meta-demo.sh`
- Wave 173: **MSSP EU scorecard → evidence capsule seal bridge lite** — Flyway V143 + `samples/poc/wave173-mssp-eu-scorecard-capsule-bridge-demo.sh`
- Wave 174: **EU readiness historical trend board lite** — Flyway V144 + `/api/v1/compliance/eu/trends` + `samples/poc/wave174-eu-readiness-trend-board-demo.sh`
- Wave 175: **EU Compliance Control Center deepen V** — UI-only Waves 171–174 surfaces + `samples/poc/wave175-eu-compliance-control-center-deepen5-demo.sh`
- Wave 181/182: **EU article traceability + evidence completeness** — Flyway V149, real SBOM/DoC/CVD/NIS2/DORA/capsule/portal presence scoring + `ARTICLE_TRACE` readiness module
- Wave 183: **EU counsel-ready language pack** — `policies/eu-counsel/` + `/api/v1/compliance/eu/counsel-pack` (not legal advice) + `samples/poc/wave183-eu-counsel-pack-demo.sh`
- Wave 184: **External QES handoff pack lite** — Flyway V150 + capsule + TSP checklist (not eIDAS) 
- Wave 185: **EU Trust Control Center deepen** — UI + `samples/poc/wave185-eu-trust-control-center-demo.sh`
- Wave 186: **Ed25519-signed air-gap bundles** — Flyway V151, real `Ed25519` sign/verify over a canonical manifest hash, tampered manifests rejected 400 + `samples/poc/wave186-airgap-signed-bundle-demo.sh`
- Wave 187: **Air-gap catalog freshness SLA** — Flyway V151, `last_verified_at` + `maxAgeDays` → `FRESH`/`STALE`/`MISSING` at `GET /api/v1/integrations/airgap/freshness` + `samples/poc/wave187-airgap-freshness-demo.sh`
- Wave 188: **Air-gap dark-site readiness** — live plan/validate checks (signing, catalogs, freshness, warehouse media) + runbook `docs/airgap-dark-site.md` + `samples/poc/wave188-airgap-dark-site-demo.sh`
- Wave 189: **Signed bundle warehouse** — Flyway V152, `vulnscan.airgap.warehouse-dir` store/list/diff + signature-verified rollback (dry-run default) + `samples/poc/wave189-airgap-warehouse-demo.sh`
- Wave 190: **Air-gap Control Center deepen** — Settings actions for signed export, freshness, dark-site validate, warehouse rollback + `samples/poc/wave190-airgap-control-center-deepen-demo.sh`
- Wave 191: **EU golden path orchestrator** — Flyway V153, `/api/v1/compliance/eu/path` sequences six real steps (onboard → grade → close SLA/CVD → authority pack → seal capsule → publish) over the existing EU services, persisting each step result and a concrete `nextAction`
- Wave 192: **EU Compliance journey UI** — `/eu-compliance` leads with grade + one **Next action** button; the Waves 146–190 deepen panels collapse below it
- Wave 193: **EU week-ops digest** — `POST /api/v1/compliance/eu/path/weekly-digest` aggregates live SLA/trend/article/air-gap open counts and fans out `digest.eu-golden-path`
- Wave 194: **EU evaluator brief** — `GET /api/v1/compliance/eu/path/evaluator-brief` merges declared honest gaps with the live path (evaluator narrative only — not an analyst rating)
- Wave 195: **EU golden path contract + demo** — `EuGoldenPathApiTest` + `samples/poc/wave195-eu-golden-path-demo.sh`
- Wave 176: **EU SLA board alert → evidence capsule seal bridge lite** — Flyway V145 + `samples/poc/wave176-eu-sla-board-alert-capsule-bridge-demo.sh`
- Wave 177: **EU readiness trend → alert bridge lite** — Flyway V146 + `/api/v1/compliance/eu/trends/alerts` + `samples/poc/wave177-eu-trend-alerts-demo.sh`
- Wave 178: **CRA public portal readiness trend cue lite** — Flyway V147 + trend fields merged into anonymous `GET /api/v1/public/cra/portal` + `samples/poc/wave178-cra-public-portal-trend-cue-demo.sh`
- Wave 179: **EU auditor bundle SLA/trend enrichment deepen lite** — Flyway V148 + `samples/poc/wave179-eu-auditor-bundle-enrichment-demo.sh`
- Wave 180: **EU Compliance Control Center deepen VI** — UI-only Waves 176–179 surfaces + `samples/poc/wave180-eu-compliance-control-center-deepen6-demo.sh`
- Waves 181–185: **EU article trust** — Flyway V149–V150 article trace + counsel pack + QES handoff + trust UI
- Waves 186–190: **Air-gap productization** — signed bundles, freshness SLAs, dark-site, warehouse + `docs/airgap-dark-site.md`
- Waves 191–195: **EU golden path** — `/api/v1/compliance/eu/path` journey + week-ops digest + evaluator brief
- Waves 196–200: **MSSP hard tenancy** — `TenantAccessGuard`, AES-GCM envelopes, `/mssp` portal + handoff
- Waves 201–203: **Reference proof** — `samples/reference/*`, reference-export, `/eu-compliance/proof` + `docs/REFERENCE_DEPLOY.md`
- Wave 150: **NIS2 competent-authority notification pack lite** — authority-facing notification evidence packs from Wave 138 incidents (early warning / notification / final report cues), sneakernet/email-attachment export + `samples/poc/wave150-nis2-authority-notification-pack-demo.sh`
- Wave 152: **DORA RoI supervisory export pack deepen lite** — authority/supervisor-facing Register of Information export packs from Wave 134 RoI (CSV-ish JSON + gap summary + seal cue), sneakernet/email-attachment export + `samples/poc/wave152-dora-supervisory-export-demo.sh`
- Wave 151: **Public CRA Declaration of Conformity (DoC) download lite** — anonymous signed DoC JSON for ACTIVE products, admin sync/publish + `samples/poc/wave151-cra-public-doc-demo.sh`
- Wave 146: **CRA EU Declaration of Conformity (DoC) lite** — manufacturer DoC cues (identity, product, essential requirements, standards, signatory), sync/generate/sign/export/readiness + `samples/poc/wave146-cra-declaration-of-conformity-demo.sh`
- Wave 147: **CRA support-period expiry watch lite** — watch ACTIVE product support end dates; OPEN watches when expired/≤90d/≤180d; evaluate/ack/digest + `samples/poc/wave147-cra-support-period-watch-demo.sh`
- Wave 148: **EU grade-alert → evidence capsule seal bridge lite** — when Wave 142 alerts fire (or on demand), seal Wave 137 evidence capsule capturing grade-drop context for sneakernet audit + `samples/poc/wave148-eu-alert-capsule-bridge-demo.sh`
- Wave 137: **Signed auditor evidence capsules lite** — Ed25519/HMAC seal EU/CRA/MSSP exports, verify, sneakernet export + `samples/poc/wave137-signed-evidence-capsule-demo.sh`
- Wave 135: **Unified EU compliance readiness control plane lite** — composite CRA/CSAF/CVD/DORA/MSSP/blind-spot score, snapshots, auditor board-pack export + `samples/poc/wave135-eu-compliance-readiness-demo.sh`
- Wave 133: **CRA coordinated vulnerability disclosure (CVD) workflow lite** — disclosure cases with 24h/72h SLA clocks, status transitions, optional CSAF link, readiness score + `samples/poc/wave133-cra-cvd-disclosure-demo.sh`
- Wave 129: **Local-LLM fix assist (Ollama)** — VPC-local remediation suggest/apply via `/remediation/llm`, HEURISTIC/SEED fallback + `samples/poc/wave129-local-llm-fix-assist-demo.sh`
- Compliance: CIS + PCI/SOC2 lite at `/api/v1/compliance/*`; continuous via `VULNSCAN_CONTINUOUS_CLOUD`
- EDR console: CrowdStrike/Defender sync, incidents, IOCs, host vulns, policies, gated contain/lift/RTR (`/api/v1/edr/*`)
- IAST/RASP: `vulnscan-iast-agent` (`-javaagent:...`) + `POST /api/v1/iast/events` + `IAST` scans
- Firmware + mobile APK/IPA: `FIRMWARE`, `MOBILE`
- IDE plugins: `ide/vscode`, `ide/jetbrains`
- Auth: API key, OIDC JWT (iss/aud verified), or SAML ACS; tenants + RBAC + scan quotas
- On-prem SSO lab: Keycloak via `docker compose` + Dev Container (see `deploy/keycloak/`)
- Repo discovery: filesystem, GitHub, GitLab, Bitbucket, Azure DevOps
- In-cluster deploy: `deploy/k8s/` + `Dockerfile`
- Team dashboard SPA at `/` (Overview, Scans, Findings, Repos, Team, Apps, Portfolio, EDR, Inventory, Issues, Access, Posture, ASM, Advanced, Detect, Risk & SLA, Compliance, EU Compliance, IAST, Schedules, Audit, Settings)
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
export VULNSCAN_CONTINUOUS_EU=true                 # EU readiness + NIS2/CVD SLA refresh on a timer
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

## License

This project is licensed under the [MIT License](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). By participating, you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities per [SECURITY.md](SECURITY.md).
