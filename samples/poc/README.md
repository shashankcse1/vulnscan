# VulnScan PoC golden path

Self-hosted demo for a 30–60 minute board / CISO walkthrough. Assumes server on `http://localhost:8080` with `X-API-Key`.

## Prerequisites

- Server running (`mvn -pl vulnscan-server spring-boot:run` or Docker/K8s)
- `VULNSCAN_API_KEY` matching the key you pass below
- Optional CLIs: `trivy`, `gitleaks`, `semgrep` (builtins used if missing)

## Forty Pack demo (Wave 19)

```bash
./samples/poc/wave19-forty-demo.sh
```

Curls `/api/v1/cnapp/forty/brief` plus sample cloud/identity/appsec/program endpoints. Open UI `/forty`.

## Non-Java IAST contract (Wave 22)

```bash
./samples/poc/wave22-iast-demo.sh
```

See `samples/iast/README.md` for the shared event JSON shape.

## ASM analytics lite (Wave 23)

```bash
./samples/poc/wave23-asm-demo.sh
```

Snapshots → history (CHANGED ports) → timeline. Open UI `/asm`.

## Twenty Pack + ticket sync lite (Wave 24)

```bash
./samples/poc/wave24-twenty-demo.sh
```

Curls `/api/v1/cnapp/twenty/brief` plus sample endpoints and outbound ticket comment. Open UI `/twenty`.

## Next-20 Pack (Wave 25)

```bash
./samples/poc/wave25-next20-demo.sh
```

Curls `/api/v1/cnapp/next20/brief` plus sample cloud/runtime/appsec/program endpoints. Open UI `/next20`.

## Plus-20 Pack (Wave 26)

```bash
./samples/poc/wave26-plus20-demo.sh
```

Curls `/api/v1/cnapp/plus20/brief` plus sample cloud/runtime/appsec/program endpoints. Open UI `/plus20`.

## Leadership Scorecard (Wave 27)

```bash
./samples/poc/wave27-leadership-demo.sh
```

Curls `/api/v1/cnapp/leadership/brief`, scorecard, board-pack, honest-gaps. Open UI `/leadership`.

## Leaders Depth (Wave 28)

```bash
./samples/poc/wave28-leadership-depth-demo.sh
```

Curls depth-brief, scorecard snapshot/trends, business-context-risk, code-cloud-runtime, platform-completeness, evidence-pack. Open UI `/leadership/depth`.

## OSS parity (Wave 29)

```bash
./samples/poc/wave29-oss-parity-demo.sh
```

Imports Kubescape/ZAP/OpenVAS samples; documents reimport-merge, suppression delete, SPDX report (`?format=spdx`).

## OSS leadership (Wave 30)

```bash
./samples/poc/wave30-oss-leadership-demo.sh
```

Creates a hashed API token, application (product), portfolio summary, DefectDojo-style engagement, and component inventory. Open UI `/portfolio` and Settings → API tokens.

## OSS program (Wave 31)

```bash
./samples/poc/wave31-oss-program-demo.sh
```

Lists quality-gate policies, runs a CODE scan + release gate, exports OpenVEX + findings CSV, and shows duplicate fingerprints. CI templates under `samples/ci/`. UI: Findings CSV/bulk/merge, Scan gate policy, Settings OpenVEX.

## OSS DevEx + Registry (Wave 31)

```bash
./samples/poc/wave31-oss-devex-demo.sh
```

Strict quality gate, Harbor-lite registry project + scan, DefectDojo Test/Endpoint tree under an engagement. Composite GH Action: `.github/actions/vulnscan-scan`. UI: `/registries`, Portfolio engagements.

## Platform depth (Wave 35)

```bash
./samples/poc/wave35-platform-depth-demo.sh
```

Ingress mTLS status, Neo4j status/sync hooks, Harbor product (robots/replication/GC), polyglot IAST ingest + agent registry. Agents under `agents/`; K8s `deploy/k8s/ingress-mtls.yaml`; Neo4j via `docker compose --profile graph up -d neo4j`.

## OSS policy & CI leadership (Wave 36)

```bash
./samples/poc/wave36-oss-policy-demo.sh
```

OPA/Rego gates (`/policies/opa`, `/scans/{id}/gate/opa`), bundled SAST/secrets/IaC rule packs, Faraday/Sonar/DefectDojo IMPORT samples, Dependabot-style auto Fix-PR dry-run. GitLab CI Component: `samples/ci/gitlab-ci/component/vulnscan-gate/`.

## OSS analysis leadership (Wave 37)

```bash
./samples/poc/wave37-oss-analysis-demo.sh
```

DT analysis policy, ignore rules, rule packs executed by builtins, Nuclei import, CI decorate dry-run, portfolio vulns. CI: `samples/ci/jenkins/`, `samples/ci/azure-pipelines/`.

## Market leadership (Wave 38)

```bash
./samples/poc/wave38-market-lead-demo.sh
```

Analysis policy license/EPSS enforcement, auto-assignment rules + triage apply, findings query language (`severity:CRITICAL kev:true`), SBOM component diff.

## Program ops (Wave 39)

```bash
./samples/poc/wave39-program-ops-demo.sh
```

Scheduled auto Fix-PRs, license inventory + allow-list, digest scheduler status, CODE scans with `options.diffBase` / `changedFiles`. Env: `VULNSCAN_CONTINUOUS_AUTO_PRS`, `VULNSCAN_CONTINUOUS_DIGESTS`.

## OSS program depth (Wave 40)

```bash
./samples/poc/wave40-oss-program-depth-demo.sh
```

Multi-ecosystem auto-PRs, SLA policy CRUD, exception expire-sweep, portfolio health grades, DefectDojo export. Agent marathon plan: `docs/AGENT_2H_RUN_PLAN.md`.

## Watch & schedule ops (Wave 41)

```bash
./samples/poc/wave41-watch-schedule-ops-demo.sh
```

CVE/package/repo watchlists + matches, schedule PUT (enable/cron) and run-now.

## Supply-chain attest (Wave 42)

```bash
./samples/poc/wave42-supply-chain-attest-demo.sh
```

SLSA/attestation cues, analysis-policy SBOM freshness (`maxSbomAgeDays`), Harbor project CVE trend.

## ASPM triage (Wave 43)

```bash
./samples/poc/wave43-aspm-triage-demo.sh
```

Bulk reopen, risk-score factor explain, assign-rule templates (KEV/critical/secrets/SCA).

## CI decorate leadership (Wave 44)

```bash
./samples/poc/wave44-ci-decorate-lead-demo.sh
```

OPA pack gallery (`release`/`strict`/`ci`), gate SARIF annotations, Bitbucket + Gitea decorate dry-run. Samples under `samples/ci/bitbucket-pipelines/` and `samples/ci/gitea/`.

## Export & sync (Wave 45)

```bash
./samples/poc/wave45-export-sync-demo.sh
```

DT-style BOM pull (local export / live DT), Faraday vulns export, OpenVEX push dry-run, findings CSV with license/EPSS/KEV columns.

## Grouped auto-PRs (Wave 46)

```bash
./samples/poc/wave46-grouped-auto-prs-demo.sh
```

Dependabot-style `groupRules` (ecosystem + dependency type + max members), grouped preview with gate, run includes groups, in-memory history. Single-repo/config scope.

## Policy governance (Wave 47)

```bash
./samples/poc/wave47-policy-governance-demo.sh
```

Rule pack health/validate/test; ignore rules with expiry, scope, justification, preview match count, expire-sweep (+ optional notify).

## Remediation closure (Wave 48)

```bash
./samples/poc/wave48-remediation-closure-demo.sh
```

Engagement health grade + bulk retest; campaign SLA (breach/due-soon/owners/ticket); campaign notify dry-run (`digest.sla`).

## Registry vulnerability ops (Wave 49)

```bash
./samples/poc/wave49-registry-vuln-ops-demo.sh
```

Cross-project CVE overview; per-project metrics, by-image grouping, fingerprint delta (new/fixed/persisting/regressed), CSV export.

## SBOM freshness ops (Wave 50)

```bash
./samples/poc/wave50-sbom-freshness-demo.sh
```

Freshness inventory vs `maxSbomAgeDays`, stale list, re-eval only stale SBOMs, reeval/compare fingerprint delta.

## License compliance (Wave 51)

```bash
./samples/poc/wave51-license-compliance-demo.sh
```

License summary (denied/allowed/review), violations, evaluate dry-run, package roll-up, CSV export — FOSSA/Mend-lite, not SaaS graph.

## SARIF Code Scanning push (Wave 52)

```bash
./samples/poc/wave52-sarif-push-demo.sh
# optional: SCAN_ID=<uuid> ./samples/poc/wave52-sarif-push-demo.sh
```

Status, preview counts, findings+gate bundle, push dry-run (live needs `GITHUB_TOKEN` + `dryRun=false` + `confirmAction=true`).

## RiskScorer weights (Wave 53)

```bash
./samples/poc/wave53-risk-weights-demo.sh
```

Get/put weights, presets (`balanced|exposureFirst|exploitFirst|agentGapFirst`), what-if preview, sample rescore, reset — not commercial VPR SaaS.

## Multi-repo auto-PRs (Wave 54)

```bash
./samples/poc/wave54-multi-repo-auto-prs-demo.sh
```

Repos CRUD, inventory discover (dry-run), preview-multi, tick with `plannedByRepo` — Dependabot multi-repo lite, not multi-org SaaS.

## DT analysis depth (Wave 55)

```bash
./samples/poc/wave55-dt-analysis-depth-demo.sh
# optional: APP_ID=<uuid> ./samples/poc/wave55-dt-analysis-depth-demo.sh
```

Portfolio analysis summary, CVE/component impact, project components/metrics/trend+snapshot, portfolio policy evaluate — not full Dependency-Track SaaS.

## Engagement program depth (Wave 56)

```bash
./samples/poc/wave56-engagement-program-demo.sh
```

Create engagement (default checklist), transition IN_PROGRESS→CLOSED, complete checklist item, metrics, reopen — DefectDojo program lite, not SaaS.

## SLSA verifier lite (Wave 57)

```bash
./samples/poc/wave57-slsa-verifier-demo.sh
```

Policy, structural verify (+ DSSE unwrap), batch, builders, subject digest lookup — not full Sigstore/SLSA reference verifier.

## Gate history + baseline drift (Wave 58)

```bash
APP_ID=… SCAN_ID=… ./samples/poc/wave58-gate-history-drift-demo.sh
```

Record quality gate evaluations, app/scan history + pass-rate summary, configure drift alert thresholds, dry-run drift check (fan-out `baseline.drift` when not dry-run) — not full SonarQube Quality Gate history SaaS.

## DT analysis state + VEX bridge (Wave 59)

```bash
APP_ID=… ./samples/poc/wave59-dt-analysis-state-demo.sh
```

Upsert component×CVE analysis state (NOT_AFFECTED/FALSE_POSITIVE/…), rollup + enriched summary, apply-vex dry-run, OpenVEX export `?source=analysis` — not full Dependency-Track SaaS.

## Fix-PR lifecycle (Wave 60)

```bash
./samples/poc/wave60-fix-pr-lifecycle-demo.sh
```

Persisted auto-PR runs/PRs, sync (GitHub or `forceState` lab), close-findings on MERGED — not full Dependabot multi-org SaaS.

## Engagement Test↔Finding + Notes (Wave 61)

```bash
ENG_ID=… SCAN_ID=… ./samples/poc/wave61-engagement-test-findings-demo.sh
```

Create test, import-from-scan / bind findings, engagement notes, enriched tree — not full DefectDojo SaaS.

## Engagement Endpoint↔Finding + Report (Wave 62)

```bash
ENG_ID=… SCAN_ID=… ./samples/poc/wave62-endpoint-findings-demo.sh
```

Derive endpoints with location binds, bind-from-scan, JSON findings report — not full DefectDojo SaaS.

## Dependabot security-alerts inbox (Wave 63)

```bash
OWNER_REPO=acme/demo ./samples/poc/wave63-security-alerts-demo.sh
```

Force-seed (or live `GITHUB_TOKEN` Dependabot Alerts API), inbox filters, dismiss/reopen, link-findings — not full Dependabot multi-org SaaS.

## Harbor CVE allowlist + webhooks (Wave 64)

```bash
PROJECT_ID=… ./samples/poc/wave64-harbor-cve-webhooks-demo.sh
```

Per-project CVE allowlist + preview, project webhook CRUD/test/notify (scan completed / high CVE) — not Harbor blob daemon.

## Code Scanning alerts inbox (Wave 65)

```bash
OWNER_REPO=acme/demo ./samples/poc/wave65-code-scanning-alerts-demo.sh
```

Force-seed (or live `GITHUB_TOKEN` Code Scanning Alerts API), inbox filters, dismiss/reopen, link-findings — complements SARIF push; not full GHAS SaaS.

## Jira custom-field sync (Wave 66)

```bash
TICKET_KEY=VS-DEMO66 ./samples/poc/wave66-jira-custom-field-sync-demo.sh
```

Field-map CRUD/preview (`finding.severity` → `customfield_XXXXX`), ticket field sync (dry-run / offline PUT), inbound webhook apply, attachment stubs — not full Jira field catalog or binary upload.

## Semgrep ruleset registry (Wave 67)

```bash
./samples/poc/wave67-semgrep-ruleset-demo.sh
```

Bundled catalog + custom rulesets, validate/resolve, app bind/preview — CODE scans honor `semgrepConfig`/`applicationId`; not Semgrep App SaaS.

## Sonar quality profiles (Wave 68)

```bash
./samples/poc/wave68-sonar-quality-profiles-demo.sh
```

Bundled Sonar Way lite per language, copy/activate/severity, app bind — filters builtin SAST; not SonarQube rule DB sync. Distinct from quality **gates** (pass/fail thresholds).

## Secret Scanning alerts inbox (Wave 69)

```bash
OWNER_REPO=acme/demo ./samples/poc/wave69-secret-scanning-alerts-demo.sh
```

Force-seed (or live `GITHUB_TOKEN` Secret Scanning Alerts API), inbox filters, resolve/reopen, link-findings — completes GHAS trilogy with Dependabot + Code Scanning; never stores secret plaintext; push protection / custom patterns in Wave 82.

## GitLab vulnerability findings inbox (Wave 70)

```bash
PROJECT_PATH=acme/demo ./samples/poc/wave70-gitlab-vulnerability-findings-demo.sh
```

Force-seed (or live `GITLAB_TOKEN` / `GITLAB_URL`), dismiss/confirm/resolve/reopen, link-findings — peer to GHAS trilogy; not Ultimate Security Dashboard SaaS.

## IaC ruleset registry (Wave 71)

```bash
./samples/poc/wave71-iac-ruleset-demo.sh
```

Bundled terraform/k8s/CFN/dockerfile/secrets packs, custom catalog CRUD, app bind/preview, resolve → Checkov/Trivy args — Semgrep Wave 67 parallel for IaC; not Bridgecrew / Prisma Cloud SaaS.

## Security Hotspots inbox (Wave 72)

```bash
PROJECT_KEY=acme/demo ./samples/poc/wave72-security-hotspots-demo.sh
```

Force-seed (or live `SONAR_TOKEN`/`SONAR_URL`, or `fromFindings` SAST derivation), review SAFE/FIXED/ACKNOWLEDGED, reopen, link-findings — complements quality profiles; not SonarQube Hotspots SaaS.

## Nuclei template registry (Wave 73)

```bash
./samples/poc/wave73-nuclei-templateset-demo.sh
```

Bundled cves/exposures/misconfig packs, custom catalog CRUD, app bind/preview, resolve → Nuclei CLI args — Semgrep/IaC ruleset parallel for DAST; not ProjectDiscovery Cloud SaaS.

## Sonar Issues inbox (Wave 74)

```bash
PROJECT_KEY=acme/demo ./samples/poc/wave74-sonar-issues-demo.sh
```

Force-seed (or live `SONAR_TOKEN`/`SONAR_URL`, or `fromFindings`), confirm/resolve/reopen, link-findings — BUG/VULNERABILITY/CODE_SMELL peer to Hotspots; not SonarQube Issues SaaS.

## ZAP policy registry (Wave 75)

```bash
./samples/poc/wave75-zap-policy-demo.sh
```

Bundled baseline/ajax/api/ci-strict packs, custom catalog CRUD, app bind/preview, resolve → zap-baseline args — Nuclei Wave 73 peer for OWASP ZAP; not ZAP Hub SaaS.

## OSV.dev feed cache (Wave 76)

```bash
./samples/poc/wave76-osv-feed-cache-demo.sh
```

Seed offline advisories, query/querybatch cache hits, advisory lookup, summary/warmup — Dependency-Track peer for local OSV locality; not full OSV mirror SaaS.

## License attribution graph (Wave 77)

```bash
./samples/poc/wave77-license-attribution-graph-demo.sh
```

Seed/rebuild package↔license graph, GPL subgraph query, attribution notice roll-up + CSV — FOSSA-class lite; not Mend/FOSSA SaaS.

## Dependabot multi-org (Wave 78)

```bash
./samples/poc/wave78-multi-org-auto-prs-demo.sh
```

Org catalog/sync (merge into Wave 54 repos), preview-by-org, security-alerts sync/list/summary by org — Dependabot multi-org lite; not GitHub App multi-org SaaS.

## Jira field catalog (Wave 79)

```bash
./samples/poc/wave79-jira-field-catalog-demo.sh
```

Force-seed/live field catalog sync, search, bind map→catalog, attachment stub download cues — Wave 66 deepen; not full Jira admin / binary upload SaaS.

## DT project sync (Wave 80)

```bash
./samples/poc/wave80-dt-project-sync-demo.sh
```

Force-seed/live DT project catalog, bind to local apps, pull-mapped BOMs — Dependency-Track commercial sync lite; not full DT SaaS.

## DT teams / ACL / notifications (Wave 81)

```bash
./samples/poc/wave81-dt-teams-acl-demo.sh
```

Team catalog sync/bind, project×team ACL seed, notification rule sync + local-channel preview — closes Wave 80 soft gap; not finding bidirectional sync.

## GHAS custom patterns + push protection (Wave 82)

```bash
./samples/poc/wave82-ghas-push-protection-demo.sh
```

Custom pattern sync/bind, ORG/REPO push-protection policies, BLOCK/WARN evaluate with redacted matches — closes Wave 69 soft gap; not full GHAS SaaS.

## Faraday workspace sync (Wave 83)

```bash
./samples/poc/wave83-faraday-workspace-sync-demo.sh
```

Workspace/host catalog sync/bind, export-mapped + import-mapped (IMPORT format=faraday) — closes Wave 45 Faraday bidirectional soft gap; not full Faraday SaaS.

## DefectDojo Product Type hierarchy (Wave 84)

```bash
./samples/poc/wave84-product-type-hierarchy-demo.sh
```

Product Type seed/bind, Product Type → Product → Engagement tree + hierarchy — closes DD engagement soft gap; not full DefectDojo Product/ACL SaaS.

## Harbor retention / immutable tags (Wave 85)

```bash
./samples/poc/wave85-harbor-retention-demo.sh
```

Per-project retention policy (keepLastN/keepDays), immutable tag patterns, preview/execute on catalog images — Harbor control-plane deepen; not blob daemon.

## Semgrep App project / policy sync (Wave 86)

```bash
./samples/poc/wave86-semgrep-app-sync-demo.sh
```

Semgrep App project/policy catalog sync (`forceSeed` or live `SEMGREP_APP_*`), bind to applications, pull-mapped into local rulesets — closes Wave 67 App soft gap; not full Semgrep Cloud SaaS.

## ServiceNow field catalog (Wave 87)

```bash
./samples/poc/wave87-servicenow-field-catalog-demo.sh
```

ServiceNow field catalog sync (`forceSeed` or live `SERVICENOW_*`), thin maps (`provider=servicenow`), bind/preview/field sync — closes SNOW asymmetry vs Jira Wave 79; not full ITSM/CMDB SaaS.

## Sonar Quality Profile sync (Wave 88)

```bash
./samples/poc/wave88-sonar-quality-profile-sync-demo.sh
```

Sonar QP/rule catalog sync (`forceSeed` or live `SONAR_TOKEN`/`SONAR_URL`), activations sync, pull-mapped into local quality profiles — closes Wave 68 soft gap; not full SonarQube Quality Profile SaaS.

## ASM warehouse deepen (Wave 89)

```bash
./samples/poc/wave89-asm-warehouse-demo.sh
```

ASM warehouse catalog sync (derive from snapshots or `forceSeed`), rollups by provider/tag, CSV export, retention policy CRUD/execute — closes Wave 23 warehouse soft gap; not commercial ASM crawler SaaS. UI `/asm`.

## OPA control-plane deepen (Wave 90)

```bash
./samples/poc/wave90-opa-control-plane-demo.sh
```

OPA pack catalog sync (bundled `release|strict|ci`), app bind, evaluate with decision log, scan catalog gate — closes Wave 36 control-plane soft gap; not Styra DAS / OPA Enterprise SaaS. Settings → Sync OPA packs.

## Sonar Quality Gate catalog (Wave 91)

```bash
./samples/poc/wave91-sonar-quality-gate-demo.sh
```

Sonar Quality Gate catalog sync (`forceSeed` or live `SONAR_TOKEN`/`SONAR_URL`), app bind, local evaluate, project-status observations, CSV export — closes Wave 58 soft gap; not SonarQube Quality Gate SaaS. Settings → Sync Sonar QGs.

## Sigstore provenance control-plane (Wave 92)

```bash
./samples/poc/wave92-sigstore-provenance-demo.sh
```

Sigstore/SLSA attestation catalog sync (lab fixtures), app bind, structural evaluate via Wave 57 verifier, verification log, CSV/NDJSON export — closes Wave 57 soft gap; not Rekor/Fulcio/TUF reference verifier. Settings → Sync Sigstore catalog.

## SSO session control-plane (Wave 93)

```bash
./samples/poc/wave93-sso-session-control-demo.sh
```

Persisted SSO session inventory (fingerprints only), admin revoke, logout, audit events, CSV export — closes Wave 21 session UX soft gap; not a full OIDC IdP / user directory. Settings → Current SSO session.

## Sonar QG branch/PR refs (Wave 94)

```bash
./samples/poc/wave94-sonar-qg-ref-status-demo.sh
```

Sonar Quality Gate branch/PR ref bindings, status sync (`forceSeed` or live `branch`/`pullRequest`), local evaluate, observations/export — closes Wave 91 branch/PR soft cue; not Sonar branch admin / webhook / Enterprise SaaS. Settings → Sonar QG refs.

## Product Type ACL (Wave 95)

```bash
./samples/poc/wave95-product-type-acl-demo.sh
```

DefectDojo Product Type members (VIEWER|ANALYST|LEAD), ACL seed, evaluate ALLOW/DENY with append-only audit, summary/CSV export — closes Wave 84 ACL soft cue; advisory soft ACL only (AuthContext remains authoritative); SSO group bind deepen in Wave 96; not full DD authorization SaaS. Portfolio → Product types.

## SSO group → Product Type ACL (Wave 96)

```bash
./samples/poc/wave96-sso-group-acl-demo.sh
```

IdP group catalog sync (`forceSeed` or claim `groups[]`), bind group→Product Type role, apply → `SSO_GROUP` members, evaluate with `groups[]` (`matchedVia`), CSV export — closes Wave 95 SSO group soft cue; not a full OIDC IdP / user directory / federation broker. Portfolio → Sync SSO groups.

## Faraday workspace ACL (Wave 97)

```bash
./samples/poc/wave97-faraday-workspace-acl-demo.sh
```

Faraday workspace members (VIEWER|ANALYST|LEAD), ACL seed, evaluate ALLOW/DENY (VIEW|ANALYZE|EXPORT|MANAGE) with append-only audit, summary/CSV export — closes Wave 83 multi-tenant ACL soft cue; advisory soft ACL only; not full Faraday RBAC / finding bi-sync SaaS. Settings → Faraday workspace ACL.

## GitLab Security Dashboard (Wave 98)

```bash
./samples/poc/wave98-gitlab-security-dashboard-demo.sh
```

Project/group severity rollups over Wave 70 GitLab vuln inbox, sync/bind/export/snapshots — closes Wave 70 Security Dashboard soft cue; not GitLab Ultimate Security Center / vulnerability-management SaaS. Settings → GitLab Security Dashboard.

## Nuclei / ProjectDiscovery Cloud sync (Wave 99)

```bash
./samples/poc/wave99-nuclei-cloud-sync-demo.sh
```

Cloud templateset/template catalog sync (`forceSeed` or live `PDCP_*` / `NUCLEI_CLOUD_*`), bind to apps, pull-mapped into local Wave 73 Nuclei templatesets (`source=NUCLEI_CLOUD`) — closes Wave 73 cloud sync soft cue; not full ProjectDiscovery Cloud / nuclei-templates marketplace SaaS. Settings → Sync Nuclei Cloud / Nuclei Cloud pull-mapped.

## ZAP AF / Hub plan sync (Wave 100)

```bash
./samples/poc/wave100-zap-af-hub-sync-demo.sh
```

ZAP Automation Framework / Hub plan + context catalog sync (`forceSeed`, live `ZAP_HUB_*`, or `ZAP_AF_PLAN_DIR`), bind to apps, pull-mapped into local Wave 75 ZAP policies (`source=ZAP_HUB`) — closes Wave 75 Hub/AF soft cue; not full ZAP Hub / Desktop AF / daemon SaaS. Settings → Sync ZAP Hub / ZAP Hub pull-mapped.

## Checkov / Bridgecrew pack sync (Wave 101)

```bash
./samples/poc/wave101-checkov-bridgecrew-sync-demo.sh
```

Bridgecrew/Checkov Cloud pack + policy catalog sync (`forceSeed` or live `BRIDGECREW_*` / `PRISMA_*` / `BC_API_KEY`), bind to apps, pull-mapped into local Wave 71 IaC rulesets (`source=BRIDGECREW`) — closes Wave 71 cloud pack soft cue; not full Bridgecrew / Prisma Cloud policy SaaS. Settings → Sync Checkov Cloud / Checkov Cloud pull-mapped.

## Sonar Security Dashboard (Wave 102)

```bash
./samples/poc/wave102-sonar-security-dashboard-demo.sh
```

Aggregates Wave 72 Hotspots + Wave 74 Issues into project Security Dashboard rollups (`forceSeed` or derived from inboxes), bind to apps, severity/status/category export — GitLab SD Wave 98 peer for Sonar; not SonarQube Hotspots/Issues SaaS. Settings → Sonar Security Dashboard.

## OSV feed / mirror sync (Wave 103)

```bash
./samples/poc/wave103-osv-feed-mirror-sync-demo.sh
```

OSV ecosystem + advisory catalog sync (`forceSeed` or live `OSV_API_URL` / `api.osv.dev`), bind to apps, pull-mapped into Wave 76 `osv_advisory_cache` — closes Wave 76 mirror soft cue; not full OSV GCS dump / DT SaaS feed. Settings → Sync OSV feeds / OSV pull-mapped.

## GitHub Security Overview (Wave 104)

```bash
./samples/poc/wave104-github-security-overview-demo.sh
```

Aggregates Wave 63 Dependabot + Wave 65 Code Scanning + Wave 69 Secret Scanning into per-repo Security Overview rollups (`forceSeed` or derived from inboxes), bind to apps, alertType/severity/state export — GitLab SD / Sonar SD peer for GitHub; not full GHAS Security Overview SaaS. Settings → GitHub Security Overview.

## EPSS / CISA KEV feed sync (Wave 105)

```bash
./samples/poc/wave105-epss-kev-feed-sync-demo.sh
```

CISA KEV + FIRST EPSS feed catalog sync (`forceSeed` or live `CISA_KEV_URL` / `EPSS_API_URL`), bind to apps, pull-mapped into `threat_intel_cache` consulted by `ThreatIntelService` — OSV Wave 103 peer for exploitability; not commercial VPR SaaS. Settings → Sync EPSS/KEV / EPSS/KEV pull-mapped.

## OpenVEX catalog sync (Wave 106)

```bash
./samples/poc/wave106-openvex-catalog-sync-demo.sh
```

OpenVEX document + statement catalog sync (`forceSeed` or live `VULNSCAN_VEX_PULL_URL` / `OPENVEX_HUB_URL`), bind to apps, pull-mapped into suppressions via Wave 31 import — closes Wave 45/59 VEX catalog soft cue; not OpenVEX Hub SaaS. Settings → Sync OpenVEX / OpenVEX pull-mapped.

## SPDX License List sync (Wave 107)

```bash
./samples/poc/wave107-spdx-license-list-sync-demo.sh
```

SPDX License List + license catalog sync (`forceSeed` or live `SPDX_LICENSE_LIST_URL` / `VULNSCAN_SPDX_URL`), bind to apps, pull-mapped into `spdx_license_cache` consulted by `LicenseComplianceOpsService` — closes Wave 51/77 license-list soft cue; not Mend/FOSSA SaaS. Settings → Sync SPDX licenses / SPDX pull-mapped.

## Trivy DB catalog sync (Wave 108)

```bash
./samples/poc/wave108-trivy-db-catalog-sync-demo.sh
```

Trivy vulnerability DB mirror + advisory catalog sync (`forceSeed` or live `TRIVY_DB_RELEASES_URL` / aquasecurity/trivy-db releases), bind to apps, pull-mapped into `trivy_db_cache` with cache lookup — closes Wave 47 Trivy DB soft cue; not Aqua Enterprise / full trivy-db blob. Settings → Sync Trivy DB / Trivy DB pull-mapped.

## Grype DB catalog sync (Wave 109)

```bash
./samples/poc/wave109-grype-db-catalog-sync-demo.sh
```

Anchore Grype vulnerability DB mirror + advisory catalog sync (`forceSeed` or live `GRYPE_DB_RELEASES_URL` / anchore/grype releases), bind to apps, pull-mapped into `grype_db_cache` with cache lookup — Trivy DB Wave 108 peer; not Anchore Enterprise / full grype-db blob. Settings → Sync Grype DB / Grype DB pull-mapped.

## Gitleaks catalog sync (Wave 110)

```bash
./samples/poc/wave110-gitleaks-catalog-sync-demo.sh
```

Gitleaks config + rule catalog sync (`forceSeed` or live `GITLEAKS_CONFIG_URL` / gitleaks/gitleaks releases), bind to apps, pull-mapped into `gitleaks_rule_cache`; SECRETS scans honor `options.gitleaksConfig` → `--config` — secrets locality peer to Semgrep/Trivy/Grype; not GitGuardian SaaS. Settings → Sync Gitleaks / Gitleaks pull-mapped.

## TruffleHog catalog sync (Wave 111)

```bash
./samples/poc/wave111-trufflehog-catalog-sync-demo.sh
```

TruffleHog source + detector catalog sync (`forceSeed` or live `TRUFFLEHOG_RELEASES_URL` / trufflesecurity/trufflehog releases), bind to apps, pull-mapped into `trufflehog_detector_cache`; SECRETS scans honor `options.trufflehogDetectors` → `--include-detectors` — Gitleaks Wave 110 peer for verified secrets; not TruffleHog Enterprise SaaS. Settings → Sync TruffleHog / TruffleHog pull-mapped.

## Syft catalog sync (Wave 112)

```bash
./samples/poc/wave112-syft-catalog-sync-demo.sh
```

Syft SBOM / package catalog sync (`forceSeed` or live `SYFT_RELEASES_URL` / anchore/syft releases), bind to apps, pull-mapped into `syft_package_cache`; SBOM scans honor `options.syftName`/`sourceName` → `--source-name` — Grype Wave 109 peer for Anchore Syft locality; not Anchore Enterprise SaaS. Settings → Sync Syft / Syft pull-mapped.

## kube-bench CIS catalog sync (Wave 113)

```bash
./samples/poc/wave113-kube-bench-catalog-sync-demo.sh
```

kube-bench CIS benchmark + control catalog sync (`forceSeed` or live `KUBE_BENCH_RELEASES_URL` / aquasecurity/kube-bench releases), bind to apps, pull-mapped into `kube_bench_control_cache`; KUBERNETES scans honor `options.kubeBenchBenchmark`/`benchmark` → `--benchmark` — Checkov Wave 101 peer for K8s CIS locality; not Aqua Enterprise SaaS. Settings → Sync kube-bench / kube-bench pull-mapped.

## Prowler CSPM catalog sync (Wave 114)

```bash
./samples/poc/wave114-prowler-catalog-sync-demo.sh
```

Prowler provider + check catalog sync (`forceSeed` or live `PROWLER_RELEASES_URL` / prowler-cloud/prowler releases), bind to apps, pull-mapped into `prowler_check_cache`; CLOUD_ZT scans honor `options.prowlerChecks`/`checks` → `--checks` — Checkov/kube-bench peer for multi-cloud CSPM locality; not Prowler Cloud / Prisma SaaS. Settings → Sync Prowler / Prowler pull-mapped.

## Cosign trust catalog sync (Wave 115)

```bash
./samples/poc/wave115-cosign-catalog-sync-demo.sh
```

Cosign trust-policy + key catalog sync (`forceSeed` or live `COSIGN_RELEASES_URL` / sigstore/cosign releases), bind to apps, pull-mapped into `cosign_key_cache`; PROVENANCE scans honor `options.cosignKey`/`cosignIdentity`/`cosignIssuer` → `--key` / `--certificate-identity` / `--certificate-oidc-issuer` — Sigstore Wave 92 peer for signature trust locality; not Rekor/Fulcio/TUF reference verifier. Settings → Sync Cosign / Cosign pull-mapped.

## Falco rules catalog sync (Wave 116)

```bash
./samples/poc/wave116-falco-catalog-sync-demo.sh
```

Falco rule-pack + rule catalog sync (`forceSeed` or live `FALCO_RULES_RELEASES_URL` / falcosecurity/rules releases), bind to apps, pull-mapped into `falco_rule_cache`; Falco ingest enriches priority/MITRE from cache — runtime peer to kube-bench/Prowler; not Falco Cloud / Sysdig Secure SaaS. Settings → Sync Falco / Falco pull-mapped.

## osquery pack catalog sync (Wave 117)

```bash
./samples/poc/wave117-osquery-catalog-sync-demo.sh
```

osquery pack + query catalog sync (`forceSeed` or live `OSQUERY_PACKS_RELEASES_URL` / osquery/osquery releases), bind to apps, pull-mapped into `osquery_query_cache`; osquery ingest enriches severity/platform from cache — Falco Wave 116 peer for host posture; not Fleet / Kolide SaaS. Settings → Sync osquery / osquery pull-mapped.

## kube-hunter catalog sync (Wave 118)

```bash
./samples/poc/wave118-kube-hunter-catalog-sync-demo.sh
```

kube-hunter suite + vuln catalog sync (`forceSeed` or live `KUBE_HUNTER_RELEASES_URL` / aquasecurity/kube-hunter releases), bind to apps, pull-mapped into `kube_hunter_vuln_cache`; KUBERNETES scans honor `options.kubeHunterActive`/`active` → `--active` and enrich findings from cache — kube-bench Wave 113 peer for attack-surface locality; not Aqua / commercial K8s attack-surface SaaS. Settings → Sync kube-hunter / kube-hunter pull-mapped.

## Wazuh rules catalog sync (Wave 119)

```bash
./samples/poc/wave119-wazuh-catalog-sync-demo.sh
```

Wazuh rule-pack + rule catalog sync (`forceSeed` or live `WAZUH_RULES_RELEASES_URL` / wazuh/wazuh releases), bind to apps, pull-mapped into `wazuh_rule_cache`; `POST /runtime/wazuh/ingest` enriches severity/MITRE from cache — Falco/osquery peer for SIEM locality; not Wazuh Cloud / commercial SIEM SaaS. Settings → Sync Wazuh / Wazuh pull-mapped.

## Chainguard base-image catalog sync (Wave 120)

```bash
./samples/poc/wave120-chainguard-base-image-catalog-sync-demo.sh
```

Chainguard / Distroless / Wolfi base-image catalog sync (`forceSeed` or live `CHAINGUARD_IMAGES_RELEASES_URL`), bind to apps, pull-mapped into `chainguard_image_cache`; lookup by imageRef or replaces tokens (e.g. `openjdk` → `cgr.dev/chainguard/jre`); image-agentless findings get advisory minimal-base remediation hints — Syft/Cosign peer for image locality; not Chainguard Images / Enforce SaaS. Settings → Sync Chainguard / Chainguard pull-mapped.

## Kyverno / Gatekeeper policy catalog sync (Wave 121)

```bash
./samples/poc/wave121-kyverno-gatekeeper-catalog-sync-demo.sh
```

Kyverno PSS / best-practice + Gatekeeper library policy catalog sync (`forceSeed` or live `KYVERNO_POLICIES_RELEASES_URL` / `GATEKEEPER_LIBRARY_URL`), bind to apps, pull-mapped into `kyverno_policy_cache`; lookup by `policyName` / `kind`; K8s admission-gap responses include `suggestedPolicies` / `catalogHints` — OPA peer for admission locality; not Kyverno Enterprise / Gatekeeper SaaS. Settings → Sync Kyverno / Kyverno pull-mapped.

## Hadolint Dockerfile rule catalog sync (Wave 122)

```bash
./samples/poc/wave122-hadolint-dockerfile-catalog-sync-demo.sh
```

Hadolint default/strict/CIS Dockerfile rule catalog sync (`forceSeed` or live `HADOLINT_RELEASES_URL` / `VULNSCAN_HADOLINT_URL`), bind to apps, pull-mapped into `hadolint_rule_cache`; lookup by `ruleId` (e.g. `DL3000`); Checkov `CKV_DOCKER_*` findings enrich from local cache — Gitleaks/Kyverno peer for Dockerfile lint locality; not Hadolint Cloud / commercial Dockerfile SaaS. Settings → Sync Hadolint / Hadolint pull-mapped.

## Dockle CIS Docker image catalog sync (Wave 123)

```bash
./samples/poc/wave123-dockle-cis-docker-catalog-sync-demo.sh
```

Dockle CIS Docker / FATAL / WARN benchmark catalog sync (`forceSeed` or live `DOCKLE_RELEASES_URL` / `VULNSCAN_DOCKLE_URL`), bind to apps, pull-mapped into `dockle_check_cache`; lookup by `checkId` (e.g. `CIS-DI-0001`); BuiltinContainerEngine root-user / CIS-DI findings enrich from local cache — Hadolint/kube-bench peer for container image CIS locality; not Dockle Cloud / Aqua commercial CIS Docker SaaS. Settings → Sync Dockle / Dockle pull-mapped.

## Terrascan / tfsec IaC policy catalog sync (Wave 124)

```bash
./samples/poc/wave124-terrascan-tfsec-catalog-sync-demo.sh
```

Terrascan AWS/K8s + tfsec AWS policy pack catalog sync (`forceSeed` or live `TERRASCAN_RELEASES_URL` / `TFSEC_RELEASES_URL` / `VULNSCAN_TERRASCAN_URL`), bind to apps, pull-mapped into `terrascan_policy_cache`; lookup by `policyId` (e.g. `AWS.S3.DS.High.1043`); Checkov `CKV_AWS_*` / terraform AWS findings enrich from local cache — Checkov/Hadolint peer for IaC policy locality; not Accurics/Tenable Terrascan SaaS / Aqua tfsec Cloud. Settings → Sync Terrascan / Terrascan pull-mapped.

## KICS query catalog sync (Wave 125)

```bash
./samples/poc/wave125-kics-query-catalog-sync-demo.sh
```

KICS Terraform/Kubernetes/Dockerfile query pack catalog sync (`forceSeed` or live `KICS_RELEASES_URL` / `VULNSCAN_KICS_URL`), bind to apps, pull-mapped into `kics_query_cache`; lookup by `queryId` + `platform` (e.g. `s3_bucket_without_versioning` / `terraform`); Checkov `CKV_*` findings enrich from local cache — Checkov/Terrascan peer for KICS IaC locality; not Checkmarx One / KICS Cloud SaaS. Settings → Sync KICS / KICS pull-mapped.

## Kubescape framework catalog sync (Wave 126)

```bash
./samples/poc/wave126-kubescape-framework-catalog-sync-demo.sh
```

Kubescape NSA/MITRE/CIS framework + control catalog sync (`forceSeed` or live `KUBESCAPE_RELEASES_URL` / `VULNSCAN_KUBESCAPE_URL`), bind to apps, pull-mapped into `kubescape_control_cache`; lookup by `controlId` + `category` (e.g. `C-0001` / `workload`); kubescape import + kube-bench + admission-gap hints enrich from local cache — kube-bench/kube-hunter/Kyverno peer for K8s posture locality; not ARMO Platform / Kubescape Cloud SaaS. Settings → Sync Kubescape / Kubescape pull-mapped.

## EU CRA / NIS2 evidence pack lite (Wave 127)

```bash
./samples/poc/wave127-cra-nis2-evidence-pack-demo.sh
```

CRA/NIS2 product registry sync (`forceSeed` lab products: vulnscan-server, edge-gateway-fw, mobile-sdk), obligation seed (CRA Art.10/13/20 + NIS2 Art.23 + DORA ICT risk), bind to apps, heuristic evaluate, generate AUDITOR evidence pack, export + readiness score — self-hosted evidence OS over SBOM/OpenVEX/gates/portfolio; not ENISA submission SaaS / full notified-body CRA / NIS2 operator GRC suite. Settings → Sync CRA/NIS2 / CRA readiness / evidence.

## Air-gap catalog appliance + blind-spot scorecard (Wave 128)

```bash
./samples/poc/wave128-airgap-catalog-appliance-demo.sh
```

Air-gap catalog manifest (18 injectable domains: osv, trivy-db, grype, gitleaks, hadolint, dockle, terrascan, kics, kyverno, kubescape, falco, osquery, wazuh, chainguard, cosign, openvex, kube-bench, prowler), bundle plan/sync (`forceSeed`, per-domain catch), JSON export/import for USB/sneakernet (no binary blob store), blind-spot summary/drivers/export (`blindSpotScore` 0–100 higher=worse) — offline catalog kit + executive coverage gaps; not physical hardware appliance / not commercial air-gap sync SaaS / not Wiz coverage SaaS. Settings → Air-gap bundle sync / Blind-spot summary.

## Ed25519-signed air-gap bundles (Wave 186)

```bash
./samples/poc/wave186-airgap-signed-bundle-demo.sh
```

**Flyway V151** — `POST /api/v1/integrations/airgap/bundle/export-signed` returns the manifest plus a real Ed25519 signature: the domain rows are canonicalised (object keys sorted, domains sorted by domain id, no insignificant whitespace), SHA-256 hashed into `manifestHash`, and the digest bytes signed with a `KeyPairGenerator.getInstance("Ed25519")` session key. `POST …/bundle/import-signed` recomputes the hash from the manifest it receives and verifies before applying — the demo edits one `itemCount` and shows the resulting **HTTP 400 `signature verification failed`**. `GET …/bundle/signed` lists past exports with their `keyId`. `AirGapSignedBundleApiTest`. Session-key integrity kit — not an HSM / code-signing SaaS.

## Air-gap catalog freshness SLA (Wave 187)

```bash
./samples/poc/wave187-airgap-freshness-demo.sh
```

**Flyway V151** — every successful `bundle/sync` domain stamps `last_verified_at` and `freshness_status=FRESH` with a 7-day `max_age_days` SLA. `GET /api/v1/integrations/airgap/freshness` recomputes `ageHours` per domain and reports `FRESH` / `STALE` (past `maxAgeDays`) / `MISSING` (never verified) with `freshCount`, `openStaleCount`, `missingCount`, `oldestVerifiedAt`. `AirGapFreshnessApiTest` seeds a domain FRESH, ages the row 30 days, and asserts the STALE transition. Clock-based staleness — not a signed timestamp authority.

## Air-gap dark-site readiness (Wave 188)

```bash
./samples/poc/wave188-airgap-dark-site-demo.sh
```

`GET /api/v1/integrations/airgap/dark-site/plan` probes the live appliance and reports which of the four steps are ready; `POST …/dark-site/validate` executes them and returns `stepResults[{id,ok,detail}]` with `overallPass`. The checks are real work: an Ed25519 sign+verify round-trip, a catalog domain probe, a freshness recompute, and a create/write/delete probe against the warehouse directory. Full operator runbook: `docs/airgap-dark-site.md`. `AirGapDarkSiteApiTest`. Operator checks — not an accreditation / certification.

## Signed air-gap bundle warehouse (Wave 189)

```bash
./samples/poc/wave189-airgap-warehouse-demo.sh
```

**Flyway V152** — `vulnscan.airgap.warehouse-dir` (default `${java.io.tmpdir}/vulnscan-airgap-warehouse`) holds the signed bundle JSON files. `POST …/warehouse/store` writes a fresh signed bundle and makes it active; `GET …/warehouse/list` and `GET …/warehouse/diff` show retention and the active-vs-previous hash delta; `POST …/warehouse/rollback` defaults to `dryRun:true` (re-verifies the previous file's signature only) and with `{"dryRun":false}` re-imports it through the same verification path before flipping the active entry back. `AirGapWarehouseApiTest`. Local filesystem retention — not a cloud blob store.

## Air-gap Control Center deepen (Wave 190)

```bash
./samples/poc/wave190-airgap-control-center-deepen-demo.sh
```

**UI + contract** — Settings gains *Air-gap export signed bundle* (export then re-import to prove the signature verifies), *Air-gap freshness*, *Air-gap dark-site validate* and *Air-gap warehouse rollback* (store → diff → rollback dry-run). `AirGapControlCenterDeepenApiTest` pins freshness, dark-site plan and signed export to the same appliance surface.

## EU golden path (Waves 191–195)

```bash
./samples/poc/wave195-eu-golden-path-demo.sh
```

**Flyway V153** — `/api/v1/compliance/eu/path` turns the Wave 127–190 EU surfaces into one ordered journey: `ONBOARD_PRODUCT` → `READINESS_GRADE` → `CLOSE_SLA_CVD` → `AUTHORITY_PACK` → `SEAL_CAPSULE` → `PUBLIC_TRANSPARENCY`. Each step calls the owning service for real (CRA products and obligations, EU readiness sync + snapshot, SLA board evaluate + CVD sync, NIS2 authority pack generate, Ed25519 capsule seal, CRA public portal/index sync) and persists what came back in `eu_golden_path_step_results`. `GET …/path/status` returns a concrete `nextAction` like `POST /advance to run READINESS_GRADE`; `POST …/path/advance` plans by default and only persists with `{"dryRun":false}`. `POST …/path/weekly-digest` aggregates live SLA/trend/article/air-gap open counts (Wave 193) and `GET …/path/evaluator-brief` merges declared honest gaps with the live path (Wave 194). `EuGoldenPathApiTest`. Orchestration over existing services — not a GRC workflow engine, and the brief is an evaluator narrative, not an analyst rating.

## Local-LLM fix assist (Ollama) lite (Wave 129)

```bash
./samples/poc/wave129-local-llm-fix-assist-demo.sh
```

Local Ollama fix assist: status probe (`OLLAMA_URL` / `OLLAMA_MODEL`), seed/heuristic suggest (air-gap safe), batch suggest (CRITICAL/HIGH), apply dry-run + patch plan, cache lookup — VPC-local AI remediation alongside Dependabot auto-PRs; not Copilot Autofix SaaS / not Snyk DeepCode AI cloud. Settings → LLM fix assist (local) / LLM suggest seed.

## Firmware / supplier SBOM merge + evidence lite (Wave 130)

```bash
./samples/poc/wave130-firmware-supplier-sbom-demo.sh
```

Firmware device SBOM sync (`forceSeed` lab: router-fw, plc-controller, medical-gateway), supplier SBOM sync (openssl-lib, freertos-bsp, mbedtls-stack), bind to apps (optional CRA product link when Wave 127 present), heuristic merge (union component names → overlap/added/conflicts), pull-mapped, cache lookup, CRA-oriented evidence JSON with VEX/OpenVEX + Wave 127 readiness cues — Finite State–lite over seed JSON; not binary decompiler SaaS / not full FDA 524B product. Settings → Sync firmware SBOMs / Merge supplier SBOMs.

## CSAF 2.0 advisory export lite (Wave 131)

```bash
./samples/poc/wave131-csaf-advisory-export-demo.sh
```

CSAF advisory sync (`forceSeed` lab VEX + security advisory docs), generate CSAF-shaped JSON from CVE/findings (`document.tracking`, `product_tree`, `vulnerabilities[]` with scores/remediations/product_status), export raw document, publish dry-run (local `PUBLISHED` status only — no ENISA HTTP), provider-metadata well-known endpoint, optional Wave 127 CRA product name linkage — structural honesty over full OASIS schema validation; not ENISA EVD submission SaaS / not full CSAF provider network / not Transparenz clone. Settings → Sync CSAF / Generate CSAF advisory.

## MSSP multi-tenant evidence pack export lite (Wave 132)

```bash
./samples/poc/wave132-mssp-evidence-pack-demo.sh
```

MSSP customer catalog sync (`forceSeed` lab: acme-bank, city-hospital, logistics-iot each with `customerTenantId` UUID), bind to apps, generate FULL/EXECUTIVE/CRA/BLIND_SPOT evidence packs scoped by customer tenant (seed fallback in air-gap), export JSON, deliver dry-run cue (no email SaaS), pull-mapped, portfolio readiness — not full MSSP portal SaaS / not encrypted per-tenant SaaS isolation product. Settings → Sync MSSP customers / Generate MSSP pack.

## MSSP per-customer EU compliance scorecard lite (Wave 154)

```bash
./samples/poc/wave154-mssp-eu-scorecard-demo.sh
```

Per Wave 132 customer EU readiness-style scorecard: sync customers + seed DRAFT scorecards (`forceSeed`), generate READY scorecards with CRA/CVD/NIS2/DORA module scores (lab heuristic from pack types/tier + optional Wave 135 readiness per `customerTenantId`), list/export JSON, portfolio readiness + summary — not full MSSP portal SaaS / not encrypted multi-tenant isolation product. Settings → Sync MSSP EU scorecards / Generate MSSP EU scorecard.

## CRA coordinated vulnerability disclosure (CVD) workflow lite (Wave 133)

```bash
./samples/poc/wave133-cra-cvd-disclosure-demo.sh
```

CRA Art.11/14 CVD case sync (`forceSeed` lab cases mix RECEIVED/TRIAGED/FIXING with 24h triage / 72h critical fix SLA due dates), status transitions + timeline events, SLA evaluate overdue cues, static handling policy JSON, optional CSAF advisory link dry-run (Wave 131), pull-mapped + readiness score % + gaps — not ENISA/CSIRT case-management SaaS / not full bug-bounty platform / not Transparenz clone. Settings → Sync CVD cases / CVD SLA evaluate.

## DORA Register of Information (RoI) lite (Wave 134)

```bash
./samples/poc/wave134-dora-register-of-information-demo.sh
```

DORA ICT third-party register sync (`forceSeed` lab: aws-cloud, crowdstrike-edr, okta-idp, payroll-saas + datadog-observability with varied criticality/exit plans/contract dates), bind to apps, evaluate gap heuristics (CRITICAL without exit plan, expired contract, HIGH risk + LOW substitutability), generate auditor CSV-ish JSON register export pack, readiness score % + gap list, optional Wave 127 CRA / Wave 132 MSSP linkage cues — not ESMA/ECB supervisory filing SaaS / not full GRC / not complete DORA RTS spreadsheet product. Settings → Sync DORA RoI / DORA readiness pack.

## Unified EU compliance readiness (Wave 135)

```bash
./samples/poc/wave135-eu-compliance-readiness-demo.sh
```

Unified leadership surface over Waves 127/131/132/133/134 (+ optional Wave 128 blind-spot): composite readiness score % + grade A–F, per-module READY|PARTIAL|MISSING status, snapshot persistence, auditor JSON board-pack export, forceSeed sync across CRA/CSAF/CVD/DORA/MSSP modules — not full GRC suite / not notified-body certification product / not ESMA/ENISA filing SaaS. Settings → EU compliance readiness / EU snapshot export.

## EUVD / EU-sovereign vuln feed catalog sync (Wave 136)

```bash
./samples/poc/wave136-euvd-catalog-sync-demo.sh
```

EUVD feed + advisory catalog sync (`forceSeed` or live `EUVD_API_URL` / `VULNSCAN_EUVD_URL` / euvd.enisa.europa.eu probe), bind to apps, pull-mapped into `euvd_advisory_cache` with lookup by EUVD id or CVE alias — OSV Wave 103 / Trivy Wave 108 peer for EU-first NIS2/CRA locality; not ENISA EUVD SaaS / not full NVD mirror / not commercial TIP. Settings → Sync EUVD / EUVD pull-mapped.

## Signed auditor evidence capsules (Wave 137)

```bash
./samples/poc/wave137-signed-evidence-capsule-demo.sh
```

Cryptographically seal EU compliance / CRA / MSSP / blind-spot exports: ensure signing key (Ed25519 lab key or HMAC via `VULNSCAN_EVIDENCE_SIGNING_KEY`), seal capsule (SHA-256 hash + signature), verify, sneakernet export — Stella Ops–style offline audit niche; not eIDAS qualified signature SaaS / not full Notary/TSA / not Stella Ops clone. Settings → Seal evidence capsule / Verify capsule.

## NIS2 Art.23 incident notification (Wave 138)

```bash
./samples/poc/wave138-nis2-incident-notification-demo.sh
```

NIS2 incident registry with Art.23 SLA clocks (24h early warning / 72h notification / ~30d final report lab cues): seed lab incidents, status transitions DETECTED→EARLY_WARNING→NOTIFICATION→FINAL_REPORT→CLOSED, evaluate-sla overdue cues, optional CVD case link, readiness score — complements CRA CVD Wave 133; not national CSIRT portal SaaS / not full IR platform / not ServiceNow SecOps. Settings → Sync NIS2 incidents / NIS2 SLA evaluate.

## CRA public transparency (Wave 139)

```bash
./samples/poc/wave139-cra-public-transparency-demo.sh
```

CRA Art.13/14 manufacturer-facing transparency lite: anonymous public GET products/support-periods/disclosure-policy/security.txt/summary; admin sync seeds config + ACTIVE CRA products; reuses CVD policy cues (24h/72h) — not notified-body portal / not ENISA public registry SaaS / not full CMS. Settings → Sync CRA transparency / Show disclosure policy.

## Continuous EU compliance detect (Wave 140)

```bash
export VULNSCAN_CONTINUOUS_EU=true   # optional VULNSCAN_CONTINUOUS_EU_MS=43200000
./samples/poc/wave140-continuous-eu-compliance-demo.sh
```

Schedule/env-driven refresh of EU readiness (`pullMapped`) plus optional CVD/NIS2 SLA evaluate and snapshot persistence — operationalizes Waves 135/133/138; not GRC automation SaaS / not CCM product parity. Settings → EU continuous status / Run EU detect · Schedules → EU continuous armed chip when `GET /cnapp/continuous/status` reports `euArmed`.

## CRA Annex VII technical dossier (Wave 141)

```bash
./samples/poc/wave141-cra-technical-dossier-demo.sh
```

Manufacturer technical file cues for CRA products: RISK/SBOM/VULN_HANDLING/SUPPORT/CONFORMITY/DESIGN sections assembled from product registry + SBOM heuristic + CVD policy + transparency cues; JSON export and completeness readiness — not notified-body certification SaaS / not full Annex VII CMS / not PDF generator. Settings → Sync CRA dossiers / Generate CRA dossier.

## EU compliance grade-drop alerts (Wave 142)

```bash
./samples/poc/wave142-eu-compliance-alerts-demo.sh
```

Compare latest two Wave 135 snapshots; alert on grade worsening or score drop ≥5pp; digest fan-out via Wave 34 notification channels (`digest.eu-compliance`) — not PagerDuty enterprise SaaS / not full SIEM alerting product. Settings → Evaluate EU grade alerts / EU alerts digest.

## Public CRA product SBOM download (Wave 143)

```bash
./samples/poc/wave143-cra-public-sbom-demo.sh
```

CRA Art.20 public SBOM lite — admin sync/publish CycloneDX/SPDX-ish JSON for ACTIVE products (`vulnscan-server`, `edge-gateway-fw`), anonymous GET `/api/v1/public/cra/sboms` without API key; not full SBOM exchange network / not Dependency-Track SaaS. Settings → Sync public SBOMs / Publish CRA SBOM.

## CVD reporter intake (Wave 144)

```bash
./samples/poc/wave144-cvd-reporter-intake-demo.sh
```

CRA Art.14 public vulnerability reporter intake lite: anonymous GET report meta + POST report (opens Wave 133 CVD case); admin intake list/sync/accept; reporter email SHA-256 hashed — not bug-bounty platform / not HackerOne / not email MTA. Settings → Sync CVD intake / Preview report meta.

## Public CRA dossier section excerpts (Wave 149)

```bash
./samples/poc/wave149-cra-public-dossier-excerpts-demo.sh
```

CRA public Annex VII dossier section excerpts lite — admin sync/publish redacted SUPPORT|CONFORMITY|VULN_HANDLING cues for ACTIVE products (`vulnscan-server`, `edge-gateway-fw`), anonymous GET `/api/v1/public/cra/dossiers` without API key; null-safe pull from Wave 141 dossiers when present — not full public Annex VII CMS / not notified-body portal. Settings → Sync public dossier excerpts / Publish public dossiers.

## EU Compliance Control Center (Wave 145)

```bash
./samples/poc/wave145-eu-compliance-control-center-demo.sh
```

Leadership SPA at **`/eu-compliance`** consolidating Waves 127–144: composite readiness grade/score, per-module CRA·CSAF·CVD·NIS2·DORA·MSSP·BLIND_SPOT status rows, operator actions (Sync EU / Snapshot / Export / Run continuous detect / Seal capsule / Sync CRA transparency), optional CVD/NIS2 SLA + capsule panels — **UI-only wave (no Flyway)**; reuses Wave 135 readiness/modules/summary/export APIs. Sidebar → EU Compliance. `EuComplianceControlCenterApiTest` documents control-center contract.

## EU Compliance Control Center deepen (Wave 155)

```bash
./samples/poc/wave155-eu-compliance-control-center-deepen-demo.sh
```

## Public CRA transparency index (Wave 156)

```bash
./samples/poc/wave156-cra-public-transparency-index-demo.sh
```

## Support-watch digest deepen (Wave 157)

```bash
./samples/poc/wave157-cra-support-watch-digest-deepen-demo.sh
```

## EU readiness DOC + transparency modules (Wave 158)

```bash
./samples/poc/wave158-eu-compliance-doc-transparency-module-demo.sh
```

## NIS2 authority-capsule bridge (Wave 159)

```bash
./samples/poc/wave159-nis2-authority-capsule-bridge-demo.sh
```

## EU Compliance Control Center deepen II (Wave 160)

```bash
./samples/poc/wave160-eu-compliance-control-center-deepen2-demo.sh
```

Extends Wave 145 **`/eu-compliance`** SPA with Waves 151–159 operator surfaces — **UI-only (no Flyway)**: toolbar append (Sync public index, Sync/publish public DoCs, Support-watch digest deepen, Seal NIS2 authority capsule), MetricRow panel (public index SBOMs/DoCs, digest deepen runs, authority capsule links, DOC/transparency readiness scores). `EuComplianceControlCenterDeepen2ApiTest` documents deepen contract. Still **not** full GRC SaaS / notified-body portal.

## CRA risk-class catalog (Wave 161)

```bash
./samples/poc/wave161-cra-risk-class-catalog-demo.sh
```

## CVD intake triage (Wave 162)

```bash
./samples/poc/wave162-cvd-intake-triage-demo.sh
```

## DORA supervisory capsule bridge (Wave 163)

```bash
./samples/poc/wave163-dora-supervisory-capsule-bridge-demo.sh
```

## EU auditor sneakernet bundle (Wave 164)

```bash
./samples/poc/wave164-eu-auditor-bundle-demo.sh
```

## EU Compliance Control Center deepen III (Wave 165)

```bash
./samples/poc/wave165-eu-compliance-control-center-deepen3-demo.sh
```

Extends Wave 145 **`/eu-compliance`** SPA with Waves 161–164 operator surfaces — **UI-only (no Flyway)**: toolbar append (Sync CRA risk-class, Evaluate CVD triage, Seal DORA capsule, Generate auditor bundle), MetricRow panel (risk-class ACTIVE/CRITICAL, CVD triage spam/pending, DORA capsule links, auditor bundles READY/total). `EuComplianceControlCenterDeepen3ApiTest` documents deepen contract. Still **not** full GRC SaaS / notified-body portal.

## CRA public risk-class transparency (Wave 166)

```bash
./samples/poc/wave166-cra-public-risk-class-demo.sh
```

Flyway **V137** — publish Wave 161 ACTIVE risk-class cues anonymously. Admin sync + public GET. `CraPublicRiskClassApiTest`.

## EU auditor bundle-capsule bridge (Wave 167)

```bash
./samples/poc/wave167-eu-bundle-capsule-bridge-demo.sh
```

Flyway **V138** — seal Wave 164 auditor bundles into evidence capsules. `EuBundleCapsuleBridgeApiTest`.

## EU SLA operations board (Wave 168)

```bash
./samples/poc/wave168-eu-sla-operations-board-demo.sh
```

Flyway **V139** — SLA board from CVD/NIS2/support watches/alerts/triage spam. `EuSlaOperationsBoardApiTest`.

## CSAF public advisory index (Wave 169)

```bash
./samples/poc/wave169-csaf-public-advisory-index-demo.sh
```

Flyway **V140** — anonymous CSAF advisory list. `CsafPublicAdvisoryIndexApiTest`.

## EU Compliance Control Center deepen IV (Wave 170)

```bash
./samples/poc/wave170-eu-compliance-control-center-deepen4-demo.sh
```

**UI-only** — extends `/eu-compliance` with Waves 166–169 panels/actions. `EuComplianceControlCenterDeepen4ApiTest`.

## EU SLA board alerts (Wave 171)

```bash
./samples/poc/wave171-eu-sla-board-alerts-demo.sh
```

**Flyway V141** — `EuSlaBoardAlertService` at `/api/v1/compliance/eu/sla-board/alerts` (`euSlaAlerts`). Not PagerDuty SaaS / not SIEM.

## CRA public manufacturer portal meta (Wave 172)

```bash
./samples/poc/wave172-cra-public-portal-meta-demo.sh
```

**Flyway V142** — `CraPublicPortalMetaService` at `/api/v1/compliance/cra/portal` + anonymous `GET /api/v1/public/cra/portal`. Not CMS / not notified-body portal.

## MSSP EU scorecard capsule bridge (Wave 173)

```bash
./samples/poc/wave173-mssp-eu-scorecard-capsule-bridge-demo.sh
```

**Flyway V143** — `MsspEuScorecardCapsuleBridgeService` at `/api/v1/mssp/eu-scorecard-capsules` (`msspEuCapsule`). Not MSSP portal SaaS / not eIDAS.

## EU readiness historical trend board (Wave 174)

```bash
./samples/poc/wave174-eu-readiness-trend-board-demo.sh
```

**Flyway V144** — `EuReadinessTrendBoardService` at `/api/v1/compliance/eu/trends` (`euTrends`). Not BI SaaS / not GRC analytics product.

## EU Compliance Control Center deepen V (Wave 175)

```bash
./samples/poc/wave175-eu-compliance-control-center-deepen5-demo.sh
```

**UI-only** — extends `/eu-compliance` with Waves 171–174 panels/actions. `EuComplianceControlCenterDeepen5ApiTest`.

## EU SLA board alert → evidence capsule seal bridge (Wave 176)

```bash
./samples/poc/wave176-eu-sla-board-alert-capsule-bridge-demo.sh
```

**Flyway V145** — `EuSlaBoardAlertCapsuleBridgeService` at `/api/v1/compliance/eu/sla-board/capsules` (`euSlaCapsule`). Resolves an OPEN sealable Wave 171 SLA board alert and seals a Wave 137 evidence capsule capturing its context; `POST /sync` forceSeed evaluates + seals in one call. `EuSlaBoardAlertCapsuleBridgeApiTest`. Not SOAR / not eIDAS / not SIEM.

## EU readiness trend alerts (Wave 177)

```bash
./samples/poc/wave177-eu-trend-alerts-demo.sh
```

**Flyway V146** — `EuTrendAlertService` at `/api/v1/compliance/eu/trends/alerts` (`euTrendAlerts`). `POST /evaluate` (`forceSeed?`) refreshes the Wave 174 trend board and compares first/last grade, score, and module-gap points, raising `TREND_GRADE_DROP` / `TREND_SCORE_DROP` / `MODULE_GAP_RISE` alerts (lab-seeds a gap-rise alert when the live series lacks variance). `GET /`, `/summary`, `/readiness`; `POST /{id}/ack`, `/digest` (dryRun default true), `/sync` (lab-seeded). `EuTrendAlertApiTest`. Not BI SaaS / not PagerDuty / not SIEM.

## CRA public portal readiness trend cue (Wave 178)

```bash
./samples/poc/wave178-cra-public-portal-trend-cue-demo.sh
```

**Flyway V147** — `CraPublicPortalTrendCueService` at `/api/v1/compliance/cra/portal/trends` (`portalTrendCue`). `POST /sync` (`forceSeed?`) mirrors the Wave 174 trend board score series into a `trendDirection` (UP/DOWN/FLAT) + `scoreDelta` + sparkline cue. A public-safe cue (no UUIDs) is merged into the anonymous `GET /api/v1/public/cra/portal` (Wave 172) response. `CraPublicPortalTrendCueApiTest`. Not public dashboard SaaS / not Grafana.

## EU auditor bundle SLA/trend enrichment (Wave 179)

```bash
./samples/poc/wave179-eu-auditor-bundle-enrichment-demo.sh
```

**Flyway V148** — `EuAuditorBundleEnrichmentService` at `/api/v1/compliance/eu/bundles/enrichment` (`euBundleEnrichment`). `POST /enrich` (`bundleId?`, `forceGenerate?`) resolves or generates a Wave 164 auditor bundle and attaches Wave 171 SLA-board-alert + Wave 177 trend-alert summaries via `ObjectProvider`; `POST /sync` forceSeed evaluates SLA/trend alerts then enriches. `EuAuditorBundleEnrichmentApiTest`. Not GRC export SaaS / not eDelivery.

## EU Compliance Control Center deepen VI (Wave 180)

```bash
./samples/poc/wave180-eu-compliance-control-center-deepen6-demo.sh
```

**UI-only** — extends `/eu-compliance` with Waves 176–179 panels/actions (SLA alert-capsule seal, trend alerts, portal trend cue, bundle enrichment). `EuComplianceControlCenterDeepen6ApiTest`.

## MSSP portal + handoff (Waves 198–199)

```bash
./samples/poc/wave198-mssp-portal-demo.sh
```

Requires `X-Tenant-Id` for MSSP scope. `MsspPortalApiTest`. Not full MSSP portal SaaS.

## EU reference export + leadership proof (Waves 202–203)

```bash
./samples/poc/wave202-eu-reference-export-demo.sh
./samples/poc/wave203-eu-leadership-proof-demo.sh
```

See also `docs/REFERENCE_DEPLOY.md` and `samples/reference/*/golden-path.sh`.

## EU leadership proof ops (Waves 204–208)

```bash
./samples/poc/wave204-208-eu-leadership-proof-ops-demo.sh
```

History snapshots (V157), reference threshold gate, proof capsule seal, grade-drop alerts/digest, Control Center deepen VIII. `EuLeadershipProofOpsApiTest`. Not a Gartner MQ claim / not PagerDuty SaaS.

## EU leadership harden (Waves 209–213)

```bash
./samples/poc/wave209-213-eu-leadership-harden-demo.sh
```

Article content-hash bindings (V158), air-gap trust roots + transfer receipts, golden path ARTICLE_BIND/AIRGAP_FRESH, MSSP isolation drill, reference acceptance. `EuLeadershipHardenApiTest` + updated `EuGoldenPathApiTest`.

## EU leadership closeout (Waves 214–223)

```bash
./samples/poc/wave214-223-eu-leadership-closeout-demo.sh
```

QES return receipt, offline PEM capsule verify, gate `minBindingsHashed` / portal customers, week-ops isolation age cue, mssp/dora-fi kit parity, dual-host air-gap deny kit, evaluator share pack, proof/MSSP/Settings UI wiring (Flyway **V159**).

## EU leadership polish (Waves 224–230)

```bash
./samples/poc/wave224-230-eu-leadership-polish-demo.sh
```

MSSP scoped-identity cues, QES return UI, `capsule-verify.sh`, evaluator-share history, role-flavored path nextAction, continuous EU week-ops + acceptance freshness, `REFERENCE_DEPLOY.md` refresh. `MsspPortalApiTest` + `EuGoldenPathApiTest` + `EuLeadershipHardenApiTest`.

## EU leadership hardening (Waves 231–237)

```bash
./samples/poc/wave231-237-eu-leadership-hardening-demo.sh
```

Journey role selector, proof acceptance freshness, MSSP handoff fail-closed + `vulnscan.mssp.require-tenant`, pure-local `--local` capsule verify, role-kit curl parity, evaluator share QES/receipt enrich, airgap-dark-site dual-host + HonestGaps EU rows.

### Wave 238–244 EU leadership polish
```bash
./samples/poc/wave238-244-eu-leadership-polish-demo.sh
```
Share history `detail_json` cues, gate `requireAcceptanceFresh` (+ manufacturer receipt), week-ops QES/share opens, Settings `--local` tip, deepen VIII through 242, reference kit parity, HonestGaps `GATE_ACCEPTANCE_FRESHNESS`.

### Wave 245–251 EU leadership polish
```bash
./samples/poc/wave245-251-eu-leadership-polish-demo.sh
```
Share wave unify (POST=GET=`SHARE_WAVE`), proof-board QES/receipt, gate live freshness UI, share `ageHours`/`shareOpen`, week-ops age fan-out, manufacturer counsel/QES nextAction, HonestGaps `PROOF_QES_RECEIPT_LITE`.

### Wave 252–258 EU leadership polish
```bash
./samples/poc/wave252-258-eu-leadership-polish-demo.sh
```
Acceptance self-refresh for gate, proof ops wave labels, proof-page QES actions + gate refresh, MSSP drill ageHours, week-ops close endpoint, threshold JSON parity test, REFERENCE_DEPLOY QES curls.

### Wave 259–265 EU leadership polish
```bash
./samples/poc/wave259-265-eu-leadership-polish-demo.sh
```
Live week-ops-close UI, acceptance dedupe (`skipAcceptance`), proof counsel/--local cues, gate failures copy/download, close embeds path/role, digest `week-ops-close` cue, HonestGaps `WEEK_OPS_CLOSE_LITE`.

### Wave 266–272 EU leadership polish
```bash
./samples/poc/wave266-272-eu-leadership-polish-demo.sh
```
Live week-ops close API (`shareWave`/`skipAcceptance`), share history skipAcceptance, close reload/deepen last-close metrics, proof subtitle + clipboard fallback, continuous digest `weekOpsCloseHint`, kit Wave 264 labels + `--local` Run tip.

### Wave 273–279 EU leadership polish
```bash
./samples/poc/wave273-279-eu-leadership-polish-demo.sh
```
Path-complete nextAction → week-ops-close, weekly digest `weekOpsCloseHint` (wave 274), proof-page close UI, durable `lastCloseShare`, copy offline/counsel cues + dry-run deepen preview, kit envelope parity, HonestGaps `PATH_COMPLETE_WEEK_OPS_LITE`.

### Wave 280–286 EU niche capability pack
```bash
./samples/poc/wave280-286-eu-niche-ops-demo.sh
```
Public CVD tracking token status, DORA ICT concentration board, counsel gap-brief memo, QES DoC attach hash cues, CRA support-period ICS calendar, NIS2 entity registry (in-memory lab), capsule verify-batch + custody chain. HonestGaps codes: `CVD_REPORTER_STATUS_LITE`, `DORA_CONCENTRATION_LITE`, `COUNSEL_GAP_BRIEF_LITE`, `QES_DOC_ATTACH_LITE`, `NIS2_ENTITY_REGISTRY_LITE`, `CAPSULE_CUSTODY_LITE`.

### Wave 287–293 EU niche leadership capability pack
```bash
./samples/poc/wave287-293-eu-niche-leadership-demo.sh
```
Counsel pack i18n (DE/FR/NL), missing MD stubs (CRA-Art11, NIS2-Art21, DORA-Art5), public portal tagline, NIS2 Art.21 measures library, DORA TLPT/ICT-incident pack types, CRA product-line rollup, scheduled week-ops close preview + counsel gap digest, entity×measures coverage board. HonestGaps: `COUNSEL_I18N_LITE`, `NIS2_ART21_MEASURES_LITE`, `DORA_TLPT_ICT_INCIDENT_LITE`, `CRA_PRODUCT_LINE_ROLLUP_LITE`, `SCHEDULED_WEEK_OPS_LITE`, `NIS2_ENTITY_MEASURES_COVERAGE_LITE`.

### Wave 294–300 EU OSS bridge capability pack
```bash
./samples/poc/wave294-300-eu-oss-bridge-demo.sh
```
Kubescape evaluate lite + Art.21 evidence bridge, KICS evaluate lite + CRA Art.13 design tags, Gatekeeper offline evaluate, Falco → NIS2 Art.23 early-warning cue, CRA public SBOM freshness gate, Cosign DoC bind. HonestGaps: `KUBESCAPE_EVAL_LITE`, `KICS_EVAL_LITE`, `GATEKEEPER_EVAL_LITE`, `FALCO_NIS2_EARLY_WARNING_LITE`, `CRA_SBOM_FRESHNESS_GATE_LITE`, `COSIGN_DOC_BIND_LITE`. Not Wiz/Falcon SaaS / not live KSPM / not ENISA filing / not Rekor.

### Wave 301–307 EU OSS evidence bridge pack
```bash
./samples/poc/wave301-307-eu-oss-evidence-bridge-demo.sh
```
Prowler evaluate lite → DORA concentration evidence, SARIF multi-scanner merge board + EU article tags, sovereign air-gap offline pack (Trivy/Grype + counsel), CRA/NIS2 evidence gap CI gate. HonestGaps: `PROWLER_EVAL_LITE`, `PROWLER_DORA_CONCENTRATION_LITE`, `SARIF_MERGE_BOARD_LITE`, `SARIF_EU_ARTICLE_TAGS_LITE`, `SOVEREIGN_OFFLINE_PACK_LITE`, `EU_EVIDENCE_CI_GATE_LITE`.

### Wave 308–314 EU OSS evidence deepen pack
```bash
./samples/poc/wave308-314-eu-oss-evidence-deepen-demo.sh
```
Prowler→NIS2 Art.21 evidence, SARIF merge counsel/authority excerpts, GitLab EU evidence-gate sample + gate SARIF `euArticleTags`, Trivy/Grype evaluate lite, public portal SBOM freshness cue, week-ops digest SARIF/evidence-gate embeds. HonestGaps: `PROWLER_NIS2_ART21_LITE`, `SARIF_COUNSEL_AUTHORITY_EXCERPT_LITE`, `EU_EVIDENCE_GITLAB_GATE_LITE`, `TRIVY_GRYPE_EVAL_LITE`, `CRA_PORTAL_SBOM_FRESHNESS_CUE_LITE`, `WEEK_OPS_SARIF_EVIDENCE_DIGEST_LITE`.

### Wave 315–321 EU OSS evidence deepen II pack
```bash
./samples/poc/wave315-321-eu-oss-evidence-deepen2-demo.sh
```
Checkov/Semgrep→CRA Art.13, kube-bench→NIS2 Art.21, evidence-gate SARIF tag fail dimension, Cosign/Syft evaluate + SBOM attest deepen, SARIF DefectDojo-style export + MSSP counsel share. HonestGaps: `CHECKOV_EVAL_ART13_LITE`, `SEMGREP_EVAL_ART13_LITE`, `KUBE_BENCH_ART21_LITE`, `EU_GATE_SARIF_TAGS_LITE`, `COSIGN_SYFT_ATTEST_LITE`, `SARIF_DD_MSSP_COUNSEL_LITE`.

### Wave 322–328 EU OSS evidence deepen III pack
```bash
./samples/poc/wave322-328-eu-oss-evidence-deepen3-demo.sh
```
Trivy/Grype→CRA Art.20 SBOM obligations, Gatekeeper/Kyverno→NIS2 Art.21, Hadolint/Dockle→CRA Art.13. HonestGaps: `TRIVY_ART20_LITE`, `GRYPE_ART20_LITE`, `GATEKEEPER_ART21_LITE`, `KYVERNO_EVAL_ART21_LITE`, `HADOLINT_EVAL_ART13_LITE`, `DOCKLE_EVAL_ART13_LITE`.

### Wave 329–335 EU OSS evidence deepen IV pack
```bash
./samples/poc/wave329-335-eu-oss-evidence-deepen4-demo.sh
```
Terrascan/tfsec/Gitleaks/TruffleHog→CRA Art.13, evidence-gate `failOn:ART20`/`SCA`, Nuclei→NIS2 Art.23 early-warning. HonestGaps: `TERRASCAN_EVAL_ART13_LITE`, `TFSEC_EVAL_ART13_LITE`, `GITLEAKS_EVAL_ART13_LITE`, `EU_GATE_ART20_SCA_LITE`, `NUCLEI_NIS2_EARLY_WARNING_LITE`, `TRUFFLEHOG_EVAL_ART13_LITE`.

### Wave 336–342 EU OSS evidence deepen V pack
```bash
./samples/poc/wave336-342-eu-oss-evidence-deepen5-demo.sh
```
kube-hunter/osquery/Falco→NIS2 Art.21, Wazuh→Art.23 early-warning, evidence-gate `failOn:ART21`, OpenVEX→CRA Art.20. HonestGaps: `KUBE_HUNTER_ART21_LITE`, `OSQUERY_ART21_LITE`, `WAZUH_NIS2_EARLY_WARNING_LITE`, `EU_GATE_ART21_LITE`, `FALCO_EVAL_ART21_LITE`, `OPENVEX_ART20_LITE`.

### Wave 343–349 ASPM parity Phase 0 pack
```bash
./samples/poc/wave343-349-aspm-parity-phase0-demo.sh
```
Auto-resolve on reimport, accepted-risk expiry+reopen, branch/version scoped findings, OpenVEX author-from-finding, SBOM delta alerts, import parser SPI (10 formats). HonestGaps: `FINDING_AUTO_RESOLVE_LITE`, `ACCEPTED_RISK_EXPIRY_LITE`, `BRANCH_SCOPED_FINDINGS_LITE`, `OPENVEX_AUTHOR_LITE`, `SBOM_DELTA_ALERT_LITE`, `IMPORT_PARSER_SPI_LITE`.

### Wave 350–356 SBOM/SCA Phase 1 pack
```bash
./samples/poc/wave350-356-sbom-sca-phase1-demo.sh
```
BOM inventory + SPDX export, VDR export, CSAF VEX I/O, hash integrity, component policy CEL-lite, finding blast-radius, evidence-gate `failOn:SBOM|VEX`. HonestGaps: `BOM_INVENTORY_SPDX_LITE`, `VDR_EXPORT_LITE`, `CSAF_VEX_IO_LITE`, `SBOM_HASH_INTEGRITY_LITE`, `COMPONENT_POLICY_CEL_LITE`, `FINDING_BLAST_SBOM_VEX_GATE_LITE`.

### Wave 357–363 SBOM/SCA Phase 1b pack
```bash
./samples/poc/wave357-363-sbom-sca-phase1b-demo.sh
```
License groups, SPDX↔CycloneDX convert, freshness SLO, multi-feed provenance, SBOM explorer, evidence-gate `failOn:LICENSE`. HonestGaps: `LICENSE_GROUPS_LITE`, `SPDX_CDX_CONVERT_LITE`, `SBOM_FRESHNESS_SLO_LITE`, `MULTI_FEED_PROVENANCE_LITE`, `SBOM_EXPLORER_LITE`, `EU_GATE_LICENSE_LITE`.

### Wave 364–370 Supply-chain Phase 2 pack
```bash
./samples/poc/wave364-370-supply-chain-phase2-demo.sh
```
GUAC-lite collector, OpenSSF Scorecard, AllStar, SLSA level tracker, attestation store lab, release checklist. HonestGaps: `GUAC_COLLECTOR_LITE`, `OPENSF_SCORECARD_LITE`, `ALLSTAR_POLICY_LITE`, `SLSA_LEVEL_TRACKER_LITE`, `ATTESTATION_STORE_LAB_LITE`, `RELEASE_CHECKLIST_LITE`.

### Wave 371–377 Supply-chain Phase 2b pack
```bash
./samples/poc/wave371-377-supply-chain-phase2b-demo.sh
```
Chainguard→Art.13, zizmor GHA, attack-path canvas, Scorecard→Art.13, GUAC blast-radius, evidence-gate `failOn:SCORECARD|SLSA|RELEASE`. HonestGaps: `CHAINGUARD_ART13_BOARD_LITE`, `ZIZMOR_GHA_EVAL_LITE`, `ATTACK_PATH_CANVAS_LITE`, `SCORECARD_ART13_EVIDENCE_LITE`, `GUAC_BLAST_RADIUS_LITE`, `EU_GATE_SCORECARD_SLSA_RELEASE_LITE`.

### Wave 378–391 CSPM Phase 3 pack
```bash
./samples/poc/wave378-391-cspm-phase3-demo.sh
```
Scout/Steampipe/OpenSCAP, Prowler+Kubescape LIVE, asset timeline, ASM watch, toxic-combo library, control map, admission report-only, CSPM board, canvas export, evidence-gate `failOn:CSPM|KSPM`. HonestGaps: `SCOUTSUITE_EVAL_LITE` … `EU_GATE_CSPM_KSPM_LITE`.

### Wave 392–405 Runtime Phase 4 pack
```bash
./samples/poc/wave392-405-runtime-phase4-demo.sh
```
Wazuh→Art.21, Falco CI gate, osquery jobs, join scores, kill-chain, eBPF ingest, container drift, suppression sync, STIX, ATT&CK heatmap, incident timeline, runtime board, evidence-gate `failOn:RUNTIME|CDR|FALCO`, CDR playbook templates. HonestGaps: `WAZUH_EVAL_ART21_LITE` … `EU_GATE_RUNTIME_CDR_LITE`.

### Wave 406–419 CI/DX Phase 5 pack
```bash
./samples/poc/wave406-419-ci-dx-phase5-demo.sh
```
Pipeline plan (GH/GitLab), PR annotate, path-owners, SCA cache, policy packs, break-glass, Fix-PR metrics, SCA reachability deepen, push-protection forge, DX SDK status, webhook outbox, CI/DX board, evidence-gate `failOn:CI|DX|PIPELINE`. HonestGaps: `CI_PIPELINE_PLAN_LITE` … `EU_GATE_CI_DX_PIPELINE_LITE`.

### Wave 420–433 EU productization Phase 6 pack
```bash
./samples/poc/wave420-433-eu-productization-phase6-demo.sh
```
Completeness scorer + wizard, Art.11 binder, DORA TLPT campaigns, NIS2 CSIRT templates, auditor replay, counsel i18n completeness, MSSP PDF white-label, eDelivery sim, portal board, multi-entity rollup, productization board, evidence-gate `failOn:DOC|PORTAL|AUTHORITY|TLPT`. HonestGaps: `EU_EVIDENCE_COMPLETENESS_LITE` … `EU_GATE_DOC_PORTAL_AUTHORITY_TLPT_LITE`.

### Wave 434–447 Scale & polish Phase 7 pack
```bash
./samples/poc/wave434-447-scale-polish-phase7-demo.sh
```
Scale suite, keyset/batch, backup/restore, multi-region health, Excel/CodeCharta, Slack/Teams digest deepen, finding notes, Faraday import deepen, list SLO, scale/polish board, evidence-gate `failOn:SCALE|BACKUP|HEALTH|EXPORT`. HonestGaps: `FINDINGS_SCALE_SUITE_LITE` … `EU_GATE_SCALE_BACKUP_HEALTH_EXPORT_LITE`.

### Wave 448–461 Operator platform Phase 8 pack
```bash
./samples/poc/wave448-461-operator-platform-phase8-demo.sh
```
Reference kit, air-gap completeness, audit export, Prometheus catalog, rate-limit board, tenant isolation probe, capsule verify-batch deepen, golden-path SLA, week-ops calendar, policy drift, finding dedupe, operator board, evidence-gate `failOn:OPS|AIRGAP|ISOLATION|METRICS`. HonestGaps: `REFERENCE_KIT_SELF_CHECK_LITE` … `EU_GATE_OPS_AIRGAP_ISOLATION_METRICS_LITE`.

### Wave 462–475 Integration health Phase 9 pack
```bash
./samples/poc/wave462-475-integration-health-phase9-demo.sh
```
Connector health, retention, capability matrix, DR runbook, secrets rotation, RBAC matrix, config drift, self-scan CVE, shipped OSS licenses, support bundle, upgrade readiness, integration board, evidence-gate `failOn:CONNECTOR|RETENTION|RBAC|UPGRADE`. HonestGaps: `CONNECTOR_HEALTH_BOARD_LITE` … `EU_GATE_CONNECTOR_RETENTION_RBAC_UPGRADE_LITE`.

### Wave 476–489 EU Sovereign Trust Phase 10 pack
```bash
./samples/poc/wave476-489-eu-sovereign-trust-phase10-demo.sh
```
Data residency, transfer-impact, soft-boundary, backup custody, webhook SLO, parser coverage, ASPM correlation, portal freshness, entity residency rollup, RFP pack, scorecard bridge, sovereign board, evidence-gate `failOn:RESIDENCY|BOUNDARY|WEBHOOK|ASPM`. HonestGaps: `DATA_RESIDENCY_POLICY_LITE` … `EU_GATE_RESIDENCY_BOUNDARY_WEBHOOK_ASPM_LITE`.

### Wave 490–503 EU Continuous Assurance Phase 11 pack
```bash
./samples/poc/wave490-503-eu-continuous-assurance-phase11-demo.sh
```
Assurance pulse, SLA board, counsel/QES/authority/auditor handoff, readiness trends, continuous portal, article↔counsel bridge, golden-path assurance, capsule handoff verify, assurance board, evidence-gate `failOn:ASSURANCE|COUNSEL|HANDOFF|TREND`. HonestGaps: `CONTINUOUS_ASSURANCE_PULSE_LITE` … `EU_GATE_ASSURANCE_COUNSEL_HANDOFF_TREND_LITE`.

### Wave 504–517 CRA Manufacturer Continuity Phase 12 pack
```bash
./samples/poc/wave504-517-cra-manufacturer-phase12-demo.sh
```
Art.13 checklist, Art.11 calendar, support countdown, product class, DoC locale/revision, CVD intake/embargo, Art.14 publish, Art.21 templates, manufacturer RACI, CRA mfg board, evidence-gate `failOn:ART13|CVD|DOCSHELL|SUPPORT` (E0001–E0015). HonestGaps: `CRA_ART13_CHECKLIST_LITE` … `EU_GATE_ART13_CVD_DOCSHELL_SUPPORT_LITE`.

### Wave 518–531 Enhancement backlog catalog Phase 13 (all 1000)
```bash
./samples/poc/wave518-531-enhancement-backlog-catalog-phase13-demo.sh
```
Catalog sync/evaluate/range/domains/priority/progress/activate/gaps/CI/board for **E0001–E1000** (superseded totals by Phase 14).

### Wave 1416–1429 Runtime/CDR Continuity Phase 25
```bash
./samples/poc/wave1416-1429-runtime-cdr-continuity-phase25-demo.sh
```
Wazuh Art.21 bridge, osquery queue, ATT&CK heatmap, container drift, continuity board, gate `failOn:WAZUH|OSQUERY|ATTCK|DRIFT` (E0401–E0412 niche).

### Wave 1402–1415 CSPM/KSPM Continuity Phase 24
```bash
./samples/poc/wave1402-1415-cspm-kspm-continuity-phase24-demo.sh
```
Scout/Steampipe, toxic combo, admission report-only, continuity board, gate `failOn:SCOUT|STEAM|TOXIC|ADMITR` (E0351–E0366 niche).

### Wave 1388–1401 Supply-Chain Continuity Phase 23
```bash
./samples/poc/wave1388-1401-supply-chain-continuity-phase23-demo.sh
```
GUAC adapter, blast-radius, AllStar/zizmor, continuity board, gate `failOn:GUAC|BLAST|ALLSTAR|ZIZMOR` (E0301–E0318 niche).

### Wave 1374–1387 SBOM/VEX Continuity Phase 22
```bash
./samples/poc/wave1374-1387-sbom-vex-continuity-phase22-demo.sh
```
BOM inventory graph, CycloneDX VDR, CSAF/OpenVEX, continuity board, gate `failOn:BOMINV|VDR|CSAF|CELIC` (E0251–E0269 niche).

### Wave 1360–1373 ASPM Finding Lifecycle Phase 21
```bash
./samples/poc/wave1360-1373-aspm-finding-lifecycle-phase21-demo.sh
```
Universal parser SPI, fingerprint v2, SLA clocks, triage playbooks, lifecycle board, gate `failOn:TRIAGE|DEDUPE|OWNR|FSLA` (E0201–E0217 niche).

### Wave 1346–1359 Sovereign Continuity Phase 20
```bash
./samples/poc/wave1346-1359-sovereign-continuity-phase20-demo.sh
```
Residency DSL, TIA wizard, air-gap USB, offline CVE freshness, sovereign continuity board, gate `failOn:LOCALITY|SCHREMS|EGRESS|OFFFEED` (E0151–E0165 niche).

### Wave 1332–1345 DORA ICT Continuity Phase 19
```bash
./samples/poc/wave1332-1345-dora-ict-continuity-phase19-demo.sh
```
ICT register, TPP concentration/exit, major incident, TLPT readiness, ICT continuity board, gate `failOn:ICTREG|TPP|MAJOR|RESIL` (E0101–E0115 niche).

### Wave 1318–1331 NIS2 Entity Continuity Phase 18
```bash
./samples/poc/wave1318-1331-nis2-entity-continuity-phase18-demo.sh
```
Classifier, Art.23 SLA, CSIRT directory, cross-border rollup, entity continuity board, gate `failOn:CLASSIF|ART23|CSIRT|XBORDER` (E0051–E0065 niche).

### Wave 1304–1317 Enhancement EVAL_BUYER Phase 17
```bash
./samples/poc/wave1304-1317-enhancement-eval-buyer-phase17-demo.sh
```
Competitive matrix, buyer diligence, ROI, PoC checklist, GA readiness, EVAL_BUYER board, gate `failOn:EVAL|BUYER`.

### Wave 1303 Enhancement batch enhance-all (E0001–E8000)
```bash
./samples/poc/wave1303-enhancement-batch-enhance-all-demo.sh
python3 scripts/enhance_all_batches.py --batch-size 100
```
Walks all **8000** niche cues in batches (evaluate-range + deepen coverage). `POST /api/v1/enhancements/batch/enhance-all` + `batch/status`.

### Wave 833–846 Enhancement backlog catalog Phase 16 (E0001–E8000)
```bash
./samples/poc/wave833-846-enhancement-backlog-catalog-phase16-demo.sh
```
Catalog sync/evaluate/range/domains/board/gate for **E0001–E8000** (+5000). Gate `failOn:ENH` (API wave 530). List: `docs/ENHANCEMENTS_8000.md`. Loop deepen: `scripts/ship_enhancement_batch.py`.

### Wave 727–740 Enhancement backlog catalog Phase 15 (E0001–E3000)
```bash
./samples/poc/wave727-740-enhancement-backlog-catalog-phase15-demo.sh
```
Catalog sync/evaluate/range/domains/priority/progress/activate/gaps/CI/board for **E0001–E3000**. Gate `failOn:ENH` (API wave 530). Wave-3 list: `docs/ENHANCEMENTS_3000.md`. Loop deepen: `scripts/ship_enhancement_batch.py`.

### Wave 622–635 Enhancement backlog catalog Phase 14 (E0001–E2000)
```bash
./samples/poc/wave622-635-enhancement-backlog-catalog-phase14-demo.sh
```
Catalog sync/evaluate/range/domains/priority/progress/activate/gaps/CI/board for **E0001–E2000**. Gate `failOn:ENH` (API wave 530). Progress: `docs/ENHANCEMENTS_PROGRESS.json`. Wave-2 list: `docs/ENHANCEMENTS_2000.md`. Loop deepen: `scripts/ship_enhancement_batch.py`.


## CRA EU Declaration of Conformity (Wave 146)

```bash
./samples/poc/wave146-cra-declaration-of-conformity-demo.sh
```

Manufacturer DoC document cues for ACTIVE CRA products: manufacturer identity, product identification, CRA Art.13 essential requirements, EN 303 645 / CRA standards applied, lab signatory cue (not eIDAS / not crypto seal). Admin **`POST /compliance/cra/docs/sync`** (forceSeed shells), **`POST /generate`**, **`POST /{id}/sign`**, **`GET /{id}/export`**, **`GET /readiness`** (Flyway **V121**). Reuses Wave 127 products + Wave 139 org name + optional Wave 141 dossier completeness. Settings → Sync CRA DoC / Generate CRA DoC. `CraDeclarationOfConformityApiTest` documents sync→generate→sign→export→readiness flow.

## CRA support-period expiry watch (Wave 147)

```bash
./samples/poc/wave147-cra-support-period-watch-demo.sh
```

Watch ACTIVE CRA product `supportPeriodEnd` dates; raise OPEN watches when expired (CRITICAL), ≤90d (WARN), or ≤180d (INFO); digest cue via Wave 34 channels — not full lifecycle PLM SaaS / not manufacturer ERP. **`POST /compliance/cra/support-watches/evaluate`** (`forceSeed?`, `dryRun?`), **`POST /{id}/ack`**, **`POST /digest`**, **`POST /sync`**, **`GET /summary`**, **`GET /readiness`**. Flyway **V122** `cra_support_watches` + `cra_support_watch_sync_runs`. Settings → Evaluate support watches / Support watch digest. `CraSupportPeriodWatchApiTest`.

## EU alert-capsule seal bridge (Wave 148)

```bash
./samples/poc/wave148-eu-alert-capsule-bridge-demo.sh
```

When Wave 142 grade/score-drop alerts fire (or on demand), seal a Wave 137 signed evidence capsule capturing alert context for sneakernet audit — not SIEM playbook SaaS / not SOAR / not eIDAS. **`POST /compliance/eu/alert-capsules/seal`** (`alertId?`, `dryRun?`), **`POST /sync`** (`forceSeed`), **`GET /links`**, **`GET /readiness`**. Flyway **V123** `eu_alert_capsule_links` + `eu_alert_capsule_sync_runs`. Settings → Seal alert capsule / Sync alert-capsule bridge. `EuAlertCapsuleBridgeApiTest`.

## NIS2 competent-authority notification pack (Wave 150)

```bash
./samples/poc/wave150-nis2-authority-notification-pack-demo.sh
```

NIS2 Art.23 authority-facing notification evidence packs from Wave 138 incidents: early-warning / notification / final-report sections with SLA cues, member-state authority shells (DE/FR/NL lab cues), JSON export for sneakernet/email-attachment delivery — not national CSIRT portal SaaS / not live ENISA/CSIRT filing / not ServiceNow SecOps. Settings → Sync NIS2 authority packs / Generate NIS2 authority pack. `Nis2AuthorityNotificationPackApiTest`.

## DORA RoI supervisory export pack (Wave 152)

```bash
./samples/poc/wave152-dora-supervisory-export-demo.sh
```

DORA RoI supervisory export packs from Wave 134 Register of Information: CSV-ish JSON register + gap summary + optional Wave 137 DORA capsule seal cue, member-state authority shells (BaFin/ECB, ACPR, DNB lab cues), JSON export for sneakernet/email-attachment delivery — not ESMA/ECB live filing SaaS / not full RTS spreadsheet product. Settings → Sync DORA supervisory packs / Generate DORA supervisory pack. `DoraSupervisoryExportApiTest`.

## EUVD finding enrichment bridge (Wave 153)

```bash
./samples/poc/wave153-euvd-finding-enrichment-demo.sh
```

Enrich OPEN findings with CVE against Wave 136 `euvd_advisory_cache` hits; persist MATCHED/MISS/STALE enrichment links for EU readiness cue — not ENISA EUVD SaaS / not full TIP / not NVD replacement. **`POST /integrations/euvd/enrichments/sync`** (`forceSeed`), **`POST /enrich`**, **`GET /summary`**, **`GET /readiness`**, **`GET /by-finding/{findingId}`**, **`POST /pull-mapped`**. Flyway **V128** `euvd_finding_enrichments` + `euvd_finding_enrichment_sync_runs`. Settings → Sync EUVD enrichments / Enrich findings with EUVD. `EuvdFindingEnrichmentApiTest`.

## Public CRA Declaration of Conformity (Wave 151)

```bash
./samples/poc/wave151-cra-public-doc-demo.sh
```

CRA Art.13/20 public signed DoC JSON for ACTIVE products: anonymous list + full document download, admin sync (null-safe Wave 146 sync+generate+sign) + publish for vulnscan-server + edge-gateway-fw — not notified-body portal / not eIDAS / not legal filing SaaS. Settings → Sync public DoCs / Publish CRA DoC. `CraPublicDocApiTest`.

## Public CRA risk-class transparency (Wave 166)

```bash
./samples/poc/wave166-cra-public-risk-class-demo.sh
```

CRA public risk-class / CE marking cues for ACTIVE products: anonymous list + per-product GET, admin sync (null-safe Wave 161 risk-class catalog) + publish for vulnscan-server + edge-gateway-fw — not notified-body portal / not classification SaaS. Settings → Sync public risk-classes / Publish CRA risk-class. `CraPublicRiskClassApiTest`. Flyway **V137** `cra_public_risk_classes`.

## Continuous EU SLA operations board (Wave 168)

```bash
./samples/poc/wave168-eu-sla-operations-board-demo.sh
```

Continuous EU SLA operations board lite: admin GET `/api/v1/compliance/eu/sla-board` (+ `/summary`, `/readiness`) and POST `/refresh` (`forceSeed?`, `dryRun?`) assembling null-safe open counts from CVD/NIS2 SLA summaries, support watches OPEN, EU alerts OPEN, and CVD intake triage spam — snapshots in `eu_sla_board_snapshots`. Optional one-way hook from `ContinuousEuComplianceService`. Settings → Refresh EU SLA board. `EuSlaOperationsBoardApiTest`. Flyway **V139**. Not GRC CCM SaaS / not PagerDuty enterprise.

## OSS CI leadership (Wave 34)

```bash
./samples/poc/wave34-oss-ci-demo.sh
```

Rich scan diff (new/fixed/regressed), Sonar-style application baselines + compare, Slack/Teams/PagerDuty notification channels + weekly digest, finding comments/activity.

## Enterprise trust (Wave 33)

```bash
./samples/poc/wave33-enterprise-trust-demo.sh
```

Access controls, webhook HMAC config, dual-control suppressions, retention dry-run, Prometheus scrape. Env: `VULNSCAN_WEBHOOK_SECRET`, `VULNSCAN_ALLOWED_CIDRS`, `VULNSCAN_API_RATE_LIMIT`, `VULNSCAN_SUPPRESSION_REQUIRE_APPROVAL`, `VULNSCAN_RETENTION_*_DAYS`.

## OSS ops (Wave 32)

```bash
./samples/poc/wave32-oss-ops-demo.sh
```

Prometheus scrape (`vulnscan_*` gauges), Dependency-Track BOM upload + project list. GH Action supports `upload-code-scanning=true` for GitHub Code Scanning.

## Full product demo (Waves 7–15)

```bash
./samples/poc/wave15-demo.sh
```

Runs `cnapp-demo.sh` + `wave7-demo.sh`, then curls Waves 8–13 (identity, ASM, runtime joins, board digest, SLA burndown, compliance drift, campaign ticket). Open UI routes: Detect, Access, ASM, Runtime, Risk.

## 1. Scan the sample app

```bash
export VULNSCAN_URL="${VULNSCAN_URL:-http://localhost:8080}"
export VULNSCAN_API_KEY="${VULNSCAN_API_KEY:-change-me}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

curl -sS -X POST "$VULNSCAN_URL/api/v1/scans" \
  -H "X-API-Key: $VULNSCAN_API_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"target\":\"$ROOT/samples/vulnerable-app\",\"targetType\":\"CODE\",\"options\":{\"scanners\":\"sca,secrets,sast\"}}"
```

Poll `GET /api/v1/scans/{id}` until `status` is `COMPLETED`, then open Findings in the UI or:

```bash
curl -sS "$VULNSCAN_URL/api/v1/findings" -H "X-API-Key: $VULNSCAN_API_KEY" | head -c 2000
```

## 2. Board metrics

```bash
./samples/poc/board-metrics.sh
```

Prints coverage, SLA overdue, unassigned criticals, EDR health, bare public compute, MTTR, and waiver counts from `GET /api/v1/metrics/overview`.

## 3. Audit → SIEM sample

```bash
curl -sS "$VULNSCAN_URL/api/v1/audit/export?limit=100" \
  -H "X-API-Key: $VULNSCAN_API_KEY" \
  -H "Accept: application/x-ndjson" \
  -o /tmp/vulnscan-audit.ndjson
wc -l /tmp/vulnscan-audit.ndjson
```

## 4. Fix PR dry-run + reachability

After a CODE/SCA scan of `samples/vulnerable-app` (imports log4j):

```bash
# Plan only — no GitHub writes (default dryRun=true)
curl -sS -X POST "$VULNSCAN_URL/api/v1/scans/$SCAN_ID/fix-pr" \
  -H "X-API-Key: $VULNSCAN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"ownerRepo":"acme/demo","dryRun":true}'
```

Live create needs `dryRun:false`, `confirmAction:true`, `reason`, and `GITHUB_TOKEN`. Findings UI badges `REACHABLE` when import evidence exists.

## 5. CNAPP / Falcon control-plane demo (offline)

No live `aws`/`az`/`gcloud` required:

```bash
chmod +x samples/poc/cnapp-demo.sh
./samples/poc/cnapp-demo.sh
```

Loads `samples/cloud/inventory-fixture.json` → enrich → EDR ingest → Falco/osquery runtime samples → toxic paths → prints attack paths, issues, CIEM, DSPM, uncovered compute, runtime summary, and access graph (summary, who-can, paths, NHI, trusts, access issues). Then open **Issues**, **Access**, **Runtime**, **Compliance**, and **EDR** in the UI.

**Access graph (honest framing):** `GET /cnapp/access/summary|who-can|paths|issues` and `GET /cnapp/ciem/nhi|query|trusts` expose an authorization graph computed over the same inventory CIEM edges (`assumes`, `can-access`, `contains-sensitive`, etc.) as the rest of CNAPP — a Wiz+Veza-*inspired* view (principals, non-human identities, entitlement/admin/unused flags, who-can-reach-a-resource, multi-hop paths), not a Veza or Wiz Identity SaaS integration or feature-for-feature replacement. The **Access** page in `vulnscan-ui` visualizes these routes; try `resource=pii-demo` and `from=AdminRole&to=pii-demo` after running the demo fixture above.

Optional CLIs on PATH (preferred when present): `checkov` (IAC), `kube-bench` / `kube-hunter` (K8s), `prowler` (CSPM), `grype` (container), `syft` (SBOM), plus existing `trivy` / `semgrep` / `gitleaks`. Continuous: `VULNSCAN_CONTINUOUS_IAC`, `VULNSCAN_CONTINUOUS_CLOUD_ZT`, `VULNSCAN_CONTINUOUS_AGENT_GAP`.

## 6. IMPORT presets (offline, no external tools)

New Scan form (`vulnscan-ui`) has one-click presets that fill type/target/options for:

- `IMPORT Prowler sample` → `samples/cloud/prowler-sample.json`
- `IMPORT Falco` → `samples/runtime/falco-events.json`
- `IMPORT kube-hunter` → `samples/k8s/kube-hunter-sample.json` (parsed by the dedicated kube-hunter importer, `options.format=kube-hunter`)
- `IMPORT Checkov` → `samples/iac/checkov-sample-report.json`
- `IMPORT SARIF` → `samples/import/sarif-sample.json`
- `IMPORT Semgrep` → `samples/import/semgrep-sample.json`
- `IMPORT Trivy` → `samples/import/trivy-sample.json`
- `IMPORT Grype` → `samples/import/grype-sample.json`
- `AGENT_GAP Falco DaemonSet manifest` → `samples/agent-gap/falco-daemonset.yaml` (offline, no live cluster)
- `AGENT_GAP AI agent manifest` → `samples/agent-gap/ai-agent-deploy.yaml` (offline, no live cluster)
- `K8s + kube-hunter`, `AGENT_GAP live current`, `CLOUD_ZT aws`, `IAC samples/cloud-zt`

IMPORT presets post to the dedicated `POST /api/v1/imports` route (`target` + `options.format` + `wait`); AGENT_GAP/other
presets still use the generic `POST /api/v1/scans`. All of the above IMPORT fixtures live under `samples/import/`:
`semgrep-sample.json`, `sarif-sample.json`, `trivy-sample.json`, `grype-sample.json`.

Picking `targetType=IMPORT` (with or without a preset) also shows an **Import format** dropdown (SARIF, trivy-json,
grype-json, checkov, prowler, kube-bench, kube-hunter, semgrep-json, falco — the same list `ImportScanner`'s format
switch understands) so you can point a custom `target` path at any of these formats without typing `format=...` into
the free-form options box.

Agent-gap manifests for filesystem-mode `AGENT_GAP` scans live under `samples/agent-gap/`: a healthy `falco-daemonset.yaml`, an unhealthy `falco-unhealthy.yaml` (CrashLoopBackOff / `replicas: 0`), and `ai-agent-deploy.yaml` (an `ai.vulnscan.io/agent=true` workload with shell tools and no visible auth).

## Continuous scanning env vars

Set at deploy time (server env, not user-editable via the API/UI today):

| Env var | Purpose |
|---|---|
| `VULNSCAN_CONTINUOUS_CRON` | Cron for the shared continuous scheduler (default every 6h) |
| `VULNSCAN_CONTINUOUS_CLOUD` | Recurring `CLOUD_INVENTORY` → enrich → code-to-cloud |
| `VULNSCAN_CONTINUOUS_K8S` | Recurring live K8s RBAC/NetworkPolicy inventory |
| `VULNSCAN_CONTINUOUS_IAC` | Recurring IaC scan of a configured path |
| `VULNSCAN_CONTINUOUS_CLOUD_ZT` | Recurring live `CLOUD_ZT` posture scan |
| `VULNSCAN_CONTINUOUS_AGENT_GAP` | Recurring live `AGENT_GAP` (`target=current`) via kubectl |
| `VULNSCAN_CONTINUOUS_EDR` (+ `_EDR_MS`) | Recurring EDR sync (actions remain gated by `VULNSCAN_EDR_ACTIONS`) |
| `VULNSCAN_CONTINUOUS_SBOM` (+ `_SBOM_MS`) | Recurring SBOM re-eval against OSV/KEV |

The env vars above only control what gets *bootstrapped* at startup (`ContinuousCnappService`). Once armed, each
continuous job is an ordinary `Schedule` row (internally tagged `ownedTarget=true`, or a `CLOUD_INVENTORY` schedule
matching `VULNSCAN_CONTINUOUS_CLOUD`) — it's listed by `GET /api/v1/schedules` alongside hand-created schedules and
can be deleted the same way via `DELETE /api/v1/schedules/{id}` (deleting it just stops that recurring job; the env
var isn't unset, so a restart would re-arm anything still missing). The Schedules & suppressions UI page shows both
the env-var arming status (`GET /api/v1/cnapp/continuous/status`) and, when present, its `schedules` array of
continuous-owned rows, cross-referenced against the same `Schedules` table below it. A ready-to-copy env file for
all of the above lives at `samples/poc/docker-compose.continuous.env.example`.

## Talk track (honest)

- Control plane over CLIs + vendor APIs in your VPC — **not** a Wiz/Falcon/Snyk replacement.
- Prod defaults: EDR actions off, filesystem path roots required, API key and/or OIDC.
- Soft tenancy: `X-Tenant-Id` stamps/filters scans; SSO users must be members; API key may assume tenant for ops.
- Continuous: `VULNSCAN_CONTINUOUS_CLOUD` + `VULNSCAN_CONTINUOUS_EDR` (actions still gated).
- Depth demos: offline inventory ingest, EDR sync/coverage, cloud inventory samples under `samples/cloud-zt`, IAST under `samples/iast`.
- **Honesty note:** `docs/DESIGN.md` documents a few management routes (`POST /imports`, `POST /registries/scan`, `GET /policies/agents`, `DELETE /scans/{id}`, `DELETE /schedules/{id}`, and richer list/findings query filters) — all of these now ship server-side, and the UI's Scans/Scan Detail/Findings status/type/severity/category/**reachable**/**includeDeleted** filters are passed straight through as query params rather than re-filtered client-side (the Findings "Reachable only" toggle and Scans "Show deleted" toggle used to filter an already-fetched page in the browser, which could silently empty a page — both now hit `GET /findings?reachable=true` / `GET /scans?includeDeleted=true` directly). `POST /imports` / `POST /registries/scan` also now forward a nested `options` object (`format`, `tags`) from the New Scan form instead of only a bare `format` string. Errors from any remaining gaps surface plainly in the UI rather than being hidden.
- **CNAPP demo fixtures button:** the Issues page's "Load CNAPP demo fixtures" button runs the same offline sequence as `cnapp-demo.sh` (inventory → EDR → Falco → osquery) from the browser against `vulnscan-ui/public/samples/*`, with per-step progress and errors shown inline — it's a convenience wrapper around the same ingest endpoints, not a separate demo dataset.
