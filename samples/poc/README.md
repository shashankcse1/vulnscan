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

Force-seed (or live `GITHUB_TOKEN` Secret Scanning Alerts API), inbox filters, resolve/reopen, link-findings — completes GHAS trilogy with Dependabot + Code Scanning; never stores secret plaintext; not push protection SaaS.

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
