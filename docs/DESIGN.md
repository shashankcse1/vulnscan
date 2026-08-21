# VulnScan — Product Design

Vulnerability scanning platform for **web apps**, **Kubernetes**, **containers**, **language-independent code/repos**, **secret exposure**, and **agent coverage gaps**, delivered as a **Spring Boot** server plus a **CLI**.

---

## 1. Product vision

VulnScan is a unified security scanning platform that:

1. **Discovers repositories** (org, group, or filesystem) and fingerprints languages/package ecosystems
2. Accepts a scan request for a supported target type
3. Runs **language-independent** scanners (plus optional language-specific enrichers) asynchronously
4. Normalizes findings into a common model
5. Surfaces CVEs/misconfigs, **leaked secrets**, and **agent coverage gaps/issues**
6. Exposes results via REST API and CLI

**Tagline:** Discover every repo. Scan every language. One finding model. Works with or without external tools.

### Core product principles

1. **Adapter-first, built-in always** — prefer external best-of-breed tools when present; if a tool is missing, **automatically fall back to in-process VulnScan engines** so scans never no-op.
2. **Polyglot code + repo discovery** — no language flag required.
3. **Normalize everything** — one Finding model across CVE, SAST, secrets, IaC, license, network, agent gaps, imports.
4. **Risk over noise** — prioritize with severity × exposure × exploitability (EPSS/KEV when available) + toxic-combo correlation.
5. **Self-hosted / Spring Boot** — control plane you can run in your VPC (competitive alternative to SaaS-only platforms).
6. **Aggregate when needed** — import SARIF/JSON from other scanners into the same risk model (ASPM-lite).

---

## 2. Scope

### In scope (MVP → v1)

| Surface | What we scan | Preferred external tool | Built-in fallback (always available) |
|---------|--------------|-------------------------|--------------------------------------|
| **Web app** | HTTP(S) DAST | ZAP / Nuclei | Built-in HTTP prober + header/TLS/cookie checks |
| **API** | OpenAPI/Swagger surface | ZAP API scan | Built-in OpenAPI prober |
| **Kubernetes** | Misconfig, workloads, RBAC | Trivy K8s / kube-bench | Built-in K8s API inventory + CIS-inspired rules |
| **Container** | Image CVE + config | Trivy / Grype | Built-in OCI layer inspect + OSV.dev API query |
| **Registry** | Tag/digest crawl → image scans | Trivy / Aqua | Built-in registry API client |
| **Code (any language)** | SCA + SAST | Trivy fs / OSV-Scanner / Semgrep | Built-in manifest SCA (OSV API) + pattern SAST rules |
| **IaC** | Terraform, K8s YAML, Helm, CloudFormation | Trivy / Checkov | Built-in IaC rule pack (YAML/HCL parsers) |
| **Repositories** | Discover + fingerprint | Provider APIs | Built-in filesystem git/manifest walk |
| **Secrets** | Credentials in code/images/K8s | Gitleaks / TruffleHog | Built-in regex + entropy detector (redacted) |
| **License** | OSS license allow/deny | Mend/FOSSA (concept) | Built-in license detector + policy |
| **Malicious packages** | Typosquat / suspicious deps | Socket (concept) | Built-in heuristics |
| **Network exposure** | Open services, weak TLS, public endpoints | nmap / Nuclei (optional) | Built-in port/TLS/HTTP surface scanner |
| **Provenance** | Image/repo signatures | cosign | Built-in signature presence checks |
| **Agent gaps/issues** | Missing/broken agents | — (first-party) | Built-in inventory + policy engine |
| **Zero Trust gaps** | Missing ZT controls; **open/unprotected APIs** | — (first-party) | Built-in OpenAPI + Ingress/Gateway API + Istio mesh + route analysis (`builtin-zero-trust@0.2`) |
| **Cloud Zero Trust** | Account/IaC ZT posture | AWS / Azure / GCP CLIs | Builtin TF/CFN/Azure/GCP IaC + live SG/NSG/firewall, API GW, public storage, LBs |
| **Import / ASPM** | Normalize other tools’ SARIF/JSON | DefectDojo (concept) | Built-in importers |
| **SBOM** | CycloneDX / SPDX | syft / trivy | Built-in CycloneDX from manifests |
| **CLI + Server** | Orchestration | — | Spring Boot + Spring Shell |

**Language-independent by default:** scanning must not require the operator to pick “Java vs Node vs Go”. The platform detects ecosystems and runs polyglot tools. Language-specific engines (e.g. SpotBugs for Java) are optional enrichers.

**Tool resolution order:** `external tool if available` → `built-in engine` → never silent skip (emit `INFO` finding that fallback was used).

### Out of scope (narrow remaining)

- Proprietary vendor UI pixel-parity (Falcon/Defender/Wiz SaaS branding and every niche connector)
- Contrast/Seeker-class **full taint** IAST (Wave 35 ships polyglot sink-heuristic agents under `agents/`)
- Full OIDC IdP product UX beyond auth-code lite (Wave 21 ships browser authorize → `sso_*` session)
- Harbor **blob registry daemon** (Wave 35 ships robots/replication/GC **control plane** only)

### Shipped (including former non-goals)

- Multi-cloud **asset inventory** + **coverage** + **security graph enrich** (`can-access` / `controls` / `reaches-data`) + blast-radius query
- **AGENTLESS** (Inspector / Defender for Cloud / SCC) + **DSPM** + **CIEM** + **Issues** queue + **code-to-cloud** lineage
- **Compliance packs**: CIS AWS/Azure/GCP + PCI DSS lite + SOC2 lite
- YAML **toxic-combo** rules (`correlate/toxic-combos.yaml`) + continuous schedules via `VULNSCAN_CONTINUOUS_CLOUD`
- **Wiz control-plane depth (shipped):** AWS inventory RDS/ELB/IAM roles + S3 encryption/PAB/logging metadata; policy-derived graph edges (`can-access`, `admin-of`, `exposed-by-sg`); Azure/GCP CIEM CLI collectors; asset-scoped toxic combos; expanded issues queue; `GET /inventory/graph/query` Cypher-lite; digest/image code-to-cloud matching
- **Wiz competitive pack (shipped):** SG→`opens:proto/port`→instance edges; inventory drift (`INVENTORY_CHANGED`/`REMOVED`); ranked `GET /cnapp/attack-paths`; CIEM `GET /cnapp/ciem/entitlements`; Macie/Purview DSPM classification import; SBOM `imageDigest` → workload lineage (Flyway V7)
- **Wiz multi-cloud depth (shipped):** Azure NSG / GCP firewall → `opens:proto/port` → VM/GCE edges + inventory drift parity; storage HTTPS/encryption + GCS IAM public checks; inventory-backed CIS compliance (`assetMatchAny`); CIEM identity upsert (Entra/GCP SA) for entitlements; auto graph enrich after `CLOUD_INVENTORY`; live K8s RBAC (`cluster-admin`, default SA) → EKS/AKS/GKE `runs-on` edges
- **Wiz competitive depth (shipped):** ECS/EKS/Lambda image digests + `uses-image`; EC2/Lambda/ECS/Azure MI/GCP SA `assumes` identity edges; IRSA→EKS; attack-path BFS walks `assumes`/`runs-on`/`contains-sensitive`; Issues queue includes ranked `ATTACK_PATH`; Purview/SCC/DLP + name-heuristic classification stamps; live K8s NetworkPolicy lateral + pod digests; continuous inventory→enrich→code-to-cloud (+ optional K8s cron)
- **Wiz security-graph operator pack (shipped):** IAM managed-policy document expansion + Access Advisor unused privileges; Secrets Manager / SSM / KMS inventory with `can-read-secret` / `can-decrypt`; VPC peering / TGW / PrivateLink topology edges; Inspector→inventory + `HostVuln` bind; path-aware `TOXIC_COMBO_PATH`; code-to-cloud persists `deployed-as`/`built-as` edges
- **Phase A agentless (shipped):** Treat Inspector2 / Defender for Cloud (+ alerts) / SCC as the agentless engine — ARN/resource bind (`AgentlessAssetBinder`), stub assets when inventory missing, asset tag stamps, KEV/EPSS on CVEs, dual HostVuln index, post-scan enrich + path toxic, `GET /cnapp/agentless/summary`, CLI `agentless-sync`
- **Phase B image agentless (shipped):** ECR/ACR/Artifact Registry digest discovery; workload→`uses-image` bind; SBOM `imageDigest` + open findings CVE join; HostVuln by digest; deployment fan-out (`IMAGE_AGENTLESS_DEPLOYED_CVE`); attack-path / toxic signals for vulnerable images; `IMAGE_AGENTLESS` scan type; `GET /cnapp/image-agentless/summary` + image detail; CLI `image-agentless-sync`; continuous schedule when `VULNSCAN_CONTINUOUS_CLOUD` set
- **Phase C snapshot agentless (shipped):** Read-only EBS / Azure managed disk / GCP PD + snapshot inventory; `attached-to` / `snapshot-of` edges; unencrypted + public-compute correlation; optional Trivy fs on operator-mounted path (`scanFilesystem` + `mountPath`, never creates/attaches cloud snapshots); `SNAPSHOT_AGENTLESS` scan; `GET /cnapp/snapshot-agentless/summary` + disk detail; CLI `snapshot-agentless-sync`; attack-path / toxic signals; continuous schedule (inventory mode)
- **EDR control-plane depth (shipped):** CrowdStrike + Defender sync — devices, host groups, Discover apps, ZTA, sensor-token metadata (never raw tokens), Spotlight host CVEs, incidents, IOCs, prevention/response/device-control policies; gated contain/lift/RTR (`confirmAction` + reason + dryRun; RTR exact templates only); `GET /edr/assets`, `/edr/coverage`; CLI `edr-sync`; env `VULNSCAN_EDR_ACTIONS` (legacy `VULNSCAN_FALCON_ACTIONS` still honored). **Prod profile defaults actions OFF** unless explicitly set `true`. Not Falcon SaaS pixel-parity / Identity / Falcon Cloud Security.
- **On-prem SSO lab (shipped):** Keycloak via `docker compose` + Dev Container; OIDC JWT Bearer with issuer/audience verification + JWKS; **Wave 21 browser OIDC auth-code lite** (`GET /auth/oidc/login` + callback → `sso_*` session, Settings “Sign in with OIDC”); SAML ACS (signed cert or lab unsigned); realm import `deploy/keycloak/realm-vulnscan.json`; smoke `deploy/keycloak/smoke-oidc.sh`.
- **Default-secure prod (shipped):** `ProdSecurityValidator` requires non-empty `allowed-path-roots` + API key and/or OIDC/SAML; `GET /api/v1/audit/export` NDJSON for SIEM; K8s ConfigMap sets EDR actions off + path roots; PoC kit `samples/poc/`.
- **Reachability + fix-PR hardening (shipped):** import/require evidence only (no bare package-string FP); `REACHABLE` risk multiplier + Findings badge/filter; Fix PR dry-run default, live `confirmAction`+`reason`, prefer reachable findings, `aiPatches` off by default, optional `VULNSCAN_FIX_PR_REPOS` allowlist.
- **Enterprise soft-tenant bar (shipped):** scan create requires ANALYST; list/get VIEWER; `tenant_id` on scan jobs + audit; list/export filtered by `X-Tenant-Id`; non-api-key subjects must be tenant members; API key ADMIN may assume tenant for VPC ops; repo scans + fix-PR gated by tenant; attack-path/issues carry `owners`/`assignee`; continuous EDR via `vulnscan.continuous.edr` / `VULNSCAN_CONTINUOUS_EDR`; prod rejects unsigned SAML.
- **Harder tenancy (shipped):** `tenant_id` denormalized onto findings + cloud_assets (V11); findings stamped from scan job; inventory upserts tenant-aware unique `(tenant_id, provider, external_id)`; findings feed, metrics overview, inventory graph, assign/status gated when `X-Tenant-Id` set. CNAPP reads (coverage, issues, ranked attack paths, blast radius, graph query) and post-inventory enrich/toxic-combo evaluation are tenant-scoped the same way. **CNAPP write path:** `TenantScope` ThreadLocal + `TenantAssets` lookups — agentless bind/stubs, image/snapshot upserts, code-to-cloud image nodes, and agentless/image/snapshot summary APIs honor the scan/`X-Tenant-Id` tenant. Unscoped ops still see all (single-tenant VPC default). **Not** encrypted per-tenant SaaS isolation.
- **Program control plane pack (shipped):** Application detail rollup (`GET /applications/{id}`); Zero Trust posture panel (`GET /cnapp/zero-trust/summary` + UI); continuous SBOM re-eval (`VULNSCAN_CONTINUOUS_SBOM`, `GET /sboms`, `POST /sboms/reeval-all`); program webhooks (`sla.breached`, `finding.accepted`, `POST /webhooks/test`); ticketed accept-risk UX + CSV/SARIF/HTML report downloads.
- **Wiz/Falcon control-plane demo pack (shipped):** Attack-path `hopDetails` + `findingRefs` evidence (Issues UI drawer); CIEM `GET /cnapp/ciem/risky-principals` leaderboard; EDR↔cloud `GET /cnapp/edr/uncovered-compute` + enriched `GET /edr/coverage`; Issues triage assign/status for finding-backed rows; app detail CNAPP path/issue rollup. **Not** proprietary agentless sensors, Falcon Identity, or SaaS pixel-parity — sell these as VPC control-plane cues over inventory/EDR sync.
- **Wiz/Falcon competence pack (shipped):** Offline `POST /inventory/ingest` + fixture `samples/cloud/inventory-fixture.json` + `samples/poc/cnapp-demo.sh`; `GET /cnapp/dspm/summary`; `POST /inventory/assets/{id}/owners`; CIEM tenant-scoped; Issues DSPM panel + asset-owner triage + playbook match (`GET /cnapp/playbooks/match`); Zero Trust findings in Issues queue; EDR Coverage UI shows uncovered public compute.
- **Feasible depth pack (shipped):** Snapshot FS worker — `GET /cnapp/snapshot-agentless/mounts` + `POST /cnapp/snapshot-agentless/scan-fs` (operator-mounted RO roots only; no cloud snapshot create/attach); enrich + `POST /cnapp/toxic-paths/evaluate` returns hop evidence and Issues includes live toxic paths; Falcon deep sync joins ZTA→agents, syncs console user-roles, surfaces `identity-risk` / `ztaCritical` / `adminRoles` (not Falcon Identity Protection product).
- **Open-source Wiz/Falcon pack (shipped):** Checkov (+ Trivy config) for `IAC`; kube-bench for live `KUBERNETES` CIS; Grype container fallback; Syft SBOM generate; Falco + osquery ingest (`POST /runtime/falco/ingest`, `/runtime/osquery/ingest`, `GET /runtime/summary`) with Issues runtime cues. Tools optional on PATH — builtins remain fallback. Not proprietary Wiz sensors or Falcon agents.
- **OSS depth pack (shipped):** `IMPORT` formats (SARIF, Trivy/Grype/Checkov/Prowler/kube-bench/Semgrep/Falco); Prowler on live `CLOUD_ZT` + `POST /compliance/prowler` + Compliance UI; kube-hunter opt-in (`options.kubeHunter=true`); Falco↔toxic-path correlation + `falcoAlert` toxic-combo rules; continuous `VULNSCAN_CONTINUOUS_IAC` / `CLOUD_ZT` / `AGENT_GAP`; live `AGENT_GAP` via kubectl DaemonSet check (`target=current`); Runtime UI page. Still not Wiz/Falcon SaaS parity.
- **50-pass enhancement loop (shipped):** Agent policy packs (`policies/agents/*`, `GET /policies/agents`, `policyPack` / AI posture options on `AGENT_GAP`); `DELETE /scans/{id}` cancel/soft-delete + list/findings filters; `POST /imports` + `POST /registries/scan`; OSS parser warn-logging + Prowler `error` field; IMPORT kube-hunter + detect() fix; Runtime osquery issue cues + toxic `osquery-listen`; continuous `status()` API; New Scan OSS presets; Inventory ingest + snapshot FS + owners UI; Scan Detail Quality Gate + cancel; Scans/Findings filters; Compliance IMPORT fallback; Schedules continuous banner + delete; Settings policy packs + webhook config (masked); brandjack SCA heuristic; enrichers config hint; findings `offset`/`page`; CLI `import-file` / `policies-agents`; `OssDepthApiTest` + samples (`samples/import/*`, `samples/agent-gap/*`, continuous env example). Graph query remains filter/BFS (not Cypher). Not Wiz/Falcon SaaS parity. **Wave 2 detail:** `DELETE /api/v1/schedules/{id}` now ships server-side (`ScheduleService.delete`) and the Schedules page delete button is wired to it; `GET /api/v1/cnapp/continuous/status` gained a `CnappApi.continuousStatus` client wrapper with a live cron/armed-env-var/schedule-count line on Schedules and metrics on Zero Trust; `EdrDeepConsoleService`'s Defender ASR row no longer fabricates an "enabled" prevention policy — it's an explicit `placeholder — Graph ASR not synced` cue with `policies:0` until Graph ASR is actually queried; `BuiltinScaEngine` adds a small brandjack heuristic (1-char edits / `-js` / `node-` decoys around `react`/`lodash`/`express`) alongside the existing typosquat check; `VulnScanProperties.enrichers` + `CodeScanner` now emit an INFO finding when an enricher (e.g. `spotbugs`) is configured via properties or `options.enrichers` but its tool isn't available; `GET /api/v1/findings` accepts `offset`/`page` in addition to `limit`; a new `GET /api/v1/webhooks/config` (masked host, never the raw URL) backs a read-only webhook-config line on Settings, alongside a new Agent Policy Packs panel driven by `PoliciesApi.agents()`; `OssDepthApiTest` adds MockMvc smoke coverage for policies/agents, imports, runtime summary, continuous status, webhook config, scan delete, schedule delete, and findings pagination; `OssCommands` adds `import-file` / `policies-agents` CLI subcommands; `ImportScannerFormatsTest` gained a real-sample kube-hunter parse test; and `samples/poc/docker-compose.continuous.env.example` documents the `VULNSCAN_CONTINUOUS_*` env vars end-to-end.
- **Polish wave 3 (shipped):** `ContinuousCnappService.status()` now also reports `VULNSCAN_CONTINUOUS_EDR`/`VULNSCAN_CONTINUOUS_SBOM` armed booleans (from the existing `ContinuousEdrService`/`ContinuousSbomService`, not new sensors) and a `schedules` list of DB schedules it considers continuous-owned (`ownedTarget=true` or a `CLOUD_INVENTORY` row matching the current cloud target); Issues queue merges `RuntimeIngestService.osqueryIssueCues` alongside Falco cues, and its ranked-path/toxic/runtime `catch` blocks now `log.warn` instead of swallowing silently; `PathToxicComboService` toxic-path items gain best-effort `findingRefs` (open findings whose location/title mention a path asset's name/externalId, same pattern as `AttackPathRankerService`) and asset hop entries in `hopDetails` carry `label`/`name`/`type`; `ScanService.list`/`listForTenant` hide soft-deleted (cancel-of-terminal) jobs by default, with `GET /api/v1/scans?includeDeleted=true` to see them; `BillingService.handleWebhook` fails closed (throws, no processing) when `STRIPE_WEBHOOK_SECRET` is unset under the `prod` Spring profile, and `ApiKeyAuthFilter` logs a startup WARN whenever no auth is configured (anonymous-ADMIN mode); `GraphQueryService.query` no longer double-`put`s `tenantId` into its result map; `GET /api/v1/findings` gains an optional `reachable=true` filter (same `REACHABLE` compliance-tag/subcategory heuristic as the UI's client-side toggle) applied before pagination. New tests: `BuiltinScaEngineTest` (brandjack heuristic), `CodeScannerTest` (enricher-missing INFO finding via a mocked `ProcessRunner`), `ContinuousCnappServiceTest`/`PathToxicComboServiceTest`/`SecurityGraphServiceTest` updates, and `OssDepthApiTest` gains a `POST /registries/scan` smoke test plus continuous-status EDR/SBOM key assertions. Still honest about scope: no new sensors, no Cypher graph query, not Wiz/Falcon SaaS parity.
- **UI wiring wave 4 (shipped):** Findings page's "Reachable only" and Scans page's default soft-delete hiding are now genuinely server-side — they call `GET /findings?reachable=true` and `GET /scans?includeDeleted=` (both already existed server-side since wave 3) instead of re-filtering a page of already-fetched rows client-side, which used to silently empty pages once `reachable` + pagination interacted badly. `POST /imports` / `POST /registries/scan` (`AgentPolicyController`) now read `format`/`tags` from a nested `options` object as well as top-level fields, and `client.js`'s `ImportsApi.create` / `RegistriesApi.scan` send that `options` object; `NewScanForm` gained an Import-format dropdown (mirrors the `ImportScanner` switch: SARIF/trivy-json/grype-json/checkov/prowler/kube-bench/kube-hunter/semgrep-json/falco) and a `tags=` hint for REGISTRY. `AttackPathRankerService`/`PathToxicComboService` `findingRefs` and `CompliancePackService` finding evidence now carry `scanJobId` (previously always absent, so the Issues/Compliance "Open scan" deep-links were dead code) alongside `findingId`. Issues page gains category filter chips (`ALL`/`ATTACK_PATH`/`TOXIC_COMBO`/`RUNTIME`/`CIEM`/`DSPM`/`ZERO_TRUST`/`AGENT_GAP`/`FALCO`/`OSQUERY`, client-side on `issue.category`/`type` — honest that RUNTIME/FALCO/OSQUERY cues live in a separate panel, not the issue queue, so those chips will show empty there today), a per-row "Open scan" deep-link when an issue carries `scanJobId`, a "Playbook" button on raw Falco/osquery runtime rows that calls `CnappApi.playbookMatch({category, subCategory})` since those rows have no `findingId`, and a "Load CNAPP demo fixtures" button that sequentially POSTs `samples/cloud/inventory-fixture.json` → `InventoryApi.ingest`, `samples/edr/crowdstrike-ingest.json` → `EdrApi.ingest` (bundled under `vulnscan-ui/public/samples/edr/`; skipped with a visible status if unreachable), and both Runtime samples → `RuntimeApi.falcoIngest`/`osqueryIngest`, showing per-step progress/errors (same sequence as `samples/poc/cnapp-demo.sh`, run from the browser). Zero Trust page reads continuous EDR/SBOM "armed" status defensively (`envVars.VULNSCAN_CONTINUOUS_EDR.armed` today, with a flatter `edrArmed`/`sbomArmed` fallback) as badge chips. Compliance evidence rows with `scanJobId`/`findingId` now link to the scan or Findings. No new sensors or backend engines — this wave is UI/wiring + a few small DTO field additions.
- **Enhancement wave 4 (shipped):** `GET /api/v1/scans` default list hides soft-deleted (cancel-of-terminal) jobs and `includeDeleted=true` reveals them (regression-tested end-to-end: create → complete → cancel → list); `GET /api/v1/findings?reachable=true` filters to findings whose `complianceTags`/`subCategory` mention `REACHABLE`, now with dedicated test coverage seeding both a reachable and non-reachable finding; `BillingService.handleWebhook`'s prod fail-closed behavior (throws when `STRIPE_WEBHOOK_SECRET` is unset under the `prod` profile, still processes unsigned webhooks outside prod) is now asserted directly in `BillingServiceSignatureTest` rather than only exercised indirectly; `AgentPolicyController`'s `POST /registries/scan` and `POST /imports` now forward the request body's `options` map (previously dropped) and a top-level `tags` string into the `ScanService` options map (so e.g. `RegistryScanner`'s `options.tags` read actually sees caller-supplied tags), covered by a new `AgentPolicyControllerTest` plus an `OssDepthApiTest` smoke test; `AttackPathRankerService`/`PathToxicComboService` `findingRefs` entries already carried `scanJobId` alongside `findingId` for UI deep-linking (carried over from wave 3, reconfirmed here); `GET /api/v1/findings` gains a `status=OPEN|FIXED|ACCEPTED|FALSE_POSITIVE` filter (400 on an invalid value) and both `GET /api/v1/findings` and `GET /api/v1/scans` stay backward compatible by default (bare JSON array/list) while exposing the filtered/total count via an `X-Total-Count` header and supporting an opt-in `envelope=true` that returns `{items,total,hasMore,page,limit}` instead; `GET /api/v1/scans` also gains `page`/`size` (and `offset`/`limit` aliases) pagination with a default page size of 50, still returning a plain (now sliced) array for backward compatibility; CLI `OssCommands` gains `registry-scan` and `continuous-status` (local, in-process — same calling style as `import-file`/`policies-agents`, since the CLI has no existing HTTP-remote pattern for its own engine-backed commands) plus `issues` and `compliance-summary` (new HTTP-based commands with `--server`/`--apiKey` options, following the `java.net.http.HttpClient` pattern from the JetBrains plugin's `VulnScanClient`, falling back to `VULNSCAN_API_KEY` when `--apiKey` is blank); `ApiKeyAuthFilterTest` gains `openModeStillWorksWhenNoAuthConfigured`, asserting the anonymous-ADMIN "open mode" documented in `README.md`'s Security defaults section still lets requests through in test/local profiles (fenced off in prod by `ProdSecurityValidator`). New/updated tests: `OssDepthApiTest` (soft-delete list visibility, reachable filter, status filter + envelope, scans pagination + envelope, registry-scan/import options+tags forwarding), `AgentPolicyControllerTest` (options/tags forwarding via Mockito, no HTTP needed), `BillingServiceSignatureTest` (prod fail-closed + non-prod pass-through), `ApiKeyAuthFilterTest` (open-mode), `OssCommandsTest` (new CLI module test suite — local command behavior via mocks, HTTP commands via a loopback `com.sun.net.httpserver.HttpServer`). Still honest about scope: no new sensors, no Cypher graph query, not Wiz/Falcon SaaS parity.
- **Access Graph pack (shipped):** Veza-like who-can / access-paths / NHI / entitlement query / trusts / DSPM access + Access UI — control-plane over inventory CIEM edges, not Veza/Wiz Identity SaaS.
- **NHI governance depth (shipped):** Unified `NhiClassifier` across Access Graph / orphaned / identity-risk; enriched `GET /cnapp/ciem/nhi` (owners, lifecycle, agentic, risk, challenge tags); `GET /cnapp/ciem/nhi/governance` catalog + `GET /cnapp/ciem/nhi/challenges` open-challenge rollup (ownership, lifecycle, rotation, standing privilege, agentic AI, third-party trust, blast radius). Access UI shows open challenges + governance table. Honest scope: inventory heuristics — not live IdP/PAM/vault or continuous agent authz.
- **Wiz/Falcon competitive pack 5 (shipped):** Ten control-plane capabilities over inventory/findings/EDR (not proprietary sensors or SaaS parity):
  1. **Security score** — `GET /cnapp/posture/score` (Wiz-style composite grade + drivers)
  2. **Attack surface (ASM)** — `GET /cnapp/asm/exposure` (internet-facing + `opens:proto/port`)
  3. **AI-SPM** — `GET /cnapp/ai-spm/summary` (LLM/vector/AI-agent heuristics)
  4. **Threat intel correlate** — `GET /cnapp/threat-intel/matches` (EDR IOC ↔ hosts/assets/findings)
  5. **Lateral movement** — `GET /cnapp/lateral-movement` (BFS over opens/assumes/can-access/peering)
  6. **Secret blast radius** — `GET /cnapp/secrets/blast-radius` (secret assets + SECRET findings + readers)
  7. **Vuln prioritization (VPR)** — `GET /cnapp/vulns/prioritized` (severity×EPSS×KEV×exposure×REACHABLE + host vulns)
  8. **CDR detections** — `GET /cnapp/cdr/detections` (inventory rules + EDR alerts + runtime cues)
  9. **Identity risk** — `GET /cnapp/identity/risk` (CIEM unused/admin/NHI + console role cues)
  10. **Executive brief** — `GET /cnapp/executive/brief` (CISO rollup) + **Posture** UI page
- **Wiz/Falcon advanced pack 6 (shipped):** **24** additional control-plane capabilities via `CnappPackController` + **Advanced** UI (`/advanced`):
  1. Stale assets `GET /cnapp/hygiene/stale-assets`
  2. Shadow IT `GET /cnapp/hygiene/shadow-it`
  3. Sensor health `GET /cnapp/hygiene/sensor-health`
  4. Policy coverage `GET /cnapp/hygiene/policy-coverage`
  5. Multi-cloud comparison `GET /cnapp/hygiene/multi-cloud`
  6. Network segmentation `GET /cnapp/network/segmentation`
  7. Encryption posture `GET /cnapp/network/encryption`
  8. Backup resilience `GET /cnapp/network/backup`
  9. Data exfiltration paths `GET /cnapp/network/exfiltration`
  10. Recent internet exposure `GET /cnapp/network/recent-exposure`
  11. Privilege escalation `GET /cnapp/identity/privilege-escalation`
  12. Cross-account trusts `GET /cnapp/identity/cross-account`
  13. Orphaned NHI `GET /cnapp/identity/orphaned`
  14. Container escape risk `GET /cnapp/workload/container-escape`
  15. K8s admission gaps `GET /cnapp/workload/k8s-admission`
  16. Remediation campaigns `GET /cnapp/program/campaigns`
  17. MTTR trend `GET /cnapp/program/mttr`
  18. Finding clusters `GET /cnapp/program/clusters`
  19. Auto-triage `GET /cnapp/program/auto-triage`
  20. Criticality heatmap `GET /cnapp/program/heatmap`
  21. Toxic combo feed `GET /cnapp/program/toxic-feed`
  22. Supply-chain risk `GET /cnapp/program/supply-chain`
  23. Compliance drift `GET /cnapp/program/compliance-drift`
  24. Webhook alert preview `GET /cnapp/program/webhook-preview`
  + rollup `GET /cnapp/advanced/brief`
- Best-practice **risk** (severity×exposure×EPSS/KEV×agent-gap×criticality), **SLA aging**, **playbooks**, **quality gate** `/scans/{id}/gate`
- Compliance: CIS + PCI + SOC2 + **NIST CSF** + **ISO 27001** lite; K8s→cloud join; Risk & SLA UI
- EDR console UI, IAST/RASP, Firmware/Mobile, Stripe, vault, fix-PRs, CodeQL

### 30-day Wiz/Falcon enhancement roadmap

Honest scope for all days: **self-hosted control plane** over inventory/findings/EDR/runtime — not proprietary Wiz sensors, Falcon agents, or SaaS pixel-parity.

| Days | Wave | Theme | Deliverables |
|------|------|-------|--------------|
| **1–3** | **7** | Detection → Path → Fix | Timeline, MITRE map, path evidence, fix campaigns, owner coverage, toxic scoreboard, sensor drift, unused entitlement burn-down, image CVE fan-out, daily digest + **Detect** UI |
| **4–7** | **8** | Continuous detect | Cron for digest/toxic scoreboard; webhook cards; Issues queue merges Wave7 cues; schedule banners |
| **8–10** | **9** | Identity depth | SoD conflict cues, standing vs just-in-time admin hints, access review export CSV, trust path viz polish |
| **11–14** | **10** | ASM / exposure | External attack-surface ranking, port/service taxonomy, exposure change feed, ASM UI panel |
| **15–17** | **11** | Remediation ops | Campaign assign/status API, Jira ticket from campaign, fix-PR prefer campaign packages |
| **18–21** | **12** | Runtime correlation | Falco↔attack-path join depth, osquery listener×public toxic, runtime MITRE tags |
| **22–24** | **13** | Compliance & board | Pack drift deltas, board PDF/HTML digest, SLA burn-down chart API |
| **25–27** | **14** | Hardening | Tenant isolation tests, prod defaults, perf caps, fixture golden tests |
| **28–30** | **15** | Demo & polish | End-to-end PoC script, UI polish, DESIGN competitive matrix update, cut list for Day 31+ |

**Day 1 (shipped):** Wave 7 APIs under `/api/v1/cnapp/detect/*` + `/digest/daily` + Detect UI + `samples/poc/wave7-demo.sh`.

**Wave 7 endpoints (shipped):** timeline, mitre, path-evidence, campaigns (GET/POST), owner-coverage, toxic-scoreboard, sensor-drift, unused-entitlements, image-fanout, digest/daily.

**Wave 8 (shipped):** Continuous Detect (`VULNSCAN_CONTINUOUS_DETECT` / `vulnscan.continuous.detect-ms`), `digest.daily` webhook cards, Issues queue merges Wave7 cues, campaign DB persist (`remediation_campaigns`), Detect/Overview/Schedules UI + CLI `daily-digest` / `detect-run`.

**Wave 9 (shipped):** Identity depth — SoD conflicts, standing vs JIT admin, access-review CSV, trust-path viz (`/api/v1/cnapp/identity/sod-conflicts`, `/standing-vs-jit`, `/access-review[.csv]`, `/trust-paths`) + Access UI panel + Issues chips.

**Wave 10 (shipped):** ASM depth — ranked surface, port/service taxonomy, exposure feed (`/api/v1/cnapp/asm/ranked`, `/port-taxonomy`, `/exposure-feed`) + **ASM** UI.

**Wave 11 (shipped):** Remediation ops — DefectDojo-style `POST /detect/campaigns/{id}/ticket` (rollup + member Jira/local tickets), campaign ticket fields, Fix-PR `campaignId` / `preferPackages` prioritization.

**Wave 12 (shipped):** Runtime correlation — `/runtime/path-joins`, `/runtime/mitre`, `/runtime/osquery-public-toxic` + MITRE tags on Falco/osquery cues + Runtime UI.

**Wave 13 (shipped):** Board HTML/JSON digest (`/board/digest[.html]`), SLA burndown (`/sla/burndown`), compliance drift deltas (`POST /compliance/drift-deltas`, history) + Risk UI.

**Wave 14 (shipped):** Hardening — `CnappQueryLimits` (max list 100) on Wave 7/10/12 controllers; `HardTenantIntegrationTest` wave endpoint isolation; `CnappGoldenFixtureApiTest`; `vulnscan.cnapp.max-list` documented.

**Wave 15 (shipped):** `samples/poc/wave15-demo.sh` end-to-end PoC chaining CNAPP + Waves 7–13; DESIGN Day 31+ cut list below.

**Wave 16 (shipped):** Unified `CnappQueryLimits` on Advanced pack (`CnappPackController`), Wave 9 identity, and core Inventory/Access/CIEM GETs; inventory ingest allows `opens:*` self-loops for ASM port demos.

**Wave 17 (shipped):** Inbound ticket status webhooks — `POST /api/v1/integrations/jira/webhook` + `/tickets/webhook` (optional `vulnscan.ticket.webhook-secret` / `X-VulnScan-Webhook-Secret`); mirrors Jira Done/Resolved → campaign FIXED + finding FIXED.

**Wave 18 (shipped):** ASM exposure history warehouse lite — `asm_exposure_snapshots` (`V14`), `POST /cnapp/asm/snapshot`, `GET /cnapp/asm/history` appeared/disappeared deltas; Continuous Detect tick captures a snapshot; ASM UI Snapshot + delta table.

**Wave 19 (shipped):** **Forty Pack** — 40 net-new control-plane GET APIs under `/api/v1/cnapp/forty/*` + `GET /forty/brief` catalog; groups cloud (1–10), identity/runtime (11–20), appsec (21–30), program (31–40); **Forty** UI (`/forty`); `samples/poc/wave19-forty-demo.sh`. Honest scope: inventory/findings/EDR/runtime cues — not Wiz/Falcon SaaS.

**Wave 20 (shipped):** Native board PDF — `GET /api/v1/cnapp/board/digest.pdf` via dependency-free PDF 1.4 text writer (`SimplePdfWriter`); HTML digest retained.

**Wave 21 (shipped):** Browser OIDC authorization-code UI lite — `VULNSCAN_OIDC_CLIENT_ID` (+ optional secret/redirect/scopes); `GET /api/v1/auth/oidc/login` → IdP authorize; `GET /api/v1/auth/oidc/callback` exchanges code, verifies ID token via JWKS, issues `sso_*` session (same path as SAML); Settings “Sign in with OIDC” when `authCodeEnabled`. JWT Bearer path unchanged. Session inventory/logout/revoke deepen in **Wave 93**.

**Wave 22 (shipped):** Non-Java IAST **contract stub** — optional `language` on `iast_events` (Flyway V15); ingest normalizes `js`→`node`, `csharp`→`dotnet`, etc.; samples `samples/iast/events-{node,dotnet,python}.json` + README; Java agent tags `language=java`; IAST UI Lang column; demo `samples/poc/wave22-iast-demo.sh`. **Not** shipped Node/.NET/Python agents.

**Wave 23 (shipped):** ASM long-retention analytics lite — `GET /cnapp/asm/timeline` (public/high-risk series); history window up to 365d + multi-batch listing + port `CHANGED` deltas (`openPortsJson`); `POST /cnapp/asm/prune` + `vulnscan.asm.retention-days` (Continuous Detect prune after capture); ASM UI timeline + window selector. Still not commercial ASM SaaS warehouse — **Wave 89** adds warehouse catalog/rollups/export/retention-policy lite.

**Wave 24 (shipped):** **Twenty Pack** — 20 net-new control-plane GET APIs under `/api/v1/cnapp/twenty/*` + `GET /twenty/brief`; groups cloud (1–5), identity/runtime (6–10), appsec (11–15), program (16–20); **Twenty** UI (`/twenty`); demo `samples/poc/wave24-twenty-demo.sh`. **Ticket sync lite:** inbound webhook comment + assignee (plus status); outbound `POST /api/v1/integrations/tickets/{key}/comment`. Honest scope: inventory/findings/EDR/ASM/program cues — not Wiz/Falcon/Jira SaaS parity.

**Wave 25 (shipped):** **Next-20 Pack** — 20 additional control-plane GETs under `/api/v1/cnapp/next20/*` + `GET /next20/brief` (distinct from Forty/Twenty): public Lambda no-auth, OpenSearch public, cross-account trusts, unattached EIPs, storage versioning off; root usage, dormant admin roles, Falco shell spawn, EDR reduced functionality, IOC uncontained hosts; secrets-in-IaC, high EPSS CVEs, provenance gaps, stale SBOM re-eval, web XSS backlog; compliance drift, unassigned campaigns, SLA-breached findings, ticket-sync audit failures, multi-tenant orphan findings. UI `/next20`; demo `samples/poc/wave25-next20-demo.sh`.

**Wave 26 (shipped):** **Plus-20 Pack** — 20 more control-plane GETs under `/api/v1/cnapp/plus20/*` + `GET /plus20/brief` (distinct from Forty/Twenty/Next-20): public message brokers, default VPC resources, trail not multi-region, backup vault gaps, LB admin ports no WAF; weak password policy, K8s SA wildcard, EDR policy disabled / zero hosts, osquery risky listeners; container root user, secret rotation overdue, failed scans backlog, duplicate open fingerprints, engine fallback heavy; campaigns overdue, high-risk applications, schedules never run, repos never scanned, ticketed campaigns stale. UI `/plus20`; demo `samples/poc/wave26-plus20-demo.sh`.

**Wave 27 (shipped):** **Leadership Scorecard** — evaluator-facing maturity narrative under `/api/v1/cnapp/leadership/*`: composite 6-dimension scorecard (Coverage, Risk Hygiene, Attack Path Exposure, Compliance Drift, Sensor Health, Program Ops/SLA), coverage-completeness, risk-priorities, attack-path-summary, compliance-maturity, board-pack JSON, honest-gaps checklist. UI `/leadership`; demo `samples/poc/wave27-leadership-demo.sh`. **Not** a Gartner Magic Quadrant claim — rolls existing VPC control-plane cues into one eval story.

**Wave 28 (shipped):** **Leaders Depth** — extends `/api/v1/cnapp/leadership/*` (not a new cue pack): business-context VPR (criticality/owners/crown jewels), scorecard snapshot + trends (Flyway V16 `leadership_scorecard_snapshots`, continuous-detect auto-snapshot), code→cloud→runtime narrative, auditor evidence pack, platform-completeness matrix auto-score, `GET /depth-brief`. Board-pack/risk-priorities enriched. UI `/leadership/depth`; demo `samples/poc/wave28-leadership-depth-demo.sh`. Still **not** a Magic Quadrant leadership claim — market presence/references remain out of product scope.

**Wave 29 (shipped):** **OSS parity pack** vs DefectDojo / Dependency-Track / Greenbone / ZAP / Kubescape control-plane gaps: DefectDojo-style `POST /scans/{id}/reimport-merge?against=`; import adapters `kubescape`, `zap`/`zap-json`, `openvas`/`greenbone` (+ `openvas-xml`); `DELETE /suppressions/{id}` (+ by fingerprint); SPDX 2.3 JSON lite via `GET /scans/{id}/report?format=spdx`; samples under `samples/import/`; demo `samples/poc/wave29-oss-parity-demo.sh`. Still not full DD engagement hierarchy, DT project portfolio, Harbor registry product, or API-token CRUD.

**Wave 30 (shipped):** **OSS leadership pack** closes the Wave 29 control-plane gaps vs DefectDojo / Dependency-Track / enterprise OSS auth: hashed **API-token CRUD** (`POST/GET/DELETE /api/v1/api-tokens`, rotate; env `VULNSCAN_API_KEY` remains bootstrap ops key; `ApiKeyAuthFilter` accepts DB tokens); **Dependency-Track-style portfolio** (`GET /portfolio`, `/portfolio/components`, link SBOMs via `POST /applications/{id}/sboms/{sbomId}`; apps gain `criticality`/`tags`/`tenantId`); **DefectDojo Product→Engagement lite** (`/engagements` facade over remediation campaigns + `application_id`). Flyway **V17**; UI `/portfolio` + Settings token manager; demo `samples/poc/wave30-oss-leadership-demo.sh`. Harbor-lite + DD Test/Endpoint completed in Wave 31 DevEx.

**Wave 31 (shipped):** **OSS program + DevEx/Registry leadership** — SonarQube-style **YAML quality gates** (`policies/quality-gate.yaml` + strict; `GET /policies/quality-gates`; `GET /scans/{id}/gate?policy=release|strict|&policyPath=`; CLI `--gate-policy` / `quality-gates`; CI samples under `samples/ci/{github-actions,gitlab-ci}/` + composite action `.github/actions/vulnscan-scan` + example workflow); **OpenVEX** export/import; **findings triage** (CSV/bulk/duplicates/merge); **Harbor-lite** registry projects (`GET/POST /registries/projects`, `…/scan`, `…/images`, Flyway **V18**, UI `/registries`); **DefectDojo Test/Endpoint lite** (`/engagements/{id}/tests|endpoints|tree`, nested on engagement detail). Demos `samples/poc/wave31-oss-program-demo.sh` + `wave31-oss-devex-demo.sh`. Still **not** a full Harbor product (replication/GC/robots).

**Wave 32 (shipped):** **OSS ops leadership** — **Prometheus** scrape at `/actuator/prometheus` (Micrometer gauges `vulnscan.scans.*` / `vulnscan.findings.*` / `vulnscan.sboms.total`; API-key required); **Dependency-Track BOM upload** (`PUT|POST /api/v1/bom` with projectName/version/base64 bom + autoCreate + OSV reeval; `GET /api/v1/project` inventory); apps gain `version` (Flyway **V19**); GH Action `upload-code-scanning` → GitHub Code Scanning SARIF. Demo `samples/poc/wave32-oss-ops-demo.sh`. Still not full DT vulnerability analysis SaaS or Harbor replication.

**Wave 33 (shipped):** **Enterprise trust pack** — outbound webhook **HMAC** (`X-VulnScan-Signature` + timestamp) + retries (`VULNSCAN_WEBHOOK_SECRET`); **API CIDR allowlist** + **rate limit** (`VULNSCAN_ALLOWED_CIDRS`, `VULNSCAN_API_RATE_LIMIT`); **data retention purge** (`GET/POST /admin/retention*`); **suppression dual-control** (`require-approval`, PENDING→approve/reject, Flyway **V20**); **tenant NDJSON export** (`GET /tenants/{id}/export`). ProdSecurityValidator warns when allowlist/HMAC/dual-control unset. Demo `samples/poc/wave33-enterprise-trust-demo.sh`. mTLS / Neo4j / Harbor product completed in Wave 35.

**Wave 34 (shipped):** **OSS CI leadership** vs SonarQube / DefectDojo / Faraday program gaps — **rich scan diff** (`new|fixed|existing|regressed` on `GET /scans/{id}/diff`); **Sonar-style baselines** (`POST/GET /applications/{id}/baselines`, `GET /baselines/{id}/compare?scanId=` → CI `passed`); **multi-channel notifications** (`/notification-channels` slack|teams|pagerduty|generic + `POST /digests/run?kind=daily|weekly|sla`); **finding comments/activity** (`/findings/{id}/comments`, `/activity`). Flyway **V21**. Demo `samples/poc/wave34-oss-ci-demo.sh`. OPA gates + auto Fix-PR plan completed in Wave 36.

**Wave 35 (shipped):** **Platform depth pack** — **ingress mTLS** (`ClientCertAuthFilter` + `VULNSCAN_MTLS_REQUIRED` / `VULNSCAN_MTLS_ALLOWED_DNS`, `GET /admin/mtls`, `deploy/k8s/ingress-mtls.yaml`); **optional Neo4j** Cypher backend (`VULNSCAN_NEO4J_*`, sync + read-only `POST /inventory/graph/cypher`, SQL Cypher-lite remains default); **Harbor product** control plane (robots, replication policies/runs, GC dry-run — Flyway **V22**, UI Registries → Harbor); **polyglot IAST agents** (`agents/node`, `agents/python`, `agents/dotnet` + Java agent) with `GET /iast/agents`. Demo `samples/poc/wave35-platform-depth-demo.sh`. Honest scope: not a Harbor blob daemon, not Wiz Neo4j SaaS, not Contrast-class taint.

**Wave 36 (shipped):** **OSS policy & CI leadership** vs OPA / Semgrep / Faraday / Sonar / DefectDojo / Dependabot — **OPA/Rego gates** (`policies/opa/{release,strict}.rego`; `GET /policies/opa`; `GET|POST /scans/{id}/gate/opa?policy=` with `opa eval` or builtin semantics); **shipped SAST/secrets/IaC rule packs** (`rules/` + `GET /policies/rules`); **Faraday / SonarQube / DefectDojo import** adapters + samples; **GitLab CI Component** (`samples/ci/gitlab-ci/component/vulnscan-gate/`); **Dependabot-style auto Fix-PR plan** (`POST /remediation/auto-prs`, dry-run default). Demo `samples/poc/wave36-oss-policy-demo.sh`. OPA control-plane deepen (catalog/bind/decision log) in **Wave 90**; full Dependabot multi-org SaaS still deferred.

**Wave 37 (shipped):** **OSS analysis leadership** — **rule packs execute in builtins** + `POST /policies/rules` custom YAML upload; **DT analysis policy** (`GET|PUT /analysis/policy`, `policyPassed` on BOM upload); **portfolio vulns** (`GET /portfolio/{id}/vulnerabilities`); **ignore rules** (`/policies/ignores` + `.vulnscanignore`/`.trivyignore` on scan root); **CI decorate** (`POST /scans/{id}/ci/decorate` GitHub Check/PR + GitLab MR note, dry-run default); **Nuclei import**; **Harbor project CVE summary** (`GET /registries/projects/{id}/vulnerabilities`); Jenkins + Azure Pipelines samples; UI Settings/Apps/Findings/Scan Detail wired. Flyway **V23**. Demo `samples/poc/wave37-oss-analysis-demo.sh`. Still not full DT analysis SaaS, Sonar Qube product, or Harbor blob daemon.

**Wave 38 (shipped):** **Market leadership pack** — **analysis policy enforces license deny-list + EPSS** (`forbiddenLicenses`, `blockEpssAbove`; `POST /analysis/policy/evaluate`); **auto-assignment rules** (`/policies/assign-rules` + `POST /cnapp/program/auto-triage/apply`); **findings query language** (`GET /findings?q=` / `POST /findings/query` — `severity:`, `kev:`, `assignee:none`, `epss:>0.5`, `cve:`, `license:`); **SBOM component diff** (`GET /sboms/{id}/diff?against=`, `/applications/{id}/sboms/diff`); Settings/Apps/Findings UX for policy, channels, baselines, query. Flyway **V24**. Demo `samples/poc/wave38-market-lead-demo.sh`. Honest scope: not FOSSA license graph, not Falcon QL, not Wiz/Snyk SaaS.

**Wave 39 (shipped):** **Program ops pack** — **scheduled Dependabot auto Fix-PRs** (`GET|PUT /remediation/auto-prs/config`, `/status`, `/run`; `VULNSCAN_CONTINUOUS_AUTO_PRS`); **license inventory + allow-list** (`GET /licenses`, `allowedLicenses` on analysis policy); **digest scheduler** (`GET /digests/status`, `POST /digests/run-scheduled`, `VULNSCAN_CONTINUOUS_DIGESTS`); **PR/branch `diffBase` CODE scan** (`options.diffBase` / `changedFiles` path filter — DESIGN M6); GH Action PR base SHA wiring; Settings program-ops UX. Flyway **V25**. Demo `samples/poc/wave39-program-ops-demo.sh`. Still not full Dependabot multi-ecosystem product or FOSSA license graph.

**Wave 40 (shipped):** **OSS program depth** — **multi-ecosystem auto-PRs** (`ecosystems` on config; `plannedByEcosystem` on run); **tenant SLA policy CRUD** (`GET|PUT /cnapp/sla/policy`); **exception renew + expire-sweep** (`POST /suppressions/{id}/renew`, `POST /exceptions/expire-sweep`, `exception.expired` webhook); **portfolio health grades** (`GET /portfolio/health`, `/portfolio/{id}/health`); **DefectDojo export/push** + **finding retest** (`POST /integrations/defectdojo/{export,push}`, `POST /findings/{id}/retest`). Flyway **V26**. Demo `samples/poc/wave40-oss-program-depth-demo.sh`. 2h agent run plan: `docs/AGENT_2H_RUN_PLAN.md`. Still not full Dependabot grouped PRs, FOSSA, or DD engagement SaaS.

**Wave 41 (shipped):** **Watch & schedule ops** — **CVE/package/repo watchlists** (`GET|POST /watchlists`, `DELETE /watchlists/{id}`, `GET /watchlists/matches`); **schedule PUT + run-now** (`PUT /schedules/{id}`, `POST /schedules/{id}/run-now`); Schedules UI last-run / Enable / Run now + watchlist panel + suppression `expiresOn`. Flyway **V27**. Demo `samples/poc/wave41-watch-schedule-ops-demo.sh`.

**Wave 42 (shipped):** **Supply-chain attest lite** — **SLSA/attestation cues** in `ProvenanceScanner` (`options.attestationJson` / cosign download) + `GET /supply-chain/attestations`; **SBOM freshness** on analysis policy (`maxSbomAgeDays` + evaluate `sbomStale`); **registry CVE trend** (`GET /registries/projects/{id}/vulnerabilities/trend`, `priorScanId`). Flyway **V28**. Demo `samples/poc/wave42-supply-chain-attest-demo.sh`. Structural SLSA verifier lite added in Wave 57.

**Wave 43 (shipped):** **ASPM triage depth** — **bulk reopen** (`POST /findings/bulk-reopen`); **risk explain** (`GET /findings/{id}/risk-explain`); **assign-rule templates** (`GET /policies/assign-rules/templates`, `POST .../templates/{id}`). Demo `samples/poc/wave43-aspm-triage-demo.sh`. RiskScorer weights configurable in Wave 53.

**Wave 44 (shipped):** **CI decorate leadership** — **Bitbucket + Gitea** decorate providers; **OPA pack gallery** (`GET /policies/opa/gallery`, new `ci.rego` pack); **gate SARIF annotations** (`GET /scans/{id}/gate/sarif`); decorate plan includes Check-style `annotations`. Samples: `samples/ci/bitbucket-pipelines/`, `samples/ci/gitea/`. Demo `samples/poc/wave44-ci-decorate-lead-demo.sh`.

**Wave 45 (shipped):** **Export & sync lite** — **DT BOM pull** (`GET|POST /bom/pull`; live via `VULNSCAN_DT_URL`/`VULNSCAN_DT_API_KEY`); **Faraday export** (`POST /integrations/faraday/export`); **OpenVEX push** (`POST /vex/push`, dry-run default; live `VULNSCAN_VEX_PUSH_URL` + `confirmAction`); **findings CSV** columns `license,epss,kev`. Demo `samples/poc/wave45-export-sync-demo.sh`. OpenVEX document catalog sync deepen in **Wave 106**; still not full DT project sync SaaS or Faraday bidirectional product — **Wave 83** ships Faraday workspace/host catalog + export/import-mapped lite.

**Wave 46 (shipped):** **Dependabot grouped-PR lite** — **`groupRules`** on auto-PR config (ecosystem + dependencyType + maxMembers); **`POST /remediation/auto-prs/preview`** (deterministic group candidates + gate); run includes **`groups`**; **`GET /remediation/auto-prs/history`**. Flyway **V29**. Demo `samples/poc/wave46-grouped-auto-prs-demo.sh`. Multi-repo targets added in Wave 54.

**Wave 47 (shipped):** **Policy governance lite** — rule pack **`GET /policies/rules/health`**, **`POST /policies/rules/validate`**, **`POST /policies/rules/test`**; ignores gain **expiry/scope/justification**, **`POST /policies/ignores/preview`**, **`POST /policies/ignores/expire-sweep`** (+ `ignore-expiry` digest). Flyway **V30**. Demo `samples/poc/wave47-policy-governance-demo.sh`. Trivy DB catalog sync deepen in **Wave 108**; still not a Semgrep/Trivy SaaS rule registry.

**Wave 48 (shipped):** **Remediation closure lite** — **`GET /engagements/{id}/health`**, **`POST /engagements/{id}/retest`**, **`GET /campaigns/{id}/sla`** (+ `/cnapp/detect/campaigns/{id}/sla`), **`POST /campaigns/{id}/notify`** (SLA digest dry-run/live). Portfolio Health/SLA buttons. Demo `samples/poc/wave48-remediation-closure-demo.sh`. Engagement lifecycle/checklist added in Wave 56; still not full DefectDojo SaaS.

**Wave 49 (shipped):** **Registry vulnerability ops** — **`GET /registries/vulnerabilities/overview`**; project **`/vulnerabilities/metrics`**, **`/by-image`**, **`/delta`**, **`/export?format=csv`**. Registries UI Vulns panel. Demo `samples/poc/wave49-registry-vuln-ops-demo.sh`. Still not Harbor blob daemon / full DT analysis SaaS.

**Wave 50 (shipped):** **SBOM freshness ops** — **`GET /sboms/freshness`**, **`GET /sboms/stale`**, **`GET /sboms/{id}/freshness`**, **`POST /sboms/reeval-stale`**, **`POST /sboms/{id}/reeval/compare`** (fingerprint delta). Schedules UI freshness controls. Demo `samples/poc/wave50-sbom-freshness-demo.sh`. Still not FOSSA license graph / full DT analysis SaaS.

**Wave 51 (shipped):** **License compliance ops** — **`GET /licenses/summary`**, **`/violations`**, **`/packages`**, **`/export`**, **`POST /licenses/evaluate`** (analysis policy + builtin allow/deny). Settings license buttons. Demo `samples/poc/wave51-license-compliance-demo.sh`. SPDX License List catalog sync deepen in **Wave 107**; still not FOSSA/Mend SaaS license graph.

**Wave 52 (shipped):** **SARIF Code Scanning push** — **`GET /ci/sarif/status`**, **`GET /scans/{id}/sarif/preview`**, **`/sarif/bundle`**, **`POST /scans/{id}/sarif/push`** (dry-run default; live GitHub Code Scanning upload with `confirmAction` + `GITHUB_TOKEN` + `ownerRepo`/`commitSha`). Scan Detail SARIF preview/push buttons. Demo `samples/poc/wave52-sarif-push-demo.sh`. Complements GH Action `upload-code-scanning`; still not GHAS product UX.

**Wave 53 (shipped):** **Configurable RiskScorer weights** — **`GET|PUT /risk/weights`**, **`POST /reset`**, **`GET /presets`**, **`POST /presets/{id}`**, **`POST /preview`**, **`POST /rescore`** (Flyway **V31**). Settings risk-weight buttons; risk-explain uses active weights. Demo `samples/poc/wave53-risk-weights-demo.sh`. EPSS/KEV feed catalog sync deepen in **Wave 105**; still not commercial VPR / Wiz-class prioritization SaaS.

**Wave 54 (shipped):** **Dependabot multi-repo lite** — **`GET|PUT|POST|DELETE /remediation/auto-prs/repos`**, **`POST …/repos/discover`**, **`POST …/preview-multi`**; ticks emit **`plannedByRepo`** (Flyway **V32** `repos_json`). Settings multi-repo buttons. Demo `samples/poc/wave54-multi-repo-auto-prs-demo.sh`. Still not full Dependabot multi-org SaaS product.

**Wave 55 (shipped):** **DT analysis depth lite** — **`GET /portfolio/analysis/summary`**, **`/portfolio/cves/{cveId}`**, **`/portfolio/analysis/component-vulns`**, **`GET /portfolio/{id}/components`**, **`/vulnerabilities/metrics`**, **`/trend`**, **`POST …/snapshot`**, **`POST /analysis/policy/evaluate/portfolio`**. Portfolio UI analysis panel. Demo `samples/poc/wave55-dt-analysis-depth-demo.sh`. Still not full Dependency-Track vulnerability analysis SaaS.

**Wave 56 (shipped):** **Engagement program depth lite** — **`POST /engagements/{id}/transition`**, **`/reopen`**, **`GET /metrics`**, **`GET|POST /checklist`**, **`POST …/checklist/{itemId}/complete|reopen`** (Flyway **V33** lifecycle + checklist). Default checklist on create; Portfolio Start/Close/Reopen/Metrics. Demo `samples/poc/wave56-engagement-program-demo.sh`. Still not full DefectDojo Product/Engagement SaaS — **Wave 84** adds Product Type hierarchy lite.

**Wave 57 (shipped):** **SLSA provenance verifier lite** — DSSE unwrap + subject/builder/level checks; **`POST /supply-chain/attestations/verify`**, **`/verify/batch`**, **`GET /policy`**, **`POST /policy/evaluate`**, **`GET /builders`**, **`GET /subjects/{digest}`** (summary enriched). Settings SLSA buttons. Demo `samples/poc/wave57-slsa-verifier-demo.sh`. Persisted Sigstore catalog/evaluate deepen in **Wave 92**; full Sigstore/SLSA reference verifier still deferred.

**Wave 58 (shipped):** **Quality gate history + baseline drift alerts** — persist gate evals (**`POST /scans/{id}/gate/evaluations`**, **`GET …/gate/history`**, **`GET /applications/{id}/gate-history`** + summary); baseline drift (**`GET …/baseline-drift`**, alerts **`PUT/GET …/baseline-drift/alerts`**, **`POST …/check`** dry-run default, fan-out `baseline.drift`) (Flyway **V34**). Apps + Scan Detail buttons. Demo `samples/poc/wave58-gate-history-drift-demo.sh`. Sonar Quality Gate catalog/status deepen in **Wave 91**; full SonarQube Quality Gate SaaS still deferred.

**Wave 59 (shipped):** **DT vulnerability analysis state + VEX bridge** — component×CVE triage states (**`PUT/GET /portfolio/analysis/states`**, bulk, rollup, project-scoped); **`POST …/states/{id}/apply-vex`** (dry-run default → suppression + OpenVEX statement); **`GET /vex?source=analysis`**; summary/CVE enriched with `byAnalysisState` (Flyway **V35**). Portfolio + Settings buttons. Demo `samples/poc/wave59-dt-analysis-state-demo.sh`. OpenVEX document catalog sync deepen in **Wave 106**; still not full Dependency-Track SaaS sync.

**Wave 60 (shipped):** **Dependabot Fix-PR lifecycle status lite** — persist ticks/PRs (**`GET /remediation/auto-prs/runs|prs`**, history DB-backed); **`POST /sync`** (GitHub PR state or `forceState` lab); **`POST …/prs/{id}/close-findings`** → FIXED (dry-run default) (Flyway **V36**). Settings lifecycle buttons. Demo `samples/poc/wave60-fix-pr-lifecycle-demo.sh`. Still not full Dependabot multi-org SaaS.

**Wave 61 (shipped):** **DefectDojo Test↔Finding + Notes lite** — bind/list/unbind under tests; **`POST …/tests/{testId}/import-from-scan`**; engagement **`GET|POST /notes`**; tree/detail enriched with `findingCount` / `noteCount` (Flyway **V37**). Portfolio Tree / Bind from scan / Note. Demo `samples/poc/wave61-engagement-test-findings-demo.sh`. Still not full DefectDojo Product/Engagement SaaS.

**Wave 62 (shipped):** **DefectDojo Endpoint↔Finding + findings report lite** — bind/list/unbind under endpoints; **`POST …/endpoints/{endpointId}/bind-from-scan`**; derive creates endpoints **and** binds by location; **`GET …/findings/report?format=json|csv`**; tree/detail enriched with `endpointFindingBindings` / live `findingCount` (Flyway **V38**). Portfolio Derive endpoints / Findings report. Demo `samples/poc/wave62-endpoint-findings-demo.sh`. Still not full DefectDojo Product/Engagement SaaS.

**Wave 63 (shipped):** **Dependabot security-alerts inbox lite** — mirrors GitHub Dependabot Alerts API (`GET/PATCH /repos/{owner}/{repo}/dependabot/alerts`): inbox **`GET /remediation/security-alerts`** (state/severity/repo/ecosystem filters), **`/summary`**, **`POST …/sync`** (live `GITHUB_TOKEN` or `forceSeed` lab), **`POST …/{id}/dismiss`** (reasons: `fix_started|inaccurate|no_bandwidth|not_used|tolerable_risk`), **`…/reopen`**, **`…/link-findings`** (CVE/package → findings) (Flyway **V39**). Settings sync/inbox/dismiss. Demo `samples/poc/wave63-security-alerts-demo.sh`. Security Overview rollups deepen in **Wave 104**; still not full Dependabot multi-org SaaS.

**Wave 64 (shipped):** **Harbor CVE allowlist + project webhooks lite** — per-project allowlist (**`GET|PUT …/cve-allowlist`**, items CRUD, **`POST …/preview`**); project webhooks (**`GET|POST …/webhooks`**, update/delete/test, **`POST …/notify`** for `registry.scan.completed` / `registry.cve.high`); metrics gain `allowlisted` / `effectiveOpen`; sync scan fans out webhooks when `wait=true` (Flyway **V40**). Registries **Allowlist** button. Demo `samples/poc/wave64-harbor-cve-webhooks-demo.sh`. Still not Harbor blob registry daemon — **Wave 85** adds retention/immutable tag policies lite.

**Wave 65 (shipped):** **GitHub Code Scanning alerts inbox lite** — mirrors GHAS API (`GET/PATCH /repos/{owner}/{repo}/code-scanning/alerts`): **`GET /ci/code-scanning/alerts`** (state/severity/repo/tool/rule filters), **`/summary`**, **`POST …/sync`** (live `GITHUB_TOKEN` or `forceSeed`), **`POST …/{id}/dismiss`** (reasons: `false positive|won't fix|used in tests`), **`…/reopen`**, **`…/link-findings`** (Flyway **V41**). Complements Wave 52 SARIF push + Wave 63 Dependabot inbox. Settings sync/inbox/dismiss. Demo `samples/poc/wave65-code-scanning-alerts-demo.sh`. Security Overview rollups deepen in **Wave 104**; still not full GHAS SaaS.

**Wave 66 (shipped):** **Jira custom-field sync lite** — map CRUD (`GET|POST /integrations/jira/field-maps`, get/put/delete, **`POST …/preview`**); outbound merge on Jira create + **`POST /integrations/tickets/{key}/fields`** (dry-run default; live PUT when `JIRA_*` set); inbound apply from webhook `issue.fields`; sync-state + attachment stubs (Flyway **V42**). Settings Ticketing buttons. Demo `samples/poc/wave66-jira-custom-field-sync-demo.sh`. Still not full Jira field catalog SaaS or binary attachment upload.

**Wave 67 (shipped):** **Semgrep project ruleset registry lite** — catalog CRUD (`GET|POST /policies/rulesets`, validate/resolve); bundled `auto`/`p/ci`/`p/security-audit`/`p/owasp-top-ten`/`p/secrets`; application bind/preview (`PUT|GET /applications/{id}/rulesets`); CODE scans honor `options.semgrepConfig`/`configs`/`applicationId` → Semgrep `--config` (Flyway **V43**). Settings + Apps buttons. Demo `samples/poc/wave67-semgrep-ruleset-demo.sh`. Still not Semgrep App / Registry SaaS sync — **Wave 86** adds App project/policy catalog sync lite.

**Wave 68 (shipped):** **Sonar quality profiles lite** — per-language rule activation (`GET|POST /policies/quality-profiles`, copy/validate/resolve, activate/deactivate, app bind/preview); bundled **Sonar Way lite** for java/javascript/python/go; `BuiltinSastEngine` filters by active rules + severity overrides + file language (Flyway **V44**). Complements quality **gates** (thresholds) and Semgrep **rulesets** (CLI configs). Demo `samples/poc/wave68-sonar-quality-profiles-demo.sh`. Still not SonarQube Quality Profile / rule DB sync — **Wave 88** adds remote QP catalog sync lite.

**Wave 69 (shipped):** **GitHub Secret Scanning alerts inbox lite** — mirrors GHAS API (`GET/PATCH /repos/{owner}/{repo}/secret-scanning/alerts`): **`GET /ci/secret-scanning/alerts`** (state/secretType/validity/repo filters), **`/summary`**, **`POST …/sync`** (live `GITHUB_TOKEN` or `forceSeed`), **`POST …/{id}/resolve`** (reasons: `false_positive|wont_fix|revoked|used_in_tests`), **`…/reopen`**, **`…/link-findings`** (SECRETS findings; never stores secret plaintext) (Flyway **V45**). Completes GHAS trilogy with Dependabot (63) + Code Scanning (65). Settings sync/inbox/resolve. Demo `samples/poc/wave69-secret-scanning-alerts-demo.sh`. Push protection / patterns in **Wave 82**; Security Overview rollups deepen in **Wave 104**; still not full GHAS SaaS.

**Wave 70 (shipped):** **GitLab vulnerability findings inbox lite** — mirrors GitLab Project Vulnerabilities API: **`GET /ci/gitlab/vulnerability-findings`** (state/severity/reportType/project filters), **`/summary`**, **`POST …/sync`** (live `GITLAB_TOKEN` or `forceSeed`), **`…/dismiss`** (`acceptable_risk|false_positive|mitigating_control|used_in_tests|not_applicable`), **`…/confirm`**, **`…/resolve`**, **`…/reopen`**, **`…/link-findings`** (Flyway **V46**). Peer to GHAS trilogy. Settings sync/inbox/dismiss. Demo `samples/poc/wave70-gitlab-vulnerability-findings-demo.sh`. Security Dashboard rollups deepen in **Wave 98**; still not GitLab Ultimate Security Center SaaS.

**Wave 71 (shipped):** **Trivy/Checkov IaC ruleset registry lite** — Semgrep Wave 67 parallel for IaC: catalog CRUD (`GET|POST /policies/iac-rulesets`, validate/resolve); bundled `terraform-cis`/`kubernetes-cis`/`cloudformation-cis`/`dockerfile-cis`/`secrets-iac`/`medium-and-above`; application bind/preview (`PUT|GET /applications/{id}/iac-rulesets`); IAC scans honor `options.frameworks`/`checks`/`severity`/`applicationId` → Checkov `--framework|--check|--skip-check|--external-checks-dir` + Trivy `config --severity|--policy` (Flyway **V47**). Settings + Apps buttons. Demo `samples/poc/wave71-iac-ruleset-demo.sh`. Bridgecrew / Checkov Cloud sync deepen in **Wave 101**; still not full Bridgecrew / Prisma Cloud policy SaaS.

**Wave 72 (shipped):** **Sonar Security Hotspots inbox lite** — mirrors SonarQube hotspots search / change_status: **`GET /ci/security-hotspots`** (status/category/probability/project filters), **`/summary`**, **`POST …/sync`** (live `SONAR_TOKEN`+`SONAR_URL`, `fromFindings` SAST derivation, or `forceSeed`), **`…/review`** (`SAFE|FIXED|ACKNOWLEDGED` → `REVIEWED`), **`…/reopen`**, **`…/link-findings`** (Flyway **V48**). Complements quality profiles (Wave 68) + gates. Settings sync/inbox/review. Demo `samples/poc/wave72-security-hotspots-demo.sh`. Security Dashboard rollups deepen in **Wave 102**; still not SonarQube Security Hotspots SaaS.

**Wave 73 (shipped):** **Nuclei template registry lite** — Semgrep/IaC ruleset parallel for DAST: catalog CRUD (`GET|POST /policies/nuclei-templatesets`, validate/resolve); bundled `cves`/`exposures`/`misconfiguration`/`vulnerabilities`/`technologies`/`critical-high`; application bind/preview (`PUT|GET /applications/{id}/nuclei-templatesets`); WEB_APP/NETWORK scans honor `options.nucleiTags`/`tags`/`severities`/`applicationId` → Nuclei `-tags|-t|-severity|-etags|-type` (Flyway **V49**). Settings + Apps buttons. Demo `samples/poc/wave73-nuclei-templateset-demo.sh`. PD Cloud sync deepen in **Wave 99**; still not full ProjectDiscovery Cloud / nuclei-templates marketplace SaaS.

**Wave 74 (shipped):** **Sonar Issues inbox lite** — mirrors SonarQube issues search + transitions: **`GET /ci/sonar-issues`** (status/type/severity/project filters), **`/summary`**, **`POST …/sync`** (live `SONAR_TOKEN`+`SONAR_URL`, `fromFindings`, or `forceSeed`), **`…/confirm`**, **`…/resolve`** (`FALSE_POSITIVE|WONTFIX|FIXED|REMOVED`), **`…/reopen`**, **`…/link-findings`** (Flyway **V50**). Types `BUG|VULNERABILITY|CODE_SMELL`. Complements Hotspots (Wave 72) + quality profiles (Wave 68). Settings sync/inbox/resolve. Demo `samples/poc/wave74-sonar-issues-demo.sh`. Security Dashboard rollups deepen in **Wave 102**; still not SonarQube Issues SaaS.

**Wave 75 (shipped):** **OWASP ZAP policy / scan context registry lite** — Nuclei Wave 73 peer for ZAP: catalog CRUD (`GET|POST /policies/zap-policies`, validate/resolve); bundled `baseline-quick`/`baseline-ajax`/`api-openapi`/`full-active`/`ci-strict`/`passive-lean`; application bind/preview (`PUT|GET /applications/{id}/zap-policies`); WEB_APP scans honor `options.zapMode`/`alertThreshold`/`ajaxSpider`/`applicationId` → `zap-baseline.py` `-m|-l|-j|-I|-c|-n|-z` (Flyway **V51**). Settings + Apps buttons. Demo `samples/poc/wave75-zap-policy-demo.sh`. ZAP Hub / AF sync deepen in **Wave 100**; still not full ZAP Hub / Desktop Automation Framework SaaS.

**Wave 76 (shipped):** **OSV.dev batch query cache / feed lite** — Dependency-Track peer for local OSV locality: **`POST /osv/query`**, **`/querybatch`**, **`GET /osv/vulns/{id}`**, **`GET /osv/cache`**, **`/cache/summary`**, **`POST /cache/warmup`**, **`/cache/seed`**, **`/cache/purge`**; Flyway **V52** (`osv_query_cache`, `osv_advisory_cache`). `OsvClient` checks cache before live `api.osv.dev` calls; air-gap uses seed/warmup only; CODE/SBOM scanners share the same path. Settings seed+query/summary. Demo `samples/poc/wave76-osv-feed-cache-demo.sh`. Ecosystem feed / mirror catalog sync deepen in **Wave 103**; still not full OSV GCS mirror / DT SaaS feed sync.

**Wave 77 (shipped):** **FOSSA-class license dependency / attribution graph lite** — package↔license graph from CycloneDX `components`/`dependencies` + LICENSE findings: **`GET /licenses/graph`**, **`/graph/query`**, **`/attribution`**, **`POST /graph/rebuild`**, **`/graph/seed`**, **`GET /graph/export`** (CSV); Flyway **V53** (`license_graph_nodes`, `license_graph_edges`) with `depends-on` + `attributed-to` relations and policy compliance status. Settings seed/attribution/rebuild. Demo `samples/poc/wave77-license-attribution-graph-demo.sh`. SPDX License List catalog sync deepen in **Wave 107**; still not Mend/FOSSA SaaS license graph.

**Wave 78 (shipped):** **Dependabot multi-org lite** — org catalog above Wave 54 repos: **`GET|PUT|POST|DELETE /remediation/auto-prs/orgs`**, **`POST …/orgs/sync`** (`forceSeed` / `mergeRepos`), **`POST …/preview-by-org`**; config **`orgs_json`** allowlist filters repo targets; ticks emit **`plannedByOrg`**; security-alerts **`?org=`**, summary **`byOrg`**, sync body **`org`/`orgs`** (Flyway **V54** `github_orgs` + `org_login`). Settings sync/preview/alerts-by-org. Demo `samples/poc/wave78-multi-org-auto-prs-demo.sh`. Still not full Dependabot multi-org SaaS / GitHub App install matrix.

**Wave 79 (shipped):** **Jira field catalog + attachment depth lite** — discover/bind layer over Wave 66 maps: **`GET /integrations/jira/field-catalog`**, **`POST …/sync`** (`forceSeed` or live `JIRA_*` `/rest/api/2/field`), **`POST …/field-maps/{id}/bind`**; attachment stubs gain **`downloadCue`**, mime validation, optional checksum / jira attachment id; **`GET …/attachments/{id}`** metadata cue (Flyway **V55**). Settings sync/search/bind. Demo `samples/poc/wave79-jira-field-catalog-demo.sh`. Still not full Jira admin SaaS / binary attachment product.

**Wave 80 (shipped):** **Dependency-Track project catalog sync lite** — remote project list ↔ local app bind ↔ multi-BOM pull: **`GET /integrations/dependency-track/projects`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `VULNSCAN_DT_*` `/api/v1/project`), **`POST …/{id}/bind`**, **`POST …/pull-mapped`** (reuses Wave 45 BOM pull; seed BOM when DT unset) (Flyway **V56** `dt_project_catalog`, `dt_sync_runs`). Settings sync/summary/bind+pull. Demo `samples/poc/wave80-dt-project-sync-demo.sh`. Still not full DT SaaS / finding bidirectional sync.

**Wave 81 (shipped):** **Dependency-Track teams / project ACL / notification rules lite** — closes Wave 80 soft gap (minus finding bidirectional sync): **`GET|POST /integrations/dependency-track/teams`**, **`/teams/summary`**, **`POST …/teams/sync`**, **`POST …/teams/{id}/bind`**; project ACL **`GET|PUT …/projects/{id}/acl`** + **`POST …/acl/seed`**; notification rules **`GET|POST …/notifications`**, **`POST …/notifications/sync`**, **`POST …/notifications/preview`** (maps DT triggers → local notification-channel events) (Flyway **V57**). Settings Sync DT teams + ACL / DT notify preview. Demo `samples/poc/wave81-dt-teams-acl-demo.sh`. Still **not** full DT SaaS ACL / finding bi-sync product.

**Wave 82 (shipped):** **GHAS custom patterns + push-protection policy catalog lite** — closes Wave 69 soft gap: **`GET|POST /ci/secret-scanning/patterns`**, **`/patterns/summary`**, **`POST …/patterns/sync`** (`forceSeed` or live `GITHUB_TOKEN` org custom-patterns), **`POST …/patterns/{id}/bind`**; push protection **`GET|PUT …/push-protection`**, **`POST …/preview`**, **`POST …/evaluate`** (BLOCK|WARN; redacted matches only — never stores secret plaintext) (Flyway **V58**). Settings Sync SS patterns + PP / Evaluate. Demo `samples/poc/wave82-ghas-push-protection-demo.sh`. Still **not** full GHAS push-protection SaaS / enterprise pattern sync product.

**Wave 83 (shipped):** **Faraday workspace / host catalog sync lite** — closes Wave 45 Faraday bidirectional soft gap (catalog side): **`GET /integrations/faraday/workspaces`**, **`/summary`**, **`POST …/workspaces/sync`** (`forceSeed` or live `FARADAY_URL`/`FARADAY_TOKEN`), **`POST …/workspaces/{id}/bind`**, **`GET …/hosts`**, **`POST …/export-mapped`**, **`POST …/import-mapped`** (IMPORT `format=faraday`; seed when Faraday unset) (Flyway **V59**). Complements Wave 36 import + Wave 45 export. Settings Sync Faraday workspaces / export-import mapped. Demo `samples/poc/wave83-faraday-workspace-sync-demo.sh`. Workspace ACL deepen in **Wave 97**; still **not** full Faraday bidirectional finding SaaS.

**Wave 84 (shipped):** **DefectDojo Product Type hierarchy lite** — Product Type → Product (Application) → Engagement tree over Waves 30/56/61/62: **`GET|POST /product-types`**, **`/summary`**, **`/hierarchy`**, **`POST …/seed`**, **`GET|PUT …/{id}`**, **`GET …/{id}/products|tree`**, **`POST …/{id}/bind-products`**, **`POST …/{id}/unbind-product`** (Flyway **V60** `product_types` + `applications.product_type_id`). Portfolio Seed / Show hierarchy. Demo `samples/poc/wave84-product-type-hierarchy-demo.sh`. Members / ACL evaluate deepen in **Wave 95**; full DefectDojo authorization SaaS still deferred.

**Wave 85 (shipped):** **Harbor tag retention + immutable tags lite** — control-plane catalog policies (not blob daemon): **`GET|PUT /registries/projects/{id}/retention-policy`**, **`POST …/preview|execute`**, **`GET …/runs`**; immutable **`GET|POST …/immutable-tags`**, **`DELETE …/{ruleId}`**, **`POST …/evaluate`**; **`GET /registries/retention/summary`** (Flyway **V61**). Protects `latest` / keepLastN / keepDays / immutable patterns; execute removes catalog image rows only. Registries Retention button. Demo `samples/poc/wave85-harbor-retention-demo.sh`. Still **not** Harbor blob registry daemon / live registry GC.

**Wave 86 (shipped):** **Semgrep App project / policy catalog sync lite** — closes Wave 67 App soft gap (catalog side): **`GET /integrations/semgrep/projects`**, **`/summary`**, **`POST …/projects/sync`** (`forceSeed` or live `SEMGREP_APP_TOKEN`/`SEMGREP_APP_URL`/`SEMGREP_APP_DEPLOYMENT`), **`POST …/projects/{id}/bind`**, **`GET|POST …/policies`**, **`POST …/policies/sync`**, **`POST …/pull-mapped`** → upsert local `SemgrepRuleset` (`external_id`/`source=SEMGREP_APP`) + optional app bind (Flyway **V62**). Settings Sync Semgrep App / pull-mapped. Demo `samples/poc/wave86-semgrep-app-sync-demo.sh`. Still **not** full Semgrep App / Cloud SaaS / Registry marketplace product.

**Wave 87 (shipped):** **ServiceNow field catalog + thin maps lite** — closes SNOW asymmetry vs Jira Wave 79: **`GET|POST /integrations/servicenow/field-catalog`**, **`…/sync`** (`forceSeed` or live `SERVICENOW_*` → `sys_dictionary`), **`GET|POST …/field-maps`**, **`…/preview`**, **`…/{id}/bind`**, **`POST …/tickets/{key}/fields`** (dry-run default; PATCH when live); maps reuse `jira_field_maps.provider=servicenow`; incident create merges mapped fields (Flyway **V63**). Settings Sync/Search/Bind SNOW catalog. Demo `samples/poc/wave87-servicenow-field-catalog-demo.sh`. Still **not** full ServiceNow ITSM/CMDB / Flow Designer SaaS.

**Wave 88 (shipped):** **Sonar Quality Profile / rule DB catalog sync lite** — closes Wave 68 soft gap: **`GET /integrations/sonar/quality-profiles`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `SONAR_TOKEN`/`SONAR_URL` → `/api/qualityprofiles/search` + `/api/rules/search`), **`POST …/{id}/activations/sync`**, **`POST …/{id}/bind`**, **`POST …/pull-mapped`** → upsert local `QualityProfile` + activations (`external_id`/`source=SONAR`) + optional app bind (Flyway **V64**). Settings Sync Sonar QPs / pull-mapped. Demo `samples/poc/wave88-sonar-quality-profile-sync-demo.sh`. Still **not** full SonarQube Quality Profile / rule DB / marketplace SaaS.

**Wave 89 (shipped):** **ASM warehouse deepen lite** — closes Wave 23 commercial-warehouse soft gap (control-plane side): **`GET /cnapp/asm/warehouse/summary|assets|rollups|query|export`**, **`POST …/sync`** (derive from `asm_exposure_snapshots` or `forceSeed` lab), **`GET|PUT …/retention-policy`**, **`POST …/retention-policy/execute`** (wraps Wave 23 prune) (Flyway **V65**). ASM UI Warehouse sync / Retention + catalog panel. Demo `samples/poc/wave89-asm-warehouse-demo.sh`. Still **not** commercial ASM SaaS / internet crawler / multi-year OLAP warehouse.

**Wave 90 (shipped):** **OPA control-plane deepen lite** — closes Wave 36 soft gap (control-plane side): **`GET /policies/opa/packs`**, **`/summary`**, **`POST …/sync`** (bundled `release|strict|ci` or `OPA_BUNDLE_DIR` cue), **`POST …/packs`**, **`POST …/{id}/bind|evaluate`**, **`GET …/decisions`**, **`GET|PUT /applications/{id}/opa-pack`**, **`POST /scans/{id}/gate/opa/catalog`** (Flyway **V66**). Settings Sync OPA packs / OPA decisions. Demo `samples/poc/wave90-opa-control-plane-demo.sh`. Still **not** Styra DAS / full OPA Enterprise SaaS.

**Wave 91 (shipped):** **Sonar Quality Gate catalog + project-status sync lite** — closes Wave 58 soft gap (catalog/status side): **`GET /integrations/sonar/quality-gates`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `SONAR_TOKEN`/`SONAR_URL` → `/api/qualitygates/list|show`), **`POST …/{id}/bind|evaluate`**, **`POST …/status/sync`** (project_status or seed), **`GET …/observations`**, **`GET …/export`** (Flyway **V67**). Local evaluate maps Sonar conditions → finding metrics; optional bridge into Wave 58 gate history when `scanId` set. Settings Sync Sonar QGs / Sonar QG status. Demo `samples/poc/wave91-sonar-quality-gate-demo.sh`. Branch/PR ref-status deepen in **Wave 94**; full SonarQube Quality Gate SaaS still deferred.

**Wave 92 (shipped):** **Sigstore/SLSA provenance control-plane deepen lite** — closes Wave 57 soft gap (catalog/evidence side): **`GET /supply-chain/sigstore/catalog`**, **`/summary`**, **`POST …/sync`** (`forceSeed` lab fixtures: trusted-gha / untrusted-builder / subject-mismatch), **`POST …/catalog`** (upload), **`POST …/catalog/{id}/bind|evaluate`** (delegates Wave 57 structural verifier + persists runs), **`GET …/evaluations`**, **`GET …/export`** json|csv|ndjson (Flyway **V68**). Settings Sync Sigstore catalog / Sigstore export. Demo `samples/poc/wave92-sigstore-provenance-demo.sh`. Still **not** full Sigstore reference verifier (no Rekor inclusion proofs, Fulcio cert chain, TUF roots, or OCI trust discovery).

**Wave 93 (shipped):** **IdP session control-plane lite** — closes Wave 21 soft gap (operator session UX): persisted `sso_*` sessions (**token SHA-256 only**), **`GET /auth/session`**, **`POST /auth/session/logout`**, ADMIN **`GET /auth/sessions`**, **`/summary`**, **`POST …/sync`** (`forceSeed` lab), **`POST …/{id}/revoke`** (reason required), **`GET …/events|export`** (Flyway **V69**). OIDC/SAML issue paths tag `protocol`/`issuer`. Settings Current SSO session / Sign out / Seed / inventory. Demo `samples/poc/wave93-sso-session-control-demo.sh`. Still **not** a full OIDC IdP / user directory / federation broker / refresh-token product.

**Wave 94 (shipped):** **Sonar Quality Gate branch/PR ref-status lite** — closes Wave 91 soft cue (branch/PR edition side): **`GET /integrations/sonar/quality-gates/refs`**, **`/summary`**, **`POST …/{id}/refs/bind`**, **`POST …/refs/status/sync`** (`forceSeed` seeds `BRANCH:main` + `PULL_REQUEST:42`, or live `project_status?branch|pullRequest`), **`POST …/{id}/refs/evaluate`**, **`GET …/refs/observations|export`** (Flyway **V70**). Settings Sonar QG refs. Demo `samples/poc/wave94-sonar-qg-ref-status-demo.sh`. Still **not** Sonar branch/PR administration, webhook ingestion, PR decoration, or Enterprise Edition SaaS.

**Wave 95 (shipped):** **DefectDojo Product Type members / ACL evaluate lite** — closes Wave 84 soft cue (ACL side): **`GET|POST /product-types/{id}/members`**, **`PUT|DELETE …/members/{memberId}`**, **`POST /product-types/acl/seed`** (+ per-type `…/{id}/acl/seed`, `forceSeed`), **`POST …/{id}/acl/evaluate`** `{subject,action}` → ALLOW|DENY + matched role (append-only audit), **`GET …/acl/summary|evaluations|export`**, **`GET /product-types/acl/effective`** (Flyway **V71**). Roles VIEWER|ANALYST|LEAD; actions VIEW|ANALYZE|LEAD|MANAGE. Portfolio Seed ACL / Members / Evaluate / Export. Demo `samples/poc/wave95-product-type-acl-demo.sh`. SSO group bind deepen in **Wave 96**; still **not** full DD authorization SaaS. Advisory soft ACL — global `AuthContext` roles remain authoritative.

**Wave 96 (shipped):** **Product Type SSO group → ACL bind lite** — closes Wave 95 soft cue (SSO group side): **`GET /product-types/sso-groups`**, **`/summary`**, **`POST …/sync`** (`forceSeed` lab catalog or `groups[]` claim cue), **`POST …/apply`** (materialize `product_type_members` with `source=SSO_GROUP`), **`GET …/export|runs`**, **`GET|POST /product-types/{id}/sso-groups` / `bind`**, **`DELETE …/sso-groups/{bindingId}`**; evaluate accepts optional **`groups[]`** → `matchedVia=SSO_GROUP|MEMBER` (Flyway **V72**). Portfolio Sync SSO groups / Evaluate. Demo `samples/poc/wave96-sso-group-acl-demo.sh`. Still **not** a full OIDC IdP / user directory / federation broker / DD enterprise authz matrix.

**Wave 97 (shipped):** **Faraday workspace members / ACL evaluate lite** — closes Wave 83 soft cue (multi-tenant ACL side): **`GET|POST /integrations/faraday/workspaces/{id}/members`**, **`PUT|DELETE …/members/{memberId}`**, **`POST …/workspaces/acl/seed`** (+ per-workspace seed, `forceSeed`), **`POST …/{id}/acl/evaluate`** `{subject,action}` → ALLOW|DENY (actions VIEW|ANALYZE|EXPORT|MANAGE; append-only audit), **`GET …/acl/summary|export`** (Flyway **V73**). Roles VIEWER|ANALYST|LEAD. Settings Faraday workspace ACL. Demo `samples/poc/wave97-faraday-workspace-acl-demo.sh`. Advisory soft ACL — AuthContext remains authoritative; still **not** full Faraday multi-tenant RBAC / user-directory sync / bidirectional finding SaaS.

**Wave 98 (shipped):** **GitLab Security Dashboard rollups lite** — closes Wave 70 soft cue (dashboard side): **`GET /ci/gitlab/security-dashboard/summary`**, **`/projects`**, **`/rollups?dimension=severity|reportType|state|project|group`**, **`POST …/sync`** (`forceSeed` or derived from Wave 70 inbox), **`POST …/projects/{id}/bind`**, **`GET …/export|runs|snapshots`** (Flyway **V74**). Settings GitLab Security Dashboard. Demo `samples/poc/wave98-gitlab-security-dashboard-demo.sh`. Still **not** GitLab Ultimate Security Dashboard / Security Center / vulnerability-management SaaS.

**Wave 99 (shipped):** **Nuclei / ProjectDiscovery Cloud templateset sync lite** — closes Wave 73 soft cue (cloud sync side), Semgrep App Wave 86 peer for DAST: **`GET /integrations/nuclei/templatesets`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `PDCP_API_KEY` / `PDCP_API_SERVER` / `NUCLEI_CLOUD_*`), **`POST …/{id}/bind`**, **`GET|POST /integrations/nuclei/templates`** (+ sync), **`POST …/pull-mapped`** → upsert local `nuclei_templatesets` with `external_id` / `source=NUCLEI_CLOUD` + optional app bind (Flyway **V75**). Settings Sync Nuclei Cloud / pull-mapped. Demo `samples/poc/wave99-nuclei-cloud-sync-demo.sh`. Still **not** full ProjectDiscovery Cloud / nuclei-templates marketplace SaaS.

**Wave 100 (shipped):** **OWASP ZAP Automation Framework / ZAP Hub plan catalog sync lite** — closes Wave 75 soft cue (Hub/AF side), Nuclei Cloud Wave 99 peer for ZAP: **`GET /integrations/zap/plans`**, **`/summary`**, **`POST …/sync`** (`forceSeed`, live `ZAP_HUB_*`, or `ZAP_AF_PLAN_DIR` YAML cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/zap/contexts`** (+ sync), **`POST …/pull-mapped`** → upsert local `zap_policies` with `external_id` / `source=ZAP_HUB` + optional app bind (Flyway **V76**). Settings Sync ZAP Hub / pull-mapped. Demo `samples/poc/wave100-zap-af-hub-sync-demo.sh`. Still **not** full ZAP Hub SaaS, Desktop Automation Framework product, or ZAP daemon-as-a-service.

**Wave 101 (shipped):** **Checkov / Bridgecrew policy pack catalog sync lite** — closes Wave 71 soft cue (cloud pack side), Semgrep App Wave 86 peer for IaC: **`GET /integrations/checkov/packs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `BRIDGECREW_API_KEY` / `PRISMA_*` / `BC_API_KEY`), **`POST …/{id}/bind`**, **`GET|POST /integrations/checkov/policies`** (+ sync), **`POST …/pull-mapped`** → upsert local `iac_rulesets` with `external_id` / `source=BRIDGECREW` + optional app bind (Flyway **V77**). Settings Sync Checkov Cloud / pull-mapped. Demo `samples/poc/wave101-checkov-bridgecrew-sync-demo.sh`. Still **not** full Bridgecrew / Prisma Cloud policy SaaS.

**Wave 102 (shipped):** **Sonar Hotspots + Issues Security Dashboard rollups lite** — closes Wave 72/74 soft cues (dashboard side), GitLab SD Wave 98 peer for Sonar: **`GET /ci/sonar/security-dashboard/summary`**, **`/projects`**, **`/rollups?dimension=severity|status|category|probability|issueType|issueStatus|project`**, **`POST …/sync`** (`forceSeed` or derived from Wave 72/74 inboxes), **`POST …/projects/{id}/bind`**, **`GET …/export|runs|snapshots`** (Flyway **V78**). Settings Sonar Security Dashboard. Demo `samples/poc/wave102-sonar-security-dashboard-demo.sh`. Still **not** SonarQube Hotspots / Issues / Security Dashboard SaaS.

**Wave 103 (shipped):** **OSV ecosystem feed / mirror catalog sync lite** — closes Wave 76 soft cue (mirror/catalog side), DT/Checkov Cloud peer for OSV locality: **`GET /integrations/osv/ecosystems`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `OSV_API_URL` / `VULNSCAN_OSV_URL` / `OSV_MIRROR_URL` / `api.osv.dev` cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/osv/advisories`** (+ sync), **`POST …/pull-mapped`** → upsert Wave 76 `osv_advisory_cache` + optional app bind (Flyway **V79**). Settings Sync OSV feeds / pull-mapped. Demo `samples/poc/wave103-osv-feed-mirror-sync-demo.sh`. Still **not** full OSV GCS dump mirror / Dependency-Track SaaS feed sync.

**Wave 104 (shipped):** **GitHub Security Overview / GHAS trilogy dashboard rollups lite** — closes Wave 63/65/69 soft cues (dashboard side), GitLab SD Wave 98 + Sonar SD Wave 102 peer for GitHub: **`GET /ci/github/security-overview/summary`**, **`/repos`**, **`/rollups?dimension=alertType|severity|state|ecosystem|secretType|repo|org`**, **`POST …/sync`** (`forceSeed` or derived from Dependabot + Code Scanning + Secret Scanning inboxes), **`POST …/repos/{id}/bind`**, **`GET …/export|runs|snapshots`** (Flyway **V80**). Settings GitHub Security Overview. Demo `samples/poc/wave104-github-security-overview-demo.sh`. Still **not** full GitHub Advanced Security / Security Overview SaaS.

**Wave 105 (shipped):** **EPSS / CISA KEV threat-intel feed catalog sync lite** — OSV Wave 103 peer for exploitability feeds (Rapid7/FIRST/CISA locality): **`GET /integrations/threat-intel/feeds`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `CISA_KEV_URL` / `EPSS_API_URL` / public CISA+FIRST cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/threat-intel/entries`** (+ sync), **`POST …/pull-mapped`** → upsert `threat_intel_cache` consulted by `ThreatIntelService` (Flyway **V81**). Settings Sync EPSS/KEV / pull-mapped. Demo `samples/poc/wave105-epss-kev-feed-sync-demo.sh`. Still **not** commercial VPR / Wiz-class prioritization SaaS or full EPSS dump warehouse.

**Wave 106 (shipped):** **OpenVEX document catalog sync lite** — closes Wave 45/59 soft cues (catalog side for exception exchange): **`GET /integrations/openvex/documents`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `VULNSCAN_VEX_PULL_URL` / `OPENVEX_HUB_URL` / `VEX_CATALOG_URL`), **`POST …/{id}/bind`**, **`GET|POST /integrations/openvex/statements`** (+ sync), **`POST …/pull-mapped`** → Wave 31 `OpenVexService.importOpenVex` → suppressions + optional app bind (Flyway **V82**). Settings Sync OpenVEX / pull-mapped. Demo `samples/poc/wave106-openvex-catalog-sync-demo.sh`. Still **not** full OpenVEX Hub / supply-chain exception SaaS.

**Wave 107 (shipped):** **SPDX License List catalog sync lite** — closes Wave 77/51 soft cues (official license-list side), OSV/threat-intel peer for license locality: **`GET /integrations/spdx/lists`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `SPDX_LICENSE_LIST_URL` / `VULNSCAN_SPDX_URL` / SPDX github cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/spdx/licenses`** (+ sync), **`POST …/pull-mapped`** → upsert `spdx_license_cache` consulted by `LicenseComplianceOpsService` (OSI/FSF/deprecated enrichment) (Flyway **V83**). Settings Sync SPDX licenses / pull-mapped. Demo `samples/poc/wave107-spdx-license-list-sync-demo.sh`. Still **not** Mend/FOSSA SaaS license graph or full SPDX tooling warehouse.

**Wave 108 (shipped):** **Trivy vulnerability DB catalog sync lite** — closes Wave 47 soft cue (Trivy DB/mirror side), OSV Wave 103 peer for scanner DB locality: **`GET /integrations/trivy/mirrors`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `TRIVY_DB_RELEASES_URL` / `VULNSCAN_TRIVY_DB_URL` / aquasecurity/trivy-db GitHub releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/trivy/advisories`** (+ sync), **`POST …/pull-mapped`** → upsert `trivy_db_cache`, **`GET …/cache/lookup`** (Flyway **V84**). Settings Sync Trivy DB / pull-mapped. Demo `samples/poc/wave108-trivy-db-catalog-sync-demo.sh`. Still **not** Aqua/Trivy Enterprise SaaS rule registry or full trivy-db blob warehouse.

**Wave 109 (shipped):** **Grype / Anchore vulnerability DB catalog sync lite** — Trivy DB Wave 108 peer for Anchore Grype locality: **`GET /integrations/grype/mirrors`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `GRYPE_DB_RELEASES_URL` / `VULNSCAN_GRYPE_DB_URL` / anchore/grype GitHub releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/grype/advisories`** (+ sync), **`POST …/pull-mapped`** → upsert `grype_db_cache`, **`GET …/cache/lookup`** (Flyway **V85**). Settings Sync Grype DB / pull-mapped. Demo `samples/poc/wave109-grype-db-catalog-sync-demo.sh`. Still **not** Anchore Enterprise SaaS or full grype-db blob warehouse.

**Wave 110 (shipped):** **Gitleaks config / rules catalog sync lite** — secrets-scanner locality peer to Semgrep App (86) / Trivy·Grype DB (108–109): **`GET /integrations/gitleaks/configs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `GITLEAKS_CONFIG_URL` / `VULNSCAN_GITLEAKS_URL` / gitleaks/gitleaks releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/gitleaks/rules`** (+ sync), **`POST …/pull-mapped`** → upsert `gitleaks_rule_cache`, **`GET …/cache/lookup`**; SECRETS scans honor `options.gitleaksConfig`/`configPath` → `gitleaks --config` (Flyway **V86**). Settings Sync Gitleaks / pull-mapped. Demo `samples/poc/wave110-gitleaks-catalog-sync-demo.sh`. Still **not** GitGuardian SaaS / gitleaks.com product.

**Wave 111 (shipped):** **TruffleHog detector / source catalog sync lite** — Gitleaks Wave 110 peer for verified-secret locality: **`GET /integrations/trufflehog/sources`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `TRUFFLEHOG_RELEASES_URL` / `VULNSCAN_TRUFFLEHOG_URL` / trufflesecurity/trufflehog releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/trufflehog/detectors`** (+ sync), **`POST …/pull-mapped`** → upsert `trufflehog_detector_cache`, **`GET …/cache/lookup`**; SECRETS scans honor `options.trufflehogDetectors`/`includeDetectors` → `--include-detectors` (Flyway **V87**). Settings Sync TruffleHog / pull-mapped. Demo `samples/poc/wave111-trufflehog-catalog-sync-demo.sh`. Still **not** TruffleHog Enterprise / GitGuardian SaaS.

**Wave 112 (shipped):** **Syft SBOM / package catalog sync lite** — Grype Wave 109 peer for Anchore Syft SBOM locality: **`GET /integrations/syft/catalogs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `SYFT_RELEASES_URL` / `VULNSCAN_SYFT_URL` / anchore/syft releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/syft/packages`** (+ sync), **`POST …/pull-mapped`** → upsert `syft_package_cache`, **`GET …/cache/lookup`**; SBOM scans honor `options.syftName`/`sourceName` → `syft --source-name` (Flyway **V88**). Settings Sync Syft / pull-mapped. Demo `samples/poc/wave112-syft-catalog-sync-demo.sh`. Still **not** Anchore Enterprise SaaS.

**Wave 113 (shipped):** **kube-bench CIS benchmark / control catalog sync lite** — Checkov Wave 101 peer for Kubernetes CIS locality: **`GET /integrations/kube-bench/benchmarks`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `KUBE_BENCH_RELEASES_URL` / `VULNSCAN_KUBE_BENCH_URL` / aquasecurity/kube-bench releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/kube-bench/controls`** (+ sync), **`POST …/pull-mapped`** → upsert `kube_bench_control_cache`, **`GET …/cache/lookup`**; KUBERNETES scans honor `options.kubeBenchBenchmark`/`benchmark` → `kube-bench --benchmark` (Flyway **V89**). Settings Sync kube-bench / pull-mapped. Demo `samples/poc/wave113-kube-bench-catalog-sync-demo.sh`. Still **not** Aqua Enterprise / kube-bench SaaS.

**Wave 114 (shipped):** **Prowler CSPM provider / check catalog sync lite** — Checkov Wave 101 / kube-bench Wave 113 peer for CLOUD_ZT locality: **`GET /integrations/prowler/providers`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `PROWLER_RELEASES_URL` / `VULNSCAN_PROWLER_URL` / prowler-cloud/prowler releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/prowler/checks`** (+ sync), **`POST …/pull-mapped`** → upsert `prowler_check_cache`, **`GET …/cache/lookup`**; CLOUD_ZT scans honor `options.prowlerChecks`/`checks` → `prowler --checks` (Flyway **V90**). Settings Sync Prowler / pull-mapped. Demo `samples/poc/wave114-prowler-catalog-sync-demo.sh`. Still **not** Prowler Cloud / Prisma CSPM SaaS.

**Wave 115 (shipped):** **Cosign trust-policy / key catalog sync lite** — Sigstore Wave 92 peer for image-signature trust locality: **`GET /integrations/cosign/policies`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `COSIGN_RELEASES_URL` / `VULNSCAN_COSIGN_URL` / sigstore/cosign releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/cosign/keys`** (+ sync), **`POST …/pull-mapped`** → upsert `cosign_key_cache`, **`GET …/cache/lookup`**; PROVENANCE scans honor `options.cosignKey`/`key`, `cosignIdentity`/`certificateIdentity`, `cosignIssuer`/`certificateOidcIssuer` → `cosign verify --key` / `--certificate-identity` / `--certificate-oidc-issuer` (Flyway **V91**). Settings Sync Cosign / pull-mapped. Demo `samples/poc/wave115-cosign-catalog-sync-demo.sh`. Still **not** full Sigstore reference verifier (no Rekor inclusion proofs, Fulcio cert chain, or TUF roots).

**Wave 116 (shipped):** **Falco rule-pack / rule catalog sync lite** — runtime peer to kube-bench/Prowler for Falco locality: **`GET /integrations/falco/packs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `FALCO_RULES_RELEASES_URL` / `VULNSCAN_FALCO_RULES_URL` / falcosecurity/rules releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/falco/rules`** (+ sync), **`POST …/pull-mapped`** → upsert `falco_rule_cache`, **`GET …/cache/lookup`**; `POST /runtime/falco/ingest` enriches priority/MITRE from local cache hits (Flyway **V92**). Settings Sync Falco / pull-mapped. Demo `samples/poc/wave116-falco-catalog-sync-demo.sh`. Still **not** Falco Cloud / Sysdig Secure SaaS.

**Wave 117 (shipped):** **osquery pack / query catalog sync lite** — Falco Wave 116 peer for host-query locality: **`GET /integrations/osquery/packs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `OSQUERY_PACKS_RELEASES_URL` / `VULNSCAN_OSQUERY_URL` / osquery/osquery releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/osquery/queries`** (+ sync), **`POST …/pull-mapped`** → upsert `osquery_query_cache`, **`GET …/cache/lookup`**; `POST /runtime/osquery/ingest` enriches severity/platform from local cache hits (Flyway **V93**). Settings Sync osquery / pull-mapped. Demo `samples/poc/wave117-osquery-catalog-sync-demo.sh`. Still **not** Fleet / Kolide / osquery SaaS.

**Wave 118 (shipped):** **kube-hunter attack-surface suite / vuln catalog sync lite** — kube-bench Wave 113 peer for kube-hunter locality: **`GET /integrations/kube-hunter/suites`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `KUBE_HUNTER_RELEASES_URL` / `VULNSCAN_KUBE_HUNTER_URL` / aquasecurity/kube-hunter releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/kube-hunter/vulns`** (+ sync), **`POST …/pull-mapped`** → upsert `kube_hunter_vuln_cache`, **`GET …/cache/lookup`**; KUBERNETES scans honor `options.kubeHunterActive`/`active` → `--active` and enrich findings from local cache (Flyway **V94**). Settings Sync kube-hunter / pull-mapped. Demo `samples/poc/wave118-kube-hunter-catalog-sync-demo.sh`. Still **not** Aqua kube-hunter / commercial K8s attack-surface SaaS.

**Wave 119 (shipped):** **Wazuh rule-pack / rule catalog sync lite** — Falco Wave 116 / osquery Wave 117 peer for SIEM locality: **`GET /integrations/wazuh/packs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `WAZUH_RULES_RELEASES_URL` / `VULNSCAN_WAZUH_RULES_URL` / wazuh/wazuh releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/wazuh/rules`** (+ sync), **`POST …/pull-mapped`** → upsert `wazuh_rule_cache`, **`GET …/cache/lookup`**; `POST /runtime/wazuh/ingest` enriches severity/MITRE from local cache hits (Flyway **V95**). Settings Sync Wazuh / pull-mapped. Demo `samples/poc/wave119-wazuh-catalog-sync-demo.sh`. Still **not** Wazuh Cloud / commercial SIEM SaaS.

**Wave 120 (shipped):** **Chainguard / minimal base-image catalog sync lite** — Syft Wave 112 / Cosign Wave 115 peer for image remediation locality: **`GET /integrations/chainguard/catalogs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `CHAINGUARD_IMAGES_RELEASES_URL` / `VULNSCAN_CHAINGUARD_URL` / chainguard-images/images releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/chainguard/images`** (+ sync), **`POST …/pull-mapped`** → upsert `chainguard_image_cache`, **`GET …/cache/lookup`** (matches `imageRef` or `replaces` tokens); image-agentless findings append advisory minimal-base remediation hints (Flyway **V96**). Settings Sync Chainguard / pull-mapped. Demo `samples/poc/wave120-chainguard-base-image-catalog-sync-demo.sh`. Still **not** Chainguard Images / Enforce SaaS.

**Wave 121 (shipped):** **Kyverno / Gatekeeper policy catalog sync lite** — OPA Wave 90 peer for K8s admission locality: **`GET /integrations/kyverno/packs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `KYVERNO_POLICIES_RELEASES_URL` / `GATEKEEPER_LIBRARY_URL` / `VULNSCAN_KYVERNO_URL` / kyverno/policies releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/kyverno/rules`** (+ sync), **`POST …/pull-mapped`** → upsert `kyverno_policy_cache`, **`GET …/cache/lookup`** (`policyName` / `kind`); K8s admission-gap heuristics append `suggestedPolicies` / `catalogHints` from local cache (Flyway **V97**). Settings Sync Kyverno / pull-mapped. Demo `samples/poc/wave121-kyverno-gatekeeper-catalog-sync-demo.sh`. Still **not** Kyverno Enterprise / Gatekeeper SaaS.

**Wave 122 (shipped):** **Hadolint Dockerfile rule catalog sync lite** — Gitleaks Wave 110 / Kyverno Wave 121 peer for Dockerfile lint locality: **`GET /integrations/hadolint/configs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `HADOLINT_RELEASES_URL` / `VULNSCAN_HADOLINT_URL` / hadolint/hadolint releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/hadolint/rules`** (+ sync), **`POST …/pull-mapped`** → upsert `hadolint_rule_cache`, **`GET …/cache/lookup`** (`ruleId` / `severity`); Checkov `CKV_DOCKER_*` / `DL####` findings append Hadolint title/severity hints from local cache (Flyway **V98**). Settings Sync Hadolint / pull-mapped. Demo `samples/poc/wave122-hadolint-dockerfile-catalog-sync-demo.sh`. Still **not** Hadolint Cloud / commercial Dockerfile SaaS.

**Wave 123 (shipped):** **Dockle CIS Docker image best-practice catalog sync lite** — Hadolint Wave 122 / kube-bench Wave 113 peer for container image CIS locality: **`GET /integrations/dockle/benchmarks`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `DOCKLE_RELEASES_URL` / `VULNSCAN_DOCKLE_URL` / goodwithtech/dockle releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/dockle/checks`** (+ sync), **`POST …/pull-mapped`** → upsert `dockle_check_cache`, **`GET …/cache/lookup`** (`checkId` / `severity`); `BuiltinContainerEngine` CIS-DI / root-user / HEALTHCHECK findings append Dockle title/severity hints from local cache (Flyway **V99**). Settings Sync Dockle / pull-mapped. Demo `samples/poc/wave123-dockle-cis-docker-catalog-sync-demo.sh`. Still **not** Dockle Cloud / Aqua commercial CIS Docker SaaS.

**Wave 124 (shipped):** **Terrascan / tfsec IaC policy catalog sync lite** — Checkov Wave 101 / Hadolint Wave 122 peer for Terrascan+tfsec IaC locality: **`GET /integrations/terrascan/packs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `TERRASCAN_RELEASES_URL` / `TFSEC_RELEASES_URL` / `VULNSCAN_TERRASCAN_URL` / tenable/terrascan or accurics/terrascan releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/terrascan/policies`** (+ sync), **`POST …/pull-mapped`** → upsert `terrascan_policy_cache`, **`GET …/cache/lookup`** (`policyId` / `category`); Checkov `CKV_AWS_*` / terraform AWS S3/IAM findings append Terrascan/tfsec title/severity hints from local cache (Flyway **V100**). Settings Sync Terrascan / pull-mapped. Demo `samples/poc/wave124-terrascan-tfsec-catalog-sync-demo.sh`. Still **not** Accurics/Tenable Terrascan SaaS / Aqua tfsec Cloud.

**Wave 125 (shipped):** **KICS query catalog sync lite** — Checkov/Terrascan Wave 124 peer for Checkmarx KICS IaC locality: **`GET /integrations/kics/packs`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `KICS_RELEASES_URL` / `VULNSCAN_KICS_URL` / Checkmarx/kics releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/kics/queries`** (+ sync), **`POST …/pull-mapped`** → upsert `kics_query_cache`, **`GET …/cache/lookup`** (`queryId` / `platform`); Checkov `CKV_*` / terraform misconfig findings append KICS title/severity hints from local cache (Flyway **V101**). Settings Sync KICS / pull-mapped. Demo `samples/poc/wave125-kics-query-catalog-sync-demo.sh`. Still **not** Checkmarx One / KICS Cloud SaaS.

**Wave 126 (shipped):** **Kubescape framework / control catalog sync lite** — kube-bench Wave 113 / kube-hunter Wave 118 / Kyverno Wave 121 peer for Kubescape (ARMO) K8s posture locality: **`GET /integrations/kubescape/frameworks`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `KUBESCAPE_RELEASES_URL` / `VULNSCAN_KUBESCAPE_URL` / kubescape/kubescape releases cue), **`POST …/{id}/bind`**, **`GET|POST /integrations/kubescape/controls`** (+ sync), **`POST …/pull-mapped`** → upsert `kubescape_control_cache`, **`GET …/cache/lookup`** (`controlId` / `category`); kubescape import + kube-bench parse + admission-gap hints enrich from local cache via `resolveControlId` (Flyway **V102**). Settings Sync Kubescape / pull-mapped. Demo `samples/poc/wave126-kubescape-framework-catalog-sync-demo.sh`. Still **not** ARMO Platform / Kubescape Cloud SaaS.

**Wave 127 (shipped):** **EU CRA / NIS2 product-security evidence pack lite** — self-hosted CRA/NIS2 evidence OS over existing SBOM/OpenVEX/gates/portfolio (not ENISA submission SaaS / full CRA notified-body product / NIS2 operator GRC suite): **`GET /compliance/cra/products`**, **`/products/summary`**, **`POST …/products/sync`** (`forceSeed` lab products: vulnscan-server, edge-gateway-fw, mobile-sdk + support periods), **`POST …/products/{id}/bind`**, **`GET|POST /compliance/cra/obligations`** (+ sync/evaluate heuristics: CRA Art.10 24h/72h, Art.13 support, Art.20 SBOM, NIS2 Art.23, DORA ICT risk), **`POST /evidence-packs/generate`**, **`GET …/export`**, **`GET /readiness`** (score % + gaps), **`POST /pull-mapped`** (Flyway **V103**). Settings Sync CRA/NIS2 / CRA readiness. Demo `samples/poc/wave127-cra-nis2-evidence-pack-demo.sh`. Still **not** ENISA submission SaaS / Transparenz/CRANE clone / full GRC.

**Wave 128 (shipped):** **Air-gap catalog appliance + blind-spot coverage pack lite** — productizes offline policy/vuln catalog bundle sync kit + executive blind-spot scorecard (not physical hardware appliance / not commercial air-gap sync SaaS / not Wiz coverage SaaS): **`GET /integrations/airgap/manifest`**, **`/summary`**, **`POST …/bundle/plan`** (dry-run default), **`POST …/bundle/sync`** (`forceSeed` across osv/trivy-db/grype/gitleaks/hadolint/dockle/terrascan/kics/kyverno/kubescape/falco/osquery/wazuh/chainguard/cosign/openvex/kube-bench/prowler — per-domain catch, never fail whole bundle), **`POST …/bundle/export|import`** (JSON manifest for USB/sneakernet — no binary blob store), **`GET …/runs`**; **`GET /cnapp/blind-spot/summary|drivers|export`** (composite `blindSpotScore` 0–100 higher=worse over unscanned repos, agent gaps, unsigned images cue, stale inventory, unbound air-gap catalogs, public compute without EDR — wraps leadership coverage-completeness) (Flyway **V104**). Settings Air-gap bundle sync / Blind-spot summary. Demo `samples/poc/wave128-airgap-catalog-appliance-demo.sh`. Still **not** Harbor blob daemon / USB driver / Wiz coverage SaaS.

**Wave 129 (shipped):** **Local-LLM fix assist (Ollama) lite** — VPC-local AI remediation alongside Dependabot auto-PRs / Fix-PR (not Copilot Autofix SaaS / not Snyk DeepCode AI cloud): **`GET /remediation/llm/status`** (`ollamaReachable` probe `OLLAMA_URL` default `http://127.0.0.1:11434`, model `OLLAMA_MODEL`/`VULNSCAN_OLLAMA_MODEL` default `llama3.2`, `airGap` flag), **`GET /summary`**, **`POST /suggest`** (redacted/truncated snippet max ~2k chars; Ollama `/api/generate` when reachable and not air-gap; else **HEURISTIC/SEED** from remediation / package bump — `forceSeed` for tests), **`POST /suggest/batch`** (limit 5 open CRITICAL/HIGH or body `findingIds`), **`POST /apply`** (dry-run default; `confirmAction`+`!dryRun` appends suggestion to finding remediation notes + patch plan — no silent git mutation; Fix-PR hint), **`GET /runs`**, **`GET /cache/lookup?fingerprint=` or `?cve=&package=`**; persists `llm_assist_runs` + optional `llm_assist_cache` (Flyway **V105**). Settings LLM fix assist / LLM suggest seed. Demo `samples/poc/wave129-local-llm-fix-assist-demo.sh`. Still **not** Copilot Autofix SaaS / cloud OpenAI upload path (legacy `VULNSCAN_AI_API_KEY` Fix-PR path unchanged).

**Wave 130 (shipped):** **Firmware / supplier SBOM merge + evidence lite** — CRA/device-manufacturer supply-chain niche (Finite State–lite over seed JSON — not binary decompiler SaaS / not full FDA 524B product): **`GET /supply-chain/firmware-sbom/devices`**, **`/devices/summary`**, **`POST …/devices/sync`** (`forceSeed` lab firmware SBOMs: router-fw, plc-controller, medical-gateway + component counts), **`POST …/devices/{id}/bind`** (Application autoCreate; optional `craProductId` when Wave 127 CRA tables present), **`GET|POST …/suppliers`** (+ sync seed: openssl-lib, freertos-bsp, mbedtls-stack), **`POST …/merge`** (`firmwareSbomId`, optional `supplierSbomId`, `dryRun` — union component name keys, overlap/added/conflicts), **`POST …/pull-mapped`** (seed+merge+bind), **`GET …/merges`**, **`GET …/merges/{id}`**, **`GET …/cache/lookup`**, **`GET …/evidence`** (CRA/VEX/OpenVEX cues + Wave 127 readiness when injectable) (Flyway **V106**). Settings Sync firmware SBOMs / Merge supplier SBOMs. Demo `samples/poc/wave130-firmware-supplier-sbom-demo.sh`. Still **not** Finite State / Binarly binary analysis SaaS / ENISA submit.

**Wave 131 (shipped):** **CSAF 2.0 advisory export lite for CRA Art.10** — structural CSAF-shaped JSON over local findings/VEX (not ENISA EVD submission SaaS / not full CSAF provider network / not Transparenz clone): **`GET /compliance/csaf/advisories`**, **`/advisories/summary`**, **`POST …/advisories/sync`** (`forceSeed` lab VEX + security advisory docs), **`POST …/advisories/generate`**, **`GET …/advisories/{id}/export`**, **`POST …/{id}/publish`** (dry-run default — local PUBLISHED status only), **`GET /provider-metadata`**, **`POST /pull-mapped`**, well-known provider metadata endpoint (Flyway **V107**). Settings Sync CSAF / Generate CSAF advisory. Demo `samples/poc/wave131-csaf-advisory-export-demo.sh`. Still **not** ENISA EVD submission SaaS / full CSAF provider network.

**Wave 132 (shipped):** **MSSP multi-tenant evidence pack export lite** — per-customer evidence bundles for managed security providers hosting VulnScan (not full MSSP portal SaaS / not encrypted per-tenant SaaS isolation product): **`GET /mssp/customers`**, **`/customers/summary`**, **`POST …/customers/sync`** (`forceSeed` lab customers: acme-bank, city-hospital, logistics-iot each with `customerTenantId` UUID), **`POST …/customers/{id}/bind`** (Application autoCreate), **`POST /packs/generate`** (`customerId?`, `packType` EXECUTIVE|AUDITOR|CRA|BLIND_SPOT|FULL, `dryRun?` — assembles customer meta + findings/scan counts scoped by `customerTenantId` best-effort with seed fallback, injects CRA readiness / blind-spot / leadership board-pack cues when Wave 127/128/27 services available), **`GET /packs`**, **`GET /packs/{id}/export`**, **`POST …/packs/{id}/deliver`** (dry-run default — marks delivered cue/detail, no email SaaS), **`POST /pull-mapped`** (sync customers + generate FULL pack per customer), **`GET /readiness`** (MSSP portfolio readiness: customers, packs ready, overdue) (Flyway **V108**). Settings Sync MSSP customers / Generate MSSP pack. Demo `samples/poc/wave132-mssp-evidence-pack-demo.sh`. Still **not** full MSSP portal SaaS / encrypted tenant DB isolation / email delivery SaaS.

**Wave 154 (shipped):** **MSSP per-customer EU compliance scorecard lite** — per Wave 132 customer compute/persist EU readiness-style scorecard (CRA/CVD/NIS2/DORA cues scoped or seeded per customer — not full MSSP portal SaaS / not encrypted multi-tenant isolation product): **`GET /mssp/eu-scorecards`**, **`/summary`**, **`/readiness`**, **`POST /sync`** (`forceSeed` null-safe MSSP customer sync + seed DRAFT scorecards), **`POST /generate`** (`customerId?`, `dryRun?` — lab heuristic from pack types + optional Wave 135 readiness per `customerTenantId` via `ObjectProvider`), **`GET /{id}`**, **`GET /{id}/export`**, **`POST /pull-mapped`** (sync + generate) (Flyway **V129** `mssp_eu_scorecards` + `mssp_eu_scorecard_sync_runs`). Settings Sync MSSP EU scorecards / Generate MSSP EU scorecard. Demo `samples/poc/wave154-mssp-eu-scorecard-demo.sh`. Still **not** full MSSP portal / per-tenant crypto isolation / GRC SaaS.

**Wave 133 (shipped):** **CRA coordinated vulnerability disclosure (CVD) / vulnerability-handling workflow lite** — Art.11/14 niche after evidence (127) + CSAF (131) (not ENISA/CSIRT case-management SaaS / not full bug-bounty platform / not Transparenz clone): **`GET /compliance/cvd/cases`**, **`/cases/summary`** (open, overdue triage/fix, disclosed), **`POST …/cases/sync`** (`forceSeed` 4 lab cases mix RECEIVED/TRIAGED/FIXING with SLA due dates), **`POST /cases`** create (ANALYST: title/cve/severity/productId?), **`POST …/cases/{id}/transition`** (`toStatus`, `note?`, `dryRun?` — forward-ish status flow; sets `disclosedAt` on DISCLOSED), **`POST …/cases/{id}/link-csaf`** (optional null-safe Wave 131 generate/link; dry-run default), **`POST …/cases/evaluate-sla`** (24h triage / 72h critical fix overdue cues + timeline events), **`GET …/cases/{id}/timeline`**, **`GET /policy`** (static CRA handling policy JSON), **`POST /pull-mapped`** (seed + evaluate-sla + CSAF link dry-run for FIXED), **`GET /readiness`** (% within SLA + gaps) (Flyway **V109**). Settings Sync CVD cases / CVD SLA evaluate. Demo `samples/poc/wave133-cra-cvd-disclosure-demo.sh`. Still **not** live CSIRT/ENISA ticket systems / public bug-bounty portal / email MTA product.

**Wave 134 (shipped):** **DORA Register of Information (RoI) lite** — financial-entity ICT third-party register niche complementing CRA/NIS2 (not ESMA/ECB supervisory filing SaaS / not full GRC / not complete DORA RTS spreadsheet product): **`GET /compliance/dora/roi`**, **`/roi/summary`** (by functionType, risk, exit-plan gaps), **`POST …/roi/sync`** (`forceSeed` lab ICT providers: aws-cloud, crowdstrike-edr, okta-idp, payroll-saas + datadog-observability with varied criticality/exit plans/contract dates), **`POST …/roi/{id}/bind`** (Application autoCreate), **`POST …/roi/evaluate`** (gap heuristics: CRITICAL without exitPlan, expired contractEnd, HIGH/CRITICAL risk + LOW substitutability), **`POST /packs/generate`** (`dryRun?` → auditor CSV-ish JSON register export + persist pack), **`GET /packs`**, **`GET /packs/{id}/export`**, **`POST /pull-mapped`** (sync + evaluate + generate pack), **`GET /readiness`** (DORA ICT third-party readiness score % + gap list; optional null-safe MSSP/CRA linkage cues) (Flyway **V110**). Settings Sync DORA RoI / DORA readiness pack. Demo `samples/poc/wave134-dora-register-of-information-demo.sh`. Still **not** ESMA/ECB supervisory portal submit / full RTS Excel template parity / Harbor/Falcon/ENISA.

**Wave 135 (shipped):** **Unified EU compliance readiness control plane lite** — productizes Waves 127/131/132/133/134/138 (+ optional Wave 128 blind-spot) into one leadership surface (not full GRC suite / not notified-body certification product / not ESMA/ENISA filing SaaS): **`GET /compliance/eu/readiness`** (composite score = average of module readiness %; modules CRA·CSAF·CVD·NIS2·DORA·MSSP·BLIND_SPOT; missing/unavailable contribute neutral 50; BLIND_SPOT inverted as 100−blindSpotScore; grade A≥90 B≥80 C≥70 D≥60 else F), **`GET /modules`** (per-module READY|PARTIAL|MISSING + score + cue), **`POST /snapshot`** (`dryRun?` default persist), **`GET /snapshots`**, **`GET /snapshots/{id}`**, **`GET /export`** (auditor JSON board pack: modules + gaps + recommendations), **`POST /sync`** (`forceSeed` → call CRA/CSAF/CVD/NIS2/DORA/MSSP sync when present; synthetic SEED snapshot if all empty), **`POST /pull-mapped`** (sync + snapshot), **`GET /summary`** (latest snapshot + module counts) (Flyway **V111**). Settings EU compliance readiness / EU snapshot export. Demo `samples/poc/wave135-eu-compliance-readiness-demo.sh`. Still **not** full GRC workflows / legal attestation / live ENISA/ESMA filing.

**Wave 136 (shipped):** **EUVD (European Vulnerability Database) / EU-sovereign vuln feed catalog sync lite** — OSV Wave 103 / Trivy Wave 108 peer for EU-first locality (NIS2/CRA story — not ENISA EUVD SaaS product / not full NVD replacement / not commercial threat-intel platform): **`GET /integrations/euvd/feeds`**, **`/feeds/summary`**, **`POST …/feeds/sync`** (`forceSeed` or live `EUVD_API_URL` / `VULNSCAN_EUVD_URL` / `https://euvd.enisa.europa.eu` probe cue), **`POST …/feeds/{id}/bind`**, **`GET|POST /integrations/euvd/advisories`** (+ sync), **`POST …/pull-mapped`** → upsert `euvd_advisory_cache`, **`GET …/cache/lookup?vulnId=` or `?cve=`** (Flyway **V112**). Optional null-safe OSV `OsvClient` CVE → EUVD alias cue on remediation when cache populated. Settings Sync EUVD / EUVD pull-mapped. Demo `samples/poc/wave136-euvd-catalog-sync-demo.sh`. Still **not** ENISA EUVD SaaS / HTML scraping / full NVD mirror / commercial TIP.

**Wave 137 (shipped):** **Signed auditor evidence capsules lite** — cryptographically seal EU compliance / CRA / MSSP / blind-spot exports for offline audit (Stella Ops–style niche — not eIDAS qualified signature SaaS / not full Notary/TSA product / not Stella Ops clone): **`GET /compliance/capsules/keys`**, **`POST …/keys/ensure`**, **`GET /compliance/capsules`**, **`/summary`**, **`POST …/seal`** (`capsuleType` EU_READINESS|CRA|MSSP|BLIND_SPOT|CVD|DORA|FULL), **`POST …/verify`**, **`GET …/{id}/export`** (sneakernet bundle), **`POST …/sync`** (`forceSeed` 2+ sealed lab capsules), **`POST …/pull-mapped`**, **`GET …/readiness`** (Flyway **V113**). Ed25519 lab key (JDK 17) or HMAC-SHA256 via `VULNSCAN_EVIDENCE_SIGNING_KEY`; SHA-256 payload hash + signature. Reuses `EuComplianceReadinessService.export` and CRA/MSSP/blind-spot payloads. Settings Seal evidence capsule / Verify capsule. Demo `samples/poc/wave137-signed-evidence-capsule-demo.sh`. Still **not** HSM/PKCS11 / qualified eIDAS / external TSA / ENISA submit.

**Wave 138 (shipped):** **NIS2 Art.23 incident notification workflow lite** — operator-side early-warning / incident notification / final-report cues complementing CRA CVD Wave 133 (not national CSIRT portal SaaS / not full IR platform / not ServiceNow SecOps): **`GET /compliance/nis2/incidents`**, **`/incidents/summary`** (open, overdue early-warning/notification/final-report), **`POST …/incidents/sync`** (`forceSeed` 4 lab incidents mix DETECTED/EARLY_WARNING/NOTIFICATION with SLA due dates), **`POST /incidents`** create (ANALYST: title/severity/entityType/impactSummary?), **`POST …/incidents/{id}/transition`** (`toStatus`, `note?`, `dryRun?` — DETECTED→EARLY_WARNING→NOTIFICATION→FINAL_REPORT→CLOSED; stamps `*SentAt` on notification stages), **`POST …/incidents/evaluate-sla`** (24h early warning / 72h notification / ~30d final report overdue cues + timeline events), **`GET …/incidents/{id}/timeline`**, **`GET /policy`** (static NIS2 Art.23 cue JSON), **`POST /pull-mapped`** (seed + evaluate-sla), **`GET /readiness`** (% within SLA + gaps; optional null-safe CVD/EU compliance linkage cues) (Flyway **V114**). Settings Sync NIS2 incidents / NIS2 SLA evaluate. Demo `samples/poc/wave138-nis2-incident-notification-demo.sh`. Still **not** live CSIRT submit / email MTA / full IR playbooks product.

**Wave 139 (shipped):** **CRA public transparency endpoints lite** — manufacturer-facing support-period + vulnerability-disclosure policy pages for CRA Art.13/14 transparency niche (not notified-body portal / not ENISA public registry SaaS / not full corporate website CMS): anonymous **`GET /public/cra/products`** (ACTIVE only: name, version, supportPeriodEnd, status, remoteId), **`GET …/products/{remoteId}`**, **`GET /support-periods`**, **`GET /disclosure-policy`** (24h/72h CVD cues + contact from config), **`GET /security.txt`** (RFC 9116-ish text/plain), **`GET /summary`** (active count + soon-expiring &lt;90d); admin **`POST /compliance/cra/transparency/sync`** (forceSeed config + CRA products), **`GET/PUT …/transparency/config`** (Flyway **V115** `cra_transparency_configs`). Reuses `CraNis2EvidenceService` + `CvdDisclosureService.policy()`. `ApiKeyAuthFilter` permits anonymous GET `/api/v1/public/cra/**`. Settings Sync CRA transparency / Show disclosure policy. Demo `samples/poc/wave139-cra-public-transparency-demo.sh`. Still **not** CMS / ENISA registry / email MTA.

**Wave 140 (shipped):** **Continuous EU compliance detect lite** — schedule/env-driven refresh of EU readiness + optional NIS2/CVD SLA evaluate + snapshot; operationalizes Waves 135/133/138 (not GRC automation SaaS / not continuous control monitoring product parity): env **`VULNSCAN_CONTINUOUS_EU=true`** (+ optional **`VULNSCAN_CONTINUOUS_EU_MS`** / `vulnscan.continuous.eu-ms`, default 12h), **`GET /compliance/eu/continuous/status`**, **`POST /continuous/run`** (`dryRun?` ANALYST → `pullMapped` + null-safe CVD/NIS2 `evaluateSla` + persist `eu_compliance_detect_runs`), **`GET /continuous/runs`**, **`GET /cnapp/continuous/status`** extended with `euArmed` + `VULNSCAN_CONTINUOUS_EU` env entry + `eu` sub-status (Flyway **V116**). Settings EU continuous status / Run EU detect. Schedules page EU continuous armed chip. Demo `samples/poc/wave140-continuous-eu-compliance-demo.sh`. Still **not** full CCM / auto ENISA filing / pager spam product.

**Wave 141 (shipped):** **CRA Annex VII technical documentation dossier lite** — manufacturer technical file cues (risk assessment, SBOM, vulnerability handling, support period, conformity) for CRA products (not notified-body certification SaaS / not full Annex VII CMS): **`GET /compliance/cra/dossiers`**, **`/summary`**, **`POST /sync`** (`forceSeed` dossier shells for CRA products via null-safe Wave 127 product sync), **`POST /generate`** (`productId?`, `dryRun?` — build RISK|SBOM|VULN_HANDLING|SUPPORT|CONFORMITY|DESIGN sections from product + SBOM heuristic + CVD policy cue + transparency cue; completeness %), **`GET /{id}`**, **`GET /{id}/export`** (JSON auditor export), **`POST /pull-mapped`**, **`GET /readiness`** (Flyway **V117** `cra_dossiers` + `cra_dossier_sections` + `cra_dossier_sync_runs`). Reuses `CraProductRepository` + null-safe `CraNis2EvidenceService` / `CvdDisclosureService` / `CraTransparencyService`. Settings Sync CRA dossiers / Generate CRA dossier. Demo `samples/poc/wave141-cra-technical-dossier-demo.sh`. Still **not** notified-body portal / PDF binary generator / ENISA submission product.

**Wave 142 (shipped):** **EU compliance grade-drop alerts / digest lite** — notify when Wave 135 composite grade/score drops vs prior snapshot (webhook/digest cue via Wave 34 channels; not PagerDuty enterprise SaaS / not full SIEM alerting product): **`GET /compliance/eu/alerts`**, **`/summary`**, **`POST /evaluate`** (compare latest 2 snapshots; alert on grade worsening or score drop ≥5pp; `forceSeedSnapshots?` `dryRun?`), **`POST /{id}/ack`**, **`POST /digest`** (`dryRun` default — fan-out `digest.eu-compliance` or planned payload), **`POST /sync`** (`forceSeed` lab alerts), **`GET /readiness`** (Flyway **V118** `eu_compliance_alerts` + `eu_compliance_alert_sync_runs`). Continuous EU run null-safe post-snapshot evaluate via `ObjectProvider`. Settings Evaluate EU grade alerts / EU alerts digest. Demo `samples/poc/wave142-eu-compliance-alerts-demo.sh`. Still **not** enterprise on-call / SIEM correlation product.

**Wave 143 (shipped):** **Public CRA product SBOM download lite** — CRA Art.20 transparency: publish CycloneDX/SPDX-ish SBOM JSON for ACTIVE products via anonymous public API (not full SBOM exchange network / not Dependency-Track SaaS): anonymous **`GET /public/cra/sboms`** (published list: remoteId, format, version, componentCount — no huge docs), **`GET …/sboms/{productRemoteId}`** (full CycloneDX-lite or SPDX-ish `documentJson`); admin **`POST /compliance/cra/public-sboms/sync`** (`forceSeed` lab SBOMs for vulnscan-server + edge-gateway-fw), **`POST …/publish`** (`productRemoteId?`, `dryRun?`), **`GET …/summary`** (Flyway **V119** `cra_public_sboms`). Reuses Wave 127 CRA products + `ApiKeyAuthFilter` anonymous GET `/api/v1/public/cra/**`. Settings Sync public SBOMs / Publish CRA SBOM. Demo `samples/poc/wave143-cra-public-sbom-demo.sh`. Still **not** NTIA minimum elements audit / Dependency-Track SaaS / SPDX/CycloneDX validator network.

**Wave 144 (shipped):** **CVD / vulnerability reporter intake lite** — public form API to open Wave 133 CVD cases (CRA Art.14 intake niche — not bug-bounty platform / not HackerOne / not email MTA): anonymous **`GET /public/cra/report/meta`** (allowed severities, ACTIVE products cue, disclosure-policy link), **`POST /public/cra/report`** (`title` required; `description?`, `cve?`, `severity?`, `productRemoteId?`, `reporterEmail?` hashed/truncated in storage/logs, `dryRun?` → submission + CVD case status RECEIVED); admin **`GET /compliance/cvd/intake`**, **`POST …/intake/sync`** (`forceSeed`), **`POST …/intake/{id}/accept`** (ensure case linked) (Flyway **V120** `cvd_intake_submissions`). `ApiKeyAuthFilter` permits anonymous GET `/api/v1/public/cra/**` + narrow POST `/api/v1/public/cra/report` only. Reuses `CvdDisclosureService.createCase`. Settings Sync CVD intake / Preview report meta. Demo `samples/poc/wave144-cvd-reporter-intake-demo.sh`. Still **not** HackerOne / bug-bounty SaaS / email MTA / captcha product.

**Wave 149 (shipped):** **Public CRA dossier section excerpts lite** — publish redacted Annex VII section cues (SUPPORT|CONFORMITY|VULN_HANDLING) for ACTIVE products via anonymous public API, deepening Waves 139/141/143 CRA transparency (not full public Annex VII CMS / not notified-body portal): anonymous **`GET /public/cra/dossiers`** (published products + excerpt counts), **`GET …/dossiers/{productRemoteId}`** (redacted section cues — no internal UUID dumps); admin **`POST /compliance/cra/public-dossiers/sync`** (`forceSeed` lab excerpts for vulnscan-server + edge-gateway-fw; null-safe pull from Wave 141 dossiers when present), **`POST …/publish`** (`productRemoteId?`, `dryRun?`), **`GET …/summary`** (Flyway **V124** `cra_public_dossier_excerpts`). Reuses `CraTechnicalDossierService` dossier sections + `ApiKeyAuthFilter` anonymous GET `/api/v1/public/cra/**`. Settings Sync public dossier excerpts / Publish public dossiers. Demo `samples/poc/wave149-cra-public-dossier-excerpts-demo.sh`. Still **not** full public CMS / PDF export / notified-body portal.

**Wave 145 (shipped):** **EU Compliance Control Center SPA page** — leadership UI consolidating Waves 127–144 surfaces into one operator control center (not full GRC dashboard SaaS / not notified-body portal / not ENISA filing product): **UI-only — no Flyway / no new DB tables**; reuses Wave 135 **`GET /compliance/eu/readiness`**, **`/modules`**, **`/summary`**, **`/export`**, **`POST /sync`**, **`POST /snapshot`**, Wave 140 **`POST /continuous/run`**, Wave 137 **`POST /capsules/seal`**, Wave 139 **`POST /cra/transparency/sync`**, optional Wave 133/138 **`GET /cvd/cases/summary`** + **`GET /nis2/incidents/summary`** SLA panels. SPA route **`/eu-compliance`** (`EuCompliancePage.jsx`): hero VulnScan + EU Compliance + composite grade/score, module rows (CRA·CSAF·CVD·NIS2·DORA·MSSP·BLIND_SPOT), action toolbar (Sync EU / Snapshot / Export / Run continuous detect / Seal capsule / Sync CRA transparency), latest snapshot + recommendations. Sidebar nav **EU Compliance**. `EuComplianceControlCenterApiTest` documents readiness+modules+summary contract. Demo `samples/poc/wave145-eu-compliance-control-center-demo.sh`. Still **not** full GRC suite / legal attestation / live ENISA submit.

**Wave 146 (shipped):** **CRA EU Declaration of Conformity (DoC) lite** — manufacturer DoC document cues (manufacturer identity, product identification, CRA essential requirements statement, standards applied, signatory, place/date) for ACTIVE CRA products (not notified-body certification SaaS / not eIDAS qualified signature / not full legal DoC CMS): **`GET /compliance/cra/docs`**, **`/summary`**, **`/readiness`**, **`POST /sync`** (`forceSeed` DoC shells for ACTIVE products via null-safe Wave 127 product sync), **`POST /generate`** (`productRemoteId?`, `dryRun?` — build DoC JSON from product + EN 303 645 / CRA Art.13 essential requirements + optional Wave 141 dossier completeness cue), **`POST /{id}/sign`** (`signatoryName?`, `signatoryRole?`, `place?`, `dryRun?` — mark SIGNED with lab signature cue only; Wave 137 capsules remain separate), **`GET /{id}`**, **`GET /{id}/export`**, **`POST /pull-mapped`** (Flyway **V121** `cra_docs` + `cra_doc_sync_runs`). Reuses `CraProductRepository` + null-safe `CraNis2EvidenceService` / `CraTransparencyService` org name cues / `ObjectProvider<CraTechnicalDossierService>`. Settings Sync CRA DoC / Generate CRA DoC. Demo `samples/poc/wave146-cra-declaration-of-conformity-demo.sh`. Still **not** eIDAS/HSM / notified-body portal / PDF binary generator / ENISA submit.

**Wave 147 (shipped):** **CRA support-period expiry watch lite** — watch ACTIVE product `supportPeriodEnd` dates; raise OPEN watches when expired (CRITICAL), ≤90d (WARN), or ≤180d (INFO); digest cue via Wave 34 channels (not full lifecycle PLM SaaS / not manufacturer ERP): **`GET /compliance/cra/support-watches`**, **`/summary`**, **`/readiness`**, **`POST /evaluate`** (`forceSeed?` patch lab near/expired dates + scan ACTIVE products; `dryRun?`), **`POST /{id}/ack`**, **`POST /digest`** (`dryRun` default — fan-out `digest.cra-support-watch` or planned payload), **`POST /sync`** (`forceSeed` lab watches) (Flyway **V122** `cra_support_watches` + `cra_support_watch_sync_runs`). Reuses Wave 127/139 `CraProductEntity.supportPeriodEnd`. Continuous EU run null-safe post-snapshot evaluate via `ObjectProvider`. Settings Evaluate support watches / Support watch digest. Demo `samples/poc/wave147-cra-support-period-watch-demo.sh`. Still **not** PLM / auto customer email blasts / ERP.

**Wave 148 (shipped):** **EU grade-alert → evidence capsule seal bridge lite** — when Wave 142 alerts fire (or on demand), seal a Wave 137 evidence capsule capturing grade-drop context for sneakernet audit (not SIEM playbook SaaS / not SOAR / not eIDAS): **`GET /compliance/eu/alert-capsules`**, **`/summary`**, **`/readiness`**, **`GET /links`**, **`POST /seal`** (`alertId?`, `dryRun?` — if alertId null pick latest OPEN GRADE_DROP/SCORE_DROP; ensure signing key; seal capsuleType ALERT or EU_READINESS; persist link), **`POST /sync`** (`forceSeed` — seed alert via evaluate + seal + link), **`POST /pull-mapped`** (Flyway **V123** `eu_alert_capsule_links` + `eu_alert_capsule_sync_runs`). `EuAlertCapsuleBridgeService` uses `ObjectProvider` for Wave 142/137 to avoid circular DI. Wave 137 seal accepts optional inline `payload` for ALERT context. Settings Seal alert capsule / Sync alert-capsule bridge. Demo `samples/poc/wave148-eu-alert-capsule-bridge-demo.sh`. Still **not** SOAR / SIEM playbook / eIDAS qualified signature product.

**Wave 150 (shipped):** **NIS2 competent-authority notification pack lite** — assemble authority-facing notification evidence packs from Wave 138 NIS2 incidents (early warning / notification / final report cues) for sneakernet/email-attachment style export (not national CSIRT portal SaaS / not live ENISA/CSIRT filing / not ServiceNow SecOps): **`GET /compliance/nis2/authority-packs`**, **`/summary`**, **`/readiness`**, **`POST /sync`** (`forceSeed` — null-safe Wave 138 incident sync + seed pack shells), **`POST /generate`** (`incidentId?`, `packType?`, `dryRun?` — build pack JSON from incident timelines/SLA cues), **`GET /{id}/export`**, **`POST /{id}/deliver`** (`dryRun` default — mark DELIVERED cue, no live CSIRT submit), **`POST /pull-mapped`** (Flyway **V125** `nis2_authority_packs` + `nis2_authority_pack_sync_runs`). Reuses `Nis2IncidentNotificationService` + `Nis2IncidentRepository`. Settings Sync NIS2 authority packs / Generate NIS2 authority pack. Demo `samples/poc/wave150-nis2-authority-notification-pack-demo.sh`. Still **not** national CSIRT portal SaaS / live ENISA filing / email MTA.

**Wave 151 (shipped):** **Public CRA Declaration of Conformity (DoC) download lite** — anonymous public GET of SIGNED DoC JSON for ACTIVE products, deepening Waves 139/146 CRA transparency (not notified-body portal / not eIDAS / not legal filing SaaS): anonymous **`GET /public/cra/docs`** (published list: remoteId, productRemoteId, manufacturer, product, version, signedAt — no huge docs), **`GET …/docs/{productRemoteId}`** (full public-safe signed `documentJson`); admin **`POST /compliance/cra/public-docs/sync`** (`forceSeed` — null-safe Wave 146 sync+generate+sign + map signed DoCs for vulnscan-server + edge-gateway-fw), **`POST …/publish`** (`productRemoteId?`, `dryRun?`), **`GET …/summary`** (Flyway **V126** `cra_public_docs` + `cra_public_doc_sync_runs`). Reuses `CraDeclarationOfConformityService` + `ApiKeyAuthFilter` anonymous GET `/api/v1/public/cra/**`. Settings Sync public DoCs / Publish CRA DoC. Demo `samples/poc/wave151-cra-public-doc-demo.sh`. Still **not** notified-body portal / eIDAS qualified signature / PDF binary / legal filing SaaS.

**Wave 152 (shipped):** **DORA RoI supervisory export pack deepen lite** — authority/supervisor-facing Register of Information export packs from Wave 134 DORA RoI (CSV-ish JSON register + gap summary + optional seal cue) for sneakernet/email-attachment style export (not ESMA/ECB live filing SaaS / not full RTS spreadsheet product): **`GET /compliance/dora/supervisory-packs`**, **`/summary`**, **`/readiness`**, **`POST /sync`** (`forceSeed` — null-safe Wave 134 sync+evaluate + seed supervisory pack shells), **`POST /generate`** (`packType?` ROI_REGISTER|GAP_SUMMARY|FULL, `dryRun?`), **`GET /{id}/export`**, **`POST /{id}/deliver`** (`dryRun` default — mark DELIVERED cue, no live ESMA/ECB submit), **`POST /pull-mapped`**, optional **`POST /seal`** via `ObjectProvider` `SignedEvidenceCapsuleService` (`capsuleType` DORA) (Flyway **V127** `dora_supervisory_packs` + `dora_supervisory_pack_sync_runs`). Reuses `DoraRegisterOfInformationService` + `DoraRoiEntryRepository`. Settings Sync DORA supervisory packs / Generate DORA supervisory pack. Demo `samples/poc/wave152-dora-supervisory-export-demo.sh`. Still **not** ESMA/ECB live filing SaaS / full RTS spreadsheet product / email MTA.

**Wave 153 (shipped):** **EUVD ↔ finding enrichment bridge lite** — enrich open findings with EUVD advisory cache hits (Wave 136), persist enrichment links, expose summary for EU readiness cue (not ENISA EUVD SaaS / not full TIP / not NVD replacement): **`GET /integrations/euvd/enrichments`**, **`/summary`**, **`/readiness`**, **`GET /by-finding/{findingId}`**, **`POST /sync`** (`forceSeed` — null-safe Wave 136 cache seed + lab finding + enrich), **`POST /enrich`** (`findingId?`, `limit?`, `dryRun?` — scan OPEN findings with CVE; lookup EUVD cache; upsert MATCHED/MISS/STALE), **`POST /pull-mapped`** (Flyway **V128** `euvd_finding_enrichments` + `euvd_finding_enrichment_sync_runs`). Reuses `EuvdCatalogSyncService` via `ObjectProvider`. Settings Sync EUVD enrichments / Enrich findings with EUVD. Demo `samples/poc/wave153-euvd-finding-enrichment-demo.sh`. Still **not** ENISA EUVD SaaS / commercial TIP / NVD replacement.

**Wave 155 (shipped):** **EU Compliance Control Center deepen (Waves 146–150 surfaces)** — extend Wave 145 **`/eu-compliance`** SPA with operator actions and summary panels for DoC, support watches, alert-capsule bridge, public dossier excerpts, NIS2 authority packs (not full GRC SaaS / not notified-body portal / not ENISA filing product): **UI-only — no Flyway / no new DB tables**; reuses Wave 146 **`GET /compliance/cra/docs/summary`** + **`POST /generate`** + **`POST /{id}/sign`**, Wave 147 **`GET /compliance/cra/support-watches/summary`** + **`POST /evaluate`**, Wave 148 **`GET /compliance/eu/alert-capsules/summary`** + **`POST /seal`**, Wave 149 **`GET /compliance/cra/public-dossiers/summary`** + **`POST /sync`**, Wave 150 **`GET /compliance/nis2/authority-packs/summary`** + **`POST /generate`**. SPA toolbar append (Generate/Sign DoC cue, Evaluate support watches, Seal alert capsule, Sync public dossier excerpts, Generate NIS2 authority pack — null-safe when `PoliciesApi` helpers absent). MetricRow panel: support watches OPEN, DoC SIGNED, alert-capsule links, authority packs READY, public dossiers published. `EuComplianceControlCenterDeepenApiTest` documents readiness + DoC/support-watch summary contract. Demo `samples/poc/wave155-eu-compliance-control-center-deepen-demo.sh`. Still **not** full GRC suite / legal attestation / live ENISA submit.

**Wave 156 (shipped):** **Public CRA DoC + SBOM combined transparency index lite** — anonymous **`GET /public/cra/index`** listing ACTIVE products with published SBOM + published DoC + dossier excerpt counts; admin **`GET /compliance/cra/public-index/summary`**, **`/readiness`**, **`POST /sync`** (`forceSeed` null-safe Waves 139/143/151/149 seed+publish + persist index rows) (Flyway **V130** `cra_public_transparency_index` + `cra_public_transparency_index_sync_runs`). `CraPublicTransparencyIndexApiTest`. Settings Sync public transparency index. Demo `samples/poc/wave156-cra-public-transparency-index-demo.sh`. Still **not** notified-body portal / not ENISA registry SaaS.

**Wave 157 (shipped):** **Support-watch → notification digest deepen lite** — bridge Wave 147 watches into Wave 34 digest schedule cue (`digest.cra-support-watch`) + continuous EU hook evaluate/digest; **`GET /compliance/cra/support-watches/digest-deepen/summary`**, **`/readiness`**, **`POST /digest-deepen`**; hooks in `ContinuousDigestService` (daily/weekly) + `ContinuousEuComplianceService` (Flyway **V131** `cra_support_watch_digest_runs`). `CraSupportWatchDigestDeepenApiTest`. Settings Support-watch digest deepen. Demo `samples/poc/wave157-cra-support-watch-digest-deepen-demo.sh`. Still **not** full PLM SaaS / not manufacturer ERP.

**Wave 158 (shipped):** **EU readiness DOC + PUBLIC_TRANSPARENCY modules** — extend `EuComplianceReadinessService` with `DOC` (Wave 146 + optional Wave 151 public published cue) and `PUBLIC_TRANSPARENCY` (Wave 156 index readiness or fallback 143/151/149 heuristic); compact `summaryJson` preserved. **No new Flyway.** `EuComplianceDocTransparencyModuleApiTest`. Demo `samples/poc/wave158-eu-compliance-doc-transparency-module-demo.sh`.

**Wave 159 (shipped):** **NIS2 authority pack → evidence capsule seal bridge lite** — seal Wave 150 READY/EXPORTED packs into Wave 137 capsules (like Wave 148 alert bridge): **`GET /compliance/nis2/authority-capsules/summary`**, **`/readiness`**, **`/links`**, **`POST /seal`**, **`/sync`**, **`/pull-mapped`** (Flyway **V132** `nis2_authority_capsule_links` + `nis2_authority_capsule_sync_runs`). `Nis2AuthorityCapsuleBridgeApiTest`. Settings Sync NIS2 authority capsules. Demo `samples/poc/wave159-nis2-authority-capsule-bridge-demo.sh`. Still **not** national CSIRT portal / not live ENISA filing / not eIDAS.

**Wave 160 (shipped):** **EU Compliance Control Center deepen II (Waves 151–159 surfaces)** — extend **`/eu-compliance`** with Waves 151–159 operator actions/panels (public index, public DoCs, digest deepen, authority capsules, DOC/transparency readiness scores). **UI-only — no Flyway.** `EuComplianceControlCenterDeepen2ApiTest`. Demo `samples/poc/wave160-eu-compliance-control-center-deepen2-demo.sh`. Still **not** full GRC suite / not ENISA filing product.

**Wave 161 (shipped):** **CRA product risk-class / CE marking cue catalog lite** — Flyway **V133** `cra_risk_classes` + sync runs; `CraRiskClassCatalogService` at `/api/v1/compliance/cra/risk-classes` field `craRiskClass` (list/summary/readiness/sync/classify/pull-mapped); lab heuristics from ACTIVE CRA products (Wave 127). Optional null-safe `riskClass`/`ceMarking` on Wave 156 public index. `CraRiskClassCatalogApiTest`. Demo `samples/poc/wave161-cra-risk-class-catalog-demo.sh`. Still **not** notified-body classification SaaS / not full CRA risk-engine.

**Wave 162 (shipped):** **CVD reporter intake triage / abuse cues lite** — Flyway **V134** triage columns on `cvd_intake_submissions`; `CvdIntakeTriageService` at `/api/v1/compliance/cvd/intake/triage` field `cvdTriage` (evaluate/spam/unspam/summary); deepens Wave 144 with lab SPAM/DUPLICATE heuristics. `CvdIntakeTriageApiTest`. Demo `samples/poc/wave162-cvd-intake-triage-demo.sh`. Still **not** captcha SaaS / not HackerOne / not email MTA.

**Wave 163 (shipped):** **DORA supervisory pack → evidence capsule bridge lite** — Flyway **V135** link/sync-run tables; `DoraSupervisoryCapsuleBridgeService` at `/api/v1/compliance/dora/supervisory-capsules` field `doraCapsule` (list/summary/links/readiness/seal/sync/pull-mapped); seals Wave 152 READY/EXPORTED packs via Wave 137. `DoraSupervisoryCapsuleBridgeApiTest`. Demo `samples/poc/wave163-dora-supervisory-capsule-bridge-demo.sh`. Still **not** ESMA filing / not eIDAS / not SOAR.

**Wave 164 (shipped):** **Unified EU auditor sneakernet bundle lite** — Flyway **V136** `eu_auditor_bundles` + sync runs; `EuAuditorBundleService` at `/api/v1/compliance/eu/bundles` field `euBundle` (generate/sync/list/summary/export); assembles JSON from EU readiness + optional module summaries via ObjectProviders (never fails whole bundle). `EuAuditorBundleApiTest`. Demo `samples/poc/wave164-eu-auditor-bundle-demo.sh`. Still **not** GRC export SaaS / not eDelivery / not Stella Ops clone.

**Wave 165 (shipped):** **EU Compliance Control Center deepen III (Waves 161–164 surfaces)** — extend **`/eu-compliance`** with Waves 161–164 operator actions/panels (risk-class, intake triage, DORA capsules, auditor bundles). **UI-only — no Flyway.** `EuComplianceControlCenterDeepen3ApiTest`. Demo `samples/poc/wave165-eu-compliance-control-center-deepen3-demo.sh`. Still **not** full GRC suite / not ENISA filing product.

**Wave 166 (shipped):** **CRA public risk-class transparency lite (Flyway V137)** — publish Wave 161 ACTIVE risk-class cues anonymously via **`GET /api/v1/public/cra/risk-classes`** (+ **`/{productRemoteId}`**); admin **`POST /api/v1/compliance/cra/public-risk-classes/sync`** (`forceSeed` null-safe Wave 161 sync), **`POST …/publish`** (`productRemoteId?`, `dryRun?`), **`GET …/summary`**. Flyway **V137** `cra_public_risk_classes` + sync runs. `CraPublicRiskClassApiTest`. Settings Sync public risk-classes / Publish CRA risk-class. Demo `wave166-cra-public-risk-class-demo.sh`. Not notified-body portal / not classification SaaS.

**Wave 167 (shipped):** **EU auditor bundle → evidence capsule seal bridge lite (Flyway V138)** — `EuBundleCapsuleBridgeService` at `/api/v1/compliance/eu/bundle-capsules` (`euBundleCapsule` field): GET `/`, `/summary`, `/links`, `/readiness`; POST `/seal`, `/sync`. `EuBundleCapsuleBridgeApiTest`. Demo `wave167-eu-bundle-capsule-bridge-demo.sh`. Not eIDAS / not SOAR.

**Wave 168 (shipped):** **Continuous EU SLA operations board lite (Flyway V139)** — `EuSlaOperationsBoardService` at `/api/v1/compliance/eu/sla-board` (`euSlaBoard`): GET `/`, `/summary`, `/readiness`; POST `/refresh`; snapshots in `eu_sla_board_snapshots`. Optional hook from `ContinuousEuComplianceService`. `EuSlaOperationsBoardApiTest`. Demo `wave168-eu-sla-operations-board-demo.sh`. Not GRC CCM SaaS.

**Wave 169 (shipped):** **CSAF public advisory index deepen lite (Flyway V140)** — anonymous `GET /api/v1/public/cra/advisories` (+ `/{remoteId}`); admin `POST /api/v1/compliance/csaf/public-index/sync`. `CsafPublicAdvisoryIndexApiTest`. Demo `wave169-csaf-public-advisory-index-demo.sh`. Not ENISA EVD / not full CSAF provider network.

**Wave 170 (shipped):** **EU Compliance Control Center deepen IV (UI-only)** — extend `/eu-compliance` with Waves 166–169 actions/metrics. `EuComplianceControlCenterDeepen4ApiTest`. Demo `wave170-eu-compliance-control-center-deepen4-demo.sh`. Settings append only.

**Wave 171 (shipped):** **EU SLA board → alerts/digest bridge lite (Flyway V141)** — `EuSlaBoardAlertService` at `/api/v1/compliance/eu/sla-board/alerts` (`euSlaAlerts`): GET `/`, `/summary`, `/readiness`; POST `/evaluate` `{forceSeed?, dryRun?}`, `/{id}/ack`, `/digest` (dryRun default), `/sync` (forceSeed lab alerts). Alert types `OPEN_COUNT_RISE|CRITICAL_SLA|INTAKE_ABUSE` on `eu_sla_board_alerts` + `eu_sla_board_alert_sync_runs`. One-way hook from `EuSlaOperationsBoardService.refresh` via `ObjectProvider`. `EuSlaBoardAlertApiTest`. Demo `wave171-eu-sla-board-alerts-demo.sh`. Not PagerDuty SaaS / not SIEM.

**Wave 172 (shipped):** **CRA public manufacturer portal meta pack lite (Flyway V142)** — `CraPublicPortalMetaService` at `/api/v1/compliance/cra/portal` (`publicPortal`): POST `/sync` (`forceSeed`), GET `/summary`; anonymous `GET /api/v1/public/cra/portal` (org cues + published-artifact counts + link map + report meta link). Table `cra_public_portal_configs` + optional sync runs. `CraPublicPortalMetaApiTest`. Settings Sync CRA public portal. Demo `wave172-cra-public-portal-meta-demo.sh`. Not CMS / not notified-body portal.

**Wave 173 (shipped):** **MSSP EU scorecard → evidence capsule seal bridge lite (Flyway V143)** — `MsspEuScorecardCapsuleBridgeService` at `/api/v1/mssp/eu-scorecard-capsules` (`msspEuCapsule` field): GET `/`, `/summary`, `/links`, `/readiness`; POST `/seal` (`scorecardId?`, `dryRun?`), `/sync` (`forceSeed` null-safe Wave 154 generate + seal). Tables `mssp_eu_scorecard_capsule_links` + sync runs. `MsspEuScorecardCapsuleBridgeApiTest`. Settings Seal/Sync MSSP EU scorecard capsule. Demo `wave173-mssp-eu-scorecard-capsule-bridge-demo.sh`. Not MSSP portal SaaS / not eIDAS.

**Wave 174 (shipped):** **EU readiness historical trend board lite (Flyway V144)** — `EuReadinessTrendBoardService` at `/api/v1/compliance/eu/trends` (`euTrends`): GET `/`, `/summary`, `/readiness`, `/export`; POST `/refresh` (`forceSeed?`, `dryRun?`, `limit?`). Sparklines from Wave 135 `eu_compliance_snapshots` into `eu_readiness_trend_snapshots` (grade/score/module-gap series). `EuReadinessTrendBoardApiTest`. Demo `wave174-eu-readiness-trend-board-demo.sh`. Not BI SaaS / not GRC analytics product.

**Wave 175 (shipped):** **EU Compliance Control Center deepen V (UI-only)** — extend `/eu-compliance` with Waves 171–174 actions/metrics (SLA alerts, public portal, MSSP EU capsule, readiness trends). `EuComplianceControlCenterDeepen5ApiTest`. Demo `wave175-eu-compliance-control-center-deepen5-demo.sh`. Settings append only.

**Wave 176 (shipped):** **EU SLA board alert → evidence capsule seal bridge lite (Flyway V145)** — `EuSlaBoardAlertCapsuleBridgeService` at `/api/v1/compliance/eu/sla-board/capsules` (`euSlaCapsule`): GET `/`, `/summary`, `/readiness`, `/links`; POST `/seal` (`alertId?`, `dryRun?` — resolves an OPEN sealable Wave 171 alert and seals a Wave 137 evidence capsule), `/sync` (`forceSeed` evaluates + seals). Tables `eu_sla_board_alert_capsule_links` + sync runs. `EuSlaBoardAlertCapsuleBridgeApiTest`. Demo `wave176-eu-sla-board-alert-capsule-bridge-demo.sh`. Not SOAR / not eIDAS / not SIEM.

**Wave 177 (shipped):** **EU readiness trend → alert bridge lite (Flyway V146)** — `EuTrendAlertService` at `/api/v1/compliance/eu/trends/alerts` (`euTrendAlerts`): GET `/`, `/summary`, `/readiness`; POST `/evaluate` (`forceSeed?`, `dryRun?` — refreshes Wave 174 trend board then compares first/last grade, score, module-gap points), `/{id}/ack`, `/digest` (dryRun default true), `/sync` (forceSeed lab alerts). Alert types `TREND_GRADE_DROP|TREND_SCORE_DROP|MODULE_GAP_RISE` on `eu_trend_alerts` + `eu_trend_alert_sync_runs` (lab-seeds a gap-rise alert when the live series lacks variance). `EuTrendAlertApiTest`. Demo `wave177-eu-trend-alerts-demo.sh`. Not BI SaaS / not PagerDuty / not SIEM.

**Wave 178 (shipped):** **CRA public portal readiness trend cue lite (Flyway V147)** — `CraPublicPortalTrendCueService` at `/api/v1/compliance/cra/portal/trends` (`portalTrendCue`): GET `/summary`, `/readiness`; POST `/sync` (`forceSeed` refreshes Wave 174 trend board score series, computes `trendDirection` UP/DOWN/FLAT + `scoreDelta` + sparkline points). Public-safe `publicCue()` (no UUIDs) merged into the anonymous `GET /api/v1/public/cra/portal` (Wave 172) response as `trendDirection`/`scoreDelta`/`sparklinePoints` via `ObjectProvider`. Table `cra_public_portal_trend_cues` + sync runs. `CraPublicPortalTrendCueApiTest`. Demo `wave178-cra-public-portal-trend-cue-demo.sh`. Not public dashboard SaaS / not Grafana.

**Wave 179 (shipped):** **EU auditor bundle SLA/trend enrichment deepen lite (Flyway V148)** — `EuAuditorBundleEnrichmentService` at `/api/v1/compliance/eu/bundles/enrichment` (`euBundleEnrichment`): GET `/`, `/summary`, `/readiness`; POST `/enrich` (`bundleId?`, `forceGenerate?`, `dryRun?` — resolves/generates a Wave 164 bundle and attaches Wave 171 SLA + Wave 177 trend summaries via `ObjectProvider`), `/sync` (forceSeed evaluates SLA/trend alerts then enriches). Table `eu_auditor_bundle_enrichments` + sync runs. `EuAuditorBundleEnrichmentApiTest`. Demo `wave179-eu-auditor-bundle-enrichment-demo.sh`. Not GRC export SaaS / not eDelivery.

**Wave 180 (shipped):** **EU Compliance Control Center deepen VI (UI-only)** — extend `/eu-compliance` with Waves 176–179 actions/metrics (SLA alert-capsule seal, trend alerts, portal trend cue, bundle enrichment). `EuComplianceControlCenterDeepen6ApiTest`. Demo `wave180-eu-compliance-control-center-deepen6-demo.sh`. Settings append only.

**Wave 181/182 (shipped):** **EU article traceability registry + evidence completeness engine lite (Flyway V149)** — `EuArticleTraceabilityService` at `/api/v1/compliance/eu/articles` (`euArticles`): GET `/`, `/summary`, `/readiness`, `/export`; POST `/sync` (`forceSeed` seeds CRA Art.10/13/14/20, NIS2 Art.23, DORA Art.28/ICT controls). **Real presence heuristics** probe SBOM/DoC/CVD/NIS2 pack/DORA RoI/capsule/public portal via `ObjectProvider` and persist `PRESENT|UNSIGNED|EXPIRED|GAP` bindings; article score = weighted present/bindings (UNSIGNED=0.5). Wired into Wave 135 readiness as module `ARTICLE_TRACE`. `EuArticleTraceabilityApiTest`. Not legal opinion / not notified-body certification.

**Wave 183 (shipped):** **EU counsel-ready language pack lite** — versioned files under `policies/eu-counsel/` + classpath `policies/eu-counsel/`; `EuCounselPackService` at `/api/v1/compliance/eu/counsel-pack` (`euCounselPack`) GET `/` + `/export`. Explicit disclaimer **not legal advice**. `EuCounselPackApiTest`. Demo `wave183-eu-counsel-pack-demo.sh`.

**Wave 184 (shipped):** **External QES / trust-service handoff lite (Flyway V150)** — `EuQesHandoffService` at `/api/v1/compliance/eu/qes-handoff` (`euQesHandoff`): prepare seals a `QES_HANDOFF` capsule, attaches article-trace export + DoC `LAB_CUE` + suggested TSP fields + operator checklist; receipt stub on return. Not eIDAS QES / not TSP product. `EuQesHandoffApiTest`.

**Wave 185 (shipped):** **EU Trust Control Center deepen (UI)** — `/eu-compliance` deepen7 actions (sync article trace, download counsel pack, prepare QES handoff) + metrics. `EuTrustControlCenterApiTest`. Demo `wave185-eu-trust-control-center-demo.sh`.

**Wave 186 (shipped):** **Ed25519-signed air-gap catalog bundles (Flyway V151)** — `AirGapSignedBundleService` at `/api/v1/integrations/airgap`: **`POST …/bundle/export-signed`**, **`POST …/bundle/import-signed`**, **`GET …/bundle/signed`**. **Real crypto**: `KeyPairGenerator.getInstance("Ed25519")` session keypair, canonical JSON encoding of the manifest domain rows (object keys sorted, domains sorted by domain id, no insignificant whitespace) → SHA-256 `manifestHash` → `Signature.getInstance("Ed25519")` over the digest bytes; public key persisted per bundle as X.509 PEM so past exports stay verifiable, `keyId` = first 32 hex of SHA-256 over the encoded public key. Import recomputes the hash from the received manifest and verifies — any mutated domain row fails with HTTP 400 `signature verification failed`; `publicKeyPem` may be omitted and resolved from a stored `keyId`. `AirGapSignedBundleApiTest`. Demo `wave186-airgap-signed-bundle-demo.sh`. Session-key transfer-integrity kit — **not** an HSM / code-signing SaaS / Sigstore replacement.

**Wave 187 (shipped):** **Air-gap catalog freshness SLA (Flyway V151)** — `airgap_domain_states` gains `last_verified_at` / `max_age_days` (default 7) / `freshness_status`. A successful `bundle/sync` domain stamps `lastVerifiedAt=now`, `freshnessStatus=FRESH`; **`GET /api/v1/integrations/airgap/freshness`** recomputes per-domain `ageHours` from the clock and returns `FRESH` inside the window, `STALE` past `maxAgeDays`, `MISSING` when never verified, plus `freshCount`/`openStaleCount`/`missingCount`/`oldestVerifiedAt` and persists the recomputed status back. `AirGapFreshnessApiTest` (sync → FRESH; age the row 30 days → STALE). Demo `wave187-airgap-freshness-demo.sh`. Clock-based staleness — **not** a signed timestamp authority.

**Wave 188 (shipped):** **Air-gap dark-site readiness lite** — `AirGapDarkSiteService`: **`GET …/dark-site/plan`** (live probes → `steps[{id,title,action,ready,observed}]` + `readyCount`/`blockedCount`) and **`POST …/dark-site/validate`** (executes each check → `stepResults[{id,ok,detail}]` + `overallPass`). Checks are real: Ed25519 sign+verify round-trip, catalog appliance domain probe, freshness SLA recompute, warehouse directory create/write/delete probe. Operator runbook `docs/airgap-dark-site.md`. `AirGapDarkSiteApiTest`. Demo `wave188-airgap-dark-site-demo.sh`. Operator checks — **not** an accreditation / certification.

**Wave 189 (shipped):** **Signed air-gap bundle warehouse lite (Flyway V152)** — `AirGapWarehouseService` over `vulnscan.airgap.warehouse-dir` (default `${java.io.tmpdir}/vulnscan-airgap-warehouse`): **`POST …/warehouse/store`** (writes the signed bundle JSON to disk, persists `airgap_warehouse_entries`, deactivates the previous entry), **`GET …/warehouse/list`**, **`GET …/warehouse/diff`** (active vs previous hash + `domainCountDelta` + `rollbackAvailable`), **`POST …/warehouse/rollback`** (`dryRun` default **true** → re-verifies the stored file's signature only; `dryRun:false` → re-imports it through `importSigned` and flips the active entry back). A warehouse file tampered with on disk cannot be reapplied. `AirGapWarehouseApiTest`. Demo `wave189-airgap-warehouse-demo.sh`. Local filesystem retention — **not** a cloud blob store.

**Wave 190 (shipped):** **Air-gap Control Center deepen (UI + contract)** — Settings actions for signed export/re-import, freshness SLA, dark-site validate and warehouse store/diff/rollback dry-run over the Wave 186–189 client helpers. `AirGapControlCenterDeepenApiTest` pins freshness + dark-site plan + signed export to one appliance surface. Demo `wave190-airgap-control-center-deepen-demo.sh`.

**Wave 191 (shipped):** **EU golden path orchestrator lite (Flyway V153)** — `EuGoldenPathService` at `/api/v1/compliance/eu/path` (wrapper `euPath`) sequences the Wave 127–190 EU services into one fixed six-step path: `ONBOARD_PRODUCT` → `READINESS_GRADE` → `CLOSE_SLA_CVD` → `AUTHORITY_PACK` → `SEAL_CAPSULE` → `PUBLIC_TRANSPARENCY`. Every step is a **real orchestration**, resolved through `ObjectProvider` so a missing module degrades to `SKIPPED` instead of failing: `ONBOARD_PRODUCT` runs `CraNis2EvidenceService.syncProducts` + `syncObligations` + `evaluateObligations` (records `products`, `obligationsMet`, `craScorePercent`), `READINESS_GRADE` runs `EuComplianceReadinessService.sync` + `snapshot(dryRun=false)` and **fails the step unless a live `scorePercent` comes back**, `CLOSE_SLA_CVD` runs `EuSlaBoardAlertService.evaluate` and `CvdDisclosureService.syncCases` and records the resulting open counts, `AUTHORITY_PACK` seeds NIS2 incidents then runs `Nis2AuthorityNotificationPackService.generatePack(FULL)` (falling back to `DoraSupervisoryExportService`), `SEAL_CAPSULE` runs `SignedEvidenceCapsuleService.ensureKey` + `seal(EU_READINESS)` and keeps the Ed25519 `payloadHash`/`signatureAlg`, `PUBLIC_TRANSPARENCY` runs `CraPublicPortalMetaService.sync` + `CraPublicTransparencyIndexService.sync`. **`GET …/path/status`** returns the current run — or synthesizes one from live readiness when nothing has run yet — with a concrete `nextAction` such as `POST /advance to run READINESS_GRADE`. **`POST …/path/advance`** defaults to `dryRun:true` (plans the next step and names the service it would call, persisting nothing); `dryRun:false` executes the next incomplete step (or a named `step`), writes `eu_golden_path_step_results`, and moves `eu_golden_path_runs.current_step`/`status`/`next_action` forward. Also **`GET …/path/summary`** and **`GET …/path/readiness`**. Not a GRC workflow engine / **not** a notified-body certification product / **not** an ENISA filing SaaS.

**Wave 192 (shipped):** **EU Compliance journey UI** — `/eu-compliance` leads with the golden path: a VulnScan-branded hero showing the live grade and a single **Next action** button calling `euPathAdvance({dryRun:false})`, a **Preview (dry-run)** button, and a golden path table rendering each step's persisted evidence (products, score, open counts, pack count, capsule hash, transparency score). The Waves 146–190 deepen actions and metric panels are **not removed** — they collapse into `Collapsible` sections below the journey so evaluators see one path first and the full surface on demand.

**Wave 193 (shipped):** **EU week-ops digest** — **`POST /api/v1/compliance/eu/path/weekly-digest`** (`dryRun` default **true**) aggregates **live** counts, not stored cues: `EuSlaBoardAlertService.summary.open`, `EuTrendAlertService.summary.open`, `EuArticleTraceabilityService.readiness.gapCount` and `AirGapCatalogApplianceService.freshness.openStaleCount`, plus the number of golden path steps still open. It reports the originating method per count in `sources`, builds a narrative string, and on `dryRun:false` fans the payload out through `NotificationChannelService` as `digest.eu-golden-path`. Not PagerDuty / not a SIEM.

**Wave 194 (shipped):** **EU evaluator brief** — **`GET /api/v1/compliance/eu/path/evaluator-brief`** merges `LeadershipScorecardService.honestGaps()` (declared non-goals, returned as both `honestGaps` and `gaps`) with the live golden path status and the `EuArticleTraceabilityService` article score into one narrative. Evaluator narrative only — self-reported readiness against a lab dataset, **not** an analyst rating, **not** a Gartner Magic Quadrant placement, **not** a certification.

**Wave 195 (shipped):** **EU golden path contract + demo** — `EuGoldenPathApiTest` walks status → dry-run plan (asserting nothing persisted) → six live advances, asserting `completedSteps` strictly increases on every `advance(dryRun:false)` and that each persisted `result_json` carries non-cue fields (`obligationsEvaluated`, a non-zero `scorePercent`, numeric `openCounts`, `packsGenerated`, a 64-hex `payloadHash`, `transparencyScorePercent`), then pins the week-ops digest's numeric live counts and the evaluator brief's honest gaps. Demo `wave195-eu-golden-path-demo.sh`.

**Wave 196 (shipped):** **Tenant access guardrails harden** — `TenantAccessGuard` fail-closed cross-tenant reads for EU/MSSP/capsule paths when `X-Tenant-Id` is set; unscoped ops still see all. `TenantAccessGuardApiTest`. Not encrypted multi-tenant SaaS isolation.

**Wave 197 (shipped):** **Per-tenant crypto envelope lite (Flyway V155)** — `TenantCryptoEnvelopeService` AES-256-GCM envelopes for counsel/exports/handoffs; KEK from `vulnscan.tenant.kek` / `VULNSCAN_TENANT_KEK`. Foreign `keyId` denies with “does not belong to tenant”. `TenantCryptoEnvelopeApiTest`. Not eIDAS / not DB TDE.

**Wave 198 (shipped):** **MSSP portal lite (Flyway V156)** — `MsspPortalService` at `/api/v1/mssp/portal` (`msspPortal`): customers/summary/readiness composing live scorecard, readiness, capsule link, open SLA per customer tenant. UI `/mssp`. `MsspPortalApiTest`. Not full MSSP portal SaaS.

**Wave 199 (shipped):** **MSSP customer evidence handoff** — `POST /mssp/portal/handoff` builds stable SHA-256 section hashes (volatility-stripped) + optional customer-tenant envelope. Demo `wave198-mssp-portal-demo.sh`.

**Wave 200 (shipped):** **MSSP tenancy contract suite** — capsule `pull-mapped` seals all READY scorecards; portal + guard + envelope tests green. Cross-tenant negative coverage in `MsspPortalApiTest` / `TenantAccessGuardApiTest`.

**Wave 201 (shipped):** **Reference deployment kit** — `samples/reference/{manufacturer,mssp,dora-fi}/` + `docs/REFERENCE_DEPLOY.md` with acceptance thresholds.

**Wave 202 (shipped):** **Anonymized evaluator evidence pack** — `POST /api/v1/compliance/eu/path/reference-export` redacts tenant/org/email UUIDs. `EuReferenceExportApiTest`. Demo `wave202-eu-reference-export-demo.sh`.

**Wave 203 (shipped):** **EU leadership proof dashboard** — `EuLeadershipProofService` at `/api/v1/compliance/eu/proof` (`euProof`): path completion %, article coverage %, air-gap freshness, MSSP isolation self-test. UI `/eu-compliance/proof`. `EuLeadershipProofApiTest`. Demo `wave203-eu-leadership-proof-demo.sh`. Not a Gartner MQ claim.

**Wave 204 (shipped):** **Proof history snapshots (Flyway V157)** — `POST /proof/snapshot`, `GET /proof/history` persist composite grade/score + path/article/air-gap cues. Not a time-series SaaS.

**Wave 205 (shipped):** **Reference threshold gate** — `GET|POST /proof/gate?role=` compares live proof to `samples/reference/{manufacturer,mssp,dora-fi}/expected-thresholds.json` (embedded). Returns pass/failures/checks.

**Wave 206 (shipped):** **Proof → evidence capsule seal bridge** — `POST /proof/capsules/seal|sync`, links + sync runs on V157. Capsule type `PROOF`. Not SOAR / not eIDAS.

**Wave 207 (shipped):** **Proof grade-drop alerts + digest** — `POST /proof/alerts/evaluate` (forceSeed A→C), ack, digest (`digest.eu-proof`), sync. Alert types `PROOF_GRADE_DROP` / `PROOF_SCORE_DROP` / `THRESHOLD_FAIL`. Not PagerDuty SaaS.

**Wave 208 (shipped):** **Proof Control Center deepen VIII** — `/summary` + `/readiness` rollups; UI deepen VIII on `/eu-compliance` + enriched `/eu-compliance/proof`. `EuLeadershipProofOpsApiTest`. Demo `wave204-208-eu-leadership-proof-ops-demo.sh`.

**Wave 209 (shipped):** **Article evidence content-hash bindings (Flyway V158)** — PRESENT bindings pin `evidenceContentHash` (capsule `payloadHash` preferred, else canonical SHA-256); readiness scores PRESENT+hash=1.0, PRESENT-nohash=0.5. Summary exposes `bindingsHashed`.

**Wave 210 (shipped):** **Air-gap operator trust roots** — durable allowlisted staging `keyId`+PEM; signed import rejects non-allowlisted keys when roots exist; `pin-session` + transfer receipts (`export→warehouse`). Not HSM / not Rekor.

**Wave 211 (shipped):** **Golden path v2 (8 steps)** — inserts `ARTICLE_BIND` + `AIRGAP_FRESH` into the fixed path; UI journey + `EuGoldenPathApiTest` assert 8-step completion.

**Wave 212 (shipped):** **MSSP isolation drill** — `POST /mssp/portal/isolation-drill` runs live guard + envelope foreign-`keyId` deny + article cross-tenant negatives; proof board prefers latest drill over synthetic UUID self-test.

**Wave 213 (shipped):** **Reference acceptance pack** — `POST /proof/reference-acceptance` composes gate + path + hashed bindings + air-gap GREEN + isolation; reference `golden-path.sh` runs the dual-host cues. `EuLeadershipHardenApiTest`. Demo `wave209-213-eu-leadership-harden-demo.sh`.

**Wave 214 (shipped):** **QES return receipt** — `POST /qes-handoff/{id}/mark-sent` → `POST …/return` with `returnedHash` vs sealed `capsuleHash` (`hashMatch`); statuses `SENT`/`RETURNED`. Not eIDAS / not TSP product. `EuQesHandoffApiTest`.

**Wave 215 (shipped):** **Offline capsule verify** — `POST /capsules/verify` accepts inline `publicKeyPem` + `payloadHash`/`signature` (`mode=offline-pem`) for sneakernet laptops without DB keys. Not HSM / not Rekor. `SignedEvidenceCapsuleApiTest`.

**Wave 216 (shipped):** **Gate fidelity** — threshold gate enforces `minBindingsHashed` and MSSP `requirePortalCustomers`; QES prepare prefers live DoC cue (`DOC_SIGNED`/`DOC_DRAFT`) over `LAB_CUE`. Samples `expected-thresholds.json` updated.

**Wave 217 (shipped):** **Week-ops isolation cue** — golden-path weekly digest adds `isolationDrillOpen` / age hours (stale after 7d); proof board exposes `msspIsolationDrillAgeHours`. `EuGoldenPathApiTest`.

**Wave 218 (shipped):** **Role kit parity** — `samples/reference/{mssp,dora-fi}/golden-path.sh` match manufacturer thickness (articles, air-gap pin, 8 steps, drill, gate, acceptance, share).

**Wave 219 (shipped):** **Dual-host air-gap kit** — `samples/reference/airgap-dual-host/` export → pin/receipt → dark import + non-allowlisted deny fails closed.

**Wave 220 (shipped):** **Evaluator share pack** — `POST /proof/evaluator-share` composes reference-acceptance + anonymized export + counsel excerpt; persists `eu_evaluator_share_runs` (Flyway **V159**).

**Waves 221–223 (shipped):** **UX wiring** — `/eu-compliance/proof` acceptance + share + bindingsHashed; `/mssp` isolation drill; Settings air-gap trust pin + receipt; journey deepen VIII through 220. Demo `wave214-223-eu-leadership-closeout-demo.sh`.

**Wave 224 (shipped):** **MSSP scoped demo identity** — portal `scoped`/`scopeCue` when `tenantId` null; `samples/reference/mssp/scoped-identity.sh`. Not full MSSP SaaS.

**Wave 225 (shipped):** **QES return UI** — journey deepen VII mark-sent / record-return over live packs.

**Wave 226 (shipped):** **Offline capsule-verify kit** — `samples/poc/capsule-verify.sh` + Settings “Verify capsule (offline PEM)”.

**Wave 227 (shipped):** **Evaluator share history** — `GET /proof/evaluator-shares`; proof board history strip.

**Wave 228 (shipped):** **Role-flavored next-action** — `GET /path/status?role=mssp|dora-fi|manufacturer` cues (same 8 steps).

**Wave 229 (shipped):** **Continuous EU week-ops** — weekly digest adds acceptance freshness; continuous digests fan EU week-ops on weekly kind.

**Wave 230 (shipped):** **GTM docs** — `REFERENCE_DEPLOY.md` through 230; demo `wave224-230-eu-leadership-polish-demo.sh`.

**Wave 231 (shipped):** **Journey role selector** — `/eu-compliance` wires `GET /path/status?role=` for manufacturer/mssp/dora-fi next-action cues.

**Wave 232 (shipped):** **Proof acceptance freshness** — proof board exposes `acceptancePass` / `acceptanceAgeHours` / `acceptanceOpen` (7-day window).

**Wave 233 (shipped):** **MSSP tenant fail-closed lite** — handoff always requires tenant; `vulnscan.mssp.require-tenant=true` also gates isolation-drill. Not full MSSP SaaS.

**Wave 234 (shipped):** **Pure-local capsule-verify** — `capsule-verify.sh --local` Ed25519 verify without HTTP.

**Wave 235 (shipped):** **Role kit curl parity** — reference `golden-path.sh` includes status?role, share history, scoped-identity (MSSP), enriched share.

**Wave 236 (shipped):** **Evaluator share enrich** — pack includes `qesReturn` + `airGapReceipt` excerpts.

**Wave 237 (shipped):** **Docs + HonestGaps** — airgap-dark-site dual-host link; EU sovereign honest gaps; demo `wave231-237-eu-leadership-hardening-demo.sh`.

**Wave 238 (shipped):** **Evaluator share history detail** — `GET /proof/evaluator-shares` surfaces `detail_json` QES/receipt/counsel cues; `SHARE_WAVE=238`.

**Wave 239 (shipped):** **Gate acceptance freshness** — `requireAcceptanceFresh` / `maxAcceptanceAgeHours` (+ manufacturer `requireAirGapReceipt`); bootstrap allows first acceptance.

**Wave 240 (shipped):** **Week-ops QES + share cues** — digest `qesReturnOpen` / `evaluatorShareOpen`; continuous digests fan both; journey toast includes them.

**Wave 241 (shipped):** **Settings `--local` tip + MSSP fail-closed cue** — Settings offline PEM tip for `capsule-verify.sh --local`; MSSP portal shows `requireTenant`.

**Wave 242 (shipped):** **Deepen VIII through 242** — journey/proof UI acceptance freshness + share history QES/receipt chips.

**Wave 243 (shipped):** **Reference kit curl parity** — acceptance-before-gate; share history detail jq; week-ops; manufacturer `--local` verify cue.

**Wave 244 (shipped):** **Docs + HonestGaps polish** — `GATE_ACCEPTANCE_FRESHNESS` honest gap; demo `wave238-244-eu-leadership-polish-demo.sh`.

**Wave 245 (shipped):** **Share wave unify** — POST evaluator-share emits `SHARE_WAVE` (248) matching GET history.

**Wave 246 (shipped):** **Proof board QES/receipt** — `GET /proof` includes `qesReturn` + `airGapReceipt` excerpts (`PROOF_WAVE=246`).

**Wave 247 (shipped):** **Gate live metrics UI** — proof gate MetricRow shows acceptance freshness + receipt; ProofOps asserts wave 239.

**Wave 248 (shipped):** **Share history age/stale** — `ageHours` + `shareOpen` (7-day) on evaluator-shares items.

**Wave 249 (shipped):** **Week-ops age fan-out** — digest/toast/continuous `euWeekOps` include isolation/acceptance/share age hours.

**Wave 250 (shipped):** **Journey counsel/QES cues** — manufacturer nextAction mentions counsel pack + QES prepare; deepen VIII `acceptanceOpen` + QES/receipt.

**Wave 251 (shipped):** **Docs + HonestGaps + demo** — threshold table parity; `PROOF_QES_RECEIPT_LITE`; demo `wave245-251-eu-leadership-polish-demo.sh`.

**Wave 252 (shipped):** **Acceptance self-refresh** — `gate(..., refreshingAcceptance=true)` from reference-acceptance so stale/failed prior runs do not block recovery.

**Wave 253 (shipped):** **Proof ops wave labels** — `summary().opsWave` + `readiness().wave` track `PROOF_WAVE`.

**Wave 254 (shipped):** **Proof page QES + gate refresh** — Prepare/mark-sent/return on `/eu-compliance/proof`; Refresh gate; shareOpen stale tone.

**Wave 255 (shipped):** **MSSP drill age** — `latestIsolationDrill` exposes `ageHours` / `drillOpen`; portal UI shows them.

**Wave 256 (shipped):** **Week-ops close** — `POST /path/week-ops-close` (isolation → acceptance → share); journey hero role/nextAction + close button.

**Wave 257 (shipped):** **Threshold JSON parity test** — `EuReferenceThresholdParityTest` pins `samples/reference/*/expected-thresholds.json` to gate thresholds.

**Wave 258 (shipped):** **Docs + QES curls + demo** — `REFERENCE_DEPLOY` QES curls; demo `wave252-258-eu-leadership-polish-demo.sh`.

**Wave 259 (shipped):** **Week-ops close live UI** — journey hero persist button (`dryRun:false`) alongside preview.

**Wave 260 (shipped):** **Acceptance dedupe in close** — `evaluatorShare(skipAcceptance)` reuses the close acceptance map (one write).

**Wave 261 (shipped):** **Proof counsel + `--local` tip** — counsel export button + `counselPackHref` / `offlineVerifyCue` on proof board.

**Wave 262 (shipped):** **Gate failures export** — Copy failures + Download failures.json on proof gate panel.

**Wave 263 (shipped):** **Close embeds path status** — `weekOpsClose` returns `path` with role-flavored `nextAction` (`wave` 263).

**Wave 264 (shipped):** **Digest close cue** — weekly narrative + continuous `weekOpsCloseHint`; kits curl close dry-run.

**Wave 265 (shipped):** **Docs + HonestGaps + demo** — `WEEK_OPS_CLOSE_LITE`; deepen VIII through 265; demo `wave259-265-eu-leadership-polish-demo.sh`.

**Wave 266 (shipped):** **Live week-ops close API** — persist test + envelope `shareWave` / `skipAcceptance` (`wave` 266).

**Wave 267 (shipped):** **Share history skipAcceptance** — persist cue in `detail_json`; history list + UI chip.

**Wave 268 (shipped):** **Close reload + deepen metrics** — after persist close, reload proof/shares; deepen VIII last-close cues.

**Wave 269 (shipped):** **Proof subtitle + clipboard fallback** — Waves 203–272 subtitle; `textarea`/`execCommand` copy fallback.

**Wave 270 (shipped):** **Continuous digest close hint** — `euWeekOps.weekOpsCloseHint` asserted on `POST /digests/run-scheduled?kind=weekly`.

**Wave 271 (shipped):** **Kit digest labels** — reference kits echo Wave 264; `REFERENCE_DEPLOY` Run notes `--local`.

**Wave 272 (shipped):** **Docs + demo** — deepen VIII through 272; demo `wave266-272-eu-leadership-polish-demo.sh`.

**Wave 273 (shipped):** **Path-complete → week-ops-close** — role nextAction names `POST /path/week-ops-close` after 8 steps.

**Wave 274 (shipped):** **Digest weekOpsCloseHint** — weekly path digest wave 274 + structured hint (continuous parity).

**Wave 275 (shipped):** **Proof-page week-ops close** — preview + persist on `/eu-compliance/proof`.

**Wave 276 (shipped):** **Durable lastCloseShare** — proof summary derives skipAcceptance close cue from share history.

**Wave 277 (shipped):** **Copy cues + dry-run deepen** — offline/counsel Copy buttons; journey dry-run populates last-close preview.

**Wave 278 (shipped):** **Kit + REFERENCE_DEPLOY envelope** — shareWave/skipAcceptance/weekOpsCloseHint jq; live-close note.

**Wave 279 (shipped):** **Docs + HonestGaps + demo** — `PATH_COMPLETE_WEEK_OPS_LITE`; deepen VIII through 279; demo `wave273-279-eu-leadership-polish-demo.sh`.

**Wave 280 (shipped):** **Public CVD reporter status lite** — opaque `trackingToken` on live submit (SHA-256 hash in `detail` JSON); `GET /api/v1/public/cra/report/status?token=` returns redacted status/triage/SLA cues only.

**Wave 281 (shipped):** **DORA ICT concentration board lite** — `GET /api/v1/compliance/dora/roi/concentration` provider roll-up with weighted `concentrationScore`; embedded in supervisory export when RoI service available.

**Wave 282 (shipped):** **Counsel gap-brief lite** — `POST /api/v1/compliance/eu/counsel-pack/gap-brief` memo for articles with live evidence gaps; disclaimer not legal advice.

**Wave 283 (shipped):** **QES DoC attach lite** — QES handoff `prepare` adds `docExportHash` + `docAttach` when signed DoC exists; honest no-eIDAS cue retained.

**Wave 284 (shipped):** **CRA support-period ICS** — `GET /api/v1/public/cra/support-periods.ics` + `Calendar:` line in `security.txt`.

**Wave 285 (shipped):** **NIS2 entity registry lite** — in-memory per-tenant registry at `/api/v1/compliance/nis2/entities`; excerpt in authority packs.

**Wave 286 (shipped):** **Capsule verify-batch + custody + HonestGaps + docs + demo** — `POST /capsules/verify-batch`, `GET /capsules/{id}/custody`; six new honest-gap codes; demo `wave280-286-eu-niche-ops-demo.sh`.

**Wave 287 (shipped):** **Multi-lang counsel + public CRA portal i18n** — `?lang=de|fr|nl` on counsel pack/export/gap-brief; missing MD stubs (CRA-Art11, NIS2-Art21, DORA-Art5); public portal tagline + CVD status localized message.

**Wave 288 (shipped):** **NIS2 Art.21 measures library lite** — in-memory measures at `/api/v1/compliance/nis2/art21/measures`; seeded into article traceability.

**Wave 289 (shipped):** **DORA TLPT / ICT-incident packs** — `TLPT` and `ICT_INCIDENT` pack types in supervisory export; campaign/incident dossier shells.

**Wave 290 (shipped):** **CRA product-line Annex VII rollup lite** — `/api/v1/compliance/cra/product-lines` groups by `productLine` in rawJson.

**Wave 291 (shipped):** **Scheduled week-ops close preview + counsel gap digest** — weekly digest embeds `weekOpsClosePreview` (dry-run) and `counselGapBrief`.

**Wave 292 (shipped):** **NIS2 entity × Art.21 coverage board** — matrix at `/api/v1/compliance/nis2/art21/coverage`; excerpt in authority packs.

**Wave 293 (shipped):** **HonestGaps + docs + demo** — six new honest-gap codes; demo `wave287-293-eu-niche-leadership-demo.sh`.

**Wave 294 (shipped):** **Kubescape evaluate lite + Art.21 evidence bridge** — catalog-heuristic evaluate at `/api/v1/integrations/kubescape/evaluate`; failed controls → Art.21 measures at `/api/v1/compliance/nis2/art21/evidence/from-kubescape`.

**Wave 295 (shipped):** **KICS evaluate lite + CRA Art.13 design tags** — seed IaC evaluate at `/api/v1/integrations/kics/evaluate`; design tags at `/api/v1/compliance/cra/design-tags/from-kics`.

**Wave 296 (shipped):** **Gatekeeper ConstraintTemplate evaluate lite** — offline pod/policy evaluate at `/api/v1/integrations/gatekeeper/evaluate` with NIS2-Art21 ACCESS_CONTROL tags.

**Wave 297 (shipped):** **Falco → NIS2 Art.23 early-warning cue** — draft early-warning pack at `/api/v1/compliance/nis2/incidents/from-falco`; dryRun default true.

**Wave 298 (shipped):** **Syft/OSV SBOM freshness gate** — CRA public SBOM age check at `/api/v1/compliance/cra/public-sboms/freshness-gate`.

**Wave 299 (shipped):** **Cosign attest bind → DoC/capsule cue** — provenance hash bind at `/api/v1/compliance/cra/doc/cosign-bind`.

**Wave 300 (shipped):** **HonestGaps + docs + demo** — six new honest-gap codes; demo `wave294-300-eu-oss-bridge-demo.sh`; OSS vs Wiz/Falcon niche section.

**Wave 301 (shipped):** **Prowler evaluate lite** — catalog-heuristic CSPM evaluate at `/api/v1/integrations/prowler/evaluate`.

**Wave 302 (shipped):** **Prowler → DORA concentration bridge** — `POST …/dora/roi/concentration/from-prowler` overlays `prowlerEvidence` on concentration board.

**Wave 303 (shipped):** **SARIF merge board lite** — `/api/v1/aspm/sarif-merge` multi-scanner fingerprint merge (DefectDojo-style, not SaaS).

**Wave 304 (shipped):** **EU article tags on merge board** — CRA/NIS2/DORA tags via `POST …/tag-articles`.

**Wave 305 (shipped):** **Sovereign air-gap offline pack** — Trivy/Grype + EU counsel digests at `/api/v1/integrations/airgap/sovereign-pack`.

**Wave 306 (shipped):** **EU evidence gap CI gate** — `POST …/eu/evidence-gap-gate/evaluate`; optional `euEvidenceGate` on CI decorate.

**Wave 307 (shipped):** **HonestGaps + docs + demo** — six new codes; demo `wave301-307-eu-oss-evidence-bridge-demo.sh`.

**Wave 308 (shipped):** **Prowler → NIS2 Art.21 evidence bridge** — failed CSPM checks → Art.21 measures at `POST …/art21/evidence/from-prowler` (parity with Kubescape Wave 294).

**Wave 309 (shipped):** **SARIF merge → counsel/authority excerpt** — `GET …/aspm/sarif-merge/excerpt`; gap-brief `sarifMergeGaps`; authority pack `sarifMergeExcerpt`.

**Wave 310 (shipped):** **GitLab EU evidence-gate sample + gate SARIF EU tags** — `samples/ci/gitlab-ci/vulnscan-eu-evidence-gate.yml`; `properties.euArticleTags` on gate SARIF findings.

**Wave 311 (shipped):** **Trivy + Grype evaluate lite** — catalog-heuristic evaluate at `/api/v1/integrations/trivy/evaluate` and `…/grype/evaluate`.

**Wave 312 (shipped):** **Public CRA portal SBOM freshness cue** — anonymous portal embeds `sbomFreshness` / `sbomAgeHours` / `sbomRecommendRescan`.

**Wave 313 (shipped):** **Week-ops digest SARIF + evidence-gate embeds** — `weeklyDigest` + continuous weekly digest carry `sarifMergeSummary` / `euEvidenceGateSummary`.

**Wave 314 (shipped):** **HonestGaps + docs + demo** — six new codes; demo `wave308-314-eu-oss-evidence-deepen-demo.sh`.

**Wave 315 (shipped):** **Checkov evaluate lite → CRA Art.13** — `POST …/checkov/evaluate` + `…/design-tags/from-checkov`.

**Wave 316 (shipped):** **Semgrep evaluate lite → CRA Art.13** — `POST …/semgrep/evaluate` + `…/design-tags/from-semgrep`.

**Wave 317 (shipped):** **kube-bench evaluate → NIS2 Art.21** — `POST …/kube-bench/evaluate` + `…/art21/evidence/from-kube-bench`.

**Wave 318 (shipped):** **Evidence-gate SARIF tag fail dimension** — `failOn:["SARIF"]` / `EU_TAGS` with `maxUntagged` / `minTagged` / `requireArticles`.

**Wave 319 (shipped):** **Cosign + Syft evaluate + SBOM attest deepen** — evaluate endpoints + `POST …/cra/sbom-attest` provenance hash cue.

**Wave 320 (shipped):** **SARIF → DefectDojo export + MSSP counsel share** — `GET …/sarif-merge/export?format=defectdojo`; `POST …/mssp/portal/customers/{id}/counsel-share`.

**Wave 321 (shipped):** **HonestGaps + docs + demo** — six new codes; demo `wave315-321-eu-oss-evidence-deepen2-demo.sh`.

**Wave 322 (shipped):** **Trivy → CRA Art.20 evidence** — `POST …/art20/evidence/from-trivy` maps failed advisories onto `CRA-Art20-sbom` obligations.

**Wave 323 (shipped):** **Grype → CRA Art.20 evidence** — `POST …/art20/evidence/from-grype` (parity with 322).

**Wave 324 (shipped):** **Gatekeeper → NIS2 Art.21 evidence** — `POST …/art21/evidence/from-gatekeeper`.

**Wave 325 (shipped):** **Kyverno evaluate + Art.21 bridge** — `POST …/kyverno/evaluate` + `…/from-kyverno`.

**Wave 326 (shipped):** **Hadolint evaluate → CRA Art.13** — `POST …/hadolint/evaluate` + `…/design-tags/from-hadolint`.

**Wave 327 (shipped):** **Dockle evaluate → CRA Art.13** — `POST …/dockle/evaluate` + `…/design-tags/from-dockle`.

**Wave 328 (shipped):** **HonestGaps + docs + demo** — six new codes; demo `wave322-328-eu-oss-evidence-deepen3-demo.sh`.

**Wave 329 (shipped):** **Terrascan evaluate → CRA Art.13** — `POST …/terrascan/evaluate` + `…/design-tags/from-terrascan`.

**Wave 330 (shipped):** **tfsec evaluate → CRA Art.13** — `POST …/tfsec/evaluate` + `…/design-tags/from-tfsec`.

**Wave 331 (shipped):** **Gitleaks evaluate → CRA Art.13** — `POST …/gitleaks/evaluate` + `…/design-tags/from-gitleaks`.

**Wave 332 (shipped):** **Evidence-gate Art.20/SCA fail dimension** — `failOn:["ART20"]` / `SCA` with `minArt20Evidence`.

**Wave 333 (shipped):** **Nuclei → NIS2 Art.23 early-warning** — `POST …/nis2/incidents/from-nuclei` (Falco Wave 297 peer).

**Wave 334 (shipped):** **TruffleHog evaluate → CRA Art.13** — `POST …/trufflehog/evaluate` + `…/design-tags/from-trufflehog`.

**Wave 335 (shipped):** **HonestGaps + docs + demo** — six new codes; demo `wave329-335-eu-oss-evidence-deepen4-demo.sh`.

**Wave 336 (shipped):** **kube-hunter evaluate → NIS2 Art.21** — `POST …/kube-hunter/evaluate` + `…/art21/evidence/from-kube-hunter`.

**Wave 337 (shipped):** **osquery evaluate → NIS2 Art.21** — `POST …/osquery/evaluate` + `…/art21/evidence/from-osquery`.

**Wave 338 (shipped):** **Wazuh → NIS2 Art.23 early-warning** — `POST …/nis2/incidents/from-wazuh`.

**Wave 339 (shipped):** **Evidence-gate Art.21 fail dimension** — `failOn:["ART21"]` / `MEASURES` with `minArt21Present`.

**Wave 340 (shipped):** **Falco evaluate → NIS2 Art.21** — `POST …/falco/evaluate` + `…/art21/evidence/from-falco`.

**Wave 341 (shipped):** **OpenVEX evaluate → CRA Art.20** — `POST …/openvex/evaluate` + `…/art20/evidence/from-openvex`.

**Wave 342 (shipped):** **HonestGaps + docs + demo** — six new codes; demo `wave336-342-eu-oss-evidence-deepen5-demo.sh`.

**Wave 343 (shipped):** **Auto-resolve fixed findings on reimport** — `POST /api/v1/findings/auto-resolve` (fingerprint FIXED + reopen; SecObserve/DefectDojo deepen).

**Wave 344 (shipped):** **Accepted-risk expiry + reopen** — `POST /api/v1/suppressions/expire-and-reopen` (expire-sweep then reopen ACCEPTED by fingerprint).

**Wave 345 (shipped):** **Branch/version scoped findings** — `POST /api/v1/findings/by-scope` + `POST /api/v1/scans/{id}/scope` (optionsJson `branch`/`projectVersion`).

**Wave 346 (shipped):** **OpenVEX author from finding** — `POST /api/v1/vex/author` (statement cue + optional suppression/accept).

**Wave 347 (shipped):** **BOM delta alerts** — `POST /api/v1/sboms/delta-alert/evaluate` + `GET …/delta-alert/recent` (threshold on SbomDiff).

**Wave 348 (shipped):** **Universal import parser SPI v1** — `GET /api/v1/imports/parsers` + `useSpi=true` on import scan (10 built-in formats).

**Wave 349 (shipped):** **HonestGaps + Findings UI + docs + demo** — six ASPM Phase 0 codes; demo `wave343-349-aspm-parity-phase0-demo.sh`.

**Wave 350 (shipped):** **Continuous BOM inventory + SPDX export lite** — `POST /api/v1/sboms/inventory` + `GET /api/v1/sboms/{id}/export/spdx`.

**Wave 351 (shipped):** **VDR export lite** — `POST /api/v1/compliance/vdr/export` (finding-derived CRA Art.20/Art.11 cue).

**Wave 352 (shipped):** **CSAF VEX I/O lite** — `POST /api/v1/vex/csaf/import|export` + recent imports.

**Wave 353 (shipped):** **SBOM hash integrity cues** — `POST /api/v1/sboms/hash-integrity/evaluate`.

**Wave 354 (shipped):** **Component policy CEL-lite** — `POST /api/v1/sboms/component-policy/evaluate` (REQUIRE_HASH / DENY_LICENSE / REQUIRE_PURL).

**Wave 355 (shipped):** **Finding blast-radius + gate `failOn:SBOM|VEX`** — `POST /api/v1/findings/blast-radius`; evidence-gate wave **355**.

**Wave 356 (shipped):** **HonestGaps + UI + docs + demo** — six Phase 1 codes; demo `wave350-356-sbom-sca-phase1-demo.sh`.

**Wave 357 (shipped):** **License groups lite** — `GET /api/v1/licenses/groups` + `POST …/groups/classify` (permissive/copyleft cues).

**Wave 358 (shipped):** **SPDX ↔ CycloneDX convert** — `POST /api/v1/sboms/convert` (optional persist).

**Wave 359 (shipped):** **SBOM freshness SLO** — `POST /api/v1/sboms/freshness-slo/evaluate` (target freshness % / max stale).

**Wave 360 (shipped):** **Multi-feed matching provenance** — `POST /api/v1/findings/multi-feed-provenance`.

**Wave 361 (shipped):** **SBOM explorer API** — `POST /api/v1/sboms/explore` (component search).

**Wave 362 (shipped):** **Evidence-gate `failOn:LICENSE`** — denied-license dimension; gate wave **362**.

**Wave 363 (shipped):** **HonestGaps + UI + docs + demo** — six Phase 1b codes; demo `wave357-363-sbom-sca-phase1b-demo.sh`.

**Wave 364 (shipped):** **GUAC collector adapter lite** — `POST /api/v1/supply-chain/guac/collect|query` (in-memory SBOM/VEX/Scorecard edges).

**Wave 365 (shipped):** **OpenSSF Scorecard evaluate** — `POST /api/v1/integrations/openssf-scorecard/sync|evaluate` + summary.

**Wave 366 (shipped):** **AllStar policy bridge** — `POST /api/v1/integrations/allstar/sync|evaluate` + summary.

**Wave 367 (shipped):** **SLSA level tracker** — `POST /api/v1/supply-chain/slsa/level-tracker/sync|board`.

**Wave 368 (shipped):** **Attestation store lab** — `POST /api/v1/supply-chain/attestations/store/sync|inventory`.

**Wave 369 (shipped):** **Release checklist + air-gap verify cues** — `POST /api/v1/supply-chain/release-checklist/evaluate`.

**Wave 370 (shipped):** **HonestGaps + UI + docs + demo** — six Phase 2 codes; demo `wave364-370-supply-chain-phase2-demo.sh`.

**Wave 371 (shipped):** **Chainguard→CRA Art.13 board** — `POST /api/v1/integrations/chainguard/art13/board` + design-tags from Chainguard.

**Wave 372 (shipped):** **zizmor GHA security evaluate** — `POST /api/v1/integrations/zizmor/sync|evaluate` + Art.13 design-tags.

**Wave 373 (shipped):** **Attack-path canvas API** — `POST /api/v1/cnapp/attack-paths/canvas` (nodes/edges from ranked paths).

**Wave 374 (shipped):** **Scorecard→Art.13 evidence** — `POST /api/v1/compliance/cra/design-tags/from-scorecard`.

**Wave 375 (shipped):** **GUAC blast-radius deepen** — `POST /api/v1/supply-chain/guac/blast-radius` (BFS hops).

**Wave 376 (shipped):** **Evidence-gate `failOn:SCORECARD|SLSA|RELEASE`** — gate wave **376**.

**Wave 377 (shipped):** **HonestGaps + UI + docs + demo** — six Phase 2b codes; demo `wave371-377-supply-chain-phase2b-demo.sh`.

**Wave 378 (shipped):** **Scout Suite evaluate lite** — `POST /api/v1/integrations/scoutsuite/evaluate` + IMPORT `scoutsuite-json`.

**Wave 379 (shipped):** **Steampipe saved posture queries** — `POST /api/v1/integrations/steampipe/sync|query` + `GET …/queries`.

**Wave 380 (shipped):** **OpenSCAP baseline ingest** — `POST /api/v1/integrations/openscap/ingest` + IMPORT `openscap-json`.

**Wave 381 (shipped):** **Prowler LIVE evaluate deepen** — `POST /api/v1/integrations/prowler/evaluate/live` (`mode=LIVE` + catalog fallback).

**Wave 382 (shipped):** **Kubescape LIVE evaluate deepen** — `POST /api/v1/integrations/kubescape/evaluate/live`.

**Wave 383 (shipped):** **Cloud asset change timeline** — `POST /api/v1/cnapp/assets/timeline`.

**Wave 384 (shipped):** **ASM exposure continuous watcher** — `POST /api/v1/cnapp/asm/exposure/watch` + summary.

**Wave 385 (shipped):** **Toxic-combo YAML library** — `GET|POST /api/v1/cnapp/toxic-combos` + reload/evaluate.

**Wave 386 (shipped):** **CSPM control → CIS/NIST/NIS2 map** — `POST /api/v1/compliance/cspm/control-map/sync|…`.

**Wave 387 (shipped):** **Admission report-only collector** — `POST /api/v1/integrations/admission/report-ingest` (not live webhook).

**Wave 388 (shipped):** **CSPM evidence board → Art.21** — `POST /api/v1/cnapp/cspm/board` + `…/art21/evidence/from-cspm-board`.

**Wave 389 (shipped):** **Attack-path canvas CSPM join/export** — `includeCspm` + `POST …/canvas/export`.

**Wave 390 (shipped):** **Evidence-gate `failOn:CSPM|KSPM`** — gate wave **390**.

**Wave 391 (shipped):** **HonestGaps + UI + docs + demo** — Phase 3 codes; demo `wave378-391-cspm-phase3-demo.sh`.

**Wave 392 (shipped):** **Wazuh evaluate → Art.21** — `POST /api/v1/integrations/wazuh/evaluate` + `…/art21/evidence/from-wazuh`.

**Wave 393 (shipped):** **Falco rule CI gate** — `POST /api/v1/integrations/falco/ci-gate/evaluate`.

**Wave 394 (shipped):** **osquery job queue** — `POST|GET /api/v1/integrations/osquery/jobs` + `…/jobs/{id}/run`.

**Wave 395 (shipped):** **Runtime join confidence scores** — `POST /api/v1/cnapp/runtime/join-scores`.

**Wave 396 (shipped):** **Process→image→CVE kill-chain** — `POST /api/v1/cnapp/runtime/kill-chain`.

**Wave 397 (shipped):** **eBPF ingest contract (Tetragon/Tracee)** — `POST /api/v1/runtime/ebpf/ingest` + summary.

**Wave 398 (shipped):** **Container drift (running vs SBOM)** — `POST /api/v1/cnapp/runtime/container-drift`.

**Wave 399 (shipped):** **Runtime suppression → ASPM** — `POST /api/v1/cnapp/runtime/suppressions/sync`.

**Wave 400 (shipped):** **STIX lite SOC handoff** — `POST /api/v1/cnapp/runtime/stix/export`.

**Wave 401 (shipped):** **ATT&CK heatmap deepen** — `POST /api/v1/cnapp/runtime/attack-heatmap`.

**Wave 402 (shipped):** **Multi-sensor incident timeline** — `POST /api/v1/cnapp/runtime/incident-timeline`.

**Wave 403 (shipped):** **Runtime evidence board → Art.21** — `POST /api/v1/cnapp/runtime/board` + from-runtime-board.

**Wave 404 (shipped):** **Evidence-gate `failOn:RUNTIME|CDR|FALCO`** — gate wave **404** (superseded by 418).

**Wave 405 (shipped):** **CDR playbook templates + HonestGaps + UI + docs + demo** — `wave392-405-runtime-phase4-demo.sh`.

**Wave 406 (shipped):** **GH Actions matrix pipeline plan** — `POST /api/v1/ci/pipeline/plan` (`forge=github`).

**Wave 407 (shipped):** **GitLab component parity** — same plan service (`forge=gitlab` → wave 407).

**Wave 408 (shipped):** **PR annotate lite** — `POST /api/v1/ci/pr/annotate`.

**Wave 409 (shipped):** **Path owners / CODEOWNERS map** — `POST /api/v1/ci/path-owners`.

**Wave 410 (shipped):** **Incremental SCA cache** — `POST /api/v1/ci/sca-cache/plan` + GET summary.

**Wave 411 (shipped):** **Versioned policy pack store** — `POST|GET /api/v1/ci/policy-packs` + bind.

**Wave 412 (shipped):** **Break-glass dual-control** — `POST /api/v1/ci/break-glass/request|…/approve` + active.

**Wave 413 (shipped):** **Fix-PR success metrics** — `POST /api/v1/ci/fix-pr/metrics`.

**Wave 414 (shipped):** **SCA reachability deepen** — `POST /api/v1/ci/sca/reachability/deepen`.

**Wave 415 (shipped):** **Secrets push-protection forge** — `POST /api/v1/ci/push-protection/evaluate`.

**Wave 416 (shipped):** **OpenAPI/SDK status lite** — `GET /api/v1/ci/dx/sdk-status`.

**Wave 417 (shipped):** **Webhook outbox / poison-queue** — `GET|POST /api/v1/ci/webhooks/outbox` + replay.

**Wave 418 (shipped):** **Evidence-gate `failOn:CI|DX|PIPELINE`** + CI/DX board — gate wave **418** (superseded by 432).

**Wave 419 (shipped):** **HonestGaps + UI deepen16 + docs + demo** — `wave406-419-ci-dx-phase5-demo.sh`.

**Wave 420 (shipped):** **Unified EU evidence completeness scorer** — `POST /api/v1/compliance/eu/evidence/completeness`.

**Wave 421 (shipped):** **EU evidence productization wizard** — `POST /api/v1/compliance/eu/evidence/wizard`.

**Wave 422 (shipped):** **CRA Art.11 CVD/incident binder** — `POST|GET /api/v1/compliance/cra/art11/binder`.

**Wave 423 (shipped):** **DORA TLPT campaign binder** — `POST …/dora/tlpt/campaigns/sync|evaluate`.

**Wave 424 (shipped):** **NIS2 CSIRT templates** — `GET …/nis2/csirt/templates` + render.

**Wave 425 (shipped):** **Auditor replay pack** — `POST /api/v1/compliance/eu/auditor-pack/replay|export`.

**Wave 426 (shipped):** **Counsel i18n completeness** — `POST …/counsel-pack/i18n/completeness`.

**Wave 427 (shipped):** **MSSP PDF white-label** — `POST /api/v1/compliance/mssp/white-label/pdf/preview`.

**Wave 428 (shipped):** **Authority eDelivery simulation** — `POST …/authority/edelivery/simulate`.

**Wave 429 (shipped):** **CRA manufacturer portal board** — `POST /api/v1/compliance/cra/portal/board`.

**Wave 430 (shipped):** **EU multi-entity rollup** — `POST /api/v1/compliance/eu/entities/rollup`.

**Wave 431 (shipped):** **EU productization evidence board** — `POST /api/v1/compliance/eu/productization/board`.

**Wave 432 (shipped):** **Evidence-gate `failOn:DOC|PORTAL|AUTHORITY|TLPT`** — gate wave **432** (superseded by 446).

**Wave 433 (shipped):** **HonestGaps + UI deepen17 + docs + demo** — `wave420-433-eu-productization-phase6-demo.sh`.

**Wave 434 (shipped):** **Findings scale suite** — `POST /api/v1/scale/findings/suite/plan|run` + summary.

**Wave 435 (shipped):** **Finding keyset + batch seed** — `POST /api/v1/findings/keyset` + `…/batch/seed`.

**Wave 436 (shipped):** **Tenant backup automation** — `POST /api/v1/tenants/backup/plan|run` + runs.

**Wave 437 (shipped):** **Tenant restore automation** — `POST /api/v1/tenants/restore/plan|run` (dryRun default).

**Wave 438 (shipped):** **Multi-region health** — `POST /api/v1/ops/multi-region/health/evaluate` + summary.

**Wave 439 (shipped):** **Findings Excel export** — `POST /api/v1/findings/export.xlsx`.

**Wave 440 (shipped):** **CodeCharta export** — `POST /api/v1/exports/codecharta`.

**Wave 441 (shipped):** **Slack/Teams digest deepen** — `POST /api/v1/digests/channels/preview|run`.

**Wave 442 (shipped):** **Finding notes** — `GET|POST /api/v1/findings/{id}/notes`.

**Wave 443 (shipped):** **Faraday workspace import deepen** — `POST …/faraday/workspaces/import-deepen`.

**Wave 444 (shipped):** **Finding list SLO** — `POST /api/v1/scale/findings/list-slo/evaluate`.

**Wave 445 (shipped):** **Scale/polish evidence board** — `POST /api/v1/ops/scale-polish/board`.

**Wave 446 (shipped):** **Evidence-gate `failOn:SCALE|BACKUP|HEALTH|EXPORT`** — gate wave **446** (superseded by 460).

**Wave 447 (shipped):** **HonestGaps + UI deepen18 + docs + demo** — `wave434-447-scale-polish-phase7-demo.sh`.

**Wave 448 (shipped):** **Reference kit self-check** — `POST /api/v1/ops/reference-kit/self-check`.

**Wave 449 (shipped):** **Air-gap kit completeness** — `POST /api/v1/ops/airgap-kit/completeness`.

**Wave 450 (shipped):** **Audit log export** — `POST /api/v1/ops/audit-log/export`.

**Wave 451 (shipped):** **Prometheus metrics catalog** — `POST /api/v1/ops/prometheus/catalog`.

**Wave 452 (shipped):** **Rate-limit / abuse board** — `POST /api/v1/ops/rate-limit/board`.

**Wave 453 (shipped):** **Tenant isolation probe** — `POST /api/v1/ops/tenant-isolation/probe`.

**Wave 454 (shipped):** **Capsule verify-batch deepen** — `POST /api/v1/ops/capsules/verify-batch/deepen`.

**Wave 455 (shipped):** **Golden-path SLA board** — `POST /api/v1/ops/golden-path/sla/board`.

**Wave 456 (shipped):** **Week-ops calendar deepen** — `POST /api/v1/ops/week-ops/calendar/deepen`.

**Wave 457 (shipped):** **Policy pack drift** — `POST /api/v1/ops/policy-packs/drift`.

**Wave 458 (shipped):** **Finding dedupe deepen** — `POST /api/v1/ops/findings/dedupe/deepen`.

**Wave 459 (shipped):** **Operator evidence board** — `POST /api/v1/ops/operator/board`.

**Wave 460 (shipped):** **Evidence-gate `failOn:OPS|AIRGAP|ISOLATION|METRICS`** — gate wave **460** (superseded by 474).

**Wave 461 (shipped):** **HonestGaps + UI deepen19 + docs + demo** — `wave448-461-operator-platform-phase8-demo.sh`.

**Wave 462 (shipped):** **Connector health board** — `POST /api/v1/ops/connectors/health`.

**Wave 463 (shipped):** **Evidence retention policy** — `POST /api/v1/ops/evidence-retention/evaluate`.

**Wave 464 (shipped):** **Capability matrix** — `POST /api/v1/ops/capabilities/matrix`.

**Wave 465 (shipped):** **DR runbook** — `POST /api/v1/ops/dr/runbook`.

**Wave 466 (shipped):** **Secrets rotation checklist** — `POST /api/v1/ops/secrets/rotation/checklist`.

**Wave 467 (shipped):** **RBAC matrix export** — `POST /api/v1/ops/rbac/matrix/export`.

**Wave 468 (shipped):** **Config drift** — `POST /api/v1/ops/config/drift`.

**Wave 469 (shipped):** **Self-scan CVE board** — `POST /api/v1/ops/self-scan/cve/board`.

**Wave 470 (shipped):** **Shipped OSS license board** — `POST /api/v1/ops/shipped-oss/licenses`.

**Wave 471 (shipped):** **Support bundle** — `POST /api/v1/ops/support-bundle/generate`.

**Wave 472 (shipped):** **Upgrade readiness** — `POST /api/v1/ops/upgrade/readiness`.

**Wave 473 (shipped):** **Integration health evidence board** — `POST /api/v1/ops/integration-health/board`.

**Wave 474 (shipped):** **Evidence-gate `failOn:CONNECTOR|RETENTION|RBAC|UPGRADE`** — gate wave **474** (superseded by 488).

**Wave 475 (shipped):** **HonestGaps + UI deepen20 + docs + demo** — `wave462-475-integration-health-phase9-demo.sh`.

**Wave 476 (shipped):** **Data residency policy** — `POST /api/v1/compliance/eu/residency/evaluate`.

**Wave 477 (shipped):** **Transfer-impact checklist** — `POST /api/v1/compliance/eu/transfer-impact/evaluate`.

**Wave 478 (shipped):** **Tenant soft-boundary attest** — `POST /api/v1/ops/tenant-boundary/attest`.

**Wave 479 (shipped):** **Tenant backup custody** — `POST /api/v1/ops/tenant-backup/custody`.

**Wave 480 (shipped):** **Webhook delivery SLO** — `POST /api/v1/ops/webhooks/delivery-slo/evaluate`.

**Wave 481 (shipped):** **Import parser coverage** — `POST /api/v1/ops/imports/parser-coverage`.

**Wave 482 (shipped):** **ASPM correlation board** — `POST /api/v1/ops/aspm/correlation/board`.

**Wave 483 (shipped):** **CRA portal artifact freshness** — `POST /api/v1/compliance/cra/portal/artifact-freshness`.

**Wave 484 (shipped):** **Entity residency rollup** — `POST /api/v1/compliance/eu/entities/residency-rollup`.

**Wave 485 (shipped):** **Evaluator RFP pack** — `POST /api/v1/compliance/eu/evaluator/rfp-pack`.

**Wave 486 (shipped):** **Sovereign scorecard bridge** — `POST /api/v1/compliance/eu/sovereign/scorecard-bridge`.

**Wave 487 (shipped):** **Sovereign trust evidence board** — `POST /api/v1/ops/sovereign-trust/board`.

**Wave 488 (shipped):** **Evidence-gate `failOn:RESIDENCY|BOUNDARY|WEBHOOK|ASPM`** — gate wave **488** (superseded by 502).

**Wave 489 (shipped):** **HonestGaps + UI deepen21 + docs + demo** — `wave476-489-eu-sovereign-trust-phase10-demo.sh`.

**Wave 490 (shipped):** **Continuous assurance pulse** — `POST /api/v1/compliance/eu/continuous/assurance-pulse`.

**Wave 491 (shipped):** **SLA assurance board** — `POST /api/v1/compliance/eu/sla/assurance-board`.

**Wave 492 (shipped):** **Counsel handoff pack** — `POST /api/v1/compliance/eu/counsel/handoff-pack`.

**Wave 493 (shipped):** **QES handoff deepen** — `POST /api/v1/compliance/eu/qes/handoff-deepen`.

**Wave 494 (shipped):** **Authority handoff pack** — `POST /api/v1/compliance/nis2/authority/handoff-pack`.

**Wave 495 (shipped):** **Auditor handoff enrich** — `POST /api/v1/compliance/eu/auditor/handoff-enrich`.

**Wave 496 (shipped):** **Readiness trend assurance** — `POST /api/v1/compliance/eu/trends/assurance`.

**Wave 497 (shipped):** **Manufacturer continuous portal** — `POST /api/v1/compliance/cra/portal/continuous-cue`.

**Wave 498 (shipped):** **Article↔counsel bridge** — `POST /api/v1/compliance/eu/articles/counsel-bridge`.

**Wave 499 (shipped):** **Golden-path assurance** — `POST /api/v1/compliance/eu/golden-path/assurance`.

**Wave 500 (shipped):** **Capsule handoff verify** — `POST /api/v1/ops/capsules/handoff-verify`.

**Wave 501 (shipped):** **Continuous assurance evidence board** — `POST /api/v1/ops/continuous-assurance/board`.

**Wave 502 (shipped):** **Evidence-gate `failOn:ASSURANCE|COUNSEL|HANDOFF|TREND`** — gate wave **502** (superseded by 516).

**Wave 503 (shipped):** **HonestGaps + UI deepen22 + docs + demo** — `wave490-503-eu-continuous-assurance-phase11-demo.sh`.

**Wave 504 (shipped):** **Art.13 checklist** — `POST /api/v1/compliance/cra/art13/checklist` (E0001).

**Wave 505 (shipped):** **Art.11 obligation calendar** — `POST /api/v1/compliance/cra/art11/obligation-calendar` (E0002).

**Wave 506 (shipped):** **Support-period countdown** — `POST /api/v1/compliance/cra/support-period/countdown` (E0003).

**Wave 507 (shipped):** **Product class taxonomy** — `POST /api/v1/compliance/cra/product-class/taxonomy` (E0004).

**Wave 508 (shipped):** **DoC locale shell** — `POST /api/v1/compliance/cra/doc/locale-shell` (E0005).

**Wave 509 (shipped):** **DoC revision diff** — `POST /api/v1/compliance/cra/doc/revision-diff` (E0006).

**Wave 510 (shipped):** **CVD intake SLA** — `POST /api/v1/compliance/cra/cvd/intake-sla` (E0007).

**Wave 511 (shipped):** **CVD embargo timer** — `POST /api/v1/compliance/cra/cvd/embargo-timer` (E0008).

**Wave 512 (shipped):** **Art.14 update publish** — `POST /api/v1/compliance/cra/art14/update-publish` (E0009).

**Wave 513 (shipped):** **Art.21 policy templates** — `POST /api/v1/compliance/cra/art21/policy-templates` (E0010).

**Wave 514 (shipped):** **Manufacturer RACI** — `POST /api/v1/compliance/cra/manufacturer/raci` (E0011).

**Wave 515 (shipped):** **CRA manufacturer evidence board** — `POST /api/v1/ops/cra-manufacturer/board`.

**Wave 516 (shipped):** **Evidence-gate `failOn:ART13|CVD|DOCSHELL|SUPPORT`** — gate wave **516** (superseded by 530).

**Wave 517 (shipped):** **HonestGaps + UI deepen23 + docs + demo** — `wave504-517-cra-manufacturer-phase12-demo.sh`.

**Wave 518 (shipped):** **Enhancement catalog sync** — `POST /api/v1/enhancements/catalog/sync` (loads all **1000** items).

**Wave 519 (shipped):** **Evaluate one** — `POST /api/v1/enhancements/evaluate`.

**Wave 520 (shipped):** **Evaluate range** — `POST /api/v1/enhancements/evaluate-range`.

**Wave 521 (shipped):** **Domain rollup** — `POST /api/v1/enhancements/domains/rollup`.

**Wave 522 (shipped):** **Priority board** — `POST /api/v1/enhancements/priority/board`.

**Wave 523 (shipped):** **Progress** — `POST /api/v1/enhancements/progress`.

**Wave 524 (shipped):** **Batch activate** — `POST /api/v1/enhancements/batch/activate`.

**Wave 525 (shipped):** **Gaps export** — `POST /api/v1/enhancements/gaps/export`.

**Wave 526 (shipped):** **Demo meta** — `POST /api/v1/enhancements/demo/meta`.

**Wave 527 (shipped):** **CI dimension** — `POST /api/v1/enhancements/ci/dimension`.

**Wave 528 (shipped):** **UI deepen24** — catalog/board/ENH gate actions.

**Wave 529 (shipped):** **Enhancement backlog board** — `POST /api/v1/ops/enhancements/board`.

**Wave 530 (shipped):** **Evidence-gate `failOn:ENH`** — gate wave **530** (catalog covers E0001–E1000).

**Wave 531 (shipped):** **HonestGaps + docs + demo** — `wave518-531-enhancement-backlog-catalog-phase13-demo.sh`.


**Wave 532 (shipped):** **Dedicated deepen batch Phase 14** — E0016–E0026 (11 items) via `EnhancementBatchPhase14Registrar` (cra-residual-risk-statement-authoring-workflow…).


**Wave 533 (shipped):** **Dedicated deepen batch Phase 15** — E0027–E0037 (11 items) via `EnhancementBatchPhase15Registrar` (cra-market-surveillance-response-pack-template…).


**Wave 534 (shipped):** **Dedicated deepen batch Phase 16** — E0038–E0048 (11 items) via `EnhancementBatchPhase16Registrar` (doc-qr-code-to-public-portal-meta-offline-capabl…).


**Wave 535 (shipped):** **Dedicated deepen batch Phase 17** — E0049–E0059 (11 items) via `EnhancementBatchPhase17Registrar` (export-cra-readiness-to-counsel-markdown-pack…).


**Wave 536 (shipped):** **Dedicated deepen batch Phase 18** — E0060–E0070 (11 items) via `EnhancementBatchPhase18Registrar` (nis2-incident-tabletop-scenario-library…).


**Wave 537 (shipped):** **Dedicated deepen batch Phase 19** — E0071–E0081 (11 items) via `EnhancementBatchPhase19Registrar` (nis2-training-completion-evidence-importer…).


**Wave 538 (shipped):** **Dedicated deepen batch Phase 20** — E0082–E0092 (11 items) via `EnhancementBatchPhase20Registrar` (incident-lessons-learned-template-library…).


**Wave 539 (shipped):** **Dedicated deepen batch Phase 21** — E0093–E0103 (11 items) via `EnhancementBatchPhase21Registrar` (nis2-control-testing-sampling-planner…).


**Wave 540 (shipped):** **Dedicated deepen batch Phase 22** — E0104–E0114 (11 items) via `EnhancementBatchPhase22Registrar` (ict-third-party-register-concentration-board-har…).


**Wave 541 (shipped):** **Dedicated deepen batch Phase 23** — E0115–E0125 (11 items) via `EnhancementBatchPhase23Registrar` (dora-business-impact-analysis-template-pack…).


**Wave 542 (shipped):** **Dedicated deepen batch Phase 24** — E0126–E0136 (11 items) via `EnhancementBatchPhase24Registrar` (cloud-concentration-risk-calculator-cues…).


**Wave 543 (shipped):** **Dedicated deepen batch Phase 25** — E0137–E0147 (11 items) via `EnhancementBatchPhase25Registrar` (dora-ict-asset-criticality-classifier…).


**Wave 544 (shipped):** **Dedicated deepen batch Phase 26** — E0148–E0158 (11 items) via `EnhancementBatchPhase26Registrar` (supervisory-dialogue-q-a-binder…).


**Wave 545 (shipped):** **Dedicated deepen batch Phase 27** — E0159–E0169 (11 items) via `EnhancementBatchPhase27Registrar` (tenant-soft-boundary-stress-suite-expand…).


**Wave 546 (shipped):** **Dedicated deepen batch Phase 28** — E0170–E0180 (11 items) via `EnhancementBatchPhase28Registrar` (sovereign-pen-test-scope-template…).


**Wave 547 (shipped):** **Dedicated deepen batch Phase 29** — E0181–E0191 (11 items) via `EnhancementBatchPhase29Registrar` (offline-capsule-courier-workflow-cues…).


**Wave 548 (shipped):** **Dedicated deepen batch Phase 30** — E0192–E0202 (11 items) via `EnhancementBatchPhase30Registrar` (sovereign-mode-ui-banner-capability-matrix…).


**Wave 549 (shipped):** **Dedicated deepen batch Phase 31** — E0203–E0213 (11 items) via `EnhancementBatchPhase31Registrar` (cross-scanner-fingerprint-v2-with-analyst-overri…).


**Wave 550 (shipped):** **Dedicated deepen batch Phase 32** — E0214–E0224 (11 items) via `EnhancementBatchPhase32Registrar` (source-file-deep-link-generators-per-tool…).


**Wave 551 (shipped):** **Dedicated deepen batch Phase 33** — E0225–E0235 (11 items) via `EnhancementBatchPhase33Registrar` (reachability-badge-join-jvm-node-lite…).


**Wave 552 (shipped):** **Dedicated deepen batch Phase 34** — E0236–E0246 (11 items) via `EnhancementBatchPhase34Registrar` (import-mapping-templates-marketplace-local…).


**Wave 553 (shipped):** **Dedicated deepen batch Phase 35** — E0247–E0257 (11 items) via `EnhancementBatchPhase35Registrar` (scanner-coverage-heatmap-by-product…).


**Wave 554 (shipped):** **Dedicated deepen batch Phase 36** — E0258–E0268 (11 items) via `EnhancementBatchPhase36Registrar` (affected-projects-by-cve-query-deepen…).


**Wave 555 (shipped):** **Dedicated deepen batch Phase 37** — E0269–E0279 (11 items) via `EnhancementBatchPhase37Registrar` (vex-not-affected-auto-suppress-audit…).


**Wave 556 (shipped):** **Dedicated deepen batch Phase 38** — E0280–E0290 (11 items) via `EnhancementBatchPhase38Registrar` (sca-reachability-call-graph-lite-expand…).


**Wave 557 (shipped):** **Dedicated deepen batch Phase 39** — E0291–E0301 (11 items) via `EnhancementBatchPhase39Registrar` (sbom-for-firmware-ota-cues…).


**Wave 558 (shipped):** **Dedicated deepen batch Phase 40** — E0302–E0312 (11 items) via `EnhancementBatchPhase40Registrar` (blast-radius-who-ships-x-query-api…).


**Wave 559 (shipped):** **Dedicated deepen batch Phase 41** — E0313–E0323 (11 items) via `EnhancementBatchPhase41Registrar` (build-system-inventory-github-gitlab-jenkins…).


**Wave 560 (shipped):** **Dedicated deepen batch Phase 42** — E0324–E0334 (11 items) via `EnhancementBatchPhase42Registrar` (supply-chain-tabletop-scenarios…).


**Wave 561 (shipped):** **Dedicated deepen batch Phase 43** — E0335–E0345 (11 items) via `EnhancementBatchPhase43Registrar` (upstream-advisory-watch-rss-offline…).


**Wave 562 (shipped):** **Dedicated deepen batch Phase 44** — E0346–E0356 (11 items) via `EnhancementBatchPhase44Registrar` (openssf-best-practices-badge-ingest…).


**Wave 563 (shipped):** **Dedicated deepen batch Phase 45** — E0357–E0367 (11 items) via `EnhancementBatchPhase45Registrar` (public-exposure-continuous-watcher-cues…).


**Wave 564 (shipped):** **Dedicated deepen batch Phase 46** — E0368–E0378 (11 items) via `EnhancementBatchPhase46Registrar` (cspm-evidence-board-eu-gate-harden…).


**Wave 565 (shipped):** **Dedicated deepen batch Phase 47** — E0379–E0389 (11 items) via `EnhancementBatchPhase47Registrar` (cloudtrail-activity-log-ingest-lite…).


**Wave 566 (shipped):** **Dedicated deepen batch Phase 48** — E0390–E0400 (11 items) via `EnhancementBatchPhase48Registrar` (k8s-etcd-encryption-posture-cues…).


**Wave 567 (shipped):** **Dedicated deepen batch Phase 49** — E0401–E0411 (11 items) via `EnhancementBatchPhase49Registrar` (wazuh-evaluate-art-21-bridge-deepen…).


**Wave 568 (shipped):** **Dedicated deepen batch Phase 50** — E0412–E0422 (11 items) via `EnhancementBatchPhase50Registrar` (cdr-playbook-templates-library-expand…).


**Wave 569 (shipped):** **Dedicated deepen batch Phase 51** — E0423–E0433 (11 items) via `EnhancementBatchPhase51Registrar` (runtime-policy-pack-versioning…).


**Wave 570 (shipped):** **Dedicated deepen batch Phase 52** — E0434–E0444 (11 items) via `EnhancementBatchPhase52Registrar` (syscall-allowlist-suggest-local…).


**Wave 571 (shipped):** **Dedicated deepen batch Phase 53** — E0445–E0455 (11 items) via `EnhancementBatchPhase53Registrar` (runtime-webhook-outbox-for-alerts…).


**Wave 572 (shipped):** **Dedicated deepen batch Phase 54** — E0456–E0466 (11 items) via `EnhancementBatchPhase54Registrar` (scan-caching-incremental-sca…).


**Wave 573 (shipped):** **Dedicated deepen batch Phase 55** — E0467–E0477 (11 items) via `EnhancementBatchPhase55Registrar` (devcontainer-scan-recipe…).


**Wave 574 (shipped):** **Dedicated deepen batch Phase 56** — E0478–E0488 (11 items) via `EnhancementBatchPhase56Registrar` (parallel-scan-orchestration-cues…).


**Wave 575 (shipped):** **Dedicated deepen batch Phase 57** — E0489–E0499 (11 items) via `EnhancementBatchPhase57Registrar` (developer-nps-feedback-widget-local…).


**Wave 576 (shipped):** **Dedicated deepen batch Phase 58** — E0500–E0510 (11 items) via `EnhancementBatchPhase58Registrar` (ci-golden-path-sla-for-prs…).


**Wave 577 (shipped):** **Dedicated deepen batch Phase 59** — E0511–E0521 (11 items) via `EnhancementBatchPhase59Registrar` (severity-override-policy-dsl…).


**Wave 578 (shipped):** **Dedicated deepen batch Phase 60** — E0522–E0532 (11 items) via `EnhancementBatchPhase60Registrar` (policy-decision-explain-ui…).


**Wave 579 (shipped):** **Dedicated deepen batch Phase 61** — E0533–E0543 (11 items) via `EnhancementBatchPhase61Registrar` (custom-risk-score-weights-ui…).


**Wave 580 (shipped):** **Dedicated deepen batch Phase 62** — E0544–E0554 (11 items) via `EnhancementBatchPhase62Registrar` (policy-training-quiz-for-developers…).


**Wave 581 (shipped):** **Dedicated deepen batch Phase 63** — E0555–E0565 (11 items) via `EnhancementBatchPhase63Registrar` (portal-multi-product-catalog-ux…).


**Wave 582 (shipped):** **Dedicated deepen batch Phase 64** — E0566–E0576 (11 items) via `EnhancementBatchPhase64Registrar` (portal-mirror-for-air-gap-customers…).


**Wave 583 (shipped):** **Dedicated deepen batch Phase 65** — E0577–E0587 (11 items) via `EnhancementBatchPhase65Registrar` (portal-broken-link-checker…).


**Wave 584 (shipped):** **Dedicated deepen batch Phase 66** — E0588–E0598 (11 items) via `EnhancementBatchPhase66Registrar` (portal-staging-vs-prod-sync…).


**Wave 585 (shipped):** **Dedicated deepen batch Phase 67** — E0599–E0609 (11 items) via `EnhancementBatchPhase67Registrar` (portal-link-to-private-evidence-auth…).


**Wave 586 (shipped):** **Dedicated deepen batch Phase 68** — E0610–E0620 (11 items) via `EnhancementBatchPhase68Registrar` (outside-counsel-share-link-timeboxed…).


**Wave 587 (shipped):** **Dedicated deepen batch Phase 69** — E0621–E0631 (11 items) via `EnhancementBatchPhase69Registrar` (counsel-approval-gates-before-portal-publish…).


**Wave 588 (shipped):** **Dedicated deepen batch Phase 70** — E0632–E0642 (11 items) via `EnhancementBatchPhase70Registrar` (dual-control-for-counsel-pack-release…).


**Wave 589 (shipped):** **Dedicated deepen batch Phase 71** — E0643–E0653 (11 items) via `EnhancementBatchPhase71Registrar` (counsel-pack-version-diff…).


**Wave 590 (shipped):** **Dedicated deepen batch Phase 72** — E0654–E0664 (11 items) via `EnhancementBatchPhase72Registrar` (per-tenant-branding-tokens…).


**Wave 591 (shipped):** **Dedicated deepen batch Phase 73** — E0665–E0675 (11 items) via `EnhancementBatchPhase73Registrar` (multi-tenant-leadership-rollup…).


**Wave 592 (shipped):** **Dedicated deepen batch Phase 74** — E0676–E0686 (11 items) via `EnhancementBatchPhase74Registrar` (soft-tenant-boundary-attest-expand…).


**Wave 593 (shipped):** **Dedicated deepen batch Phase 75** — E0687–E0697 (11 items) via `EnhancementBatchPhase75Registrar` (tenant-demo-data-seeder…).


**Wave 594 (shipped):** **Dedicated deepen batch Phase 76** — E0698–E0708 (11 items) via `EnhancementBatchPhase76Registrar` (tenant-rbac-matrix-export-batch…).


**Wave 595 (shipped):** **Dedicated deepen batch Phase 77** — E0709–E0719 (11 items) via `EnhancementBatchPhase77Registrar` (upgrade-readiness-flyway-checks-expand…).


**Wave 596 (shipped):** **Dedicated deepen batch Phase 78** — E0720–E0730 (11 items) via `EnhancementBatchPhase78Registrar` (ops-runbook-markdown-generator…).


**Wave 597 (shipped):** **Dedicated deepen batch Phase 79** — E0731–E0741 (11 items) via `EnhancementBatchPhase79Registrar` (smtp-deliverability-probe…).


**Wave 598 (shipped):** **Dedicated deepen batch Phase 80** — E0742–E0752 (11 items) via `EnhancementBatchPhase80Registrar` (break-glass-admin-session-recording-cue…).


**Wave 599 (shipped):** **Dedicated deepen batch Phase 81** — E0753–E0763 (11 items) via `EnhancementBatchPhase81Registrar` (slack-block-kit-digest-templates…).


**Wave 600 (shipped):** **Dedicated deepen batch Phase 82** — E0764–E0774 (11 items) via `EnhancementBatchPhase82Registrar` (integration-health-board-expand-connectors…).


**Wave 601 (shipped):** **Dedicated deepen batch Phase 83** — E0775–E0785 (11 items) via `EnhancementBatchPhase83Registrar` (dependency-track-push-adapter-deepen…).


**Wave 602 (shipped):** **Dedicated deepen batch Phase 84** — E0786–E0796 (11 items) via `EnhancementBatchPhase84Registrar` (issue-auto-close-on-resolve-deepen…).


**Wave 603 (shipped):** **Dedicated deepen batch Phase 85** — E0797–E0807 (11 items) via `EnhancementBatchPhase85Registrar` (partner-api-keys-scoped…).


**Wave 604 (shipped):** **Dedicated deepen batch Phase 86** — E0808–E0818 (11 items) via `EnhancementBatchPhase86Registrar` (export-scheduling-cron-board…).


**Wave 605 (shipped):** **Dedicated deepen batch Phase 87** — E0819–E0829 (11 items) via `EnhancementBatchPhase87Registrar` (export-custody-receipt-generator…).


**Wave 606 (shipped):** **Dedicated deepen batch Phase 88** — E0830–E0840 (11 items) via `EnhancementBatchPhase88Registrar` (gdpr-erase-export-exceptions-log…).


**Wave 607 (shipped):** **Dedicated deepen batch Phase 89** — E0841–E0851 (11 items) via `EnhancementBatchPhase89Registrar` (export-metrics-for-ops…).


**Wave 608 (shipped):** **Dedicated deepen batch Phase 90** — E0852–E0862 (11 items) via `EnhancementBatchPhase90Registrar` (keyboard-first-triage-mode…).


**Wave 609 (shipped):** **Dedicated deepen batch Phase 91** — E0863–E0873 (11 items) via `EnhancementBatchPhase91Registrar` (inline-severity-edit-with-audit…).


**Wave 610 (shipped):** **Dedicated deepen batch Phase 92** — E0874–E0884 (11 items) via `EnhancementBatchPhase92Registrar` (job-progress-center…).


**Wave 611 (shipped):** **Dedicated deepen batch Phase 93** — E0885–E0895 (11 items) via `EnhancementBatchPhase93Registrar` (print-styles-for-dossiers…).


**Wave 612 (shipped):** **Dedicated deepen batch Phase 94** — E0896–E0906 (11 items) via `EnhancementBatchPhase94Registrar` (ui-checklist-for-wcag-aa…).


**Wave 613 (shipped):** **Dedicated deepen batch Phase 95** — E0907–E0917 (11 items) via `EnhancementBatchPhase95Registrar` (async-export-workers-deepen…).


**Wave 614 (shipped):** **Dedicated deepen batch Phase 96** — E0918–E0928 (11 items) via `EnhancementBatchPhase96Registrar` (load-test-k6-recipes-expand…).


**Wave 615 (shipped):** **Dedicated deepen batch Phase 97** — E0929–E0939 (11 items) via `EnhancementBatchPhase97Registrar` (batch-gate-evaluate-api…).


**Wave 616 (shipped):** **Dedicated deepen batch Phase 98** — E0940–E0950 (11 items) via `EnhancementBatchPhase98Registrar` (orphan-scan-cleanup-jobs…).


**Wave 617 (shipped):** **Dedicated deepen batch Phase 99** — E0951–E0961 (11 items) via `EnhancementBatchPhase99Registrar` (evaluator-rfp-pack-expand-to-200-qs…).


**Wave 618 (shipped):** **Dedicated deepen batch Phase 100** — E0962–E0972 (11 items) via `EnhancementBatchPhase100Registrar` (roi-calculator-cues-time-saved…).


**Wave 619 (shipped):** **Dedicated deepen batch Phase 101** — E0973–E0983 (11 items) via `EnhancementBatchPhase101Registrar` (public-sector-tender-annex-templates…).


**Wave 620 (shipped):** **Dedicated deepen batch Phase 102** — E0984–E0994 (11 items) via `EnhancementBatchPhase102Registrar` (export-control-dual-use-faq…).


**Wave 621 (shipped):** **Dedicated deepen batch Phase 103** — E0995–E1000 (6 items) via `EnhancementBatchPhase103Registrar` (bug-bounty-scope-template…).


**Wave 622 (shipped):** **Enhancement catalog Phase 14 expand** — catalog grows to E0001–E2000 (`enhancements-1000.json` count=2000); `POST /api/v1/enhancements/catalog/sync` passes at 2000.

**Wave 623 (shipped):** **Wave-2 evaluate** — `POST /api/v1/enhancements/evaluate` covers E1001–E2000 ids.

**Wave 624 (shipped):** **Wave-2 evaluate-range** — range clamps to 2000; domain expected 100/domain.

**Wave 625 (shipped):** **Domain rollup 20×100** — `POST /api/v1/enhancements/domains/rollup`.

**Wave 626 (shipped):** **Priority board wave-2** — P0/P1/P2 counts include E1001–E2000.

**Wave 627 (shipped):** **Progress totals 2000** — `POST /api/v1/enhancements/progress`.

**Wave 628 (shipped):** **Batch activate wave-2** — activate ranges within 1–2000.

**Wave 629 (shipped):** **Gaps export wave-2** — HonestGaps stubs for E1001+.

**Wave 630 (shipped):** **Demo meta Phase 14** — `wave622-635-enhancement-backlog-catalog-phase14-demo.sh`.

**Wave 631 (shipped):** **CI dimension 2000** — catalog+domain rollup CI cue.

**Wave 632 (shipped):** **UI deepen24 ENH 2000** — EuCompliancePage + client defaults to 2000.

**Wave 633 (shipped):** **Enhancement board 2000** — `POST /api/v1/ops/enhancements/board` default to=2000.

**Wave 634 (shipped):** **Evidence-gate `failOn:ENH` covers 2000** — API response wave remains **530**; catalog covers E0001–E2000.

**Wave 635 (shipped):** **HonestGaps + docs Phase 14** — `ENHANCEMENT_BACKLOG_WAVE2_LITE` + `docs/ENHANCEMENTS_2000.md` + REFERENCE_DEPLOY.



**Wave 636 (shipped):** **Dedicated deepen batch Phase 105** — E1001–E1011 (11 items) via `EnhancementBatchPhase105Registrar` (sku-level-cra-residual-risk-narrative-diff-cues…).


**Wave 637 (shipped):** **Dedicated deepen batch Phase 106** — E1012–E1022 (11 items) via `EnhancementBatchPhase106Registrar` (market-surveillance-q-a-binder-index…).


**Wave 638 (shipped):** **Dedicated deepen batch Phase 107** — E1023–E1033 (11 items) via `EnhancementBatchPhase107Registrar` (eu-declaration-annex-field-completeness-ci…).


**Wave 639 (shipped):** **Dedicated deepen batch Phase 108** — E1034–E1044 (11 items) via `EnhancementBatchPhase108Registrar` (secure-by-design-checklist-drift-vs-last-release…).


**Wave 640 (shipped):** **Dedicated deepen batch Phase 109** — E1045–E1055 (11 items) via `EnhancementBatchPhase109Registrar` (essential-requirements-gap-owner-assignment…).


**Wave 641 (shipped):** **Dedicated deepen batch Phase 110** — E1056–E1066 (11 items) via `EnhancementBatchPhase110Registrar` (supply-chain-nis2-clause-library-for-ict-vendors…).


**Wave 642 (shipped):** **Dedicated deepen batch Phase 111** — E1067–E1077 (11 items) via `EnhancementBatchPhase111Registrar` (essential-vs-important-entity-classifier-cues…).


**Wave 643 (shipped):** **Dedicated deepen batch Phase 112** — E1078–E1088 (11 items) via `EnhancementBatchPhase112Registrar` (nis2-raci-for-authority-liaison-roles…).


**Wave 644 (shipped):** **Dedicated deepen batch Phase 113** — E1089–E1099 (11 items) via `EnhancementBatchPhase113Registrar` (entity-scope-change-approval-workflow…).


**Wave 645 (shipped):** **Dedicated deepen batch Phase 114** — E1100–E1110 (11 items) via `EnhancementBatchPhase114Registrar` (nis2-ga-readiness-freeze-board…).


**Wave 646 (shipped):** **Dedicated deepen batch Phase 115** — E1111–E1121 (11 items) via `EnhancementBatchPhase115Registrar` (microenterprise-dora-lite-profile-cues…).


**Wave 647 (shipped):** **Dedicated deepen batch Phase 116** — E1122–E1132 (11 items) via `EnhancementBatchPhase116Registrar` (ict-change-freeze-window-planner…).


**Wave 648 (shipped):** **Dedicated deepen batch Phase 117** — E1133–E1143 (11 items) via `EnhancementBatchPhase117Registrar` (ict-provider-criticality-tier-board…).


**Wave 649 (shipped):** **Dedicated deepen batch Phase 118** — E1144–E1154 (11 items) via `EnhancementBatchPhase118Registrar` (register-approval-dual-control-queue…).


**Wave 650 (shipped):** **Dedicated deepen batch Phase 119** — E1155–E1165 (11 items) via `EnhancementBatchPhase119Registrar` (cross-border-transfer-deny-list-board…).


**Wave 651 (shipped):** **Dedicated deepen batch Phase 120** — E1166–E1176 (11 items) via `EnhancementBatchPhase120Registrar` (offline-crl-freshness-board-lite…).


**Wave 652 (shipped):** **Dedicated deepen batch Phase 121** — E1177–E1187 (11 items) via `EnhancementBatchPhase121Registrar` (offline-sbom-import-quarantine-cues…).


**Wave 653 (shipped):** **Dedicated deepen batch Phase 122** — E1188–E1198 (11 items) via `EnhancementBatchPhase122Registrar` (sovereign-multi-site-rollup-board…).


**Wave 654 (shipped):** **Dedicated deepen batch Phase 123** — E1199–E1209 (11 items) via `EnhancementBatchPhase123Registrar` (air-gap-tabletop-scenario-library…).


**Wave 655 (shipped):** **Dedicated deepen batch Phase 124** — E1210–E1220 (11 items) via `EnhancementBatchPhase124Registrar` (finding-suppression-expiry-calendar…).


**Wave 656 (shipped):** **Dedicated deepen batch Phase 125** — E1221–E1231 (11 items) via `EnhancementBatchPhase125Registrar` (multi-tenant-finding-template-share…).


**Wave 657 (shipped):** **Dedicated deepen batch Phase 126** — E1232–E1242 (11 items) via `EnhancementBatchPhase126Registrar` (risk-register-crosswalk-stubs…).


**Wave 658 (shipped):** **Dedicated deepen batch Phase 127** — E1243–E1253 (11 items) via `EnhancementBatchPhase127Registrar` (aspm-exception-dual-control-deepen…).


**Wave 659 (shipped):** **Dedicated deepen batch Phase 128** — E1254–E1264 (11 items) via `EnhancementBatchPhase128Registrar` (sbom-publish-cadence-drift-ci…).


**Wave 660 (shipped):** **Dedicated deepen batch Phase 129** — E1265–E1275 (11 items) via `EnhancementBatchPhase129Registrar` (sbom-supplier-attestation-intake…).


**Wave 661 (shipped):** **Dedicated deepen batch Phase 130** — E1276–E1286 (11 items) via `EnhancementBatchPhase130Registrar` (vex-embargo-timer-cues-lite…).


**Wave 662 (shipped):** **Dedicated deepen batch Phase 131** — E1287–E1297 (11 items) via `EnhancementBatchPhase131Registrar` (component-owner-assignment-wizard…).


**Wave 663 (shipped):** **Dedicated deepen batch Phase 132** — E1298–E1308 (11 items) via `EnhancementBatchPhase132Registrar` (component-reachability-ci-gate…).


**Wave 664 (shipped):** **Dedicated deepen batch Phase 133** — E1309–E1319 (11 items) via `EnhancementBatchPhase133Registrar` (graph-export-size-budget-warnings…).


**Wave 665 (shipped):** **Dedicated deepen batch Phase 134** — E1320–E1330 (11 items) via `EnhancementBatchPhase134Registrar` (supply-ga-readiness-freeze…).


**Wave 666 (shipped):** **Dedicated deepen batch Phase 135** — E1331–E1341 (11 items) via `EnhancementBatchPhase135Registrar` (provenance-auditor-replay-pack…).


**Wave 667 (shipped):** **Dedicated deepen batch Phase 136** — E1342–E1352 (11 items) via `EnhancementBatchPhase136Registrar` (supplier-kpi-sparkline-export…).


**Wave 668 (shipped):** **Dedicated deepen batch Phase 137** — E1353–E1363 (11 items) via `EnhancementBatchPhase137Registrar` (cloud-tag-taxonomy-migrate-wizard…).


**Wave 669 (shipped):** **Dedicated deepen batch Phase 138** — E1364–E1374 (11 items) via `EnhancementBatchPhase138Registrar` (posture-portal-badge-stale-detector…).


**Wave 670 (shipped):** **Dedicated deepen batch Phase 139** — E1375–E1385 (11 items) via `EnhancementBatchPhase139Registrar` (benchmark-evidence-checksum-ledger…).


**Wave 671 (shipped):** **Dedicated deepen batch Phase 140** — E1386–E1396 (11 items) via `EnhancementBatchPhase140Registrar` (k8s-resource-quota-drift-ci…).


**Wave 672 (shipped):** **Dedicated deepen batch Phase 141** — E1397–E1407 (11 items) via `EnhancementBatchPhase141Registrar` (cloud-checksum-ledger-board…).


**Wave 673 (shipped):** **Dedicated deepen batch Phase 142** — E1408–E1418 (11 items) via `EnhancementBatchPhase142Registrar` (correlation-confidence-scoreboard…).


**Wave 674 (shipped):** **Dedicated deepen batch Phase 143** — E1419–E1429 (11 items) via `EnhancementBatchPhase143Registrar` (runtime-multi-language-notices…).


**Wave 675 (shipped):** **Dedicated deepen batch Phase 144** — E1430–E1440 (11 items) via `EnhancementBatchPhase144Registrar` (alert-tag-consistency-ci…).


**Wave 676 (shipped):** **Dedicated deepen batch Phase 145** — E1441–E1451 (11 items) via `EnhancementBatchPhase145Registrar` (runtime-checksum-verify-dry-run…).


**Wave 677 (shipped):** **Dedicated deepen batch Phase 146** — E1452–E1462 (11 items) via `EnhancementBatchPhase146Registrar` (ci-cache-warm-planner-deepen…).


**Wave 678 (shipped):** **Dedicated deepen batch Phase 147** — E1463–E1473 (11 items) via `EnhancementBatchPhase147Registrar` (pr-dual-control-for-policy-waive…).


**Wave 679 (shipped):** **Dedicated deepen batch Phase 148** — E1474–E1484 (11 items) via `EnhancementBatchPhase148Registrar` (ci-after-action-templates…).


**Wave 680 (shipped):** **Dedicated deepen batch Phase 149** — E1485–E1495 (11 items) via `EnhancementBatchPhase149Registrar` (developer-kpi-mttf-lite…).


**Wave 681 (shipped):** **Dedicated deepen batch Phase 150** — E1496–E1506 (11 items) via `EnhancementBatchPhase150Registrar` (ci-tabletop-scenario-library…).


**Wave 682 (shipped):** **Dedicated deepen batch Phase 151** — E1507–E1517 (11 items) via `EnhancementBatchPhase151Registrar` (policy-tabletop-inject-library…).


**Wave 683 (shipped):** **Dedicated deepen batch Phase 152** — E1518–E1528 (11 items) via `EnhancementBatchPhase152Registrar` (gate-ci-explainability-deepen…).


**Wave 684 (shipped):** **Dedicated deepen batch Phase 153** — E1529–E1539 (11 items) via `EnhancementBatchPhase153Registrar` (policy-sparkline-for-waives…).


**Wave 685 (shipped):** **Dedicated deepen batch Phase 154** — E1540–E1550 (11 items) via `EnhancementBatchPhase154Registrar` (gate-provenance-link-board…).


**Wave 686 (shipped):** **Dedicated deepen batch Phase 155** — E1551–E1561 (11 items) via `EnhancementBatchPhase155Registrar` (public-badge-stale-detector-deepen…).


**Wave 687 (shipped):** **Dedicated deepen batch Phase 156** — E1562–E1572 (11 items) via `EnhancementBatchPhase156Registrar` (portal-false-positive-feedback…).


**Wave 688 (shipped):** **Dedicated deepen batch Phase 157** — E1573–E1583 (11 items) via `EnhancementBatchPhase157Registrar` (customer-sla-holiday-adjuster…).


**Wave 689 (shipped):** **Dedicated deepen batch Phase 158** — E1584–E1594 (11 items) via `EnhancementBatchPhase158Registrar` (portal-operator-runbook-index…).


**Wave 690 (shipped):** **Dedicated deepen batch Phase 159** — E1595–E1605 (11 items) via `EnhancementBatchPhase159Registrar` (badge-portal-health-board…).


**Wave 691 (shipped):** **Dedicated deepen batch Phase 160** — E1606–E1616 (11 items) via `EnhancementBatchPhase160Registrar` (counsel-tabletop-inject-library…).


**Wave 692 (shipped):** **Dedicated deepen batch Phase 161** — E1617–E1627 (11 items) via `EnhancementBatchPhase161Registrar` (counsel-checksum-ledger-deepen…).


**Wave 693 (shipped):** **Dedicated deepen batch Phase 162** — E1628–E1638 (11 items) via `EnhancementBatchPhase162Registrar` (binder-mock-drill-scoring…).


**Wave 694 (shipped):** **Dedicated deepen batch Phase 163** — E1639–E1649 (11 items) via `EnhancementBatchPhase163Registrar` (counsel-drift-vs-last-binder-ci…).


**Wave 695 (shipped):** **Dedicated deepen batch Phase 164** — E1650–E1660 (11 items) via `EnhancementBatchPhase164Registrar` (authority-readiness-freeze-board…).


**Wave 696 (shipped):** **Dedicated deepen batch Phase 165** — E1661–E1671 (11 items) via `EnhancementBatchPhase165Registrar` (tenant-ga-readiness-freeze…).


**Wave 697 (shipped):** **Dedicated deepen batch Phase 166** — E1672–E1682 (11 items) via `EnhancementBatchPhase166Registrar` (mssp-buyer-diligence-pack…).


**Wave 698 (shipped):** **Dedicated deepen batch Phase 167** — E1683–E1693 (11 items) via `EnhancementBatchPhase167Registrar` (tenant-enrichment-trust-board…).


**Wave 699 (shipped):** **Dedicated deepen batch Phase 168** — E1694–E1704 (11 items) via `EnhancementBatchPhase168Registrar` (mssp-family-rollup-for-orgs…).


**Wave 700 (shipped):** **Dedicated deepen batch Phase 169** — E1705–E1715 (11 items) via `EnhancementBatchPhase169Registrar` (ops-tabletop-inject-library…).


**Wave 701 (shipped):** **Dedicated deepen batch Phase 170** — E1716–E1726 (11 items) via `EnhancementBatchPhase170Registrar` (upgrade-tag-taxonomy-migrate…).


**Wave 702 (shipped):** **Dedicated deepen batch Phase 171** — E1727–E1737 (11 items) via `EnhancementBatchPhase171Registrar` (ops-vs-ci-correlation-board…).


**Wave 703 (shipped):** **Dedicated deepen batch Phase 172** — E1738–E1748 (11 items) via `EnhancementBatchPhase172Registrar` (connector-release-freeze-gate…).


**Wave 704 (shipped):** **Dedicated deepen batch Phase 173** — E1749–E1759 (11 items) via `EnhancementBatchPhase173Registrar` (ops-secret-rotate-checklist…).


**Wave 705 (shipped):** **Dedicated deepen batch Phase 174** — E1760–E1770 (11 items) via `EnhancementBatchPhase174Registrar` (forge-ga-readiness-freeze…).


**Wave 706 (shipped):** **Dedicated deepen batch Phase 175** — E1771–E1781 (11 items) via `EnhancementBatchPhase175Registrar` (notify-buyer-diligence-pack…).


**Wave 707 (shipped):** **Dedicated deepen batch Phase 176** — E1782–E1792 (11 items) via `EnhancementBatchPhase176Registrar` (ticket-enrichment-trust-board…).


**Wave 708 (shipped):** **Dedicated deepen batch Phase 177** — E1793–E1803 (11 items) via `EnhancementBatchPhase177Registrar` (forge-family-rollup-for-projects…).


**Wave 709 (shipped):** **Dedicated deepen batch Phase 178** — E1804–E1814 (11 items) via `EnhancementBatchPhase178Registrar` (custody-dual-control-release-queue…).


**Wave 710 (shipped):** **Dedicated deepen batch Phase 179** — E1815–E1825 (11 items) via `EnhancementBatchPhase179Registrar` (export-tag-taxonomy-migrate…).


**Wave 711 (shipped):** **Dedicated deepen batch Phase 180** — E1826–E1836 (11 items) via `EnhancementBatchPhase180Registrar` (replay-vs-audit-log-board…).


**Wave 712 (shipped):** **Dedicated deepen batch Phase 181** — E1837–E1847 (11 items) via `EnhancementBatchPhase181Registrar` (custody-release-freeze-gate…).


**Wave 713 (shipped):** **Dedicated deepen batch Phase 182** — E1848–E1858 (11 items) via `EnhancementBatchPhase182Registrar` (export-format-roundtrip-ci…).


**Wave 714 (shipped):** **Dedicated deepen batch Phase 183** — E1859–E1869 (11 items) via `EnhancementBatchPhase183Registrar` (a11y-portal-badge-stale…).


**Wave 715 (shipped):** **Dedicated deepen batch Phase 184** — E1870–E1880 (11 items) via `EnhancementBatchPhase184Registrar` (workflow-quarantine-aging-alerts…).


**Wave 716 (shipped):** **Dedicated deepen batch Phase 185** — E1881–E1891 (11 items) via `EnhancementBatchPhase185Registrar` (ui-handoff-to-counsel-pack…).


**Wave 717 (shipped):** **Dedicated deepen batch Phase 186** — E1892–E1902 (11 items) via `EnhancementBatchPhase186Registrar` (a11y-backlog-burn-down…).


**Wave 718 (shipped):** **Dedicated deepen batch Phase 187** — E1903–E1913 (11 items) via `EnhancementBatchPhase187Registrar` (perf-kpi-week-over-week-board…).


**Wave 719 (shipped):** **Dedicated deepen batch Phase 188** — E1914–E1924 (11 items) via `EnhancementBatchPhase188Registrar` (scale-release-train-freeze…).


**Wave 720 (shipped):** **Dedicated deepen batch Phase 189** — E1925–E1935 (11 items) via `EnhancementBatchPhase189Registrar` (slo-faq-for-evaluators…).


**Wave 721 (shipped):** **Dedicated deepen batch Phase 190** — E1936–E1946 (11 items) via `EnhancementBatchPhase190Registrar` (perf-provenance-link-board…).


**Wave 722 (shipped):** **Dedicated deepen batch Phase 191** — E1947–E1957 (11 items) via `EnhancementBatchPhase191Registrar` (scale-db-pool-planner-lite…).


**Wave 723 (shipped):** **Dedicated deepen batch Phase 192** — E1958–E1968 (11 items) via `EnhancementBatchPhase192Registrar` (evaluator-freeze-checklist-audits…).


**Wave 724 (shipped):** **Dedicated deepen batch Phase 193** — E1969–E1979 (11 items) via `EnhancementBatchPhase193Registrar` (buyer-after-action-templates…).


**Wave 725 (shipped):** **Dedicated deepen batch Phase 194** — E1980–E1990 (11 items) via `EnhancementBatchPhase194Registrar` (procurement-kpi-for-cycle-time…).


**Wave 726 (shipped):** **Dedicated deepen batch Phase 195** — E1991–E2000 (10 items) via `EnhancementBatchPhase195Registrar` (evaluator-tabletop-scenario-library…).


**Wave 727 (shipped):** **Enhancement catalog Phase 15 expand** — catalog grows to E0001–E3000; sync passes at 3000; domain expected 150/domain.

**Wave 728 (shipped):** **Wave-3 evaluate** — `POST /api/v1/enhancements/evaluate` covers E2001–E3000.

**Wave 729 (shipped):** **Wave-3 evaluate-range** — range clamps to 3000.

**Wave 730 (shipped):** **Domain rollup 20×150** — domain rollup pass criteria.

**Wave 731 (shipped):** **Priority board wave-3** — P0/P1/P2 include E2001–E3000.

**Wave 732 (shipped):** **Progress totals 3000** — catalogActive=3000.

**Wave 733 (shipped):** **Batch activate wave-3** — activate ranges within 1–3000.

**Wave 734 (shipped):** **Gaps export wave-3** — HonestGaps stubs for E2001+.

**Wave 735 (shipped):** **Demo meta Phase 15** — `wave727-740-enhancement-backlog-catalog-phase15-demo.sh`.

**Wave 736 (shipped):** **CI dimension 3000** — catalog+domain rollup CI cue.

**Wave 737 (shipped):** **UI deepen24 ENH 3000** — EuCompliancePage + client defaults to 3000.

**Wave 738 (shipped):** **Enhancement board 3000** — board default to=3000.

**Wave 739 (shipped):** **Evidence-gate `failOn:ENH` covers 3000** — API response wave remains **530**.

**Wave 740 (shipped):** **HonestGaps + docs Phase 15** — `ENHANCEMENT_BACKLOG_WAVE3_LITE` + `docs/ENHANCEMENTS_3000.md`.



**Wave 741 (shipped):** **Dedicated deepen batch Phase 197** — E2001–E2011 (11 items) via `EnhancementBatchPhase197Registrar` (art-13-residual-risk-wave-3-deepen-cues…).


**Wave 742 (shipped):** **Dedicated deepen batch Phase 198** — E2012–E2022 (11 items) via `EnhancementBatchPhase198Registrar` (doc-annex-completeness-ci-board…).


**Wave 743 (shipped):** **Dedicated deepen batch Phase 199** — E2023–E2033 (11 items) via `EnhancementBatchPhase199Registrar` (sku-readiness-dual-control-queue-lite…).


**Wave 744 (shipped):** **Dedicated deepen batch Phase 200** — E2034–E2044 (11 items) via `EnhancementBatchPhase200Registrar` (security-update-publish-auditor-replay-pack…).


**Wave 745 (shipped):** **Dedicated deepen batch Phase 201** — E2045–E2055 (11 items) via `EnhancementBatchPhase201Registrar` (lab-dual-control-release-train-freeze-gate…).


**Wave 746 (shipped):** **Dedicated deepen batch Phase 202** — E2056–E2066 (11 items) via `EnhancementBatchPhase202Registrar` (art-21-measure-wave-3-deepen-cues…).


**Wave 747 (shipped):** **Dedicated deepen batch Phase 203** — E2067–E2077 (11 items) via `EnhancementBatchPhase203Registrar` (significant-incident-completeness-ci-board…).


**Wave 748 (shipped):** **Dedicated deepen batch Phase 204** — E2078–E2088 (11 items) via `EnhancementBatchPhase204Registrar` (authority-handoff-dual-control-queue-lite…).


**Wave 749 (shipped):** **Dedicated deepen batch Phase 205** — E2089–E2099 (11 items) via `EnhancementBatchPhase205Registrar` (tabletop-drill-auditor-replay-pack…).


**Wave 750 (shipped):** **Dedicated deepen batch Phase 206** — E2100–E2110 (11 items) via `EnhancementBatchPhase206Registrar` (cross-border-contact-release-train-freeze-gate…).


**Wave 751 (shipped):** **Dedicated deepen batch Phase 207** — E2111–E2121 (11 items) via `EnhancementBatchPhase207Registrar` (third-party-register-wave-3-deepen-cues…).


**Wave 752 (shipped):** **Dedicated deepen batch Phase 208** — E2122–E2132 (11 items) via `EnhancementBatchPhase208Registrar` (concentration-risk-completeness-ci-board…).


**Wave 753 (shipped):** **Dedicated deepen batch Phase 209** — E2133–E2143 (11 items) via `EnhancementBatchPhase209Registrar` (exit-plan-dual-control-queue-lite…).


**Wave 754 (shipped):** **Dedicated deepen batch Phase 210** — E2144–E2154 (11 items) via `EnhancementBatchPhase210Registrar` (register-completeness-auditor-replay-pack…).


**Wave 755 (shipped):** **Dedicated deepen batch Phase 211** — E2155–E2165 (11 items) via `EnhancementBatchPhase211Registrar` (residency-boundary-release-train-freeze-gate…).


**Wave 756 (shipped):** **Dedicated deepen batch Phase 212** — E2166–E2176 (11 items) via `EnhancementBatchPhase212Registrar` (offline-bundle-wave-3-deepen-cues…).


**Wave 757 (shipped):** **Dedicated deepen batch Phase 213** — E2177–E2187 (11 items) via `EnhancementBatchPhase213Registrar` (sovereign-backup-completeness-ci-board…).


**Wave 758 (shipped):** **Dedicated deepen batch Phase 214** — E2188–E2198 (11 items) via `EnhancementBatchPhase214Registrar` (media-custody-dual-control-queue-lite…).


**Wave 759 (shipped):** **Dedicated deepen batch Phase 215** — E2199–E2209 (11 items) via `EnhancementBatchPhase215Registrar` (failover-tabletop-auditor-replay-pack…).


**Wave 760 (shipped):** **Dedicated deepen batch Phase 216** — E2210–E2220 (11 items) via `EnhancementBatchPhase216Registrar` (duplicate-cluster-release-train-freeze-gate…).


**Wave 761 (shipped):** **Dedicated deepen batch Phase 217** — E2221–E2231 (11 items) via `EnhancementBatchPhase217Registrar` (severity-override-wave-3-deepen-cues…).


**Wave 762 (shipped):** **Dedicated deepen batch Phase 218** — E2232–E2242 (11 items) via `EnhancementBatchPhase218Registrar` (fingerprint-collision-completeness-ci-board…).


**Wave 763 (shipped):** **Dedicated deepen batch Phase 219** — E2243–E2253 (11 items) via `EnhancementBatchPhase219Registrar` (backlog-burn-down-dual-control-queue-lite…).


**Wave 764 (shipped):** **Dedicated deepen batch Phase 220** — E2254–E2264 (11 items) via `EnhancementBatchPhase220Registrar` (sbom-diff-noise-auditor-replay-pack…).


**Wave 765 (shipped):** **Dedicated deepen batch Phase 221** — E2265–E2275 (11 items) via `EnhancementBatchPhase221Registrar` (license-conflict-release-train-freeze-gate…).


**Wave 766 (shipped):** **Dedicated deepen batch Phase 222** — E2276–E2286 (11 items) via `EnhancementBatchPhase222Registrar` (component-alias-wave-3-deepen-cues…).


**Wave 767 (shipped):** **Dedicated deepen batch Phase 223** — E2287–E2297 (11 items) via `EnhancementBatchPhase223Registrar` (spdx-validate-completeness-ci-board…).


**Wave 768 (shipped):** **Dedicated deepen batch Phase 224** — E2298–E2308 (11 items) via `EnhancementBatchPhase224Registrar` (roundtrip-format-dual-control-queue-lite…).


**Wave 769 (shipped):** **Dedicated deepen batch Phase 225** — E2309–E2319 (11 items) via `EnhancementBatchPhase225Registrar` (supplier-tier-auditor-replay-pack…).


**Wave 770 (shipped):** **Dedicated deepen batch Phase 226** — E2320–E2330 (11 items) via `EnhancementBatchPhase226Registrar` (attestation-freshness-release-train-freeze-gate…).


**Wave 771 (shipped):** **Dedicated deepen batch Phase 227** — E2331–E2341 (11 items) via `EnhancementBatchPhase227Registrar` (exit-plan-drill-wave-3-deepen-cues…).


**Wave 772 (shipped):** **Dedicated deepen batch Phase 228** — E2342–E2352 (11 items) via `EnhancementBatchPhase228Registrar` (diligence-questionnaire-completeness-ci-board…).


**Wave 773 (shipped):** **Dedicated deepen batch Phase 229** — E2353–E2363 (11 items) via `EnhancementBatchPhase229Registrar` (posture-drift-dual-control-queue-lite…).


**Wave 774 (shipped):** **Dedicated deepen batch Phase 230** — E2364–E2374 (11 items) via `EnhancementBatchPhase230Registrar` (benchmark-gap-auditor-replay-pack…).


**Wave 775 (shipped):** **Dedicated deepen batch Phase 231** — E2375–E2385 (11 items) via `EnhancementBatchPhase231Registrar` (rbac-overprivilege-release-train-freeze-gate…).


**Wave 776 (shipped):** **Dedicated deepen batch Phase 232** — E2386–E2396 (11 items) via `EnhancementBatchPhase232Registrar` (privileged-pod-wave-3-deepen-cues…).


**Wave 777 (shipped):** **Dedicated deepen batch Phase 233** — E2397–E2407 (11 items) via `EnhancementBatchPhase233Registrar` (image-provenance-completeness-ci-board…).


**Wave 778 (shipped):** **Dedicated deepen batch Phase 234** — E2408–E2418 (11 items) via `EnhancementBatchPhase234Registrar` (alert-flood-dual-control-queue-lite…).


**Wave 779 (shipped):** **Dedicated deepen batch Phase 235** — E2419–E2429 (11 items) via `EnhancementBatchPhase235Registrar` (correlation-confidence-auditor-replay-pack…).


**Wave 780 (shipped):** **Dedicated deepen batch Phase 236** — E2430–E2440 (11 items) via `EnhancementBatchPhase236Registrar` (acknowledge-queue-release-train-freeze-gate…).


**Wave 781 (shipped):** **Dedicated deepen batch Phase 237** — E2441–E2451 (11 items) via `EnhancementBatchPhase237Registrar` (mttd-board-wave-3-deepen-cues…).


**Wave 782 (shipped):** **Dedicated deepen batch Phase 238** — E2452–E2462 (11 items) via `EnhancementBatchPhase238Registrar` (pr-annotation-noise-completeness-ci-board…).


**Wave 783 (shipped):** **Dedicated deepen batch Phase 239** — E2463–E2473 (11 items) via `EnhancementBatchPhase239Registrar` (fix-hint-library-dual-control-queue-lite…).


**Wave 784 (shipped):** **Dedicated deepen batch Phase 240** — E2474–E2484 (11 items) via `EnhancementBatchPhase240Registrar` (flaky-gate-auditor-replay-pack…).


**Wave 785 (shipped):** **Dedicated deepen batch Phase 241** — E2485–E2495 (11 items) via `EnhancementBatchPhase241Registrar` (monorepo-rollup-release-train-freeze-gate…).


**Wave 786 (shipped):** **Dedicated deepen batch Phase 242** — E2496–E2506 (11 items) via `EnhancementBatchPhase242Registrar` (fix-verify-evidence-wave-3-deepen-cues…).


**Wave 787 (shipped):** **Dedicated deepen batch Phase 243** — E2507–E2517 (11 items) via `EnhancementBatchPhase243Registrar` (failon-explain-completeness-ci-board…).


**Wave 788 (shipped):** **Dedicated deepen batch Phase 244** — E2518–E2528 (11 items) via `EnhancementBatchPhase244Registrar` (rego-noise-dual-control-queue-lite…).


**Wave 789 (shipped):** **Dedicated deepen batch Phase 245** — E2529–E2539 (11 items) via `EnhancementBatchPhase245Registrar` (waive-analytics-auditor-replay-pack…).


**Wave 790 (shipped):** **Dedicated deepen batch Phase 246** — E2540–E2550 (11 items) via `EnhancementBatchPhase246Registrar` (pack-import-conflict-release-train-freeze-gate…).


**Wave 791 (shipped):** **Dedicated deepen batch Phase 247** — E2551–E2561 (11 items) via `EnhancementBatchPhase247Registrar` (public-badge-stale-wave-3-deepen-cues…).


**Wave 792 (shipped):** **Dedicated deepen batch Phase 248** — E2562–E2572 (11 items) via `EnhancementBatchPhase248Registrar` (customer-notice-completeness-ci-board…).


**Wave 793 (shipped):** **Dedicated deepen batch Phase 249** — E2573–E2583 (11 items) via `EnhancementBatchPhase249Registrar` (cvd-public-status-dual-control-queue-lite…).


**Wave 794 (shipped):** **Dedicated deepen batch Phase 250** — E2584–E2594 (11 items) via `EnhancementBatchPhase250Registrar` (support-badge-sync-auditor-replay-pack…).


**Wave 795 (shipped):** **Dedicated deepen batch Phase 251** — E2595–E2605 (11 items) via `EnhancementBatchPhase251Registrar` (offline-cache-release-train-freeze-gate…).


**Wave 796 (shipped):** **Dedicated deepen batch Phase 252** — E2606–E2616 (11 items) via `EnhancementBatchPhase252Registrar` (authority-q-a-wave-3-deepen-cues…).


**Wave 797 (shipped):** **Dedicated deepen batch Phase 253** — E2617–E2627 (11 items) via `EnhancementBatchPhase253Registrar` (handoff-zip-completeness-ci-board…).


**Wave 798 (shipped):** **Dedicated deepen batch Phase 254** — E2628–E2638 (11 items) via `EnhancementBatchPhase254Registrar` (matter-rollup-dual-control-queue-lite…).


**Wave 799 (shipped):** **Dedicated deepen batch Phase 255** — E2639–E2649 (11 items) via `EnhancementBatchPhase255Registrar` (liaison-rota-auditor-replay-pack…).


**Wave 800 (shipped):** **Dedicated deepen batch Phase 256** — E2650–E2660 (11 items) via `EnhancementBatchPhase256Registrar` (chain-of-custody-release-train-freeze-gate…).


**Wave 801 (shipped):** **Dedicated deepen batch Phase 257** — E2661–E2671 (11 items) via `EnhancementBatchPhase257Registrar` (quota-budget-wave-3-deepen-cues…).


**Wave 802 (shipped):** **Dedicated deepen batch Phase 258** — E2672–E2682 (11 items) via `EnhancementBatchPhase258Registrar` (no-tde-honest-gap-completeness-ci-board…).


**Wave 803 (shipped):** **Dedicated deepen batch Phase 259** — E2683–E2693 (11 items) via `EnhancementBatchPhase259Registrar` (residency-per-tenant-dual-control-queue-lite…).


**Wave 804 (shipped):** **Dedicated deepen batch Phase 260** — E2694–E2704 (11 items) via `EnhancementBatchPhase260Registrar` (managed-ops-raci-auditor-replay-pack…).


**Wave 805 (shipped):** **Dedicated deepen batch Phase 261** — E2705–E2715 (11 items) via `EnhancementBatchPhase261Registrar` (runbook-freshness-release-train-freeze-gate…).


**Wave 806 (shipped):** **Dedicated deepen batch Phase 262** — E2716–E2726 (11 items) via `EnhancementBatchPhase262Registrar` (backup-verify-wave-3-deepen-cues…).


**Wave 807 (shipped):** **Dedicated deepen batch Phase 263** — E2727–E2737 (11 items) via `EnhancementBatchPhase263Registrar` (secret-rotate-completeness-ci-board…).


**Wave 808 (shipped):** **Dedicated deepen batch Phase 264** — E2738–E2748 (11 items) via `EnhancementBatchPhase264Registrar` (rollback-dry-run-dual-control-queue-lite…).


**Wave 809 (shipped):** **Dedicated deepen batch Phase 265** — E2749–E2759 (11 items) via `EnhancementBatchPhase265Registrar` (config-drift-auditor-replay-pack…).


**Wave 810 (shipped):** **Dedicated deepen batch Phase 266** — E2760–E2770 (11 items) via `EnhancementBatchPhase266Registrar` (notify-flood-release-train-freeze-gate…).


**Wave 811 (shipped):** **Dedicated deepen batch Phase 267** — E2771–E2781 (11 items) via `EnhancementBatchPhase267Registrar` (channel-allowlist-wave-3-deepen-cues…).


**Wave 812 (shipped):** **Dedicated deepen batch Phase 268** — E2782–E2792 (11 items) via `EnhancementBatchPhase268Registrar` (pr-annotation-completeness-ci-board…).


**Wave 813 (shipped):** **Dedicated deepen batch Phase 269** — E2793–E2803 (11 items) via `EnhancementBatchPhase269Registrar` (delivery-lag-dual-control-queue-lite…).


**Wave 814 (shipped):** **Dedicated deepen batch Phase 270** — E2804–E2814 (11 items) via `EnhancementBatchPhase270Registrar` (custody-hash-chain-auditor-replay-pack…).


**Wave 815 (shipped):** **Dedicated deepen batch Phase 271** — E2815–E2825 (11 items) via `EnhancementBatchPhase271Registrar` (export-redaction-release-train-freeze-gate…).


**Wave 816 (shipped):** **Dedicated deepen batch Phase 272** — E2826–E2836 (11 items) via `EnhancementBatchPhase272Registrar` (retention-exception-wave-3-deepen-cues…).


**Wave 817 (shipped):** **Dedicated deepen batch Phase 273** — E2837–E2847 (11 items) via `EnhancementBatchPhase273Registrar` (volume-sparkline-completeness-ci-board…).


**Wave 818 (shipped):** **Dedicated deepen batch Phase 274** — E2848–E2858 (11 items) via `EnhancementBatchPhase274Registrar` (archivists-raci-dual-control-queue-lite…).


**Wave 819 (shipped):** **Dedicated deepen batch Phase 275** — E2859–E2869 (11 items) via `EnhancementBatchPhase275Registrar` (wizard-abandon-auditor-replay-pack…).


**Wave 820 (shipped):** **Dedicated deepen batch Phase 276** — E2870–E2880 (11 items) via `EnhancementBatchPhase276Registrar` (screen-reader-path-release-train-freeze-gate…).


**Wave 821 (shipped):** **Dedicated deepen batch Phase 277** — E2881–E2891 (11 items) via `EnhancementBatchPhase277Registrar` (progress-resume-wave-3-deepen-cues…).


**Wave 822 (shipped):** **Dedicated deepen batch Phase 278** — E2892–E2902 (11 items) via `EnhancementBatchPhase278Registrar` (theme-template-completeness-ci-board…).


**Wave 823 (shipped):** **Dedicated deepen batch Phase 279** — E2903–E2913 (11 items) via `EnhancementBatchPhase279Registrar` (error-budget-burn-dual-control-queue-lite…).


**Wave 824 (shipped):** **Dedicated deepen batch Phase 280** — E2914–E2924 (11 items) via `EnhancementBatchPhase280Registrar` (latency-p99-auditor-replay-pack…).


**Wave 825 (shipped):** **Dedicated deepen batch Phase 281** — E2925–E2935 (11 items) via `EnhancementBatchPhase281Registrar` (cache-hit-rate-release-train-freeze-gate…).


**Wave 826 (shipped):** **Dedicated deepen batch Phase 282** — E2936–E2946 (11 items) via `EnhancementBatchPhase282Registrar` (horizontal-lab-wave-3-deepen-cues…).


**Wave 827 (shipped):** **Dedicated deepen batch Phase 283** — E2947–E2957 (11 items) via `EnhancementBatchPhase283Registrar` (burn-alert-narrative-completeness-ci-board…).


**Wave 828 (shipped):** **Dedicated deepen batch Phase 284** — E2958–E2968 (11 items) via `EnhancementBatchPhase284Registrar` (scorecard-sparkline-dual-control-queue-lite…).


**Wave 829 (shipped):** **Dedicated deepen batch Phase 285** — E2969–E2979 (11 items) via `EnhancementBatchPhase285Registrar` (roi-calculator-auditor-replay-pack…).


**Wave 830 (shipped):** **Dedicated deepen batch Phase 286** — E2980–E2990 (11 items) via `EnhancementBatchPhase286Registrar` (export-control-faq-release-train-freeze-gate…).


**Wave 831 (shipped):** **Dedicated deepen batch Phase 287** — E2991–E3000 (10 items) via `EnhancementBatchPhase287Registrar` (diligence-pack-wave-3-deepen-cues…).


**Wave 832 (shipped):** **Enhancement all-lists complete** — E0001–E3000 catalog flags `shippedDedicated=true`; `docs/ENHANCEMENTS_ALL.md`; progress `allListsComplete=true`.


**Wave 833 (shipped):** **Enhancement catalog Phase 16 expand** — catalog grows to E0001–E8000 (+5000); sync passes at 8000; domain expected 400/domain.

**Wave 834 (shipped):** **Next-5000 evaluate** — covers E3001–E8000 ids.

**Wave 835 (shipped):** **Next-5000 evaluate-range** — range clamps to 8000.

**Wave 836 (shipped):** **Domain rollup 20×400** — domain rollup pass criteria.

**Wave 837 (shipped):** **Priority board next-5000** — P0/P1/P2 include E3001–E8000.

**Wave 838 (shipped):** **Progress totals 8000** — catalogActive=8000.

**Wave 839 (shipped):** **Batch activate next-5000** — activate ranges within 1–8000.

**Wave 840 (shipped):** **Gaps export next-5000** — HonestGaps stubs for E3001+.

**Wave 841 (shipped):** **Demo meta Phase 16** — `wave833-846-enhancement-backlog-catalog-phase16-demo.sh`.

**Wave 842 (shipped):** **CI dimension 8000** — catalog+domain rollup CI cue.

**Wave 843 (shipped):** **UI deepen24 ENH 8000** — EuCompliancePage + client defaults to 8000.

**Wave 844 (shipped):** **Enhancement board 8000** — board default to=8000.

**Wave 845 (shipped):** **Evidence-gate `failOn:ENH` covers 8000** — API response wave remains **530**.

**Wave 846 (shipped):** **HonestGaps + docs Phase 16** — `ENHANCEMENT_BACKLOG_WAVE4_5K_LITE` + `docs/ENHANCEMENTS_8000.md`.



**Wave 847 (shipped):** **Dedicated deepen batch Phase 290** — E3001–E3011 (11 items) via `EnhancementBatchPhase290Registrar` (eu-cra-art-13-checklist-batch-a-deepen-cues…).


**Wave 848 (shipped):** **Dedicated deepen batch Phase 291** — E3012–E3022 (11 items) via `EnhancementBatchPhase291Registrar` (eu-cra-support-period-countdown-batch-b-complete…).


**Wave 849 (shipped):** **Dedicated deepen batch Phase 292** — E3023–E3033 (11 items) via `EnhancementBatchPhase292Registrar` (eu-cra-doc-annex-batch-c-dual-control-queue…).


**Wave 850 (shipped):** **Dedicated deepen batch Phase 293** — E3034–E3044 (11 items) via `EnhancementBatchPhase293Registrar` (eu-cra-cvd-embargo-batch-d-auditor-replay-pack…).


**Wave 851 (shipped):** **Dedicated deepen batch Phase 294** — E3045–E3055 (11 items) via `EnhancementBatchPhase294Registrar` (eu-cra-sku-readiness-batch-e-release-train-freez…).


**Wave 852 (shipped):** **Dedicated deepen batch Phase 295** — E3056–E3066 (11 items) via `EnhancementBatchPhase295Registrar` (eu-cra-manufacturer-raci-batch-f-kpi-sparkline-e…).


**Wave 853 (shipped):** **Dedicated deepen batch Phase 296** — E3067–E3077 (11 items) via `EnhancementBatchPhase296Registrar` (eu-cra-security-update-publish-batch-g-exception…).


**Wave 854 (shipped):** **Dedicated deepen batch Phase 297** — E3078–E3088 (11 items) via `EnhancementBatchPhase297Registrar` (eu-cra-conformity-route-batch-h-quarantine-alert…).


**Wave 855 (shipped):** **Dedicated deepen batch Phase 298** — E3089–E3099 (11 items) via `EnhancementBatchPhase298Registrar` (eu-cra-lab-dual-control-batch-i-counsel-q-a-stub…).


**Wave 856 (shipped):** **Dedicated deepen batch Phase 299** — E3100–E3110 (11 items) via `EnhancementBatchPhase299Registrar` (eu-cra-market-surveillance-batch-j-ga-readiness-…).


**Wave 857 (shipped):** **Dedicated deepen batch Phase 300** — E3111–E3121 (11 items) via `EnhancementBatchPhase300Registrar` (eu-cra-art-11-calendar-batch-a-deepen-cues…).


**Wave 858 (shipped):** **Dedicated deepen batch Phase 301** — E3122–E3132 (11 items) via `EnhancementBatchPhase301Registrar` (eu-cra-art-14-publish-batch-b-completeness-ci…).


**Wave 859 (shipped):** **Dedicated deepen batch Phase 302** — E3133–E3143 (11 items) via `EnhancementBatchPhase302Registrar` (eu-cra-art-21-policy-batch-c-dual-control-queue…).


**Wave 860 (shipped):** **Dedicated deepen batch Phase 303** — E3144–E3154 (11 items) via `EnhancementBatchPhase303Registrar` (eu-cra-product-taxonomy-batch-d-auditor-replay-p…).


**Wave 861 (shipped):** **Dedicated deepen batch Phase 304** — E3155–E3165 (11 items) via `EnhancementBatchPhase304Registrar` (eu-cra-oem-inheritance-batch-e-release-train-fre…).


**Wave 862 (shipped):** **Dedicated deepen batch Phase 305** — E3166–E3176 (11 items) via `EnhancementBatchPhase305Registrar` (eu-cra-recall-decision-tree-batch-f-kpi-sparklin…).


**Wave 863 (shipped):** **Dedicated deepen batch Phase 306** — E3177–E3187 (11 items) via `EnhancementBatchPhase306Registrar` (eu-cra-pen-test-binder-batch-g-exception-aging-b…).


**Wave 864 (shipped):** **Dedicated deepen batch Phase 307** — E3188–E3198 (11 items) via `EnhancementBatchPhase307Registrar` (eu-cra-doc-qr-offline-batch-h-quarantine-alerts…).


**Wave 865 (shipped):** **Dedicated deepen batch Phase 308** — E3199–E3209 (11 items) via `EnhancementBatchPhase308Registrar` (eu-cra-buyer-questionnaire-batch-i-counsel-q-a-s…).


**Wave 866 (shipped):** **Dedicated deepen batch Phase 309** — E3210–E3220 (11 items) via `EnhancementBatchPhase309Registrar` (eu-cra-cra-vs-red-matrix-batch-j-ga-readiness-fr…).


**Wave 867 (shipped):** **Dedicated deepen batch Phase 310** — E3221–E3231 (11 items) via `EnhancementBatchPhase310Registrar` (eu-cra-consumer-iot-profile-batch-a-deepen-cues…).


**Wave 868 (shipped):** **Dedicated deepen batch Phase 311** — E3232–E3242 (11 items) via `EnhancementBatchPhase311Registrar` (eu-cra-dossier-zip-batch-b-completeness-ci…).


**Wave 869 (shipped):** **Dedicated deepen batch Phase 312** — E3243–E3253 (11 items) via `EnhancementBatchPhase312Registrar` (eu-cra-freeze-gate-release-batch-c-dual-control-…).


**Wave 870 (shipped):** **Dedicated deepen batch Phase 313** — E3254–E3264 (11 items) via `EnhancementBatchPhase313Registrar` (eu-nis2-essential-entity-scope-batch-d-auditor-r…).


**Wave 871 (shipped):** **Dedicated deepen batch Phase 314** — E3265–E3275 (11 items) via `EnhancementBatchPhase314Registrar` (eu-nis2-art-21-measure-batch-e-release-train-fre…).


**Wave 872 (shipped):** **Dedicated deepen batch Phase 315** — E3276–E3286 (11 items) via `EnhancementBatchPhase315Registrar` (eu-nis2-csirt-notify-batch-f-kpi-sparkline-expor…).


**Wave 873 (shipped):** **Dedicated deepen batch Phase 316** — E3287–E3297 (11 items) via `EnhancementBatchPhase316Registrar` (eu-nis2-significant-incident-batch-g-exception-a…).


**Wave 874 (shipped):** **Dedicated deepen batch Phase 317** — E3298–E3308 (11 items) via `EnhancementBatchPhase317Registrar` (eu-nis2-entity-group-rollup-batch-h-quarantine-a…).


**Wave 875 (shipped):** **Dedicated deepen batch Phase 318** — E3309–E3319 (11 items) via `EnhancementBatchPhase318Registrar` (eu-nis2-authority-handoff-batch-i-counsel-q-a-st…).


**Wave 876 (shipped):** **Dedicated deepen batch Phase 319** — E3320–E3330 (11 items) via `EnhancementBatchPhase319Registrar` (eu-nis2-supplier-criticality-batch-j-ga-readines…).


**Wave 877 (shipped):** **Dedicated deepen batch Phase 320** — E3331–E3341 (11 items) via `EnhancementBatchPhase320Registrar` (eu-nis2-management-attestation-batch-a-deepen-cu…).


**Wave 878 (shipped):** **Dedicated deepen batch Phase 321** — E3342–E3352 (11 items) via `EnhancementBatchPhase321Registrar` (eu-nis2-cross-border-contact-batch-b-completenes…).


**Wave 879 (shipped):** **Dedicated deepen batch Phase 322** — E3353–E3363 (11 items) via `EnhancementBatchPhase322Registrar` (eu-nis2-penalty-narrative-batch-c-dual-control-q…).


**Wave 880 (shipped):** **Dedicated deepen batch Phase 323** — E3364–E3374 (11 items) via `EnhancementBatchPhase323Registrar` (eu-nis2-sector-energy-batch-d-auditor-replay-pac…).


**Wave 881 (shipped):** **Dedicated deepen batch Phase 324** — E3375–E3385 (11 items) via `EnhancementBatchPhase324Registrar` (eu-nis2-sector-health-batch-e-release-train-free…).


**Wave 882 (shipped):** **Dedicated deepen batch Phase 325** — E3386–E3396 (11 items) via `EnhancementBatchPhase325Registrar` (eu-nis2-sector-transport-batch-f-kpi-sparkline-e…).


**Wave 883 (shipped):** **Dedicated deepen batch Phase 326** — E3397–E3407 (11 items) via `EnhancementBatchPhase326Registrar` (eu-nis2-incident-severity-batch-g-exception-agin…).


**Wave 884 (shipped):** **Dedicated deepen batch Phase 327** — E3408–E3418 (11 items) via `EnhancementBatchPhase327Registrar` (eu-nis2-policy-exception-batch-h-quarantine-aler…).


**Wave 885 (shipped):** **Dedicated deepen batch Phase 328** — E3419–E3429 (11 items) via `EnhancementBatchPhase328Registrar` (eu-nis2-entity-classifier-batch-i-counsel-q-a-st…).


**Wave 886 (shipped):** **Dedicated deepen batch Phase 329** — E3430–E3440 (11 items) via `EnhancementBatchPhase329Registrar` (eu-nis2-retention-calendar-batch-j-ga-readiness-…).


**Wave 887 (shipped):** **Dedicated deepen batch Phase 330** — E3441–E3451 (11 items) via `EnhancementBatchPhase330Registrar` (eu-nis2-gap-burn-down-batch-a-deepen-cues…).


**Wave 888 (shipped):** **Dedicated deepen batch Phase 331** — E3452–E3462 (11 items) via `EnhancementBatchPhase331Registrar` (eu-nis2-cyber-hygiene-batch-b-completeness-ci…).


**Wave 889 (shipped):** **Dedicated deepen batch Phase 332** — E3463–E3473 (11 items) via `EnhancementBatchPhase332Registrar` (eu-nis2-incident-taxonomy-batch-c-dual-control-q…).


**Wave 890 (shipped):** **Dedicated deepen batch Phase 333** — E3474–E3484 (11 items) via `EnhancementBatchPhase333Registrar` (eu-nis2-dual-language-notice-batch-d-auditor-rep…).


**Wave 891 (shipped):** **Dedicated deepen batch Phase 334** — E3485–E3495 (11 items) via `EnhancementBatchPhase334Registrar` (eu-nis2-liaison-rota-batch-e-release-train-freez…).


**Wave 892 (shipped):** **Dedicated deepen batch Phase 335** — E3496–E3506 (11 items) via `EnhancementBatchPhase335Registrar` (eu-nis2-ga-freeze-board-batch-f-kpi-sparkline-ex…).


**Wave 893 (shipped):** **Dedicated deepen batch Phase 336** — E3507–E3517 (11 items) via `EnhancementBatchPhase336Registrar` (eu-dora-ict-risk-register-batch-g-exception-agin…).


**Wave 894 (shipped):** **Dedicated deepen batch Phase 337** — E3518–E3528 (11 items) via `EnhancementBatchPhase337Registrar` (eu-dora-tlpt-scoping-batch-h-quarantine-alerts…).


**Wave 895 (shipped):** **Dedicated deepen batch Phase 338** — E3529–E3539 (11 items) via `EnhancementBatchPhase338Registrar` (eu-dora-third-party-register-batch-i-counsel-q-a…).


**Wave 896 (shipped):** **Dedicated deepen batch Phase 339** — E3540–E3550 (11 items) via `EnhancementBatchPhase339Registrar` (eu-dora-major-incident-clock-batch-j-ga-readines…).


**Wave 897 (shipped):** **Dedicated deepen batch Phase 340** — E3551–E3561 (11 items) via `EnhancementBatchPhase340Registrar` (eu-dora-resilience-testing-batch-a-deepen-cues…).


**Wave 898 (shipped):** **Dedicated deepen batch Phase 341** — E3562–E3572 (11 items) via `EnhancementBatchPhase341Registrar` (eu-dora-exit-plan-batch-b-completeness-ci…).


**Wave 899 (shipped):** **Dedicated deepen batch Phase 342** — E3573–E3583 (11 items) via `EnhancementBatchPhase342Registrar` (eu-dora-ict-criticality-batch-c-dual-control-que…).


**Wave 900 (shipped):** **Dedicated deepen batch Phase 343** — E3584–E3594 (11 items) via `EnhancementBatchPhase343Registrar` (eu-dora-register-completeness-batch-d-auditor-re…).


**Wave 901 (shipped):** **Dedicated deepen batch Phase 344** — E3595–E3605 (11 items) via `EnhancementBatchPhase344Registrar` (eu-dora-fintech-crosswalk-batch-e-release-train-…).


**Wave 902 (shipped):** **Dedicated deepen batch Phase 345** — E3606–E3616 (11 items) via `EnhancementBatchPhase345Registrar` (eu-dora-microenterprise-profile-batch-f-kpi-spar…).


**Wave 903 (shipped):** **Dedicated deepen batch Phase 346** — E3617–E3627 (11 items) via `EnhancementBatchPhase346Registrar` (eu-dora-subcontract-depth-batch-g-exception-agin…).


**Wave 904 (shipped):** **Dedicated deepen batch Phase 347** — E3628–E3638 (11 items) via `EnhancementBatchPhase347Registrar` (eu-dora-incident-classification-batch-h-quaranti…).


**Wave 905 (shipped):** **Dedicated deepen batch Phase 348** — E3639–E3649 (11 items) via `EnhancementBatchPhase348Registrar` (eu-dora-testing-exception-batch-i-counsel-q-a-st…).


**Wave 906 (shipped):** **Dedicated deepen batch Phase 349** — E3650–E3660 (11 items) via `EnhancementBatchPhase349Registrar` (eu-dora-board-one-pager-batch-j-ga-readiness-fre…).


**Wave 907 (shipped):** **Dedicated deepen batch Phase 350** — E3661–E3671 (11 items) via `EnhancementBatchPhase350Registrar` (eu-dora-continuity-rto-batch-a-deepen-cues…).


**Wave 908 (shipped):** **Dedicated deepen batch Phase 351** — E3672–E3682 (11 items) via `EnhancementBatchPhase351Registrar` (eu-dora-cmdb-drift-batch-b-completeness-ci…).


**Wave 909 (shipped):** **Dedicated deepen batch Phase 352** — E3683–E3693 (11 items) via `EnhancementBatchPhase352Registrar` (eu-dora-training-attestation-batch-c-dual-contro…).


**Wave 910 (shipped):** **Dedicated deepen batch Phase 353** — E3694–E3704 (11 items) via `EnhancementBatchPhase353Registrar` (eu-dora-after-action-batch-d-auditor-replay-pack…).


**Wave 911 (shipped):** **Dedicated deepen batch Phase 354** — E3705–E3715 (11 items) via `EnhancementBatchPhase354Registrar` (eu-dora-policy-exception-batch-e-release-train-f…).


**Wave 912 (shipped):** **Dedicated deepen batch Phase 355** — E3716–E3726 (11 items) via `EnhancementBatchPhase355Registrar` (eu-dora-provider-tier-batch-f-kpi-sparkline-expo…).


**Wave 913 (shipped):** **Dedicated deepen batch Phase 356** — E3727–E3737 (11 items) via `EnhancementBatchPhase356Registrar` (eu-dora-portal-badge-batch-g-exception-aging-boa…).


**Wave 914 (shipped):** **Dedicated deepen batch Phase 357** — E3738–E3748 (11 items) via `EnhancementBatchPhase357Registrar` (eu-dora-testing-evidence-batch-h-quarantine-aler…).


**Wave 915 (shipped):** **Dedicated deepen batch Phase 358** — E3749–E3759 (11 items) via `EnhancementBatchPhase358Registrar` (eu-dora-exit-drill-batch-i-counsel-q-a-stubs…).


**Wave 916 (shipped):** **Dedicated deepen batch Phase 359** — E3760–E3770 (11 items) via `EnhancementBatchPhase359Registrar` (sovereign-residency-boundary-batch-j-ga-readines…).


**Wave 917 (shipped):** **Dedicated deepen batch Phase 360** — E3771–E3781 (11 items) via `EnhancementBatchPhase360Registrar` (sovereign-region-pin-batch-a-deepen-cues…).


**Wave 918 (shipped):** **Dedicated deepen batch Phase 361** — E3782–E3792 (11 items) via `EnhancementBatchPhase361Registrar` (sovereign-offline-bundle-batch-b-completeness-ci…).


**Wave 919 (shipped):** **Dedicated deepen batch Phase 362** — E3793–E3803 (11 items) via `EnhancementBatchPhase362Registrar` (sovereign-egress-deny-batch-c-dual-control-queue…).


**Wave 920 (shipped):** **Dedicated deepen batch Phase 363** — E3804–E3814 (11 items) via `EnhancementBatchPhase363Registrar` (sovereign-sovereign-backup-batch-d-auditor-repla…).


**Wave 921 (shipped):** **Dedicated deepen batch Phase 364** — E3815–E3825 (11 items) via `EnhancementBatchPhase364Registrar` (sovereign-data-classification-batch-e-release-tr…).


**Wave 922 (shipped):** **Dedicated deepen batch Phase 365** — E3826–E3836 (11 items) via `EnhancementBatchPhase365Registrar` (sovereign-media-custody-batch-f-kpi-sparkline-ex…).


**Wave 923 (shipped):** **Dedicated deepen batch Phase 366** — E3837–E3847 (11 items) via `EnhancementBatchPhase366Registrar` (sovereign-allowlist-drift-batch-g-exception-agin…).


**Wave 924 (shipped):** **Dedicated deepen batch Phase 367** — E3848–E3858 (11 items) via `EnhancementBatchPhase367Registrar` (sovereign-failover-tabletop-batch-h-quarantine-a…).


**Wave 925 (shipped):** **Dedicated deepen batch Phase 368** — E3859–E3869 (11 items) via `EnhancementBatchPhase368Registrar` (sovereign-key-ceremony-checklist-batch-i-counsel…).


**Wave 926 (shipped):** **Dedicated deepen batch Phase 369** — E3870–E3880 (11 items) via `EnhancementBatchPhase369Registrar` (sovereign-crl-freshness-batch-j-ga-readiness-fre…).


**Wave 927 (shipped):** **Dedicated deepen batch Phase 370** — E3881–E3891 (11 items) via `EnhancementBatchPhase370Registrar` (sovereign-operator-runbook-batch-a-deepen-cues…).


**Wave 928 (shipped):** **Dedicated deepen batch Phase 371** — E3892–E3902 (11 items) via `EnhancementBatchPhase371Registrar` (sovereign-delete-verify-batch-b-completeness-ci…).


**Wave 929 (shipped):** **Dedicated deepen batch Phase 372** — E3903–E3913 (11 items) via `EnhancementBatchPhase372Registrar` (sovereign-exception-dual-control-batch-c-dual-co…).


**Wave 930 (shipped):** **Dedicated deepen batch Phase 373** — E3914–E3924 (11 items) via `EnhancementBatchPhase373Registrar` (sovereign-sbom-quarantine-batch-d-auditor-replay…).


**Wave 931 (shipped):** **Dedicated deepen batch Phase 374** — E3925–E3935 (11 items) via `EnhancementBatchPhase374Registrar` (sovereign-localization-faq-batch-e-release-train…).


**Wave 932 (shipped):** **Dedicated deepen batch Phase 375** — E3936–E3946 (11 items) via `EnhancementBatchPhase375Registrar` (sovereign-retention-calendar-batch-f-kpi-sparkli…).


**Wave 933 (shipped):** **Dedicated deepen batch Phase 376** — E3947–E3957 (11 items) via `EnhancementBatchPhase376Registrar` (sovereign-certificate-rotate-batch-g-exception-a…).


**Wave 934 (shipped):** **Dedicated deepen batch Phase 377** — E3958–E3968 (11 items) via `EnhancementBatchPhase377Registrar` (sovereign-multi-site-rollup-batch-h-quarantine-a…).


**Wave 935 (shipped):** **Dedicated deepen batch Phase 378** — E3969–E3979 (11 items) via `EnhancementBatchPhase378Registrar` (sovereign-buyer-diligence-batch-i-counsel-q-a-st…).


**Wave 936 (shipped):** **Dedicated deepen batch Phase 379** — E3980–E3990 (11 items) via `EnhancementBatchPhase379Registrar` (sovereign-kpi-sparkline-batch-j-ga-readiness-fre…).


**Wave 937 (shipped):** **Dedicated deepen batch Phase 380** — E3991–E4001 (11 items) via `EnhancementBatchPhase380Registrar` (sovereign-release-freeze-batch-a-deepen-cues…).


**Wave 938 (shipped):** **Dedicated deepen batch Phase 381** — E4002–E4012 (11 items) via `EnhancementBatchPhase381Registrar` (aspm-finding-ownership-batch-b-completeness-ci…).


**Wave 939 (shipped):** **Dedicated deepen batch Phase 382** — E4013–E4023 (11 items) via `EnhancementBatchPhase382Registrar` (aspm-duplicate-cluster-batch-c-dual-control-queu…).


**Wave 940 (shipped):** **Dedicated deepen batch Phase 383** — E4024–E4034 (11 items) via `EnhancementBatchPhase383Registrar` (aspm-sla-pause-batch-d-auditor-replay-pack…).


**Wave 941 (shipped):** **Dedicated deepen batch Phase 384** — E4035–E4045 (11 items) via `EnhancementBatchPhase384Registrar` (aspm-suppression-expiry-batch-e-release-train-fr…).


**Wave 942 (shipped):** **Dedicated deepen batch Phase 385** — E4046–E4056 (11 items) via `EnhancementBatchPhase385Registrar` (aspm-severity-override-batch-f-kpi-sparkline-exp…).


**Wave 943 (shipped):** **Dedicated deepen batch Phase 386** — E4057–E4067 (11 items) via `EnhancementBatchPhase386Registrar` (aspm-ticket-sync-batch-g-exception-aging-board…).


**Wave 944 (shipped):** **Dedicated deepen batch Phase 387** — E4068–E4078 (11 items) via `EnhancementBatchPhase387Registrar` (aspm-fingerprint-collision-batch-h-quarantine-al…).


**Wave 945 (shipped):** **Dedicated deepen batch Phase 388** — E4079–E4089 (11 items) via `EnhancementBatchPhase388Registrar` (aspm-risk-accept-batch-i-counsel-q-a-stubs…).


**Wave 946 (shipped):** **Dedicated deepen batch Phase 389** — E4090–E4100 (11 items) via `EnhancementBatchPhase389Registrar` (aspm-backlog-burn-down-batch-j-ga-readiness-free…).


**Wave 947 (shipped):** **Dedicated deepen batch Phase 390** — E4101–E4111 (11 items) via `EnhancementBatchPhase390Registrar` (aspm-auto-close-review-batch-a-deepen-cues…).


**Wave 948 (shipped):** **Dedicated deepen batch Phase 391** — E4112–E4122 (11 items) via `EnhancementBatchPhase391Registrar` (aspm-tag-taxonomy-batch-b-completeness-ci…).


**Wave 949 (shipped):** **Dedicated deepen batch Phase 392** — E4123–E4133 (11 items) via `EnhancementBatchPhase392Registrar` (aspm-enrichment-trust-batch-c-dual-control-queue…).


**Wave 950 (shipped):** **Dedicated deepen batch Phase 393** — E4134–E4144 (11 items) via `EnhancementBatchPhase393Registrar` (aspm-false-positive-loop-batch-d-auditor-replay-…).


**Wave 951 (shipped):** **Dedicated deepen batch Phase 394** — E4145–E4155 (11 items) via `EnhancementBatchPhase394Registrar` (aspm-lineage-graph-batch-e-release-train-freeze…).


**Wave 952 (shipped):** **Dedicated deepen batch Phase 395** — E4156–E4166 (11 items) via `EnhancementBatchPhase395Registrar` (aspm-owner-load-balance-batch-f-kpi-sparkline-ex…).


**Wave 953 (shipped):** **Dedicated deepen batch Phase 396** — E4167–E4177 (11 items) via `EnhancementBatchPhase396Registrar` (aspm-holiday-sla-batch-g-exception-aging-board…).


**Wave 954 (shipped):** **Dedicated deepen batch Phase 397** — E4178–E4188 (11 items) via `EnhancementBatchPhase397Registrar` (aspm-quarantine-aging-batch-h-quarantine-alerts…).


**Wave 955 (shipped):** **Dedicated deepen batch Phase 398** — E4189–E4199 (11 items) via `EnhancementBatchPhase398Registrar` (aspm-family-sku-rollup-batch-i-counsel-q-a-stubs…).


**Wave 956 (shipped):** **Dedicated deepen batch Phase 399** — E4200–E4210 (11 items) via `EnhancementBatchPhase399Registrar` (aspm-ci-explainability-batch-j-ga-readiness-free…).


**Wave 957 (shipped):** **Dedicated deepen batch Phase 400** — E4211–E4221 (11 items) via `EnhancementBatchPhase400Registrar` (aspm-reopen-narrative-batch-a-deepen-cues…).


**Wave 958 (shipped):** **Dedicated deepen batch Phase 401** — E4222–E4232 (11 items) via `EnhancementBatchPhase401Registrar` (aspm-mttd-board-batch-b-completeness-ci…).


**Wave 959 (shipped):** **Dedicated deepen batch Phase 402** — E4233–E4243 (11 items) via `EnhancementBatchPhase402Registrar` (aspm-release-freeze-batch-c-dual-control-queue…).


**Wave 960 (shipped):** **Dedicated deepen batch Phase 403** — E4244–E4254 (11 items) via `EnhancementBatchPhase403Registrar` (aspm-triage-raci-batch-d-auditor-replay-pack…).


**Wave 961 (shipped):** **Dedicated deepen batch Phase 404** — E4255–E4265 (11 items) via `EnhancementBatchPhase404Registrar` (sbom-sca-sbom-diff-noise-batch-e-release-train-f…).


**Wave 962 (shipped):** **Dedicated deepen batch Phase 405** — E4266–E4276 (11 items) via `EnhancementBatchPhase405Registrar` (sbom-sca-vex-freshness-batch-f-kpi-sparkline-exp…).


**Wave 963 (shipped):** **Dedicated deepen batch Phase 406** — E4277–E4287 (11 items) via `EnhancementBatchPhase406Registrar` (sbom-sca-license-conflict-batch-g-exception-agin…).


**Wave 964 (shipped):** **Dedicated deepen batch Phase 407** — E4288–E4298 (11 items) via `EnhancementBatchPhase407Registrar` (sbom-sca-publish-cadence-batch-h-quarantine-aler…).


**Wave 965 (shipped):** **Dedicated deepen batch Phase 408** — E4299–E4309 (11 items) via `EnhancementBatchPhase408Registrar` (sbom-sca-reachability-explain-batch-i-counsel-q-…).


**Wave 966 (shipped):** **Dedicated deepen batch Phase 409** — E4310–E4320 (11 items) via `EnhancementBatchPhase409Registrar` (sbom-sca-component-alias-batch-j-ga-readiness-fr…).


**Wave 967 (shipped):** **Dedicated deepen batch Phase 410** — E4321–E4331 (11 items) via `EnhancementBatchPhase410Registrar` (sbom-sca-spdx-validate-batch-a-deepen-cues…).


**Wave 968 (shipped):** **Dedicated deepen batch Phase 411** — E4332–E4342 (11 items) via `EnhancementBatchPhase411Registrar` (sbom-sca-quarantine-parse-batch-b-completeness-c…).


**Wave 969 (shipped):** **Dedicated deepen batch Phase 412** — E4343–E4353 (11 items) via `EnhancementBatchPhase412Registrar` (sbom-sca-roundtrip-format-batch-c-dual-control-q…).


**Wave 970 (shipped):** **Dedicated deepen batch Phase 413** — E4354–E4364 (11 items) via `EnhancementBatchPhase413Registrar` (sbom-sca-hash-chain-verify-batch-d-auditor-repla…).


**Wave 971 (shipped):** **Dedicated deepen batch Phase 414** — E4365–E4375 (11 items) via `EnhancementBatchPhase414Registrar` (sbom-sca-allowlist-drift-batch-e-release-train-f…).


**Wave 972 (shipped):** **Dedicated deepen batch Phase 415** — E4376–E4386 (11 items) via `EnhancementBatchPhase415Registrar` (sbom-sca-supplier-attestation-batch-f-kpi-sparkl…).


**Wave 973 (shipped):** **Dedicated deepen batch Phase 416** — E4387–E4397 (11 items) via `EnhancementBatchPhase416Registrar` (sbom-sca-portal-badge-batch-g-exception-aging-bo…).


**Wave 974 (shipped):** **Dedicated deepen batch Phase 417** — E4398–E4408 (11 items) via `EnhancementBatchPhase417Registrar` (sbom-sca-vex-dual-control-batch-h-quarantine-ale…).


**Wave 975 (shipped):** **Dedicated deepen batch Phase 418** — E4409–E4419 (11 items) via `EnhancementBatchPhase418Registrar` (sbom-sca-criticality-tier-batch-i-counsel-q-a-st…).


**Wave 976 (shipped):** **Dedicated deepen batch Phase 419** — E4420–E4430 (11 items) via `EnhancementBatchPhase419Registrar` (sbom-sca-false-positive-loop-batch-j-ga-readines…).


**Wave 977 (shipped):** **Dedicated deepen batch Phase 420** — E4431–E4441 (11 items) via `EnhancementBatchPhase420Registrar` (sbom-sca-family-product-rollup-batch-a-deepen-cu…).


**Wave 978 (shipped):** **Dedicated deepen batch Phase 421** — E4442–E4452 (11 items) via `EnhancementBatchPhase421Registrar` (sbom-sca-embargo-timer-batch-b-completeness-ci…).


**Wave 979 (shipped):** **Dedicated deepen batch Phase 422** — E4453–E4463 (11 items) via `EnhancementBatchPhase422Registrar` (sbom-sca-inheritance-graph-batch-c-dual-control-…).


**Wave 980 (shipped):** **Dedicated deepen batch Phase 423** — E4464–E4474 (11 items) via `EnhancementBatchPhase423Registrar` (sbom-sca-import-conflict-batch-d-auditor-replay-…).


**Wave 981 (shipped):** **Dedicated deepen batch Phase 424** — E4475–E4485 (11 items) via `EnhancementBatchPhase424Registrar` (sbom-sca-license-binder-batch-e-release-train-fr…).


**Wave 982 (shipped):** **Dedicated deepen batch Phase 425** — E4486–E4496 (11 items) via `EnhancementBatchPhase425Registrar` (sbom-sca-cve-flood-batch-f-kpi-sparkline-export…).


**Wave 983 (shipped):** **Dedicated deepen batch Phase 426** — E4497–E4507 (11 items) via `EnhancementBatchPhase426Registrar` (sbom-sca-release-freeze-batch-g-exception-aging-…).


**Wave 984 (shipped):** **Dedicated deepen batch Phase 427** — E4508–E4518 (11 items) via `EnhancementBatchPhase427Registrar` (supply-provenance-edge-batch-h-quarantine-alerts…).


**Wave 985 (shipped):** **Dedicated deepen batch Phase 428** — E4519–E4529 (11 items) via `EnhancementBatchPhase428Registrar` (supply-supplier-tier-batch-i-counsel-q-a-stubs…).


**Wave 986 (shipped):** **Dedicated deepen batch Phase 429** — E4530–E4540 (11 items) via `EnhancementBatchPhase429Registrar` (supply-graph-path-noise-batch-j-ga-readiness-fre…).


**Wave 987 (shipped):** **Dedicated deepen batch Phase 430** — E4541–E4551 (11 items) via `EnhancementBatchPhase430Registrar` (supply-third-party-intake-batch-a-deepen-cues…).


**Wave 988 (shipped):** **Dedicated deepen batch Phase 431** — E4552–E4562 (11 items) via `EnhancementBatchPhase431Registrar` (supply-concentration-heatmap-batch-b-completenes…).


**Wave 989 (shipped):** **Dedicated deepen batch Phase 432** — E4563–E4573 (11 items) via `EnhancementBatchPhase432Registrar` (supply-exit-plan-drill-batch-c-dual-control-queu…).


**Wave 990 (shipped):** **Dedicated deepen batch Phase 433** — E4574–E4584 (11 items) via `EnhancementBatchPhase433Registrar` (supply-inheritance-graph-batch-d-auditor-replay-…).


**Wave 991 (shipped):** **Dedicated deepen batch Phase 434** — E4585–E4595 (11 items) via `EnhancementBatchPhase434Registrar` (supply-diligence-questionnaire-batch-e-release-t…).


**Wave 992 (shipped):** **Dedicated deepen batch Phase 435** — E4596–E4606 (11 items) via `EnhancementBatchPhase435Registrar` (supply-path-deny-list-batch-f-kpi-sparkline-expo…).


**Wave 993 (shipped):** **Dedicated deepen batch Phase 436** — E4607–E4617 (11 items) via `EnhancementBatchPhase436Registrar` (supply-collision-detector-batch-g-exception-agin…).


**Wave 994 (shipped):** **Dedicated deepen batch Phase 437** — E4618–E4628 (11 items) via `EnhancementBatchPhase437Registrar` (supply-incident-link-batch-h-quarantine-alerts…).


**Wave 995 (shipped):** **Dedicated deepen batch Phase 438** — E4629–E4639 (11 items) via `EnhancementBatchPhase438Registrar` (supply-sla-breach-batch-i-counsel-q-a-stubs…).


**Wave 996 (shipped):** **Dedicated deepen batch Phase 439** — E4640–E4650 (11 items) via `EnhancementBatchPhase439Registrar` (supply-reachability-tabletop-batch-j-ga-readines…).


**Wave 997 (shipped):** **Dedicated deepen batch Phase 440** — E4651–E4661 (11 items) via `EnhancementBatchPhase440Registrar` (supply-portal-badge-batch-a-deepen-cues…).


**Wave 998 (shipped):** **Dedicated deepen batch Phase 441** — E4662–E4672 (11 items) via `EnhancementBatchPhase441Registrar` (supply-multi-hop-limit-batch-b-completeness-ci…).


**Wave 999 (shipped):** **Dedicated deepen batch Phase 442** — E4673–E4683 (11 items) via `EnhancementBatchPhase442Registrar` (supply-contract-clause-batch-c-dual-control-queu…).


**Wave 1000 (shipped):** **Dedicated deepen batch Phase 443** — E4684–E4694 (11 items) via `EnhancementBatchPhase443Registrar` (supply-training-attestation-batch-d-auditor-repl…).


**Wave 1001 (shipped):** **Dedicated deepen batch Phase 444** — E4695–E4705 (11 items) via `EnhancementBatchPhase444Registrar` (supply-kpi-board-batch-e-release-train-freeze…).


**Wave 1002 (shipped):** **Dedicated deepen batch Phase 445** — E4706–E4716 (11 items) via `EnhancementBatchPhase445Registrar` (supply-offline-import-batch-f-kpi-sparkline-expo…).


**Wave 1003 (shipped):** **Dedicated deepen batch Phase 446** — E4717–E4727 (11 items) via `EnhancementBatchPhase446Registrar` (supply-hash-ledger-batch-g-exception-aging-board…).


**Wave 1004 (shipped):** **Dedicated deepen batch Phase 447** — E4728–E4738 (11 items) via `EnhancementBatchPhase447Registrar` (supply-tag-migrate-batch-h-quarantine-alerts…).


**Wave 1005 (shipped):** **Dedicated deepen batch Phase 448** — E4739–E4749 (11 items) via `EnhancementBatchPhase448Registrar` (supply-criticality-ci-batch-i-counsel-q-a-stubs…).


**Wave 1006 (shipped):** **Dedicated deepen batch Phase 449** — E4750–E4760 (11 items) via `EnhancementBatchPhase449Registrar` (supply-auditor-replay-batch-j-ga-readiness-freez…).


**Wave 1007 (shipped):** **Dedicated deepen batch Phase 450** — E4761–E4771 (11 items) via `EnhancementBatchPhase450Registrar` (cspm-kspm-namespace-ownership-batch-a-deepen-cue…).


**Wave 1008 (shipped):** **Dedicated deepen batch Phase 451** — E4772–E4782 (11 items) via `EnhancementBatchPhase451Registrar` (cspm-kspm-benchmark-gap-batch-b-completeness-ci…).


**Wave 1009 (shipped):** **Dedicated deepen batch Phase 452** — E4783–E4793 (11 items) via `EnhancementBatchPhase452Registrar` (cspm-kspm-admission-dry-run-batch-c-dual-control…).


**Wave 1010 (shipped):** **Dedicated deepen batch Phase 453** — E4794–E4804 (11 items) via `EnhancementBatchPhase453Registrar` (cspm-kspm-rbac-overprivilege-batch-d-auditor-rep…).


**Wave 1011 (shipped):** **Dedicated deepen batch Phase 454** — E4805–E4815 (11 items) via `EnhancementBatchPhase454Registrar` (cspm-kspm-secret-age-policy-batch-e-release-trai…).


**Wave 1012 (shipped):** **Dedicated deepen batch Phase 455** — E4816–E4826 (11 items) via `EnhancementBatchPhase455Registrar` (cspm-kspm-resource-quota-batch-f-kpi-sparkline-e…).


**Wave 1013 (shipped):** **Dedicated deepen batch Phase 456** — E4827–E4837 (11 items) via `EnhancementBatchPhase456Registrar` (cspm-kspm-privileged-pod-batch-g-exception-aging…).


**Wave 1014 (shipped):** **Dedicated deepen batch Phase 457** — E4838–E4848 (11 items) via `EnhancementBatchPhase457Registrar` (cspm-kspm-multi-account-rollup-batch-h-quarantin…).


**Wave 1015 (shipped):** **Dedicated deepen batch Phase 458** — E4849–E4859 (11 items) via `EnhancementBatchPhase458Registrar` (cspm-kspm-image-provenance-batch-i-counsel-q-a-s…).


**Wave 1016 (shipped):** **Dedicated deepen batch Phase 459** — E4860–E4870 (11 items) via `EnhancementBatchPhase459Registrar` (cspm-kspm-tag-migrate-batch-j-ga-readiness-freez…).


**Wave 1017 (shipped):** **Dedicated deepen batch Phase 460** — E4871–E4881 (11 items) via `EnhancementBatchPhase460Registrar` (cspm-kspm-residency-pin-ci-batch-a-deepen-cues…).


**Wave 1018 (shipped):** **Dedicated deepen batch Phase 461** — E4882–E4892 (11 items) via `EnhancementBatchPhase461Registrar` (cspm-kspm-quarantine-aging-batch-b-completeness-…).


**Wave 1019 (shipped):** **Dedicated deepen batch Phase 462** — E4893–E4903 (11 items) via `EnhancementBatchPhase462Registrar` (cspm-kspm-asset-criticality-batch-c-dual-control…).


**Wave 1020 (shipped):** **Dedicated deepen batch Phase 463** — E4904–E4914 (11 items) via `EnhancementBatchPhase463Registrar` (cspm-kspm-network-policy-gap-batch-d-auditor-rep…).


**Wave 1021 (shipped):** **Dedicated deepen batch Phase 464** — E4915–E4925 (11 items) via `EnhancementBatchPhase464Registrar` (cspm-kspm-waive-dual-control-batch-e-release-tra…).


**Wave 1022 (shipped):** **Dedicated deepen batch Phase 465** — E4926–E4936 (11 items) via `EnhancementBatchPhase465Registrar` (cspm-kspm-export-budget-batch-f-kpi-sparkline-ex…).


**Wave 1023 (shipped):** **Dedicated deepen batch Phase 466** — E4937–E4947 (11 items) via `EnhancementBatchPhase466Registrar` (cspm-kspm-tabletop-scoring-batch-g-exception-agi…).


**Wave 1024 (shipped):** **Dedicated deepen batch Phase 467** — E4948–E4958 (11 items) via `EnhancementBatchPhase467Registrar` (cspm-kspm-platform-raci-batch-h-quarantine-alert…).


**Wave 1025 (shipped):** **Dedicated deepen batch Phase 468** — E4959–E4969 (11 items) via `EnhancementBatchPhase468Registrar` (cspm-kspm-false-positive-loop-batch-i-counsel-q-…).


**Wave 1026 (shipped):** **Dedicated deepen batch Phase 469** — E4970–E4980 (11 items) via `EnhancementBatchPhase469Registrar` (cspm-kspm-change-cab-batch-j-ga-readiness-freeze…).


**Wave 1027 (shipped):** **Dedicated deepen batch Phase 470** — E4981–E4991 (11 items) via `EnhancementBatchPhase470Registrar` (cspm-kspm-psa-migration-batch-a-deepen-cues…).


**Wave 1028 (shipped):** **Dedicated deepen batch Phase 471** — E4992–E5002 (11 items) via `EnhancementBatchPhase471Registrar` (cspm-kspm-mock-drill-batch-b-completeness-ci…).


**Wave 1029 (shipped):** **Dedicated deepen batch Phase 472** — E5003–E5013 (11 items) via `EnhancementBatchPhase472Registrar` (runtime-aspm-correlation-batch-c-dual-control-qu…).


**Wave 1030 (shipped):** **Dedicated deepen batch Phase 473** — E5014–E5024 (11 items) via `EnhancementBatchPhase473Registrar` (runtime-alert-flood-batch-d-auditor-replay-pack…).


**Wave 1031 (shipped):** **Dedicated deepen batch Phase 474** — E5025–E5035 (11 items) via `EnhancementBatchPhase474Registrar` (runtime-process-lineage-batch-e-release-train-fr…).


**Wave 1032 (shipped):** **Dedicated deepen batch Phase 475** — E5036–E5046 (11 items) via `EnhancementBatchPhase475Registrar` (runtime-correlation-confidence-batch-f-kpi-spark…).


**Wave 1033 (shipped):** **Dedicated deepen batch Phase 476** — E5047–E5057 (11 items) via `EnhancementBatchPhase476Registrar` (runtime-syscall-noise-batch-g-exception-aging-bo…).


**Wave 1034 (shipped):** **Dedicated deepen batch Phase 477** — E5058–E5068 (11 items) via `EnhancementBatchPhase477Registrar` (runtime-acknowledge-queue-batch-h-quarantine-ale…).


**Wave 1035 (shipped):** **Dedicated deepen batch Phase 478** — E5069–E5079 (11 items) via `EnhancementBatchPhase478Registrar` (runtime-enrichment-trust-batch-i-counsel-q-a-stu…).


**Wave 1036 (shipped):** **Dedicated deepen batch Phase 479** — E5080–E5090 (11 items) via `EnhancementBatchPhase479Registrar` (runtime-namespace-playbook-batch-j-ga-readiness-…).


**Wave 1037 (shipped):** **Dedicated deepen batch Phase 480** — E5091–E5101 (11 items) via `EnhancementBatchPhase480Registrar` (runtime-offline-import-batch-a-deepen-cues…).


**Wave 1038 (shipped):** **Dedicated deepen batch Phase 481** — E5102–E5112 (11 items) via `EnhancementBatchPhase481Registrar` (runtime-exception-aging-batch-b-completeness-ci…).


**Wave 1039 (shipped):** **Dedicated deepen batch Phase 482** — E5113–E5123 (11 items) via `EnhancementBatchPhase482Registrar` (runtime-portal-badge-batch-c-dual-control-queue…).


**Wave 1040 (shipped):** **Dedicated deepen batch Phase 483** — E5124–E5134 (11 items) via `EnhancementBatchPhase483Registrar` (runtime-export-budget-batch-d-auditor-replay-pac…).


**Wave 1041 (shipped):** **Dedicated deepen batch Phase 484** — E5135–E5145 (11 items) via `EnhancementBatchPhase484Registrar` (runtime-counsel-binder-batch-e-release-train-fre…).


**Wave 1042 (shipped):** **Dedicated deepen batch Phase 485** — E5146–E5156 (11 items) via `EnhancementBatchPhase485Registrar` (runtime-holiday-sla-batch-f-kpi-sparkline-export…).


**Wave 1043 (shipped):** **Dedicated deepen batch Phase 486** — E5157–E5167 (11 items) via `EnhancementBatchPhase486Registrar` (runtime-false-positive-loop-batch-g-exception-ag…).


**Wave 1044 (shipped):** **Dedicated deepen batch Phase 487** — E5168–E5178 (11 items) via `EnhancementBatchPhase487Registrar` (runtime-retention-calendar-batch-h-quarantine-al…).


**Wave 1045 (shipped):** **Dedicated deepen batch Phase 488** — E5179–E5189 (11 items) via `EnhancementBatchPhase488Registrar` (runtime-owner-load-balance-batch-i-counsel-q-a-s…).


**Wave 1046 (shipped):** **Dedicated deepen batch Phase 489** — E5190–E5200 (11 items) via `EnhancementBatchPhase489Registrar` (runtime-multi-language-notice-batch-j-ga-readine…).


**Wave 1047 (shipped):** **Dedicated deepen batch Phase 490** — E5201–E5211 (11 items) via `EnhancementBatchPhase490Registrar` (runtime-after-action-batch-a-deepen-cues…).


**Wave 1048 (shipped):** **Dedicated deepen batch Phase 491** — E5212–E5222 (11 items) via `EnhancementBatchPhase491Registrar` (runtime-quarantine-aging-batch-b-completeness-ci…).


**Wave 1049 (shipped):** **Dedicated deepen batch Phase 492** — E5223–E5233 (11 items) via `EnhancementBatchPhase492Registrar` (runtime-family-app-rollup-batch-c-dual-control-q…).


**Wave 1050 (shipped):** **Dedicated deepen batch Phase 493** — E5234–E5244 (11 items) via `EnhancementBatchPhase493Registrar` (runtime-buyer-diligence-batch-d-auditor-replay-p…).


**Wave 1051 (shipped):** **Dedicated deepen batch Phase 494** — E5245–E5255 (11 items) via `EnhancementBatchPhase494Registrar` (runtime-backlog-burn-down-batch-e-release-train-…).


**Wave 1052 (shipped):** **Dedicated deepen batch Phase 495** — E5256–E5266 (11 items) via `EnhancementBatchPhase495Registrar` (ci-dx-pr-annotation-noise-batch-f-kpi-sparkline-…).


**Wave 1053 (shipped):** **Dedicated deepen batch Phase 496** — E5267–E5277 (11 items) via `EnhancementBatchPhase496Registrar` (ci-dx-cache-warm-batch-g-exception-aging-board…).


**Wave 1054 (shipped):** **Dedicated deepen batch Phase 497** — E5278–E5288 (11 items) via `EnhancementBatchPhase497Registrar` (ci-dx-fix-hint-library-batch-h-quarantine-alerts…).


**Wave 1055 (shipped):** **Dedicated deepen batch Phase 498** — E5289–E5299 (11 items) via `EnhancementBatchPhase498Registrar` (ci-dx-gate-explainability-batch-i-counsel-q-a-st…).


**Wave 1056 (shipped):** **Dedicated deepen batch Phase 499** — E5300–E5310 (11 items) via `EnhancementBatchPhase499Registrar` (ci-dx-flaky-gate-batch-j-ga-readiness-freeze…).


**Wave 1057 (shipped):** **Dedicated deepen batch Phase 500** — E5311–E5321 (11 items) via `EnhancementBatchPhase500Registrar` (ci-dx-monorepo-rollup-batch-a-deepen-cues…).


**Wave 1058 (shipped):** **Dedicated deepen batch Phase 501** — E5322–E5332 (11 items) via `EnhancementBatchPhase501Registrar` (ci-dx-runner-health-batch-b-completeness-ci…).


**Wave 1059 (shipped):** **Dedicated deepen batch Phase 502** — E5333–E5343 (11 items) via `EnhancementBatchPhase502Registrar` (ci-dx-developer-sla-batch-c-dual-control-queue…).


**Wave 1060 (shipped):** **Dedicated deepen batch Phase 503** — E5344–E5354 (11 items) via `EnhancementBatchPhase503Registrar` (ci-dx-fix-verify-evidence-batch-d-auditor-replay…).


**Wave 1061 (shipped):** **Dedicated deepen batch Phase 504** — E5355–E5365 (11 items) via `EnhancementBatchPhase504Registrar` (ci-dx-ownership-suggest-batch-e-release-train-fr…).


**Wave 1062 (shipped):** **Dedicated deepen batch Phase 505** — E5366–E5376 (11 items) via `EnhancementBatchPhase505Registrar` (ci-dx-training-attestation-batch-f-kpi-sparkline…).


**Wave 1063 (shipped):** **Dedicated deepen batch Phase 506** — E5377–E5387 (11 items) via `EnhancementBatchPhase506Registrar` (ci-dx-exception-aging-batch-g-exception-aging-bo…).


**Wave 1064 (shipped):** **Dedicated deepen batch Phase 507** — E5388–E5398 (11 items) via `EnhancementBatchPhase507Registrar` (ci-dx-tabletop-inject-batch-h-quarantine-alerts…).


**Wave 1065 (shipped):** **Dedicated deepen batch Phase 508** — E5399–E5409 (11 items) via `EnhancementBatchPhase508Registrar` (ci-dx-portal-badge-batch-i-counsel-q-a-stubs…).


**Wave 1066 (shipped):** **Dedicated deepen batch Phase 509** — E5410–E5420 (11 items) via `EnhancementBatchPhase509Registrar` (ci-dx-export-budget-batch-j-ga-readiness-freeze…).


**Wave 1067 (shipped):** **Dedicated deepen batch Phase 510** — E5421–E5431 (11 items) via `EnhancementBatchPhase510Registrar` (ci-dx-false-positive-loop-batch-a-deepen-cues…).


**Wave 1068 (shipped):** **Dedicated deepen batch Phase 511** — E5432–E5442 (11 items) via `EnhancementBatchPhase511Registrar` (ci-dx-retention-calendar-batch-b-completeness-ci…).


**Wave 1069 (shipped):** **Dedicated deepen batch Phase 512** — E5443–E5453 (11 items) via `EnhancementBatchPhase512Registrar` (ci-dx-multi-language-batch-c-dual-control-queue…).


**Wave 1070 (shipped):** **Dedicated deepen batch Phase 513** — E5454–E5464 (11 items) via `EnhancementBatchPhase513Registrar` (ci-dx-app-team-raci-batch-d-auditor-replay-pack…).


**Wave 1071 (shipped):** **Dedicated deepen batch Phase 514** — E5465–E5475 (11 items) via `EnhancementBatchPhase514Registrar` (ci-dx-tag-migrate-batch-e-release-train-freeze…).


**Wave 1072 (shipped):** **Dedicated deepen batch Phase 515** — E5476–E5486 (11 items) via `EnhancementBatchPhase515Registrar` (ci-dx-checksum-ledger-batch-f-kpi-sparkline-expo…).


**Wave 1073 (shipped):** **Dedicated deepen batch Phase 516** — E5487–E5497 (11 items) via `EnhancementBatchPhase516Registrar` (ci-dx-after-action-batch-g-exception-aging-board…).


**Wave 1074 (shipped):** **Dedicated deepen batch Phase 517** — E5498–E5508 (11 items) via `EnhancementBatchPhase517Registrar` (ci-dx-fix-hint-a-b-batch-h-quarantine-alerts…).


**Wave 1075 (shipped):** **Dedicated deepen batch Phase 518** — E5509–E5519 (11 items) via `EnhancementBatchPhase518Registrar` (policy-policy-pack-pin-batch-i-counsel-q-a-stubs…).


**Wave 1076 (shipped):** **Dedicated deepen batch Phase 519** — E5520–E5530 (11 items) via `EnhancementBatchPhase519Registrar` (policy-failon-explain-batch-j-ga-readiness-freez…).


**Wave 1077 (shipped):** **Dedicated deepen batch Phase 520** — E5531–E5541 (11 items) via `EnhancementBatchPhase520Registrar` (policy-rego-noise-batch-a-deepen-cues…).


**Wave 1078 (shipped):** **Dedicated deepen batch Phase 521** — E5542–E5552 (11 items) via `EnhancementBatchPhase521Registrar` (policy-alias-collision-batch-b-completeness-ci…).


**Wave 1079 (shipped):** **Dedicated deepen batch Phase 522** — E5553–E5563 (11 items) via `EnhancementBatchPhase522Registrar` (policy-waive-analytics-batch-c-dual-control-queu…).


**Wave 1080 (shipped):** **Dedicated deepen batch Phase 523** — E5564–E5574 (11 items) via `EnhancementBatchPhase523Registrar` (policy-enh-range-planner-batch-d-auditor-replay-…).


**Wave 1081 (shipped):** **Dedicated deepen batch Phase 524** — E5575–E5585 (11 items) via `EnhancementBatchPhase524Registrar` (policy-pack-import-conflict-batch-e-release-trai…).


**Wave 1082 (shipped):** **Dedicated deepen batch Phase 525** — E5586–E5596 (11 items) via `EnhancementBatchPhase525Registrar` (policy-kyverno-conflict-batch-f-kpi-sparkline-ex…).


**Wave 1083 (shipped):** **Dedicated deepen batch Phase 526** — E5597–E5607 (11 items) via `EnhancementBatchPhase526Registrar` (policy-gate-holiday-sla-batch-g-exception-aging-…).


**Wave 1084 (shipped):** **Dedicated deepen batch Phase 527** — E5608–E5618 (11 items) via `EnhancementBatchPhase527Registrar` (policy-portal-badge-batch-h-quarantine-alerts…).


**Wave 1085 (shipped):** **Dedicated deepen batch Phase 528** — E5619–E5629 (11 items) via `EnhancementBatchPhase528Registrar` (policy-export-budget-batch-i-counsel-q-a-stubs…).


**Wave 1086 (shipped):** **Dedicated deepen batch Phase 529** — E5630–E5640 (11 items) via `EnhancementBatchPhase529Registrar` (policy-counsel-binder-batch-j-ga-readiness-freez…).


**Wave 1087 (shipped):** **Dedicated deepen batch Phase 530** — E5641–E5651 (11 items) via `EnhancementBatchPhase530Registrar` (policy-exception-aging-batch-a-deepen-cues…).


**Wave 1088 (shipped):** **Dedicated deepen batch Phase 531** — E5652–E5662 (11 items) via `EnhancementBatchPhase531Registrar` (policy-multi-language-batch-b-completeness-ci…).


**Wave 1089 (shipped):** **Dedicated deepen batch Phase 532** — E5663–E5673 (11 items) via `EnhancementBatchPhase532Registrar` (policy-platform-raci-batch-c-dual-control-queue…).


**Wave 1090 (shipped):** **Dedicated deepen batch Phase 533** — E5674–E5684 (11 items) via `EnhancementBatchPhase533Registrar` (policy-tag-migrate-batch-d-auditor-replay-pack…).


**Wave 1091 (shipped):** **Dedicated deepen batch Phase 534** — E5685–E5695 (11 items) via `EnhancementBatchPhase534Registrar` (policy-checksum-ledger-batch-e-release-train-fre…).


**Wave 1092 (shipped):** **Dedicated deepen batch Phase 535** — E5696–E5706 (11 items) via `EnhancementBatchPhase535Registrar` (policy-training-attestation-batch-f-kpi-sparklin…).


**Wave 1093 (shipped):** **Dedicated deepen batch Phase 536** — E5707–E5717 (11 items) via `EnhancementBatchPhase536Registrar` (policy-after-action-batch-g-exception-aging-boar…).


**Wave 1094 (shipped):** **Dedicated deepen batch Phase 537** — E5718–E5728 (11 items) via `EnhancementBatchPhase537Registrar` (policy-quarantine-aging-batch-h-quarantine-alert…).


**Wave 1095 (shipped):** **Dedicated deepen batch Phase 538** — E5729–E5739 (11 items) via `EnhancementBatchPhase538Registrar` (policy-buyer-diligence-batch-i-counsel-q-a-stubs…).


**Wave 1096 (shipped):** **Dedicated deepen batch Phase 539** — E5740–E5750 (11 items) via `EnhancementBatchPhase539Registrar` (policy-runtime-correlation-batch-j-ga-readiness-…).


**Wave 1097 (shipped):** **Dedicated deepen batch Phase 540** — E5751–E5761 (11 items) via `EnhancementBatchPhase540Registrar` (portal-public-badge-stale-batch-a-deepen-cues…).


**Wave 1098 (shipped):** **Dedicated deepen batch Phase 541** — E5762–E5772 (11 items) via `EnhancementBatchPhase541Registrar` (portal-language-pack-batch-b-completeness-ci…).


**Wave 1099 (shipped):** **Dedicated deepen batch Phase 542** — E5773–E5783 (11 items) via `EnhancementBatchPhase542Registrar` (portal-customer-notice-batch-c-dual-control-queu…).


**Wave 1100 (shipped):** **Dedicated deepen batch Phase 543** — E5784–E5794 (11 items) via `EnhancementBatchPhase543Registrar` (portal-doc-qr-freshness-batch-d-auditor-replay-p…).


**Wave 1101 (shipped):** **Dedicated deepen batch Phase 544** — E5795–E5805 (11 items) via `EnhancementBatchPhase544Registrar` (portal-cvd-public-status-batch-e-release-train-f…).


**Wave 1102 (shipped):** **Dedicated deepen batch Phase 545** — E5806–E5816 (11 items) via `EnhancementBatchPhase545Registrar` (portal-sbom-publish-link-batch-f-kpi-sparkline-e…).


**Wave 1103 (shipped):** **Dedicated deepen batch Phase 546** — E5817–E5827 (11 items) via `EnhancementBatchPhase546Registrar` (portal-support-badge-sync-batch-g-exception-agin…).


**Wave 1104 (shipped):** **Dedicated deepen batch Phase 547** — E5828–E5838 (11 items) via `EnhancementBatchPhase547Registrar` (portal-visit-sparkline-batch-h-quarantine-alerts…).


**Wave 1105 (shipped):** **Dedicated deepen batch Phase 548** — E5839–E5849 (11 items) via `EnhancementBatchPhase548Registrar` (portal-offline-cache-batch-i-counsel-q-a-stubs…).


**Wave 1106 (shipped):** **Dedicated deepen batch Phase 549** — E5850–E5860 (11 items) via `EnhancementBatchPhase549Registrar` (portal-sku-family-rollup-batch-j-ga-readiness-fr…).


**Wave 1107 (shipped):** **Dedicated deepen batch Phase 550** — E5861–E5871 (11 items) via `EnhancementBatchPhase550Registrar` (portal-tabletop-inject-batch-a-deepen-cues…).


**Wave 1108 (shipped):** **Dedicated deepen batch Phase 551** — E5872–E5882 (11 items) via `EnhancementBatchPhase551Registrar` (portal-faq-localization-batch-b-completeness-ci…).


**Wave 1109 (shipped):** **Dedicated deepen batch Phase 552** — E5883–E5893 (11 items) via `EnhancementBatchPhase552Registrar` (portal-export-budget-batch-c-dual-control-queue…).


**Wave 1110 (shipped):** **Dedicated deepen batch Phase 553** — E5894–E5904 (11 items) via `EnhancementBatchPhase553Registrar` (portal-counsel-stubs-batch-d-auditor-replay-pack…).


**Wave 1111 (shipped):** **Dedicated deepen batch Phase 554** — E5905–E5915 (11 items) via `EnhancementBatchPhase554Registrar` (portal-false-positive-loop-batch-e-release-train…).


**Wave 1112 (shipped):** **Dedicated deepen batch Phase 555** — E5916–E5926 (11 items) via `EnhancementBatchPhase555Registrar` (portal-retention-calendar-batch-f-kpi-sparkline-…).


**Wave 1113 (shipped):** **Dedicated deepen batch Phase 556** — E5927–E5937 (11 items) via `EnhancementBatchPhase556Registrar` (portal-portal-ops-raci-batch-g-exception-aging-b…).


**Wave 1114 (shipped):** **Dedicated deepen batch Phase 557** — E5938–E5948 (11 items) via `EnhancementBatchPhase557Registrar` (portal-tag-migrate-batch-h-quarantine-alerts…).


**Wave 1115 (shipped):** **Dedicated deepen batch Phase 558** — E5949–E5959 (11 items) via `EnhancementBatchPhase558Registrar` (portal-checksum-ledger-batch-i-counsel-q-a-stubs…).


**Wave 1116 (shipped):** **Dedicated deepen batch Phase 559** — E5960–E5970 (11 items) via `EnhancementBatchPhase559Registrar` (portal-training-attestation-batch-j-ga-readiness…).


**Wave 1117 (shipped):** **Dedicated deepen batch Phase 560** — E5971–E5981 (11 items) via `EnhancementBatchPhase560Registrar` (portal-quarantine-aging-batch-a-deepen-cues…).


**Wave 1118 (shipped):** **Dedicated deepen batch Phase 561** — E5982–E5992 (11 items) via `EnhancementBatchPhase561Registrar` (portal-buyer-diligence-batch-b-completeness-ci…).


**Wave 1119 (shipped):** **Dedicated deepen batch Phase 562** — E5993–E6003 (11 items) via `EnhancementBatchPhase562Registrar` (portal-readiness-freeze-batch-c-dual-control-que…).


**Wave 1120 (shipped):** **Dedicated deepen batch Phase 563** — E6004–E6014 (11 items) via `EnhancementBatchPhase563Registrar` (counsel-binder-version-pin-batch-d-auditor-repla…).


**Wave 1121 (shipped):** **Dedicated deepen batch Phase 564** — E6015–E6025 (11 items) via `EnhancementBatchPhase564Registrar` (counsel-authority-q-a-batch-e-release-train-free…).


**Wave 1122 (shipped):** **Dedicated deepen batch Phase 565** — E6026–E6036 (11 items) via `EnhancementBatchPhase565Registrar` (counsel-privilege-log-batch-f-kpi-sparkline-expo…).


**Wave 1123 (shipped):** **Dedicated deepen batch Phase 566** — E6037–E6047 (11 items) via `EnhancementBatchPhase566Registrar` (counsel-handoff-zip-batch-g-exception-aging-boar…).


**Wave 1124 (shipped):** **Dedicated deepen batch Phase 567** — E6048–E6058 (11 items) via `EnhancementBatchPhase567Registrar` (counsel-work-product-marker-batch-h-quarantine-a…).


**Wave 1125 (shipped):** **Dedicated deepen batch Phase 568** — E6059–E6069 (11 items) via `EnhancementBatchPhase568Registrar` (counsel-matter-rollup-batch-i-counsel-q-a-stubs…).


**Wave 1126 (shipped):** **Dedicated deepen batch Phase 569** — E6070–E6080 (11 items) via `EnhancementBatchPhase569Registrar` (counsel-redaction-checklist-batch-j-ga-readiness…).


**Wave 1127 (shipped):** **Dedicated deepen batch Phase 570** — E6081–E6091 (11 items) via `EnhancementBatchPhase570Registrar` (counsel-nis2-dora-selector-batch-a-deepen-cues…).


**Wave 1128 (shipped):** **Dedicated deepen batch Phase 571** — E6092–E6102 (11 items) via `EnhancementBatchPhase571Registrar` (counsel-chain-of-custody-batch-b-completeness-ci…).


**Wave 1129 (shipped):** **Dedicated deepen batch Phase 572** — E6103–E6113 (11 items) via `EnhancementBatchPhase572Registrar` (counsel-approve-dual-control-batch-c-dual-contro…).


**Wave 1130 (shipped):** **Dedicated deepen batch Phase 573** — E6114–E6124 (11 items) via `EnhancementBatchPhase573Registrar` (counsel-tabletop-inject-batch-d-auditor-replay-p…).


**Wave 1131 (shipped):** **Dedicated deepen batch Phase 574** — E6125–E6135 (11 items) via `EnhancementBatchPhase574Registrar` (counsel-export-retention-batch-e-release-train-f…).


**Wave 1132 (shipped):** **Dedicated deepen batch Phase 575** — E6136–E6146 (11 items) via `EnhancementBatchPhase575Registrar` (counsel-portal-badge-batch-f-kpi-sparkline-expor…).


**Wave 1133 (shipped):** **Dedicated deepen batch Phase 576** — E6147–E6157 (11 items) via `EnhancementBatchPhase576Registrar` (counsel-false-positive-loop-batch-g-exception-ag…).


**Wave 1134 (shipped):** **Dedicated deepen batch Phase 577** — E6158–E6168 (11 items) via `EnhancementBatchPhase577Registrar` (counsel-multi-language-batch-h-quarantine-alerts…).


**Wave 1135 (shipped):** **Dedicated deepen batch Phase 578** — E6169–E6179 (11 items) via `EnhancementBatchPhase578Registrar` (counsel-liaison-raci-batch-i-counsel-q-a-stubs…).


**Wave 1136 (shipped):** **Dedicated deepen batch Phase 579** — E6180–E6190 (11 items) via `EnhancementBatchPhase579Registrar` (counsel-tag-migrate-batch-j-ga-readiness-freeze…).


**Wave 1137 (shipped):** **Dedicated deepen batch Phase 580** — E6191–E6201 (11 items) via `EnhancementBatchPhase580Registrar` (counsel-training-attestation-batch-a-deepen-cues…).


**Wave 1138 (shipped):** **Dedicated deepen batch Phase 581** — E6202–E6212 (11 items) via `EnhancementBatchPhase581Registrar` (counsel-after-action-batch-b-completeness-ci…).


**Wave 1139 (shipped):** **Dedicated deepen batch Phase 582** — E6213–E6223 (11 items) via `EnhancementBatchPhase582Registrar` (counsel-quarantine-aging-batch-c-dual-control-qu…).


**Wave 1140 (shipped):** **Dedicated deepen batch Phase 583** — E6224–E6234 (11 items) via `EnhancementBatchPhase583Registrar` (counsel-buyer-diligence-batch-d-auditor-replay-p…).


**Wave 1141 (shipped):** **Dedicated deepen batch Phase 584** — E6235–E6245 (11 items) via `EnhancementBatchPhase584Registrar` (counsel-holiday-sla-batch-e-release-train-freeze…).


**Wave 1142 (shipped):** **Dedicated deepen batch Phase 585** — E6246–E6256 (11 items) via `EnhancementBatchPhase585Registrar` (counsel-readiness-freeze-batch-f-kpi-sparkline-e…).


**Wave 1143 (shipped):** **Dedicated deepen batch Phase 586** — E6257–E6267 (11 items) via `EnhancementBatchPhase586Registrar` (mssp-lite-tenant-template-share-batch-g-exceptio…).


**Wave 1144 (shipped):** **Dedicated deepen batch Phase 587** — E6268–E6278 (11 items) via `EnhancementBatchPhase587Registrar` (mssp-lite-isolation-checklist-batch-h-quarantine…).


**Wave 1145 (shipped):** **Dedicated deepen batch Phase 588** — E6279–E6289 (11 items) via `EnhancementBatchPhase588Registrar` (mssp-lite-quota-budget-batch-i-counsel-q-a-stubs…).


**Wave 1146 (shipped):** **Dedicated deepen batch Phase 589** — E6290–E6300 (11 items) via `EnhancementBatchPhase589Registrar` (mssp-lite-onboard-kpi-batch-j-ga-readiness-freez…).


**Wave 1147 (shipped):** **Dedicated deepen batch Phase 590** — E6301–E6311 (11 items) via `EnhancementBatchPhase590Registrar` (mssp-lite-air-gap-profile-batch-a-deepen-cues…).


**Wave 1148 (shipped):** **Dedicated deepen batch Phase 591** — E6312–E6322 (11 items) via `EnhancementBatchPhase591Registrar` (mssp-lite-residency-per-tenant-batch-b-completen…).


**Wave 1149 (shipped):** **Dedicated deepen batch Phase 592** — E6323–E6333 (11 items) via `EnhancementBatchPhase592Registrar` (mssp-lite-invite-dual-control-batch-c-dual-contr…).


**Wave 1150 (shipped):** **Dedicated deepen batch Phase 593** — E6334–E6344 (11 items) via `EnhancementBatchPhase593Registrar` (mssp-lite-managed-ops-raci-batch-d-auditor-repla…).


**Wave 1151 (shipped):** **Dedicated deepen batch Phase 594** — E6345–E6355 (11 items) via `EnhancementBatchPhase594Registrar` (mssp-lite-template-conflict-batch-e-release-trai…).


**Wave 1152 (shipped):** **Dedicated deepen batch Phase 595** — E6356–E6366 (11 items) via `EnhancementBatchPhase595Registrar` (mssp-lite-rollup-sparkline-batch-f-kpi-sparkline…).


**Wave 1153 (shipped):** **Dedicated deepen batch Phase 596** — E6367–E6377 (11 items) via `EnhancementBatchPhase596Registrar` (mssp-lite-tabletop-inject-batch-g-exception-agin…).


**Wave 1154 (shipped):** **Dedicated deepen batch Phase 597** — E6378–E6388 (11 items) via `EnhancementBatchPhase597Registrar` (mssp-lite-export-budget-batch-h-quarantine-alert…).


**Wave 1155 (shipped):** **Dedicated deepen batch Phase 598** — E6389–E6399 (11 items) via `EnhancementBatchPhase598Registrar` (mssp-lite-portal-badge-batch-i-counsel-q-a-stubs…).


**Wave 1156 (shipped):** **Dedicated deepen batch Phase 599** — E6400–E6410 (11 items) via `EnhancementBatchPhase599Registrar` (mssp-lite-false-positive-loop-batch-j-ga-readine…).


**Wave 1157 (shipped):** **Dedicated deepen batch Phase 600** — E6411–E6421 (11 items) via `EnhancementBatchPhase600Registrar` (mssp-lite-multi-language-batch-a-deepen-cues…).


**Wave 1158 (shipped):** **Dedicated deepen batch Phase 601** — E6422–E6432 (11 items) via `EnhancementBatchPhase601Registrar` (mssp-lite-tag-migrate-batch-b-completeness-ci…).


**Wave 1159 (shipped):** **Dedicated deepen batch Phase 602** — E6433–E6443 (11 items) via `EnhancementBatchPhase602Registrar` (mssp-lite-checksum-ledger-batch-c-dual-control-q…).


**Wave 1160 (shipped):** **Dedicated deepen batch Phase 603** — E6444–E6454 (11 items) via `EnhancementBatchPhase603Registrar` (mssp-lite-training-attestation-batch-d-auditor-r…).


**Wave 1161 (shipped):** **Dedicated deepen batch Phase 604** — E6455–E6465 (11 items) via `EnhancementBatchPhase604Registrar` (mssp-lite-after-action-batch-e-release-train-fre…).


**Wave 1162 (shipped):** **Dedicated deepen batch Phase 605** — E6466–E6476 (11 items) via `EnhancementBatchPhase605Registrar` (mssp-lite-quarantine-aging-batch-f-kpi-sparkline…).


**Wave 1163 (shipped):** **Dedicated deepen batch Phase 606** — E6477–E6487 (11 items) via `EnhancementBatchPhase606Registrar` (mssp-lite-buyer-diligence-batch-g-exception-agin…).


**Wave 1164 (shipped):** **Dedicated deepen batch Phase 607** — E6488–E6498 (11 items) via `EnhancementBatchPhase607Registrar` (mssp-lite-holiday-sla-batch-h-quarantine-alerts…).


**Wave 1165 (shipped):** **Dedicated deepen batch Phase 608** — E6499–E6509 (11 items) via `EnhancementBatchPhase608Registrar` (mssp-lite-readiness-freeze-batch-i-counsel-q-a-s…).


**Wave 1166 (shipped):** **Dedicated deepen batch Phase 609** — E6510–E6520 (11 items) via `EnhancementBatchPhase609Registrar` (ops-platform-runbook-freshness-batch-j-ga-readin…).


**Wave 1167 (shipped):** **Dedicated deepen batch Phase 610** — E6521–E6531 (11 items) via `EnhancementBatchPhase610Registrar` (ops-platform-connector-health-batch-a-deepen-cue…).


**Wave 1168 (shipped):** **Dedicated deepen batch Phase 611** — E6532–E6542 (11 items) via `EnhancementBatchPhase611Registrar` (ops-platform-backup-verify-batch-b-completeness-…).


**Wave 1169 (shipped):** **Dedicated deepen batch Phase 612** — E6543–E6553 (11 items) via `EnhancementBatchPhase612Registrar` (ops-platform-error-budget-batch-c-dual-control-q…).


**Wave 1170 (shipped):** **Dedicated deepen batch Phase 613** — E6554–E6564 (11 items) via `EnhancementBatchPhase613Registrar` (ops-platform-secret-rotate-batch-d-auditor-repla…).


**Wave 1171 (shipped):** **Dedicated deepen batch Phase 614** — E6565–E6575 (11 items) via `EnhancementBatchPhase614Registrar` (ops-platform-capacity-planner-batch-e-release-tr…).


**Wave 1172 (shipped):** **Dedicated deepen batch Phase 615** — E6576–E6586 (11 items) via `EnhancementBatchPhase615Registrar` (ops-platform-rollback-dry-run-batch-f-kpi-sparkl…).


**Wave 1173 (shipped):** **Dedicated deepen batch Phase 616** — E6587–E6597 (11 items) via `EnhancementBatchPhase616Registrar` (ops-platform-on-call-rota-batch-g-exception-agin…).


**Wave 1174 (shipped):** **Dedicated deepen batch Phase 617** — E6598–E6608 (11 items) via `EnhancementBatchPhase617Registrar` (ops-platform-config-drift-batch-h-quarantine-ale…).


**Wave 1175 (shipped):** **Dedicated deepen batch Phase 618** — E6609–E6619 (11 items) via `EnhancementBatchPhase618Registrar` (ops-platform-tabletop-inject-batch-i-counsel-q-a…).


**Wave 1176 (shipped):** **Dedicated deepen batch Phase 619** — E6620–E6630 (11 items) via `EnhancementBatchPhase619Registrar` (ops-platform-export-budget-batch-j-ga-readiness-…).


**Wave 1177 (shipped):** **Dedicated deepen batch Phase 620** — E6631–E6641 (11 items) via `EnhancementBatchPhase620Registrar` (ops-platform-false-positive-loop-batch-a-deepen-…).


**Wave 1178 (shipped):** **Dedicated deepen batch Phase 621** — E6642–E6652 (11 items) via `EnhancementBatchPhase621Registrar` (ops-platform-retention-calendar-batch-b-complete…).


**Wave 1179 (shipped):** **Dedicated deepen batch Phase 622** — E6653–E6663 (11 items) via `EnhancementBatchPhase622Registrar` (ops-platform-multi-language-batch-c-dual-control…).


**Wave 1180 (shipped):** **Dedicated deepen batch Phase 623** — E6664–E6674 (11 items) via `EnhancementBatchPhase623Registrar` (ops-platform-platform-raci-batch-d-auditor-repla…).


**Wave 1181 (shipped):** **Dedicated deepen batch Phase 624** — E6675–E6685 (11 items) via `EnhancementBatchPhase624Registrar` (ops-platform-tag-migrate-batch-e-release-train-f…).


**Wave 1182 (shipped):** **Dedicated deepen batch Phase 625** — E6686–E6696 (11 items) via `EnhancementBatchPhase625Registrar` (ops-platform-checksum-ledger-batch-f-kpi-sparkli…).


**Wave 1183 (shipped):** **Dedicated deepen batch Phase 626** — E6697–E6707 (11 items) via `EnhancementBatchPhase626Registrar` (ops-platform-training-attestation-batch-g-except…).


**Wave 1184 (shipped):** **Dedicated deepen batch Phase 627** — E6708–E6718 (11 items) via `EnhancementBatchPhase627Registrar` (ops-platform-after-action-batch-h-quarantine-ale…).


**Wave 1185 (shipped):** **Dedicated deepen batch Phase 628** — E6719–E6729 (11 items) via `EnhancementBatchPhase628Registrar` (ops-platform-quarantine-aging-batch-i-counsel-q-…).


**Wave 1186 (shipped):** **Dedicated deepen batch Phase 629** — E6730–E6740 (11 items) via `EnhancementBatchPhase629Registrar` (ops-platform-buyer-diligence-batch-j-ga-readines…).


**Wave 1187 (shipped):** **Dedicated deepen batch Phase 630** — E6741–E6751 (11 items) via `EnhancementBatchPhase630Registrar` (ops-platform-readiness-freeze-batch-a-deepen-cue…).


**Wave 1188 (shipped):** **Dedicated deepen batch Phase 631** — E6752–E6762 (11 items) via `EnhancementBatchPhase631Registrar` (integrations-ticket-field-map-batch-b-completene…).


**Wave 1189 (shipped):** **Dedicated deepen batch Phase 632** — E6763–E6773 (11 items) via `EnhancementBatchPhase632Registrar` (integrations-notify-flood-batch-c-dual-control-q…).


**Wave 1190 (shipped):** **Dedicated deepen batch Phase 633** — E6774–E6784 (11 items) via `EnhancementBatchPhase633Registrar` (integrations-forge-webhook-batch-d-auditor-repla…).


**Wave 1191 (shipped):** **Dedicated deepen batch Phase 634** — E6785–E6795 (11 items) via `EnhancementBatchPhase634Registrar` (integrations-custom-field-catalog-batch-e-releas…).


**Wave 1192 (shipped):** **Dedicated deepen batch Phase 635** — E6796–E6806 (11 items) via `EnhancementBatchPhase635Registrar` (integrations-channel-allowlist-batch-f-kpi-spark…).


**Wave 1193 (shipped):** **Dedicated deepen batch Phase 636** — E6807–E6817 (11 items) via `EnhancementBatchPhase636Registrar` (integrations-secret-redact-batch-g-exception-agi…).


**Wave 1194 (shipped):** **Dedicated deepen batch Phase 637** — E6818–E6828 (11 items) via `EnhancementBatchPhase637Registrar` (integrations-pr-annotation-batch-h-quarantine-al…).


**Wave 1195 (shipped):** **Dedicated deepen batch Phase 638** — E6829–E6839 (11 items) via `EnhancementBatchPhase638Registrar` (integrations-sync-conflict-batch-i-counsel-q-a-s…).


**Wave 1196 (shipped):** **Dedicated deepen batch Phase 639** — E6840–E6850 (11 items) via `EnhancementBatchPhase639Registrar` (integrations-delivery-lag-batch-j-ga-readiness-f…).


**Wave 1197 (shipped):** **Dedicated deepen batch Phase 640** — E6851–E6861 (11 items) via `EnhancementBatchPhase640Registrar` (integrations-tabletop-inject-batch-a-deepen-cues…).


**Wave 1198 (shipped):** **Dedicated deepen batch Phase 641** — E6862–E6872 (11 items) via `EnhancementBatchPhase641Registrar` (integrations-export-budget-batch-b-completeness-…).


**Wave 1199 (shipped):** **Dedicated deepen batch Phase 642** — E6873–E6883 (11 items) via `EnhancementBatchPhase642Registrar` (integrations-portal-badge-batch-c-dual-control-q…).


**Wave 1200 (shipped):** **Dedicated deepen batch Phase 643** — E6884–E6894 (11 items) via `EnhancementBatchPhase643Registrar` (integrations-false-positive-loop-batch-d-auditor…).


**Wave 1201 (shipped):** **Dedicated deepen batch Phase 644** — E6895–E6905 (11 items) via `EnhancementBatchPhase644Registrar` (integrations-retention-calendar-batch-e-release-…).


**Wave 1202 (shipped):** **Dedicated deepen batch Phase 645** — E6906–E6916 (11 items) via `EnhancementBatchPhase645Registrar` (integrations-multi-language-batch-f-kpi-sparklin…).


**Wave 1203 (shipped):** **Dedicated deepen batch Phase 646** — E6917–E6927 (11 items) via `EnhancementBatchPhase646Registrar` (integrations-responder-raci-batch-g-exception-ag…).


**Wave 1204 (shipped):** **Dedicated deepen batch Phase 647** — E6928–E6938 (11 items) via `EnhancementBatchPhase647Registrar` (integrations-tag-migrate-batch-h-quarantine-aler…).


**Wave 1205 (shipped):** **Dedicated deepen batch Phase 648** — E6939–E6949 (11 items) via `EnhancementBatchPhase648Registrar` (integrations-checksum-ledger-batch-i-counsel-q-a…).


**Wave 1206 (shipped):** **Dedicated deepen batch Phase 649** — E6950–E6960 (11 items) via `EnhancementBatchPhase649Registrar` (integrations-training-attestation-batch-j-ga-rea…).


**Wave 1207 (shipped):** **Dedicated deepen batch Phase 650** — E6961–E6971 (11 items) via `EnhancementBatchPhase650Registrar` (integrations-quarantine-aging-batch-a-deepen-cue…).


**Wave 1208 (shipped):** **Dedicated deepen batch Phase 651** — E6972–E6982 (11 items) via `EnhancementBatchPhase651Registrar` (integrations-buyer-diligence-batch-b-completenes…).


**Wave 1209 (shipped):** **Dedicated deepen batch Phase 652** — E6983–E6993 (11 items) via `EnhancementBatchPhase652Registrar` (integrations-holiday-sla-batch-c-dual-control-qu…).


**Wave 1210 (shipped):** **Dedicated deepen batch Phase 653** — E6994–E7004 (11 items) via `EnhancementBatchPhase653Registrar` (integrations-readiness-freeze-batch-d-auditor-re…).


**Wave 1211 (shipped):** **Dedicated deepen batch Phase 654** — E7005–E7015 (11 items) via `EnhancementBatchPhase654Registrar` (data-export-custody-hash-chain-batch-e-release-t…).


**Wave 1212 (shipped):** **Dedicated deepen batch Phase 655** — E7016–E7026 (11 items) via `EnhancementBatchPhase655Registrar` (data-export-replay-window-batch-f-kpi-sparkline-…).


**Wave 1213 (shipped):** **Dedicated deepen batch Phase 656** — E7027–E7037 (11 items) via `EnhancementBatchPhase656Registrar` (data-export-export-redaction-batch-g-exception-a…).


**Wave 1214 (shipped):** **Dedicated deepen batch Phase 657** — E7038–E7048 (11 items) via `EnhancementBatchPhase657Registrar` (data-export-restore-integrity-batch-h-quarantine…).


**Wave 1215 (shipped):** **Dedicated deepen batch Phase 658** — E7049–E7059 (11 items) via `EnhancementBatchPhase658Registrar` (data-export-format-roundtrip-batch-i-counsel-q-a…).


**Wave 1216 (shipped):** **Dedicated deepen batch Phase 659** — E7060–E7070 (11 items) via `EnhancementBatchPhase659Registrar` (data-export-retention-exception-batch-j-ga-readi…).


**Wave 1217 (shipped):** **Dedicated deepen batch Phase 660** — E7071–E7081 (11 items) via `EnhancementBatchPhase660Registrar` (data-export-volume-sparkline-batch-a-deepen-cues…).


**Wave 1218 (shipped):** **Dedicated deepen batch Phase 661** — E7082–E7092 (11 items) via `EnhancementBatchPhase661Registrar` (data-export-snapshot-drift-batch-b-completeness-…).


**Wave 1219 (shipped):** **Dedicated deepen batch Phase 662** — E7093–E7103 (11 items) via `EnhancementBatchPhase662Registrar` (data-export-archivists-raci-batch-c-dual-control…).


**Wave 1220 (shipped):** **Dedicated deepen batch Phase 663** — E7104–E7114 (11 items) via `EnhancementBatchPhase663Registrar` (data-export-release-dual-control-batch-d-auditor…).


**Wave 1221 (shipped):** **Dedicated deepen batch Phase 664** — E7115–E7125 (11 items) via `EnhancementBatchPhase664Registrar` (data-export-tabletop-inject-batch-e-release-trai…).


**Wave 1222 (shipped):** **Dedicated deepen batch Phase 665** — E7126–E7136 (11 items) via `EnhancementBatchPhase665Registrar` (data-export-size-budget-batch-f-kpi-sparkline-ex…).


**Wave 1223 (shipped):** **Dedicated deepen batch Phase 666** — E7137–E7147 (11 items) via `EnhancementBatchPhase666Registrar` (data-export-portal-badge-batch-g-exception-aging…).


**Wave 1224 (shipped):** **Dedicated deepen batch Phase 667** — E7148–E7158 (11 items) via `EnhancementBatchPhase667Registrar` (data-export-false-positive-loop-batch-h-quaranti…).


**Wave 1225 (shipped):** **Dedicated deepen batch Phase 668** — E7159–E7169 (11 items) via `EnhancementBatchPhase668Registrar` (data-export-multi-language-batch-i-counsel-q-a-s…).


**Wave 1226 (shipped):** **Dedicated deepen batch Phase 669** — E7170–E7180 (11 items) via `EnhancementBatchPhase669Registrar` (data-export-tag-migrate-batch-j-ga-readiness-fre…).


**Wave 1227 (shipped):** **Dedicated deepen batch Phase 670** — E7181–E7191 (11 items) via `EnhancementBatchPhase670Registrar` (data-export-training-attestation-batch-a-deepen-…).


**Wave 1228 (shipped):** **Dedicated deepen batch Phase 671** — E7192–E7202 (11 items) via `EnhancementBatchPhase671Registrar` (data-export-after-action-batch-b-completeness-ci…).


**Wave 1229 (shipped):** **Dedicated deepen batch Phase 672** — E7203–E7213 (11 items) via `EnhancementBatchPhase672Registrar` (data-export-quarantine-aging-batch-c-dual-contro…).


**Wave 1230 (shipped):** **Dedicated deepen batch Phase 673** — E7214–E7224 (11 items) via `EnhancementBatchPhase673Registrar` (data-export-buyer-diligence-batch-d-auditor-repl…).


**Wave 1231 (shipped):** **Dedicated deepen batch Phase 674** — E7225–E7235 (11 items) via `EnhancementBatchPhase674Registrar` (data-export-holiday-sla-batch-e-release-train-fr…).


**Wave 1232 (shipped):** **Dedicated deepen batch Phase 675** — E7236–E7246 (11 items) via `EnhancementBatchPhase675Registrar` (data-export-offline-verify-batch-f-kpi-sparkline…).


**Wave 1233 (shipped):** **Dedicated deepen batch Phase 676** — E7247–E7257 (11 items) via `EnhancementBatchPhase676Registrar` (data-export-readiness-freeze-batch-g-exception-a…).


**Wave 1234 (shipped):** **Dedicated deepen batch Phase 677** — E7258–E7268 (11 items) via `EnhancementBatchPhase677Registrar` (ui-ux-keyboard-path-batch-h-quarantine-alerts…).


**Wave 1235 (shipped):** **Dedicated deepen batch Phase 678** — E7269–E7279 (11 items) via `EnhancementBatchPhase678Registrar` (ui-ux-wizard-abandon-batch-i-counsel-q-a-stubs…).


**Wave 1236 (shipped):** **Dedicated deepen batch Phase 679** — E7280–E7290 (11 items) via `EnhancementBatchPhase679Registrar` (ui-ux-contrast-ci-batch-j-ga-readiness-freeze…).


**Wave 1237 (shipped):** **Dedicated deepen batch Phase 680** — E7291–E7301 (11 items) via `EnhancementBatchPhase680Registrar` (ui-ux-focus-trap-batch-a-deepen-cues…).


**Wave 1238 (shipped):** **Dedicated deepen batch Phase 681** — E7302–E7312 (11 items) via `EnhancementBatchPhase681Registrar` (ui-ux-empty-state-batch-b-completeness-ci…).


**Wave 1239 (shipped):** **Dedicated deepen batch Phase 682** — E7313–E7323 (11 items) via `EnhancementBatchPhase682Registrar` (ui-ux-progress-resume-batch-c-dual-control-queue…).


**Wave 1240 (shipped):** **Dedicated deepen batch Phase 683** — E7324–E7334 (11 items) via `EnhancementBatchPhase683Registrar` (ui-ux-density-preference-batch-d-auditor-replay-…).


**Wave 1241 (shipped):** **Dedicated deepen batch Phase 684** — E7335–E7345 (11 items) via `EnhancementBatchPhase684Registrar` (ui-ux-theme-template-batch-e-release-train-freez…).


**Wave 1242 (shipped):** **Dedicated deepen batch Phase 685** — E7346–E7356 (11 items) via `EnhancementBatchPhase685Registrar` (ui-ux-wcag-gap-batch-f-kpi-sparkline-export…).


**Wave 1243 (shipped):** **Dedicated deepen batch Phase 686** — E7357–E7367 (11 items) via `EnhancementBatchPhase686Registrar` (ui-ux-dual-control-step-batch-g-exception-aging-…).


**Wave 1244 (shipped):** **Dedicated deepen batch Phase 687** — E7368–E7378 (11 items) via `EnhancementBatchPhase687Registrar` (ui-ux-tabletop-inject-batch-h-quarantine-alerts…).


**Wave 1245 (shipped):** **Dedicated deepen batch Phase 688** — E7379–E7389 (11 items) via `EnhancementBatchPhase688Registrar` (ui-ux-export-budget-batch-i-counsel-q-a-stubs…).


**Wave 1246 (shipped):** **Dedicated deepen batch Phase 689** — E7390–E7400 (11 items) via `EnhancementBatchPhase689Registrar` (ui-ux-portal-badge-batch-j-ga-readiness-freeze…).


**Wave 1247 (shipped):** **Dedicated deepen batch Phase 690** — E7401–E7411 (11 items) via `EnhancementBatchPhase690Registrar` (ui-ux-retention-calendar-batch-a-deepen-cues…).


**Wave 1248 (shipped):** **Dedicated deepen batch Phase 691** — E7412–E7422 (11 items) via `EnhancementBatchPhase691Registrar` (ui-ux-multi-language-batch-b-completeness-ci…).


**Wave 1249 (shipped):** **Dedicated deepen batch Phase 692** — E7423–E7433 (11 items) via `EnhancementBatchPhase692Registrar` (ui-ux-product-ops-raci-batch-c-dual-control-queu…).


**Wave 1250 (shipped):** **Dedicated deepen batch Phase 693** — E7434–E7444 (11 items) via `EnhancementBatchPhase693Registrar` (ui-ux-tag-migrate-batch-d-auditor-replay-pack…).


**Wave 1251 (shipped):** **Dedicated deepen batch Phase 694** — E7445–E7455 (11 items) via `EnhancementBatchPhase694Registrar` (ui-ux-checksum-ledger-batch-e-release-train-free…).


**Wave 1252 (shipped):** **Dedicated deepen batch Phase 695** — E7456–E7466 (11 items) via `EnhancementBatchPhase695Registrar` (ui-ux-training-attestation-batch-f-kpi-sparkline…).


**Wave 1253 (shipped):** **Dedicated deepen batch Phase 696** — E7467–E7477 (11 items) via `EnhancementBatchPhase696Registrar` (ui-ux-after-action-batch-g-exception-aging-board…).


**Wave 1254 (shipped):** **Dedicated deepen batch Phase 697** — E7478–E7488 (11 items) via `EnhancementBatchPhase697Registrar` (ui-ux-quarantine-aging-batch-h-quarantine-alerts…).


**Wave 1255 (shipped):** **Dedicated deepen batch Phase 698** — E7489–E7499 (11 items) via `EnhancementBatchPhase698Registrar` (ui-ux-buyer-diligence-batch-i-counsel-q-a-stubs…).


**Wave 1256 (shipped):** **Dedicated deepen batch Phase 699** — E7500–E7510 (11 items) via `EnhancementBatchPhase699Registrar` (ui-ux-readiness-freeze-batch-j-ga-readiness-free…).


**Wave 1257 (shipped):** **Dedicated deepen batch Phase 700** — E7511–E7521 (11 items) via `EnhancementBatchPhase700Registrar` (perf-scale-lab-capacity-batch-a-deepen-cues…).


**Wave 1258 (shipped):** **Dedicated deepen batch Phase 701** — E7522–E7532 (11 items) via `EnhancementBatchPhase701Registrar` (perf-scale-latency-p99-batch-b-completeness-ci…).


**Wave 1259 (shipped):** **Dedicated deepen batch Phase 702** — E7533–E7543 (11 items) via `EnhancementBatchPhase702Registrar` (perf-scale-queue-depth-batch-c-dual-control-queu…).


**Wave 1260 (shipped):** **Dedicated deepen batch Phase 703** — E7544–E7554 (11 items) via `EnhancementBatchPhase703Registrar` (perf-scale-cache-hit-rate-batch-d-auditor-replay…).


**Wave 1261 (shipped):** **Dedicated deepen batch Phase 704** — E7555–E7565 (11 items) via `EnhancementBatchPhase704Registrar` (perf-scale-db-pool-batch-e-release-train-freeze…).


**Wave 1262 (shipped):** **Dedicated deepen batch Phase 705** — E7566–E7576 (11 items) via `EnhancementBatchPhase705Registrar` (perf-scale-batch-window-batch-f-kpi-sparkline-ex…).


**Wave 1263 (shipped):** **Dedicated deepen batch Phase 706** — E7577–E7587 (11 items) via `EnhancementBatchPhase706Registrar` (perf-scale-horizontal-lab-batch-g-exception-agin…).


**Wave 1264 (shipped):** **Dedicated deepen batch Phase 707** — E7588–E7598 (11 items) via `EnhancementBatchPhase707Registrar` (perf-scale-cost-board-lite-batch-h-quarantine-al…).


**Wave 1265 (shipped):** **Dedicated deepen batch Phase 708** — E7599–E7609 (11 items) via `EnhancementBatchPhase708Registrar` (perf-scale-burn-alert-narrative-batch-i-counsel-…).


**Wave 1266 (shipped):** **Dedicated deepen batch Phase 709** — E7610–E7620 (11 items) via `EnhancementBatchPhase709Registrar` (perf-scale-breach-dual-control-batch-j-ga-readin…).


**Wave 1267 (shipped):** **Dedicated deepen batch Phase 710** — E7621–E7631 (11 items) via `EnhancementBatchPhase710Registrar` (perf-scale-export-budget-batch-a-deepen-cues…).


**Wave 1268 (shipped):** **Dedicated deepen batch Phase 711** — E7632–E7642 (11 items) via `EnhancementBatchPhase711Registrar` (perf-scale-portal-badge-batch-b-completeness-ci…).


**Wave 1269 (shipped):** **Dedicated deepen batch Phase 712** — E7643–E7653 (11 items) via `EnhancementBatchPhase712Registrar` (perf-scale-false-positive-loop-batch-c-dual-cont…).


**Wave 1270 (shipped):** **Dedicated deepen batch Phase 713** — E7654–E7664 (11 items) via `EnhancementBatchPhase713Registrar` (perf-scale-retention-calendar-batch-d-auditor-re…).


**Wave 1271 (shipped):** **Dedicated deepen batch Phase 714** — E7665–E7675 (11 items) via `EnhancementBatchPhase714Registrar` (perf-scale-multi-language-batch-e-release-train-…).


**Wave 1272 (shipped):** **Dedicated deepen batch Phase 715** — E7676–E7686 (11 items) via `EnhancementBatchPhase715Registrar` (perf-scale-sre-raci-batch-f-kpi-sparkline-export…).


**Wave 1273 (shipped):** **Dedicated deepen batch Phase 716** — E7687–E7697 (11 items) via `EnhancementBatchPhase716Registrar` (perf-scale-tag-migrate-batch-g-exception-aging-b…).


**Wave 1274 (shipped):** **Dedicated deepen batch Phase 717** — E7698–E7708 (11 items) via `EnhancementBatchPhase717Registrar` (perf-scale-checksum-ledger-batch-h-quarantine-al…).


**Wave 1275 (shipped):** **Dedicated deepen batch Phase 718** — E7709–E7719 (11 items) via `EnhancementBatchPhase718Registrar` (perf-scale-training-attestation-batch-i-counsel-…).


**Wave 1276 (shipped):** **Dedicated deepen batch Phase 719** — E7720–E7730 (11 items) via `EnhancementBatchPhase719Registrar` (perf-scale-after-action-batch-j-ga-readiness-fre…).


**Wave 1277 (shipped):** **Dedicated deepen batch Phase 720** — E7731–E7741 (11 items) via `EnhancementBatchPhase720Registrar` (perf-scale-buyer-diligence-batch-a-deepen-cues…).


**Wave 1278 (shipped):** **Dedicated deepen batch Phase 721** — E7742–E7752 (11 items) via `EnhancementBatchPhase721Registrar` (perf-scale-readiness-freeze-batch-b-completeness…).


**Wave 1279 (shipped):** **Dedicated deepen batch Phase 722** — E7753–E7763 (11 items) via `EnhancementBatchPhase722Registrar` (eval-buyer-rfp-annex-fill-batch-c-dual-control-q…).


**Wave 1280 (shipped):** **Dedicated deepen batch Phase 723** — E7764–E7774 (11 items) via `EnhancementBatchPhase723Registrar` (eval-buyer-scorecard-sparkline-batch-d-auditor-r…).


**Wave 1281 (shipped):** **Dedicated deepen batch Phase 724** — E7775–E7785 (11 items) via `EnhancementBatchPhase724Registrar` (eval-buyer-procurement-faq-batch-e-release-train…).


**Wave 1282 (shipped):** **Dedicated deepen batch Phase 725** — E7786–E7796 (11 items) via `EnhancementBatchPhase725Registrar` (eval-buyer-roi-calculator-batch-f-kpi-sparkline-…).


**Wave 1283 (shipped):** **Dedicated deepen batch Phase 726** — E7797–E7807 (11 items) via `EnhancementBatchPhase726Registrar` (eval-buyer-reference-call-batch-g-exception-agin…).


**Wave 1284 (shipped):** **Dedicated deepen batch Phase 727** — E7808–E7818 (11 items) via `EnhancementBatchPhase727Registrar` (eval-buyer-export-control-faq-batch-h-quarantine…).


**Wave 1285 (shipped):** **Dedicated deepen batch Phase 728** — E7819–E7829 (11 items) via `EnhancementBatchPhase728Registrar` (eval-buyer-bug-bounty-scope-batch-i-counsel-q-a-…).


**Wave 1286 (shipped):** **Dedicated deepen batch Phase 729** — E7830–E7840 (11 items) via `EnhancementBatchPhase729Registrar` (eval-buyer-public-sector-annex-batch-j-ga-readin…).


**Wave 1287 (shipped):** **Dedicated deepen batch Phase 730** — E7841–E7851 (11 items) via `EnhancementBatchPhase730Registrar` (eval-buyer-cycle-time-kpi-batch-a-deepen-cues…).


**Wave 1288 (shipped):** **Dedicated deepen batch Phase 731** — E7852–E7862 (11 items) via `EnhancementBatchPhase731Registrar` (eval-buyer-sign-dual-control-batch-b-completenes…).


**Wave 1289 (shipped):** **Dedicated deepen batch Phase 732** — E7863–E7873 (11 items) via `EnhancementBatchPhase732Registrar` (eval-buyer-tabletop-inject-batch-c-dual-control-…).


**Wave 1290 (shipped):** **Dedicated deepen batch Phase 733** — E7874–E7884 (11 items) via `EnhancementBatchPhase733Registrar` (eval-buyer-export-budget-batch-d-auditor-replay-…).


**Wave 1291 (shipped):** **Dedicated deepen batch Phase 734** — E7885–E7895 (11 items) via `EnhancementBatchPhase734Registrar` (eval-buyer-portal-badge-batch-e-release-train-fr…).


**Wave 1292 (shipped):** **Dedicated deepen batch Phase 735** — E7896–E7906 (11 items) via `EnhancementBatchPhase735Registrar` (eval-buyer-false-positive-loop-batch-f-kpi-spark…).


**Wave 1293 (shipped):** **Dedicated deepen batch Phase 736** — E7907–E7917 (11 items) via `EnhancementBatchPhase736Registrar` (eval-buyer-retention-calendar-batch-g-exception-…).


**Wave 1294 (shipped):** **Dedicated deepen batch Phase 737** — E7918–E7928 (11 items) via `EnhancementBatchPhase737Registrar` (eval-buyer-multi-language-batch-h-quarantine-ale…).


**Wave 1295 (shipped):** **Dedicated deepen batch Phase 738** — E7929–E7939 (11 items) via `EnhancementBatchPhase738Registrar` (eval-buyer-diligence-raci-batch-i-counsel-q-a-st…).


**Wave 1296 (shipped):** **Dedicated deepen batch Phase 739** — E7940–E7950 (11 items) via `EnhancementBatchPhase739Registrar` (eval-buyer-tag-migrate-batch-j-ga-readiness-free…).


**Wave 1297 (shipped):** **Dedicated deepen batch Phase 740** — E7951–E7961 (11 items) via `EnhancementBatchPhase740Registrar` (eval-buyer-training-attestation-batch-a-deepen-c…).


**Wave 1298 (shipped):** **Dedicated deepen batch Phase 741** — E7962–E7972 (11 items) via `EnhancementBatchPhase741Registrar` (eval-buyer-after-action-batch-b-completeness-ci…).


**Wave 1299 (shipped):** **Dedicated deepen batch Phase 742** — E7973–E7983 (11 items) via `EnhancementBatchPhase742Registrar` (eval-buyer-quarantine-aging-batch-c-dual-control…).


**Wave 1300 (shipped):** **Dedicated deepen batch Phase 743** — E7984–E7994 (11 items) via `EnhancementBatchPhase743Registrar` (eval-buyer-holiday-sla-batch-d-auditor-replay-pa…).


**Wave 1301 (shipped):** **Dedicated deepen batch Phase 744** — E7995–E8000 (6 items) via `EnhancementBatchPhase744Registrar` (eval-buyer-readiness-freeze-batch-e-release-trai…).


**Wave 1302 (shipped):** **Enhancement next-5000 complete** — E3001–E8000 dedicated deepen; catalog total 8000; `allListsComplete=true`.


**Wave 1303 (shipped):** **Batch enhance-all (8000)** — `POST /api/v1/enhancements/batch/enhance-all` + `batch/status` walk E0001–E8000 in chunks (evaluate-range + deepen coverage); demo `wave1303-enhancement-batch-enhance-all-demo.sh`; offline `scripts/enhance_all_batches.py`.



**Wave 1304 (shipped):** **EVAL competitive matrix** — `POST /api/v1/enhancements/eval/competitive-matrix`.

**Wave 1305 (shipped):** **EVAL buyer diligence** — `POST /api/v1/enhancements/eval/buyer-diligence`.

**Wave 1306 (shipped):** **EVAL ROI calculator** — `POST /api/v1/enhancements/eval/roi-calculator`.

**Wave 1307 (shipped):** **EVAL PoC checklist** — `POST /api/v1/enhancements/eval/poc-checklist`.

**Wave 1308 (shipped):** **GA readiness** — `POST /api/v1/enhancements/ga/readiness` (enhance-all + catalog/domain gates).

**Wave 1309 (shipped):** **EVAL_BUYER board** — `POST /api/v1/ops/enhancements/eval-buyer/board`.

**Wave 1310 (shipped):** **Gate `failOn:EVAL|BUYER`** — CI heuristic over EVAL_BUYER board (API wave remains 530).

**Wave 1311 (shipped):** **UI deepen25** — EuCompliancePage EVAL_BUYER actions.

**Wave 1312–1317 (shipped):** **HonestGaps + docs Phase 17** — `ENHANCEMENT_EVAL_BUYER_LITE` / `EU_GATE_EVAL_BUYER_LITE` + `wave1304-1317-enhancement-eval-buyer-phase17-demo.sh`.



**Wave 1318 (shipped):** **NIS2 entity classifier wizard** — `POST /api/v1/compliance/nis2/entity/classifier-wizard` (E0051).

**Wave 1319 (shipped):** **NIS2 registry locale pack** — `POST /api/v1/compliance/nis2/entity/registry-locale-pack` (E0052).

**Wave 1320 (shipped):** **NIS2 Art.21 maturity scorecard** — `POST /api/v1/compliance/nis2/art21/maturity-scorecard` (E0053).

**Wave 1321 (shipped):** **NIS2 Art.23 SLA heatmaps** — `POST /api/v1/compliance/nis2/art23/sla-heatmaps` (E0054).

**Wave 1322 (shipped):** **NIS2 authority locale templates** — `POST /api/v1/compliance/nis2/authority/locale-templates` (E0055).

**Wave 1323 (shipped):** **NIS2 CSIRT directory import** — `POST /api/v1/compliance/nis2/csirt/directory-import` (E0056).

**Wave 1324 (shipped):** **NIS2 supply-chain binder** — `POST /api/v1/compliance/nis2/entity/supply-chain-binder` (E0057).

**Wave 1326 (shipped):** **NIS2 cross-border entity rollup** — `POST /api/v1/compliance/nis2/entity/cross-border-rollup` (E0059).

**Wave 1328 (shipped):** **NIS2 mgmt accountability attest** — `POST /api/v1/compliance/nis2/mgmt/accountability-attest` (E0063).

**Wave 1329 (shipped):** **NIS2 entity continuity board** — `POST /api/v1/ops/nis2-entity/board`.

**Wave 1330 (shipped):** **Gate `failOn:CLASSIF|ART23|CSIRT|XBORDER`** — CI heuristic (API wave remains 530).

**Wave 1331 (shipped):** **HonestGaps + UI deepen26 + docs Phase 18** — `wave1318-1331-nis2-entity-continuity-phase18-demo.sh`.



**Wave 1332 (shipped):** **DORA ICT risk register** — `POST /api/v1/compliance/dora/ict/risk-register` (E0101).

**Wave 1333 (shipped):** **DORA TLPT scope planner** — `POST /api/v1/compliance/dora/tlpt/scope-planner` (E0102).

**Wave 1334 (shipped):** **DORA TPP concentration board** — `POST /api/v1/compliance/dora/tpp/concentration-board` (E0104).

**Wave 1335 (shipped):** **DORA TPP exit checklist** — `POST /api/v1/compliance/dora/tpp/exit-checklist` (E0105).

**Wave 1336 (shipped):** **DORA major ICT incident pack** — `POST /api/v1/compliance/dora/incident/major-pack` (E0107).

**Wave 1337 (shipped):** **DORA resilience testing calendar** — `POST /api/v1/compliance/dora/resilience/testing-calendar` (E0108).

**Wave 1338 (shipped):** **DORA TLPT readiness scorer** — `POST /api/v1/compliance/dora/tlpt/readiness-scorer` (E0109).

**Wave 1339 (shipped):** **DORA information register export** — `POST /api/v1/compliance/dora/register/information-export` (E0111).

**Wave 1340 (shipped):** **DORA multi-entity rollup** — `POST /api/v1/compliance/dora/entity/multi-rollup` (E0113).

**Wave 1342 (shipped):** **DORA BIA template pack** — `POST /api/v1/compliance/dora/bia/template-pack` (E0115).

**Wave 1343 (shipped):** **DORA ICT continuity board** — `POST /api/v1/ops/dora-ict/board`.

**Wave 1344 (shipped):** **Gate `failOn:ICTREG|TPP|MAJOR|RESIL`** — CI heuristic (API wave remains 530; avoids legacy TLPT alias clash).

**Wave 1345 (shipped):** **HonestGaps + UI deepen27 + docs Phase 19** — `wave1332-1345-dora-ict-continuity-phase19-demo.sh`.

**Wave 1346 (shipped):** **Sovereign residency policy DSL** — `POST /api/v1/compliance/sovereign/residency/policy-dsl` (E0151).

**Wave 1347 (shipped):** **Sovereign TIA wizard** — `POST /api/v1/compliance/sovereign/tia/wizard` (E0152).

**Wave 1348 (shipped):** **Schrems-style checklist** — `POST /api/v1/compliance/sovereign/schrems/checklist` (E0153).

**Wave 1349 (shipped):** **EU storage locality probe** — `POST /api/v1/compliance/sovereign/storage/locality-probe` (E0154).

**Wave 1350 (shipped):** **Backup region attestation** — `POST /api/v1/compliance/sovereign/backup/region-attestation` (E0155).

**Wave 1351 (shipped):** **Air-gap USB manifest** — `POST /api/v1/compliance/sovereign/airgap/usb-manifest` (E0156).

**Wave 1352 (shipped):** **Offline CVE freshness SLO** — `POST /api/v1/compliance/sovereign/offline/cve-freshness` (E0157).

**Wave 1353 (shipped):** **Offline OSV checksum verify** — `POST /api/v1/compliance/sovereign/offline/osv-checksum` (E0158).

**Wave 1354 (shipped):** **CMK rotate cues** — `POST /api/v1/compliance/sovereign/cmk/rotate-cues` (E0160; not HSM product).

**Wave 1355 (shipped):** **Egress allowlist auditor** — `POST /api/v1/compliance/sovereign/egress/allowlist-auditor` (E0162).

**Wave 1356 (shipped):** **Sovereign mode kill-switch** — `POST /api/v1/compliance/sovereign/mode/kill-switch` (E0161).

**Wave 1357 (shipped):** **Sovereign continuity board** — `POST /api/v1/ops/sovereign/board`.

**Wave 1358 (shipped):** **Gate `failOn:LOCALITY|SCHREMS|EGRESS|OFFFEED`** — CI heuristic (API wave remains 530; avoids OPS/AIRGAP alias clash).

**Wave 1359 (shipped):** **HonestGaps + UI deepen28 + docs Phase 20** — `wave1346-1359-sovereign-continuity-phase20-demo.sh`.

**Wave 1360 (shipped):** **ASPM universal parser SPI** — `POST /api/v1/compliance/aspm/parser/universal-spi` (E0201).

**Wave 1361 (shipped):** **ASPM fingerprint v2** — `POST /api/v1/compliance/aspm/fingerprint/v2` (E0203).

**Wave 1362 (shipped):** **ASPM severity rule DSL** — `POST /api/v1/compliance/aspm/severity/rule-dsl` (E0205).

**Wave 1363 (shipped):** **ASPM bulk risk acceptance** — `POST /api/v1/compliance/aspm/risk/bulk-acceptance` (E0206).

**Wave 1364 (shipped):** **ASPM duplicate merge** — `POST /api/v1/compliance/aspm/duplicate/merge` (E0208).

**Wave 1365 (shipped):** **ASPM reimport idempotency** — `POST /api/v1/compliance/aspm/reimport/idempotency` (E0209).

**Wave 1366 (shipped):** **ASPM active-set semantics** — `POST /api/v1/compliance/aspm/active-set/semantics` (E0210).

**Wave 1367 (shipped):** **ASPM ownership inheritance** — `POST /api/v1/compliance/aspm/ownership/inheritance` (E0212).

**Wave 1368 (shipped):** **ASPM finding SLA clocks** — `POST /api/v1/compliance/aspm/sla/clocks` (E0216).

**Wave 1369 (shipped):** **ASPM assignment queues** — `POST /api/v1/compliance/aspm/assignment/queues` (E0217).

**Wave 1370 (shipped):** **ASPM auto-triage playbooks** — `POST /api/v1/compliance/aspm/triage/playbooks` (E0238; not SOAR).

**Wave 1371 (shipped):** **ASPM finding lifecycle board** — `POST /api/v1/ops/aspm-lifecycle/board`.

**Wave 1372 (shipped):** **Gate `failOn:TRIAGE|DEDUPE|OWNR|FSLA`** — CI heuristic (API wave remains 530; avoids legacy ASPM alias clash with Phase 10).

**Wave 1373 (shipped):** **HonestGaps + UI deepen29 + docs Phase 21** — `wave1360-1373-aspm-finding-lifecycle-phase21-demo.sh`.

**Wave 1374 (shipped):** **SBOM BOM inventory graph** — `POST /api/v1/compliance/sbom/inventory/graph` (E0251).

**Wave 1375 (shipped):** **CycloneDX VDR authoring** — `POST /api/v1/compliance/sbom/vdr/cyclonedx-author` (E0252).

**Wave 1376 (shipped):** **CSAF VEX round-trip** — `POST /api/v1/compliance/sbom/vex/csaf-roundtrip` (E0253).

**Wave 1377 (shipped):** **OpenVEX author preview** — `POST /api/v1/compliance/sbom/vex/openvex-preview` (E0254).

**Wave 1378 (shipped):** **Component hash integrity** — `POST /api/v1/compliance/sbom/component/hash-integrity` (E0255).

**Wave 1379 (shipped):** **License CEL pack** — `POST /api/v1/compliance/sbom/license/cel-pack` (E0256).

**Wave 1380 (shipped):** **Multi-feed provenance** — `POST /api/v1/compliance/sbom/feed/multi-provenance` (E0257).

**Wave 1381 (shipped):** **Affected-projects-by-CVE** — `POST /api/v1/compliance/sbom/cve/affected-projects` (E0258).

**Wave 1382 (shipped):** **SBOM freshness portal badges** — `POST /api/v1/compliance/sbom/freshness/portal-badges` (E0263).

**Wave 1383 (shipped):** **SBOM signing checklist** — `POST /api/v1/compliance/sbom/signing/checklist` (E0268; not Rekor).

**Wave 1384 (shipped):** **VEX not_affected suppress audit** — `POST /api/v1/compliance/sbom/vex/not-affected-suppress` (E0269).

**Wave 1385 (shipped):** **SBOM/VEX continuity board** — `POST /api/v1/ops/sbom-vex/board`.

**Wave 1386 (shipped):** **Gate `failOn:BOMINV|VDR|CSAF|CELIC`** — CI heuristic (API wave remains 530; avoids legacy SBOM/VEX/LICENSE alias clash).

**Wave 1387 (shipped):** **HonestGaps + UI deepen30 + docs Phase 22** — `wave1374-1387-sbom-vex-continuity-phase22-demo.sh`.

**Wave 1388 (shipped):** **GUAC collector adapter** — `POST /api/v1/compliance/supply/guac/collector-adapter` (E0301).

**Wave 1389 (shipped):** **Blast-radius who-ships-X** — `POST /api/v1/compliance/supply/blast-radius/query` (E0302).

**Wave 1390 (shipped):** **SLSA level tracker** — `POST /api/v1/compliance/supply/slsa/level-tracker` (E0303).

**Wave 1391 (shipped):** **in-toto/DSSE attestation store** — `POST /api/v1/compliance/supply/attestation/intoto-store` (E0304).

**Wave 1392 (shipped):** **Cosign keyring policy** — `POST /api/v1/compliance/supply/cosign/keyring-policy` (E0305; not Rekor).

**Wave 1393 (shipped):** **Scorecard trend** — `POST /api/v1/compliance/supply/scorecard/trend` (E0306).

**Wave 1394 (shipped):** **AllStar posture sync** — `POST /api/v1/compliance/supply/allstar/posture-sync` (E0307).

**Wave 1395 (shipped):** **zizmor Actions bridge** — `POST /api/v1/compliance/supply/zizmor/actions-bridge` (E0308).

**Wave 1396 (shipped):** **Release attestation checklist** — `POST /api/v1/compliance/supply/release/attestation-checklist` (E0310).

**Wave 1397 (shipped):** **Provenance missing alert** — `POST /api/v1/compliance/supply/provenance/missing-alert` (E0312).

**Wave 1398 (shipped):** **Sigstore offline verify** — `POST /api/v1/compliance/supply/sigstore/offline-verify` (E0318; not Rekor).

**Wave 1399 (shipped):** **Supply-chain continuity board** — `POST /api/v1/ops/supply-chain/board`.

**Wave 1400 (shipped):** **Gate `failOn:GUAC|BLAST|ALLSTAR|ZIZMOR`** — CI heuristic (API wave remains 530; avoids SCORECARD/SLSA/RELEASE clash).

**Wave 1401 (shipped):** **HonestGaps + UI deepen31 + docs Phase 23** — `wave1388-1401-supply-chain-continuity-phase23-demo.sh`.

**Wave 1402 (shipped):** **Scout Suite import** — `POST /api/v1/compliance/cspm/scout/import` (E0351).

**Wave 1403 (shipped):** **Steampipe SQL library** — `POST /api/v1/compliance/cspm/steampipe/sql-library` (E0352).

**Wave 1404 (shipped):** **OpenSCAP baseline ingest** — `POST /api/v1/compliance/cspm/openscap/baseline-ingest` (E0353).

**Wave 1405 (shipped):** **Prowler evaluate path** — `POST /api/v1/compliance/cspm/prowler/evaluate-path` (E0354).

**Wave 1406 (shipped):** **Kubescape cluster mode** — `POST /api/v1/compliance/kspm/kubescape/cluster-mode` (E0355).

**Wave 1407 (shipped):** **Asset change timeline** — `POST /api/v1/compliance/cspm/asset/change-timeline` (E0356).

**Wave 1408 (shipped):** **Public exposure watcher** — `POST /api/v1/compliance/cspm/exposure/public-watcher` (E0357).

**Wave 1409 (shipped):** **Toxic combo library** — `POST /api/v1/compliance/cspm/toxic-combo/library` (E0359).

**Wave 1410 (shipped):** **CIS/NIST mapping pack** — `POST /api/v1/compliance/cspm/mapping/cis-nist` (E0362).

**Wave 1411 (shipped):** **Admission report-only collector** — `POST /api/v1/compliance/kspm/admission/report-only` (E0363; not live webhook).

**Wave 1412 (shipped):** **Namespace isolation board** — `POST /api/v1/compliance/kspm/namespace/isolation-board` (E0366).

**Wave 1413 (shipped):** **CSPM/KSPM continuity board** — `POST /api/v1/ops/cspm-kspm/board`.

**Wave 1414 (shipped):** **Gate `failOn:SCOUT|STEAM|TOXIC|ADMITR`** — CI heuristic (API wave remains 530; avoids CSPM/KSPM/PROWLER clash).

**Wave 1415 (shipped):** **HonestGaps + UI deepen32 + docs Phase 24** — `wave1402-1415-cspm-kspm-continuity-phase24-demo.sh`.

**Wave 1416 (shipped):** **Wazuh → Art.21 bridge** — `POST /api/v1/compliance/runtime/wazuh/art21-bridge` (E0401).

**Wave 1417 (shipped):** **Falco rule CI gate** — `POST /api/v1/compliance/runtime/falco/rule-ci-gate` (E0402; not daemon product).

**Wave 1418 (shipped):** **Osquery job queue** — `POST /api/v1/compliance/runtime/osquery/job-queue` (E0403).

**Wave 1419 (shipped):** **Runtime↔finding join** — `POST /api/v1/compliance/runtime/finding/join-confidence` (E0404).

**Wave 1420 (shipped):** **Process→image→CVE kill-chain** — `POST /api/v1/compliance/runtime/kill-chain/process-image-cve` (E0405).

**Wave 1421 (shipped):** **eBPF sensor contract** — `POST /api/v1/compliance/runtime/ebpf/sensor-contract` (E0406).

**Wave 1422 (shipped):** **Container drift vs SBOM** — `POST /api/v1/compliance/runtime/drift/container-sbom` (E0407).

**Wave 1423 (shipped):** **STIX/TAXII lite export** — `POST /api/v1/compliance/runtime/stix/taxii-export` (E0409).

**Wave 1424 (shipped):** **MITRE ATT&CK heatmap** — `POST /api/v1/compliance/runtime/mitre/attack-heatmap` (E0410).

**Wave 1425 (shipped):** **Incident timeline builder** — `POST /api/v1/compliance/runtime/incident/timeline-builder` (E0411).

**Wave 1426 (shipped):** **CDR playbook templates** — `POST /api/v1/compliance/runtime/cdr/playbook-templates` (E0412; not SOAR).

**Wave 1427 (shipped):** **Runtime/CDR continuity board** — `POST /api/v1/ops/runtime-cdr/board`.

**Wave 1428 (shipped):** **Gate `failOn:WAZUH|OSQUERY|ATTCK|DRIFT`** — CI heuristic (API wave remains 530; avoids RUNTIME/CDR/FALCO clash).

**Wave 1429 (shipped):** **HonestGaps + UI deepen33 + docs Phase 25** — `wave1416-1429-runtime-cdr-continuity-phase25-demo.sh`.


### OSS vs Wiz/Falcon niche

VulnScan is a **self-hosted control plane** that orchestrates open-source sensors (Trivy, Grype, Semgrep, Kubescape, KICS, Gatekeeper/Kyverno, Falco, Syft, Cosign) into EU regulatory evidence (CRA, NIS2, DORA) — **not** a Wiz/Falcon/Prisma CNAPP SaaS clone. Catalog sync + evaluate-lite bridges produce in-memory findings and evidence cues for dossiers, authority packs, and leadership scorecards. Hard skips remain: live KSPM cluster scan SaaS, Checkov replacement SaaS, live admission webhook product, Falco daemon, Dependency-Track SaaS, Sigstore Rekor transparency, eIDAS/HSM, ENISA live filing, SOAR.

### Cut list / Day 31+ (explicit backlog)

| Priority | Item | Why deferred |
|----------|------|--------------|
| P1 | ~~Real Cypher / graph DB~~ | **Optional Neo4j in Wave 35** (SQL graph remains default) |
| P1 | Cloud snapshot create/attach | Operator-mounted RO FS only (safety) |
| P1 | Falcon Identity Protection / live IdP SoD | Heuristic CIEM only |
| P2 | ~~Bidirectional Jira sync webhooks~~ | **Status Wave 17** + **comment/assignee lite Wave 24** + **custom-field maps Wave 66** + **field catalog Wave 79**; full binary attachment product still deferred |
| P2 | ~~Jira field catalog + attachment download cues~~ | **Done in Wave 79** (not full Jira admin / binary upload SaaS) |
| P2 | ~~ServiceNow field catalog + thin maps lite~~ | **Done in Wave 87** (not full ITSM/CMDB SaaS) |
| P2 | ~~Historical ASM exposure warehouse~~ | **Lite warehouse Wave 18** + **analytics lite Wave 23** + **deepen Wave 89** (catalog/rollups/export/retention); commercial crawler SaaS still deferred |
| P2 | ~~Browser OIDC auth-code UI~~ | **Lite in Wave 21** (authorize + callback → `sso_*`) + **session control-plane Wave 93**; full IdP product still deferred |
| P3 | ~~IdP session control-plane lite (inventory/revoke/audit)~~ | **Done in Wave 93** (not full OIDC IdP / user directory) |
| P2 | ~~Non-Java IAST agents~~ | **Wave 35** Node/Python/.NET agents + registry |
| P2 | ~~API-token CRUD / DT portfolio / DD engagement lite~~ | **Done in Wave 30** |
| P2 | ~~YAML quality gates / OpenVEX / findings CSV+bulk+merge~~ | **Done in Wave 31** |
| P2 | ~~Harbor-lite projects + DD Test/Endpoint lite + GH Action~~ | **Done in Wave 31 DevEx** |
| P2 | ~~Prometheus + DT BOM upload + Code Scanning SARIF~~ | **Done in Wave 32** |
| P2 | ~~Webhook HMAC/retries · CIDR allowlist · rate limit · retention · dual-control · tenant export~~ | **Done in Wave 33** |
| P2 | ~~Baselines · rich diff · notification channels · finding comments~~ | **Done in Wave 34** |
| P2 | ~~Quality gate history + baseline drift alerts~~ | **Done in Wave 58** (Sonar-style history/drift lite) + **QG catalog/status Wave 91**; full Sonar Quality Gate SaaS still deferred |
| P3 | ~~Sonar Quality Gate catalog + project-status sync lite~~ | **Done in Wave 91** + **branch/PR refs Wave 94**; full Sonar QG SaaS still deferred |
| P3 | ~~Sonar QG branch/PR ref-status lite~~ | **Done in Wave 94** (not Sonar EE / webhook SaaS) |
| P3 | ~~Faraday workspace members / ACL evaluate lite~~ | **Done in Wave 97** (not full Faraday RBAC / finding bi-sync SaaS) |
| P2 | ~~Ingress mTLS + Harbor product (robots/repl/GC)~~ | **Done in Wave 35** |
| P3 | ~~Native board PDF renderer~~ | **Done in Wave 20** (minimal text PDF) |
| P3 | ~~OPA/Rego policy-as-code gates~~ | **Done in Wave 36** (opa CLI or builtin semantics) |
| P3 | ~~OPA control-plane deepen (catalog/bind/decision log)~~ | **Done in Wave 90** (not Styra DAS / OPA Enterprise SaaS) |
| P3 | ~~Dependabot-style auto Fix-PR plan~~ | **Lite in Wave 36** (`/remediation/auto-prs`); **multi-ecosystem schedule Wave 40**; **grouped-PR lite Wave 46**; **multi-repo lite Wave 54**; **multi-org lite Wave 78**; full Dependabot multi-org SaaS still deferred |
| P3 | ~~Dependabot multi-org catalog / preview-by-org / alerts byOrg~~ | **Done in Wave 78** (not GitHub App multi-org SaaS) |
| P3 | ~~Multi-repo auto-PR targets + discover + preview-multi~~ | **Done in Wave 54** |
| P3 | ~~Fix-PR lifecycle status (persist/sync/close-on-merge)~~ | **Done in Wave 60** |
| P3 | ~~Grouped auto-PR preview/history + groupRules~~ | **Done in Wave 46** |
| P3 | ~~Rule health/validate/test + ignore expiry/scope/preview~~ | **Done in Wave 47** + **Trivy DB catalog sync Wave 108** |
| P3 | ~~Trivy vulnerability DB catalog sync lite~~ | **Done in Wave 108** (not Aqua Enterprise / full trivy-db blob) |
| P3 | ~~Grype / Anchore vulnerability DB catalog sync lite~~ | **Done in Wave 109** (not Anchore Enterprise / full grype-db blob) |
| P3 | ~~Gitleaks config / rules catalog sync lite~~ | **Done in Wave 110** (not GitGuardian SaaS) |
| P3 | ~~TruffleHog detector / source catalog sync lite~~ | **Done in Wave 111** (not TruffleHog Enterprise SaaS) |
| P3 | ~~Syft SBOM / package catalog sync lite~~ | **Done in Wave 112** (not Anchore Enterprise SaaS) |
| P3 | ~~kube-bench CIS benchmark / control catalog sync lite~~ | **Done in Wave 113** (not Aqua Enterprise / kube-bench SaaS) |
| P3 | ~~Prowler CSPM provider / check catalog sync lite~~ | **Done in Wave 114** (not Prowler Cloud / Prisma CSPM SaaS) |
| P3 | ~~Cosign trust-policy / key catalog sync lite~~ | **Done in Wave 115** (not Rekor/Fulcio/TUF reference verifier) |
| P3 | ~~Falco rule-pack / rule catalog sync lite~~ | **Done in Wave 116** (not Falco Cloud / Sysdig Secure SaaS) |
| P3 | ~~osquery pack / query catalog sync lite~~ | **Done in Wave 117** (not Fleet / Kolide / osquery SaaS) |
| P3 | ~~kube-hunter attack-surface suite / vuln catalog sync lite~~ | **Done in Wave 118** (not Aqua / commercial K8s attack-surface SaaS) |
| P3 | ~~Wazuh rule-pack / rule catalog sync lite~~ | **Done in Wave 119** (not Wazuh Cloud / commercial SIEM SaaS) |
| P3 | ~~Chainguard / minimal base-image catalog sync lite~~ | **Done in Wave 120** (not Chainguard Images / Enforce SaaS) |
| P3 | ~~Kyverno / Gatekeeper policy catalog sync lite~~ | **Done in Wave 121** (not Kyverno Enterprise / Gatekeeper SaaS) |
| P3 | ~~Hadolint Dockerfile rule catalog sync lite~~ | **Done in Wave 122** (not Hadolint Cloud / commercial Dockerfile SaaS) |
| P3 | ~~Dockle CIS Docker image best-practice catalog sync lite~~ | **Done in Wave 123** (not Dockle Cloud / Aqua commercial CIS Docker SaaS) |
| P3 | ~~Terrascan / tfsec IaC policy catalog sync lite~~ | **Done in Wave 124** (not Accurics/Tenable Terrascan SaaS / Aqua tfsec Cloud) |
| P3 | ~~KICS query catalog sync lite~~ | **Done in Wave 125** (not Checkmarx One / KICS Cloud SaaS) |
| P3 | ~~Kubescape framework / control catalog sync lite~~ | **Done in Wave 126** (not ARMO Platform / Kubescape Cloud SaaS) |
| P2 | ~~Air-gap catalog appliance + blind-spot coverage pack lite~~ | **Done in Wave 128** (not physical appliance / not commercial air-gap sync SaaS / not Wiz coverage SaaS) |
| P2 | ~~Local-LLM fix assist (Ollama) lite~~ | **Done in Wave 129** (not Copilot Autofix SaaS / not Snyk DeepCode AI cloud) |
| P2 | ~~Firmware / supplier SBOM merge + evidence lite~~ | **Done in Wave 130** (not Finite State / Binarly binary analysis SaaS / not full FDA 524B product) |
| P2 | ~~CSAF 2.0 advisory export lite for CRA Art.10~~ | **Done in Wave 131** (not ENISA EVD submission SaaS / not full CSAF provider network / not Transparenz clone) |
| P2 | ~~MSSP multi-tenant evidence pack export lite~~ | **Done in Wave 132** (not full MSSP portal SaaS / not encrypted per-tenant SaaS isolation product) |
| P2 | ~~CRA coordinated vulnerability disclosure (CVD) workflow lite~~ | **Done in Wave 133** (not ENISA/CSIRT case-management SaaS / not full bug-bounty platform / not Transparenz clone) |
| P2 | ~~DORA Register of Information (RoI) lite~~ | **Done in Wave 134** (not ESMA/ECB supervisory filing SaaS / not full GRC / not complete DORA RTS spreadsheet) |
| P2 | ~~EUVD / EU-sovereign vuln feed catalog sync lite~~ | **Done in Wave 136** (not ENISA EUVD SaaS / not full NVD replacement / not commercial TIP) |
| P2 | ~~NIS2 Art.23 incident notification workflow lite~~ | **Done in Wave 138** (not national CSIRT portal SaaS / not full IR platform / not ServiceNow SecOps) |
| P2 | ~~NIS2 competent-authority notification pack lite~~ | **Done in Wave 150** (not national CSIRT portal SaaS / not live ENISA/CSIRT filing / not ServiceNow SecOps) |
| P2 | ~~DORA RoI supervisory export pack deepen lite~~ | **Done in Wave 152** (not ESMA/ECB live filing SaaS / not full RTS spreadsheet product) |
| P2 | ~~Public CRA Declaration of Conformity (DoC) download lite~~ | **Done in Wave 151** (not notified-body portal / not eIDAS / not legal filing SaaS) |
| P2 | ~~Signed auditor evidence capsules lite~~ | **Done in Wave 137** (not eIDAS qualified signature SaaS / not full Notary/TSA / not Stella Ops clone) |
| P3 | ~~CRA Annex VII technical documentation dossier lite~~ | **Done in Wave 141** (not notified-body certification SaaS / full Annex VII CMS / PDF generator) |
| P3 | ~~CRA EU Declaration of Conformity (DoC) lite~~ | **Done in Wave 146** (not eIDAS qualified signature / notified-body portal / full legal DoC CMS / PDF binary) |
| P2 | ~~EU CRA / NIS2 product-security evidence pack lite~~ | **Done in Wave 127** (not ENISA submission SaaS / full notified-body CRA / NIS2 operator GRC) |
| P3 | ~~CRA/NIS2 auditor evidence export over SBOM/OpenVEX~~ | **Done in Wave 127** (evidence pack lite; not Transparenz/CRANE clone) |
| P3 | ~~Engagement health/retest + campaign SLA/notify~~ | **Done in Wave 48** |
| P3 | ~~Engagement lifecycle + metrics + checklist~~ | **Done in Wave 56** |
| P3 | ~~Test↔Finding bind + engagement notes~~ | **Done in Wave 61** |
| P3 | ~~Endpoint↔Finding bind + engagement findings report~~ | **Done in Wave 62** |
| P3 | ~~DefectDojo Product Type → Product → Engagement hierarchy lite~~ | **Done in Wave 84** + **ACL evaluate Wave 95**; full DD authz SaaS still deferred |
| P3 | ~~DefectDojo Product Type members / ACL evaluate lite~~ | **Done in Wave 95** + **SSO group bind Wave 96**; full DD authz SaaS still deferred |
| P3 | ~~Product Type SSO group → ACL bind lite~~ | **Done in Wave 96** (not full OIDC IdP / user directory / federation broker) |
| P3 | ~~Dependabot security-alerts inbox (sync/dismiss/reopen/link)~~ | **Done in Wave 63** + **Security Overview Wave 104**; multi-org SaaS still deferred |
| P3 | ~~GitHub Security Overview / GHAS trilogy dashboard rollups lite~~ | **Done in Wave 104** (not full GHAS Security Overview SaaS) |
| P3 | ~~Harbor CVE allowlist + project webhooks~~ | **Done in Wave 64** |
| P3 | ~~Harbor tag retention + immutable tags lite~~ | **Done in Wave 85** (catalog only; not blob daemon) |
| P3 | ~~GitHub Code Scanning alerts inbox (sync/dismiss/reopen/link)~~ | **Done in Wave 65** + **Security Overview Wave 104**; GHAS SaaS still deferred |
| P3 | ~~Jira custom-field maps + sync + attachment stubs~~ | **Done in Wave 66** |
| P3 | ~~Semgrep project ruleset registry (catalog/bind/resolve)~~ | **Done in Wave 67** |
| P3 | ~~Semgrep App project/policy catalog sync lite~~ | **Done in Wave 86** (not full Semgrep App / Cloud SaaS) |
| P3 | ~~Sonar quality profiles lite (activation per language)~~ | **Done in Wave 68** |
| P3 | ~~Sonar QP / rule DB catalog sync lite~~ | **Done in Wave 88** (not full SonarQube Quality Profile SaaS) |
| P3 | ~~GitHub Secret Scanning alerts inbox (sync/resolve/reopen/link)~~ | **Done in Wave 69** + **push protection Wave 82** + **Security Overview Wave 104**; GHAS SaaS still deferred |
| P3 | ~~GHAS custom patterns + push-protection policy catalog lite~~ | **Done in Wave 82** (not full GHAS SaaS) |
| P3 | ~~GitLab vulnerability findings inbox (sync/dismiss/confirm/resolve)~~ | **Done in Wave 70** + **Security Dashboard rollups Wave 98**; Ultimate SaaS still deferred |
| P3 | ~~GitLab Security Dashboard rollups lite~~ | **Done in Wave 98** (not Ultimate Security Center / vuln-mgmt SaaS) |
| P3 | ~~Trivy/Checkov IaC ruleset registry lite~~ | **Done in Wave 71** + **Bridgecrew/Checkov Cloud sync Wave 101**; Prisma/Bridgecrew SaaS still deferred |
| P3 | ~~Checkov / Bridgecrew policy pack catalog sync lite~~ | **Done in Wave 101** (not full Bridgecrew / Prisma Cloud policy SaaS) |
| P3 | ~~Sonar Security Hotspots lite~~ | **Done in Wave 72** + **Security Dashboard rollups Wave 102**; Hotspots/Issues SaaS still deferred |
| P3 | ~~Sonar Hotspots + Issues Security Dashboard rollups lite~~ | **Done in Wave 102** (not SonarQube Hotspots/Issues SaaS) |
| P3 | ~~Nuclei template registry lite~~ | **Done in Wave 73** + **PD Cloud sync Wave 99**; marketplace SaaS still deferred |
| P3 | ~~Nuclei / ProjectDiscovery Cloud templateset sync lite~~ | **Done in Wave 99** (not full PD Cloud / nuclei-templates marketplace SaaS) |
| P3 | ~~Sonar Issues inbox lite (bugs/smells)~~ | **Done in Wave 74** + **Security Dashboard rollups Wave 102**; Issues SaaS still deferred |
| P3 | ~~ZAP policy / scan context registry lite~~ | **Done in Wave 75** + **AF/Hub sync Wave 100**; Hub/Desktop AF SaaS still deferred |
| P3 | ~~OWASP ZAP AF / Hub plan catalog sync lite~~ | **Done in Wave 100** (not full ZAP Hub / Desktop AF / daemon SaaS) |
| P3 | ~~OSV.dev batch query cache / feed lite~~ | **Done in Wave 76** + **ecosystem feed/mirror sync Wave 103**; full OSV GCS / DT SaaS feed still deferred |
| P3 | ~~OSV ecosystem feed / mirror catalog sync lite~~ | **Done in Wave 103** (not full OSV GCS dump mirror / DT SaaS feed) |
| P3 | ~~Registry vuln overview/metrics/by-image/delta/CSV~~ | **Done in Wave 49** |
| P3 | ~~SBOM freshness inventory + stale reeval + compare~~ | **Done in Wave 50** |
| P3 | ~~License summary/violations/evaluate/packages/export~~ | **Done in Wave 51** |
| P3 | ~~FOSSA-class license dependency / attribution graph lite~~ | **Done in Wave 77** + **SPDX License List sync Wave 107** (not Mend/FOSSA SaaS) |
| P3 | ~~SPDX License List catalog sync lite~~ | **Done in Wave 107** (not Mend/FOSSA / full SPDX warehouse) |
| P3 | ~~SARIF preview/bundle + GitHub Code Scanning push~~ | **Done in Wave 52** (dry-run default; live gated) |
| P3 | ~~Configurable RiskScorer weights~~ | **Done in Wave 53** + **EPSS/KEV feed sync Wave 105**; commercial VPR SaaS still deferred |
| P3 | ~~EPSS / CISA KEV threat-intel feed catalog sync lite~~ | **Done in Wave 105** (not commercial VPR / full EPSS dump warehouse) |
| P3 | ~~SLA policy CRUD + exception renew/sweep + portfolio health + DD export/retest~~ | **Done in Wave 40** |
| P3 | ~~Watchlists + schedule PUT/run-now~~ | **Done in Wave 41** |
| P3 | ~~SLSA/attestation cues + SBOM freshness + registry CVE trend~~ | **Done in Wave 42** |
| P3 | ~~SLSA provenance verifier lite (DSSE/subject/builder/policy)~~ | **Done in Wave 57** + **catalog/evidence Wave 92**; full Sigstore reference verifier still deferred |
| P3 | ~~Sigstore/SLSA provenance control-plane deepen lite~~ | **Done in Wave 92** (not Rekor/Fulcio/TUF reference verifier) |
| P3 | ~~Bulk reopen + risk explain + assign-rule templates~~ | **Done in Wave 43** |
| P3 | ~~Bitbucket/Gitea decorate + OPA gallery + gate SARIF~~ | **Done in Wave 44** |
| P3 | ~~DT BOM pull + Faraday export + OpenVEX push + CSV license/EPSS/KEV~~ | **Done in Wave 45** + **OpenVEX catalog sync Wave 106** |
| P3 | ~~OpenVEX document catalog sync lite~~ | **Done in Wave 106** (not OpenVEX Hub / exception SaaS) |
| P3 | ~~Faraday workspace / host catalog sync + export/import-mapped lite~~ | **Done in Wave 83** + **ACL Wave 97**; not full Faraday finding bi-sync SaaS |
| P3 | ~~Faraday / Sonar / DefectDojo import + GitLab Component~~ | **Done in Wave 36** |
| P3 | ~~Unified CNAPP limit property wiring into every pack controller~~ | **Done in Wave 16** |
| P3 | Harbor blob registry daemon | Control plane only (Wave 35) |
| P3 | ~~DT analysis policy + project vuln metrics~~ | **Lite in Wave 37** (`/analysis/policy`, `/portfolio/{id}/vulnerabilities`) |
| P3 | ~~DT analysis depth (summary/CVE/component/metrics/trend/evaluate)~~ | **Done in Wave 55** |
| P3 | ~~DT vulnerability analysis state + VEX bridge~~ | **Done in Wave 59** (component×CVE state/response → suppression/OpenVEX) |
| P3 | ~~DT project catalog sync + bind + pull-mapped~~ | **Done in Wave 80** (not full DT SaaS) |
| P3 | ~~DT teams / project ACL / notification rules lite~~ | **Done in Wave 81** (not full DT SaaS ACL / finding bi-sync) |
| P3 | Full DT vulnerability analysis SaaS | BOM + OSV + analysis depth + state + project sync + teams/ACL/notifications; finding bi-sync + full DT SaaS still deferred |
| P3 | ~~CI decorate + Jenkins/Azure samples~~ | **Done in Wave 37** |
| P3 | ~~Ignore rules + Nuclei import + Harbor CVE summary~~ | **Done in Wave 37** |
| P3 | ~~Analysis license/EPSS + assign rules + findings QL + SBOM diff~~ | **Done in Wave 38** |
| P3 | ~~Scheduled auto-PRs + license inventory/allow + digests + diffBase~~ | **Done in Wave 39** |

**Explicitly out of original 30 days (now partially shipped in Wave 35):** Neo4j optional Cypher, polyglot IAST agents, Harbor product control plane, ingress mTLS. Still out: disk snapshot create/attach, Falcon Identity Protection product, full OIDC IdP product UX, Harbor blob daemon, Contrast-class taint.

---

## 3. High-level architecture

```text
                    ┌─────────────────┐
                    │   CLI (shell)   │
                    └────────┬────────┘
                             │ same engine / or HTTP
                    ┌────────▼────────┐
   Clients ───────► │  REST API       │
                    │  (Spring Boot)  │
                    └────────┬────────┘
                             │
                    ┌────────▼────────┐
                    │ Scan Orchestrator│
                    │  (async jobs)    │
                    └────────┬────────┘
                             │
                    ┌────────▼────────┐
                    │ Repo Discovery  │──► Repository inventory
                    │ + Language detect│
                    └────────┬────────┘
                             │ Scanner SPI
     ┌───────┬───────┬───────┼───────┬───────┬──────────┐
     ▼       ▼       ▼       ▼       ▼       ▼          ▼
   Web     K8s    Container  Code   Secrets AgentGap  (future)
  Scanner Scanner Scanner  Scanner Scanner Analyzer
     │       │       │       │       │       │
     ▼       ▼       ▼       ▼       ▼       ▼
   ZAP/    Trivy   Trivy   Trivy fs Gitleaks Inventory
  Nuclei    K8s    image   OSV/     TruffleHog + policy
                           Semgrep  Trivy secret
                           (+lang enrichers)
                    ┌────────▼────────┐
                    │ Finding Store   │
                    │ (JPA / DB)      │
                    └─────────────────┘
```

**Design principle:** VulnScan owns **repository discovery**, orchestration, and a **normalized finding model**. Code scanning is **polyglot-first**. Each scanner has an **external adapter** and a **built-in engine**; the orchestrator picks the best available. Agent-gap analysis is a first-party policy engine over cluster/runtime inventory.

### 3.1 Tool resolution (external → built-in)

```text
ScanRequest
    │
    ▼
┌─────────────────────┐
│ ToolResolver        │
│ 1. probe PATH/config│
│ 2. if OK → adapter  │
│ 3. else → builtin   │
│ 4. record engineUsed│
└─────────┬───────────┘
          │
     ┌────┴────┐
     ▼         ▼
 External   BuiltIn*
 Adapter    Engine
```

`ScanResult.engineVersion` must record which path ran, e.g. `trivy@0.55` or `vulnscan-builtin-sca@0.1`.

---

## 4. Module layout (Spring Boot / Maven)

```text
vulnscan/
├── vulnscan-core      # Domain model, enums, SPI, persistence interfaces
├── vulnscan-engine    # Discovery, scanners, orchestrator, tool runners
├── vulnscan-server    # REST API, Spring Boot app, security, config
└── vulnscan-cli       # Interactive + non-interactive CLI
```

| Module | Responsibility |
|--------|----------------|
| `core` | `ScanJob`, `Repository`, `Finding`, `Severity`, `Scanner` SPI — no web, no tool IO |
| `engine` | Repo discovery, language detection, scanners, process execution, normalization |
| `server` | Controllers, DTOs, auth hooks, Actuator, DB config |
| `cli` | Commands: `discover`, `scan`, `status`, `report`, `list` |

---

## 5. Domain model

### 5.1 Core entities

```text
Repository                         # discovered or manually registered
├── id: UUID
├── name: String
├── cloneUrl / htmlUrl?
├── provider: GITHUB | GITLAB | BITBUCKET | AZURE_DEVOPS | LOCAL | GENERIC
├── defaultBranch: String
├── localPath?: String             # when discovered from filesystem
├── languages: List<Language>      # detected: JAVA, JAVASCRIPT, PYTHON, GO, …
├── ecosystems: List<Ecosystem>    # MAVEN, NPM, PIP, GO_MOD, CARGO, NUGET, …
├── manifests: List<ManifestRef>   # pom.xml, package-lock.json, go.mod, …
├── isMonorepo: boolean
├── subProjects: List<SubProject>  # paths within monorepo
├── lastDiscoveredAt / lastScannedAt
└── metadata: JSON                 # topics, visibility, archived, etc.

ScanJob
├── id: UUID
├── targetType: WEB_APP | KUBERNETES | CONTAINER | CODE | IAC
│             | REPOSITORY | SECRETS | AGENT_GAP | NETWORK | SBOM
├── target: String          # URL, image ref, kube context, path, org, repo id
├── repositoryId?: UUID     # link when scanning a known repo
├── status: PENDING | QUEUED | RUNNING | COMPLETED | FAILED | CANCELLED
├── options: Map/JSON       # depth, languages, includeSecrets, agent policy, …
├── enginesUsed: List<String>  # e.g. [trivy@0.55] or [builtin-sca@0.1]
├── createdAt / startedAt / finishedAt
├── errorMessage?
└── findings: List<Finding>

Finding
├── id: UUID
├── scanJobId: UUID
├── repositoryId?: UUID
├── title: String
├── description: String
├── severity: CRITICAL | HIGH | MEDIUM | LOW | INFO
├── riskScore: 0–100        # severity × exposure × exploitability
├── category: String        # CVE | MISCONFIG | SAST | DAST | SECRET | AGENT_GAP | SCA | NETWORK
├── subCategory?: String    # AGENT_MISSING | AGENT_UNHEALTHY | …
├── language?: String       # detected language context when relevant
├── ecosystem?: String      # npm, maven, pypi, go, …
├── cveId? / cweId?
├── epss?: double
├── kev: boolean
├── exposure: INTERNAL | PUBLIC | UNKNOWN
├── complianceTags: []      # CIS-…, OWASP-…, NSA-…
├── packageName? / version?
├── location: String        # file:line, URL path, resource, node
├── remediation?
├── status: OPEN | FIXED | ACCEPTED | FALSE_POSITIVE
├── firstSeen / lastSeen
├── fingerprint: String     # stable hash for dedupe / baselines
├── redacted: boolean       # true for secrets (value never stored plaintext)
├── engineUsed: String      # trivy@… | builtin-secrets@…
├── rawTool: String         # trivy, semgrep, gitleaks, builtin-sca, …
└── rawEvidence: JSON       # original snippet for audit (secrets: redacted)
```

### 5.2 Scanner SPI

```java
public interface VulnerabilityScanner {
    ScanTargetType supports();
    boolean isAvailable();                 // tool binary / kube config present?
    ScanResult scan(ScanRequest request);  // blocking; orchestrator runs async
}
```

```java
public record ScanRequest(
    UUID scanId,
    String target,
    Map<String, String> options
) {}

public record ScanResult(
    List<FindingDraft> findings,
    String engineVersion,
    String rawReportPath   // optional artifact
) {}
```

All scanners must map tool output → `FindingDraft` so the API never leaks tool-specific schemas to clients.

---

## 6. Scan lifecycle

```text
  Client                API              Orchestrator           Scanner
    │                    │                    │                    │
    │  POST /scans       │                    │                    │
    │───────────────────►│ create PENDING     │                    │
    │◄──── 202 + id ─────│───────────────────►│ QUEUED             │
    │                    │                    │──── RUNNING ──────►│
    │                    │                    │◄── findings ───────│
    │  GET /scans/{id}   │                    │ COMPLETED/FAILED   │
    │───────────────────►│◄───────────────────│                    │
```

Rules:

1. API returns **202 Accepted** immediately with `scanId`
2. Only one active run per `scanId`
3. Failures store `errorMessage`; partial findings may still be persisted
4. Severity floor filter applied at ingest (optional) and at query time
5. Timeout per scanner type (configurable)

---

## 7. Scanner designs

### 7.1 Web app (`WEB_APP`)

| Item | Design |
|------|--------|
| Target | Base URL (`https://app.example.com`) |
| Engine | OWASP ZAP baseline (default) or Nuclei templates |
| Mode | Passive + light active (configurable) |
| Options | `maxDuration`, `includePaths`, `authHeader` |
| Output map | Alerts → Finding (`category=DAST`, CWE when present) |
| Fallback | **Builtin DAST** (header/cookie/TLS probes) when ZAP not installed — real checks, never invented CVEs |

**Constraints:** Only scan targets the operator owns. Document authorization requirement in CLI/API.

### 7.2 Kubernetes (`KUBERNETES`)

| Item | Design |
|------|--------|
| Target | Kube context name or `current` |
| Engine | Trivy `k8s` + optional kube-bench |
| Scope | Namespaces (`all` or list), workload kinds |
| Options | `namespace`, `severity`, `includeMisconfig` |
| Auth | Uses local kubeconfig / in-cluster ServiceAccount |
| Output map | Misconfig + image CVEs on pods → Findings |

**Cluster install (later):** Deploy scanner as Job with RBAC `view` + limited secrets read policy.

### 7.3 Container (`CONTAINER`)

| Item | Design |
|------|--------|
| Target | Image reference (`ghcr.io/org/app:1.2.3`) |
| Engine | Trivy image |
| Options | `severity`, `ignoreUnfixed`, `offline` |
| Output map | CVE + package → Finding |
| Cache | Shared Trivy DB volume for speed |

### 7.4 Code — language-independent (`CODE`)

Scan source trees **without requiring a language flag**. Detect ecosystems, then run polyglot engines. Java is one supported language, not the product boundary.

| Item | Design |
|------|--------|
| Target | Local path, clone URL, or `repositoryId` from discovery |
| SCA (default) | **Trivy filesystem** and/or **OSV-Scanner** — lockfiles & manifests across languages |
| SAST (default) | **Semgrep** (polyglot rules) |
| Enrichers (optional) | Java: Dependency-Check / SpotBugs; others added later without API changes |
| Secrets chain | `includeSecrets: true` by default for CI |
| Options | `languages` (filter), `ecosystems` (filter), `failOnCvss`, `semgrepConfig`, `depth` |
| Output map | Dep CVEs → `SCA`; code smells/vulns → `SAST`; always normalized Findings |

#### Supported ecosystems (v1 detection + SCA)

| Ecosystem | Manifest / lockfile signals |
|-----------|-----------------------------|
| Maven / Gradle (Java, Kotlin, Scala) | `pom.xml`, `build.gradle`, `build.gradle.kts`, `gradle.lockfile` |
| npm / yarn / pnpm (JS/TS) | `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` |
| Python | `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `pyproject.toml` |
| Go | `go.mod`, `go.sum` |
| Rust | `Cargo.toml`, `Cargo.lock` |
| .NET | `*.csproj`, `packages.lock.json`, `Paket.lock` |
| Ruby | `Gemfile`, `Gemfile.lock` |
| PHP | `composer.json`, `composer.lock` |
| Native / OS packages in tree | Trivy fs where applicable |

#### Language detection flow

```text
Input path / cloned repo
        │
        ▼
 Walk tree (respect .gitignore, max depth)
        │
        ├─ find manifests / lockfiles  → ecosystems[]
        ├─ file extension heuristics   → languages[]
        ├─ detect monorepo subprojects → subProjects[]
        └─ persist on Repository entity
        │
        ▼
 Run polyglot SCA (Trivy fs / OSV) on whole tree or per subproject
        │
        ▼
 Run polyglot SAST (Semgrep) with auto language selection
        │
        ▼
 Optional enrichers for detected languages (e.g. SpotBugs if Java present)
        │
        ▼
 Merge + normalize findings (language + ecosystem stamped on each finding)
```

Operator can still force filters (`languages=java,go`) but **must not need to** for a correct scan.

### 7.5 Repository discovery (`REPOSITORY`)

Detect and inventory repositories so scanning can fan out across an org or disk without manual path lists.

| Item | Design |
|------|--------|
| Target | Org/group URL, provider + org name, or filesystem root |
| Providers | GitHub, GitLab, Bitbucket, Azure DevOps, local disk |
| Engine | Provider REST/GraphQL APIs + recursive `.git` / manifest walk |
| Output | `Repository` records (+ optional auto-enqueue `CODE` / `SECRETS` scans) |

#### Discovery modes

| Mode | Example target | Behavior |
|------|----------------|----------|
| **Provider org** | `github.com/my-org` | List repos via API (public/private with token) |
| **Provider user** | `github.com/alice` | List user repos |
| **Group/project** | GitLab group path | Recursive subgroup discovery |
| **Filesystem** | `/data/sources` | Find git roots + standalone projects with manifests |
| **Single repo** | clone URL or path | Register one repo + language fingerprint |
| **Monorepo** | one git root | Detect multiple subprojects (apps/*, services/*) |

```text
discover(org | path)
        │
        ▼
┌───────────────────┐
│ Enumerate repos   │  API pages or filesystem walk
└─────────┬─────────┘
          │
          ▼
┌───────────────────┐
│ Clone or use path │  shallow clone when remote
└─────────┬─────────┘
          │
          ▼
┌───────────────────┐
│ Language / eco    │  manifests + extensions
│ fingerprint       │
└─────────┬─────────┘
          │
          ▼
 Persist Repository (+ SubProjects)
          │
          ├─ optional: enqueue CODE scan each repo
          ├─ optional: enqueue SECRETS scan each repo
          └─ return discovery report (counts by language)
```

#### Detection signals (filesystem)

1. Directory containing `.git` → git repository root  
2. Orphan project (no `.git`) but has known manifests → register as `LOCAL` project  
3. Nested manifests under one git root → monorepo `subProjects`  
4. Skip `node_modules`, `target`, `vendor`, `.venv`, build outputs  
5. Honor `.vulnscanignore` / `.gitignore`

#### Auth for remote discovery

```yaml
vulnscan:
  discovery:
    github-token: ${GITHUB_TOKEN}
    gitlab-token: ${GITLAB_TOKEN}
    include-archived: false
    include-forks: false
    max-repos: 500
```

Tokens never appear in findings; store as env/secret refs only.

### 7.6 Secrets (`SECRETS`) — leak detection in code (not secret management)

Detect accidental **exposure** of credentials, tokens, keys, and private material in repositories.
This is **not** vault/secret-lifecycle management (no rotation, storage, or issuance).

| Item | Design |
|------|--------|
| Target | Repo path, container image, or K8s context |
| Engines | **Gitleaks** (git/history), **TruffleHog** (verified secrets), **Trivy secret** (filesystem/image), **builtin-secrets** |
| Surfaces | Hardcoded credentials in source/config; **secrets printed or logged** (`System.out.println(password)`, `console.log(apiKey)`, `logging.info(token)`, …); `.env`, YAML/JSON/properties; Docker layers; ConfigMaps; CI configs |
| Subcategories | `HARDCODED` (assignment / embedded key material), `PRINTED_OR_LOGGED` (stdout/stderr/logger sink) |
| Options | `includeGitHistory`, `verifySecrets` (TruffleHog live check), `entropyThreshold`, `allowlistPath` |
| Output map | Match → Finding (`category=SECRET`) |
| Severity | **CRITICAL** for printed/logged secrets and cloud keys / private keys; **HIGH** for hardcoded assignments / unverified high-entropy matches |

**Critical safety rule — never store secret values:**

1. Persist only **redacted** evidence (`AKIA…XXXX`, last 4 chars, or hash)
2. Finding includes `fingerprint` for dedupe, not the raw secret
3. Reports/logs must not print full matches
4. Optional `verifySecrets=true` may call provider APIs to confirm liveness; still do not persist the secret
5. Allowlists / `.gitleaks.toml` / `.trufflehog` suppress known test fixtures

**Composite scan:** When `CODE`, `CONTAINER`, `KUBERNETES`, or discovered `REPOSITORY` scans run, `includeSecrets: true` (default **true** in CI profile) chains the secrets scanner on the same target.

```text
Code / Container / K8s / Repo scan
        │
        ├─ primary scanner (CVE / SCA / SAST / misconfig)
        └─ secrets scanner (optional chain)
                └─ findings merged under category=SECRET
```

### 7.7 Agent issues & gaps (`AGENT_GAP`)

First-class capability: identify **both**:

1. **Gaps** — expected agent is missing (coverage blind spots)
2. **Issues** — agent is present but unhealthy, outdated, misconfigured, or insecure

Answers: *“Where are we unprotected?”* and *“Which agents are broken or unsafe?”*

Finding subcategories (stored in `Finding.category` / optional `subCategory`):

| Subcategory | Meaning | Example |
|-------------|---------|---------|
| `AGENT_MISSING` | Gap — required agent not deployed in scope | Falco DaemonSet absent on node pool `gpu` |
| `AGENT_UNHEALTHY` | Issue — installed but not ready | CrashLoopBackOff, 0/N ready, NotScheduled |
| `AGENT_OUTDATED` | Issue — below `minVersion` | Agent `1.2.0` vs required `1.5.0` |
| `AGENT_MISCONFIGURED` | Issue — wrong settings / privileges | Missing capabilities, wrong mount, audit disabled |
| `AGENT_INSECURE` | Issue — agent itself is a risk | Runs privileged unnecessarily, secrets in env, open admin port |
| `AGENT_PARTIAL` | Gap — present on some nodes/namespaces only | 18/24 nodes covered |
| `AI_AGENT_POSTURE` | Issue/gap — AI/LLM agent policy failures | Unrestricted tools, unauthenticated endpoint |

Agent types the product understands (policy packs):

| Agent class | Examples | Gap / issue questions |
|-------------|----------|------------------------|
| **Runtime / security agent** | Falco, CrowdStrike, Datadog, Aqua, Sysdig | Missing on node? Unhealthy? Old version? |
| **Observability agent** | Fluent Bit, OTel Collector, node exporter | Coverage holes? Dropped pipelines? |
| **Service mesh sidecar** | Istio / Linkerd | Injection missing? Proxy not ready? |
| **Admission / policy agent** | Kyverno, Gatekeeper | Webhook absent? Fail-open? |
| **AI / LLM agent** | Tool-using apps, MCP servers | Auth missing? Tools unconstrained? Secrets in config? |

#### Analysis pipeline

```text
1. Inventory
   - Nodes, namespaces, DaemonSets, Deployments, Pods, labels, annotations, CRDs
   - Discover agents via label selectors / known images / chart labels
   - Capture health: ready replicas, restart count, conditions, image tag/version
2. Load policy pack
   - Expected agents per scope (cluster / node pool / namespace / workload)
   - Health SLOs, minVersion, required config checks, AI posture rules
3. Evaluate — gaps AND issues
   - expected − actual              → AGENT_MISSING
   - actual present, not Ready      → AGENT_UNHEALTHY
   - version < minVersion           → AGENT_OUTDATED
   - config rule fails              → AGENT_MISCONFIGURED / AGENT_INSECURE
   - coverage < 100% of scope       → AGENT_PARTIAL (+ per-node MISSING)
   - AI workload fails posture rule → AI_AGENT_POSTURE
4. Score
   - coverage % (nodes / namespaces / workloads)
   - issue count by severity
   - fail CI if gaps or issues breach gates
```

```text
                    ┌──────────────────────┐
                    │  Agent inventory     │
                    └──────────┬───────────┘
                               │
              ┌────────────────┼────────────────┐
              ▼                ▼                ▼
         Missing?          Present?         AI agent?
              │                │                │
              ▼                ▼                ▼
        AGENT_MISSING    health/version/     posture
                         config checks         rules
                               │
                    ┌──────────┼──────────┐
                    ▼          ▼          ▼
              UNHEALTHY   OUTDATED   MISCONFIGURED
                                      / INSECURE
```

#### Finding shape

```text
Finding
├── category: AGENT_GAP          # umbrella type for API filter
├── subCategory: AGENT_MISSING | AGENT_UNHEALTHY | …
├── title: "Falco unhealthy on node ip-10-0-3-22"
├── location: "node/…" | "ns/…" | "deploy/…" | "pod/…"
├── description: CrashLoopBackOff, 42 restarts in 1h
├── remediation: "Check falco ConfigMap … / bump chart …"
└── rawEvidence: { expected, actual, health, version, policyRuleId }
```

#### Policy pack (YAML, versioned)

```yaml
apiVersion: vulnscan/v1
kind: AgentCoveragePolicy
metadata:
  name: production-baseline
spec:
  agents:
    - id: falco
      displayName: Falco runtime
      scope: NODE          # NODE | NAMESPACE | WORKLOAD | CLUSTER
      match:
        kind: DaemonSet
        labelSelector: "app.kubernetes.io/name=falco"
      required: true
      minVersion: "0.37.0"
      severityIfMissing: CRITICAL
      health:
        requireReady: true
        maxRestartsPerHour: 5
        severityIfUnhealthy: CRITICAL
      configChecks:
        - rule: mustMountHostProc
          severity: HIGH
        - rule: mustNotUseDefaultServiceAccount
          severity: MEDIUM
        - rule: adminPortMustNotBeClusterIPOpen
          severity: HIGH
    - id: otel-collector
      scope: NAMESPACE
      match:
        kind: Deployment
        labelSelector: "app.kubernetes.io/name=otel-collector"
      requiredInNamespaces: ["prod", "payments"]
      severityIfMissing: HIGH
      minVersion: "0.96.0"
    - id: istio-sidecar
      scope: WORKLOAD
      match:
        annotation: "sidecar.istio.io/inject=true"
        containerNamePrefix: "istio-proxy"
      requiredWhenLabel: "security.istio.io/required=true"
      severityIfMissing: HIGH
      health:
        requireReady: true
  aiAgents:
    - id: tool-using-llm
      match:
        labelSelector: "ai.vulnscan.io/agent=true"
      rules:
        - id: noUnrestrictedShellTools
          severity: HIGH
        - id: requireAuthOnAgentEndpoint
          severity: CRITICAL
        - id: noPlaintextSecretsInEnv
          severity: CRITICAL   # cross-links SECRETS scanner
        - id: requireHumanApprovalForMutatingTools
          severity: HIGH
        - id: requireEgressNetworkPolicy
          severity: MEDIUM
```

#### Concrete issue checks (v1)

| Check | Detects |
|-------|---------|
| Ready replicas &lt; desired | Unhealthy / partial rollout |
| CrashLoopBackOff / ImagePullBackOff | Broken agent install |
| High restart rate | Flapping agent |
| Image tag / semver &lt; `minVersion` | Outdated agent |
| Missing required hostPath / capabilities | Misconfigured runtime agent |
| Privileged + writable host mounts without need | Insecure agent |
| Webhook `failurePolicy=Ignore` on admission agent | Fail-open gap |
| AI agent Service with no auth middleware annotation/config | Insecure AI agent |
| AI agent tool manifest allows `shell` / `*` | Posture gap |
| Agent env contains high-entropy secrets | Issue + SECRET finding |

#### AI agent rules (v1 subset)

For workloads labeled as AI agents (or discovered via common frameworks):

1. Agent HTTP endpoint exposed without auth → `AI_AGENT_POSTURE`
2. Tool allow-list missing (shell / arbitrary HTTP / cloud admin) → `AI_AGENT_POSTURE`
3. Secrets in agent env / prompts / configmaps → `SECRET` + `AI_AGENT_POSTURE`
4. No rate limit / no egress NetworkPolicy → `AI_AGENT_POSTURE`
5. Model/provider credentials mounted to all containers → `AGENT_INSECURE`

#### Options

| Option | Meaning |
|--------|---------|
| `policyPack` | Path or named pack (`production-baseline`) |
| `namespace` | Limit inventory scope |
| `includeAiAgents` | Enable AI posture rules (default true) |
| `checkHealth` | Evaluate unhealthy/outdated/misconfigured (default true) |
| `checkGaps` | Evaluate missing/partial coverage (default true) |
| `minCoveragePercent` | Fail gate for coverage gaps |
| `failOnAgentIssues` | Fail CI when UNHEALTHY/OUTDATED/INSECURE ≥ threshold |

---

## 8. API design

Base path: `/api/v1`

### 8.1 Create scan

```http
POST /api/v1/scans
Content-Type: application/json

{
  "targetType": "CONTAINER",
  "target": "nginx:1.25",
  "options": {
    "severity": "HIGH",
    "includeSecrets": true
  }
}
```

Language-independent code scan (no language flag required):

```json
{
  "targetType": "CODE",
  "target": "./services/payments",
  "options": {
    "includeSecrets": true
  }
}
```

Repository discovery:

```json
{
  "targetType": "REPOSITORY",
  "target": "github.com/my-org",
  "options": {
    "autoScanCode": true,
    "autoScanSecrets": true,
    "includeForks": false,
    "includeArchived": false
  }
}
```

Filesystem repo discovery:

```json
{
  "targetType": "REPOSITORY",
  "target": "/data/sources",
  "options": {
    "mode": "filesystem",
    "autoScanCode": true
  }
}
```

Secrets scan:

```json
{
  "targetType": "SECRETS",
  "target": "./services/payments",
  "options": {
    "includeGitHistory": true,
    "verifySecrets": false
  }
}
```

Agent gap scan:

```json
{
  "targetType": "AGENT_GAP",
  "target": "current",
  "options": {
    "policyPack": "production-baseline",
    "includeAiAgents": true,
    "namespace": "prod"
  }
}
```

Response `202`:

```json
{
  "id": "8f2c…",
  "status": "QUEUED",
  "targetType": "CONTAINER",
  "target": "nginx:1.25",
  "createdAt": "2026-07-18T20:00:00Z"
}
```

### 8.2 Get scan + findings

```http
GET /api/v1/scans/{id}
GET /api/v1/scans/{id}/findings?severity=HIGH&category=SECRET&page=0&size=50
GET /api/v1/scans?status=COMPLETED&targetType=AGENT_GAP
DELETE /api/v1/scans/{id}   # cancel if running, else soft-delete
```

### 8.3 Coverage summary (agent gaps)

```http
GET /api/v1/scans/{id}/coverage
```

```json
{
  "scanId": "8f2c…",
  "nodesCoveredPercent": 82.5,
  "namespacesCoveredPercent": 70.0,
  "gaps": {
    "missing": 4,
    "partial": 1
  },
  "issues": {
    "unhealthy": 2,
    "outdated": 3,
    "misconfigured": 1,
    "insecure": 1,
    "aiPosture": 3
  },
  "missingAgents": [
    { "agentId": "falco", "scope": "node/ip-10-0-3-22", "severity": "CRITICAL" }
  ],
  "agentIssues": [
    {
      "agentId": "falco",
      "subCategory": "AGENT_UNHEALTHY",
      "scope": "pod/falco-abc12",
      "severity": "CRITICAL",
      "detail": "CrashLoopBackOff"
    }
  ]
}
```

### 8.4 Repositories

```http
POST /api/v1/repositories/discover   # same body as REPOSITORY scan; returns discovery job
GET  /api/v1/repositories
GET  /api/v1/repositories/{id}
GET  /api/v1/repositories?language=JAVA&ecosystem=NPM
POST /api/v1/repositories/{id}/scan  # enqueue CODE (+ optional SECRETS)
```

Discovery job response includes inventory summary:

```json
{
  "discoveryJobId": "a1b2…",
  "repositoriesFound": 42,
  "byLanguage": { "JAVA": 12, "JAVASCRIPT": 18, "PYTHON": 7, "GO": 5 },
  "byEcosystem": { "MAVEN": 10, "NPM": 18, "PIP": 7, "GO_MOD": 5 },
  "monorepos": 3
}
```

### 8.5 Report export

```http
GET /api/v1/scans/{id}/report?format=json|sarif|html
```

SARIF export enables GitHub Code Scanning / CI upload later. Secret findings in SARIF must remain redacted.

### 8.6 Health

```http
GET /actuator/health
GET /api/v1/scanners          # which adapters available + tool versions
GET /api/v1/policies/agents   # list installed agent coverage policy packs
```

---

## 9. CLI design

Non-interactive (CI-friendly):

```bash
# Discover repositories (org or filesystem)
vulnscan discover --org github.com/my-org --auto-scan
vulnscan discover --path /data/sources --auto-scan
vulnscan repos list --language java
vulnscan repos show <repo-id>

# Language-independent code scan (auto-detects ecosystems)
vulnscan scan --type code --target ./my-service --wait --format json
vulnscan scan --type code --repository-id <repo-id>

vulnscan scan --type container --target nginx:1.25 --wait --format json
vulnscan scan --type web --target https://staging.example.com
vulnscan scan --type k8s --target current --namespace prod
vulnscan scan --type secrets --target ./my-service --git-history
vulnscan scan --type iac --target ./infra/terraform
vulnscan scan --type network --target 10.0.1.20 --ports 22,80,443
vulnscan scan --type agent-gap --target current --policy production-baseline
vulnscan scan --type code --target . --gate policies/quality-gate.yaml
vulnscan status <scan-id>
vulnscan report <scan-id> --format sarif -o findings.sarif
vulnscan report <scan-id> --format sbom -o bom.json
vulnscan coverage <scan-id>
vulnscan scanners   # shows external vs builtin availability
```

Interactive Shell mode for operators:

```text
shell:> scan --type container --target alpine:3.19
shell:> list --status RUNNING
```

CLI can run **embedded engine** (offline/local) or call **remote server** (`--server https://vulnscan.internal`).

---

## 10. Persistence & config

### MVP

- H2 file DB (local/dev) or PostgreSQL (deployed)
- JPA entities in `core`, Flyway migrations in `server`

### Configuration (`application.yml`)

```yaml
vulnscan:
  # demo-mode removed — builtins always run real analyzers; never invent CVEs
  tools:
    trivy-path: trivy
    osv-scanner-path: osv-scanner
    semgrep-path: semgrep
    zap-path: zap.sh
    gitleaks-path: gitleaks
    trufflehog-path: trufflehog
  discovery:
    github-token: ${GITHUB_TOKEN:}
    gitlab-token: ${GITLAB_TOKEN:}
    include-archived: false
    include-forks: false
    max-repos: 500
    clone-dir: ./data/clones
    auto-scan-code: false
    auto-scan-secrets: false
  code:
    sca-engines: [trivy-fs, osv-scanner]   # language-independent
    sast-engines: [semgrep]
    enrichers: []                          # e.g. [spotbugs] when Java detected
  secrets:
    redact: true               # always true in prod profile
    verify-by-default: false
    include-on-code-scan: true
    include-on-image-scan: true
  agent-gap:
    policy-dir: ./policies/agents
    default-pack: production-baseline
    include-ai-agents: true
    check-health: true
    check-gaps: true
  scan:
    default-timeout: 15m
    max-concurrent: 4
  storage:
    reports-dir: ./data/reports
```

---

## 11. Security & trust boundaries

1. **Authorization to scan** — operator asserts ownership of URL/cluster/image/org
2. **Scanner credentials** — kubeconfig, registry tokens, git tokens, ZAP auth as env/secret refs, never logged
3. **Detected secrets** — values redacted at ingest; fingerprint only; no plaintext in DB, logs, or SARIF
4. **Isolation** — scanner processes run with least privilege; prefer ephemeral Jobs in K8s
5. **Supply chain** — pin tool image digests when running scanners in-cluster
6. **API auth (v1)** — API key or OIDC; open in local demo only
7. **PII** — strip cookies/tokens from raw evidence before persist
8. **Agent inventory RBAC** — cluster read for pods/nodes/daemonsets; no write required for gap/issue analysis
9. **Repo discovery tokens** — least privilege (read-only); never clone into world-readable dirs

---

## 12. Deployment shapes

| Shape | Use |
|-------|-----|
| **Local JAR + CLI** | Developers, laptop scans |
| **Docker Compose** | Server + Postgres + Trivy cache volume |
| **In-cluster** | Deploy server; spawn scan Jobs with ServiceAccount |
| **CI plugin** | CLI in GitHub Actions / Jenkins stage |

```text
CI pipeline example:
  build → docker push → vulnscan scan --type container --target $IMAGE --fail-on HIGH
                      → vulnscan scan --type code --target .          # any language
                      → vulnscan scan --type secrets --target .
                      → vulnscan scan --type agent-gap --target current --fail-on-issues

Org-wide:
  vulnscan discover --org github.com/my-org --auto-scan
```

---

## 13. Delivery phases

### Phase 0 — Design (this doc)
Agree model, modules, API, polyglot code scanning, repo discovery, secrets, agent gaps/issues.

### Phase 1 — Foundation (MVP)
- Domain + SPI + orchestrator (`Repository`, `CODE`, `SECRETS`, …)
- Container scanner (Trivy) + builtin fallback (no invented CVEs)
- Secrets scanner (Gitleaks + builtin leak detection: hardcoded + printed/logged) with redaction
- REST: create/get/list findings
- CLI: `scan`, `status`, `report`
- H2 persistence

### Phase 2 — Polyglot code + repository discovery
- Language/ecosystem fingerprinting
- `CODE` scanner: Trivy fs + OSV-Scanner + Semgrep (no language flag required)
- Filesystem + GitHub/GitLab repository discovery
- `discover` / `repos` CLI + `/api/v1/repositories`
- Optional auto-scan after discovery
- SARIF export

### Phase 3 — Expand surfaces
- Web DAST (ZAP baseline)
- K8s scanner (Trivy k8s)
- **Agent gap + issue engine** (inventory, policy packs, health/version/config)
- Coverage API (`/coverage`)
- Language enrichers (e.g. SpotBugs when Java detected)
- `/scanners` availability endpoint

### Phase 4 — Production hardening
- PostgreSQL + Flyway
- API auth
- Concurrent job limits, retries
- In-cluster Job runner
- AI agent posture rules
- Basic HTML report UI (optional)

### Phase 5 — Product polish
- Policies (fail gates), suppressions, baselines
- Webhooks / Slack notify
- Multi-tenant projects
- **Team SPA dashboard** (`vulnscan-ui` → Spring `/static`): Overview, Scans, Findings, Repos, Team/billing, Apps, EDR, Inventory, IAST, Schedules, Audit, Settings (API key + SSO Bearer)

### Phase 8 — CISO program (shipped)
- Finding `assignee` / `ownerHint` from CODEOWNERS, repo owners, or app owners; `POST /api/v1/findings/{id}/assign`
- Board metrics on `/api/v1/metrics/overview` (repo coverage %, SLA overdue, EDR health, bare public compute, unassigned criticals)
- Suppression `reasonCode` (`WaiverReasonCode`) with ticket required for ACCEPTED_RISK / COMPENSATING_CONTROL / WONT_FIX
- Flyway `V6__ciso_program.sql` for prod `ddl-auto=validate`
- Overview + Findings + Schedules UI wired for board metrics, assign, and waiver codes
- **Program enhance:** finding lifecycle (`POST /findings/{id}/status`, bulk-assign), `ComplianceTagger` framework labels, exception register (`GET /exceptions`), aging/MTTR/waiver board metrics; waivers flip matching findings to ACCEPTED / FALSE_POSITIVE

---

## 14. Non-functional requirements

| Area | Target |
|------|--------|
| API latency (create scan) | < 200ms |
| Concurrent scans | Configurable (default 4) |
| Finding durability | Persist before COMPLETED |
| Secret safety | Zero plaintext secret persistence |
| Code scan | Works without language selection; stamp language/ecosystem on findings |
| Repo discovery | Paginated provider APIs; honor `max-repos`; skip archived/forks by default |
| Agent inventory | Read-only K8s access; complete within timeout |
| Observability | Actuator + structured logs (`scanId` MDC) |
| Testability | Fake scanner for unit tests; Testcontainers for integration later |

---

## 15. Open decisions (need your input)

| # | Decision | Options | Recommendation |
|---|----------|---------|----------------|
| 1 | Product name | VulnScan / Aegis / Sentinel | **VulnScan** (clear) |
| 2 | Primary packager | Maven multi-module vs single module | **Multi-module** (already sketched) |
| 3 | First scanners | Container + Secrets vs Code first | **Container + Secrets**, then **CODE + discover** |
| 4 | Primary SCA engine | Trivy fs vs OSV-Scanner vs both | **Both** (union, dedupe by fingerprint) |
| 5 | First discovery provider | Filesystem vs GitHub | **Filesystem + GitHub** |
| 6 | Agent engine priority | With Phase 3 | **Phase 3** (needs K8s inventory) |
| 7 | CLI coupling | Embedded engine vs API-only | **Embedded + optional remote** |
| 8 | Demo/stub findings | allowed? | **Forbidden** — builtins must be real analyzers |
| 9 | DB for MVP | H2 vs Postgres | **H2 file** locally, Postgres profile ready |

---

## 16. Success criteria for MVP

1. `POST /api/v1/scans` with `CONTAINER` returns 202 and eventually COMPLETED findings
2. Secrets scan returns redacted `SECRET` findings (never plaintext)
3. CLI can run the same scan and print a severity summary
4. Findings are normalized (severity, category, location, title) regardless of tool
5. If Trivy/Gitleaks is missing, **built-in engines** complete the scan (not demo stubs alone)
6. Each result records `engineUsed` (`trivy@…` or `builtin-…@…`)
7. Build: `mvn verify` green on Java 17

### Success criteria for polyglot code + repos (Phase 2)

1. `CODE` scan on a mixed tree (e.g. Java + Node) finds SCA issues **without** `--language`
2. Findings include `language` / `ecosystem` when known
3. `discover --path` finds git repos and manifests under a root
4. `discover --org github.com/…` inventories repos and fingerprints languages
5. `GET /api/v1/repositories` lists discovered repos filterable by language
6. Optional `--auto-scan` enqueues CODE (+ secrets) per repo

### Success criteria for agent issues/gaps (Phase 3)

1. `AGENT_GAP` scan reports **missing** agents (coverage gaps)
2. Same scan reports **unhealthy / outdated / misconfigured / insecure** agents (issues)
3. `/coverage` returns coverage % plus issue counts
4. CLI `vulnscan coverage <id>` summarizes gaps vs issues
5. Policy pack can require Falco (or equivalent) with `minVersion` + health checks

---

## Next step

Confirm the open decisions in §15, then implement Phase 1 against this design (Container + Secrets first, **with built-in fallbacks**; polyglot CODE + repository discovery in Phase 2).

---

## 17. Competitive product review (full)

VulnScan positions as a **self-hosted, Spring Boot control plane** that unifies code → container → K8s → secrets → network → agent gaps, with **built-in engines** so it works offline/air-gapped without installing a tool zoo. It also acts as a light **ASPM aggregator** (import SARIF/other tool output) similar to DefectDojo — without requiring SaaS.

### 17.1 Competitor catalog by category

#### A. Developer AppSec / SCA–SAST platforms

| Product | Strengths | Gaps vs VulnScan goals | Borrow / counter |
|---------|-----------|------------------------|------------------|
| **Snyk** | Polyglot SCA/SAST, container, IaC, fix PRs, reachability, IDE | SaaS cost; weak agent-gap story | Remediation text, gates, IaC; fix PRs later |
| **GitHub Advanced Security** | CodeQL, secret push protection, Dependabot, native UX | GitHub-only; weak container/IaC/network | Repo-centric model, secret UX, SARIF |
| **GitLab Ultimate** | Built-in SAST/DAST/SCA/container/secrets/IaC in pipeline | Locked to GitLab; less standalone API product | Pipeline job patterns, MR security widget ideas |
| **Semgrep** | Fast polyglot SAST + custom rules | Not full platform | Prefer adapter; ship builtin rule pack |
| **SonarQube / SonarCloud** | Quality gates, deep code quality + SAST | Limited cloud/K8s/agents/secrets breadth | **Quality gate model** |
| **Checkmarx One** | Enterprise SAST/SCA/ASPM correlation | Heavy/expensive | ASPM correlation ideas (lite) |
| **Veracode** | Binary/upload SCA+SAST, enterprise AppSec | Slow cycle; weak cloud-native | Finding lifecycle / policy program |
| **Mend (WhiteSource)** | SCA + license governance at scale | Heavy for SMB | **License compliance** |
| **FOSSA / Black Duck** | License + M&A due diligence | Narrow to supply-chain legal | License policy engine |
| **Sonatype Nexus Lifecycle** | Repo manager + SCA on artifacts | Needs Nexus ecosystem | Registry/artifact scan patterns |
| **Socket / Endor Labs** | Malicious packages, reachability noise cut | Complements SCA, not full CNAPP | **Malicious package heuristics** (builtin) |
| **Dependabot** | Free auto PRs | No reachability; GitHub-only | Remediation hints (not auto-PR in v1) |

#### B. Cloud / CNAPP / runtime

| Product | Strengths | Gaps | Borrow / counter |
|---------|-----------|------|------------------|
| **Wiz / Orca** | Agentless graph, toxic combos, exposure | SaaS CNAPP; not DIY Spring | Risk × exposure; correlation rules |
| **Prisma Cloud (Palo Alto)** | Code-to-cloud, CWPP, compliance | Complex enterprise suite | Compliance dashboards, policy packs |
| **CrowdStrike Falcon Cloud** | Threat intel + agents + CWPP | Agent-heavy; AppSec secondary | **Agent coverage + health issues** |
| **Aqua Security** | K8s/container lifecycle, Trivy upstream | Platform commercial focus | Container + K8s depth; use Trivy adapter |
| **Sysdig** | Runtime eBPF, Falco lineage | Runtime-first | Agent gap policies for Falco/Sysdig |
| **Microsoft Defender for Cloud** | Multi-cloud CSPM/CWPP, compliance | Azure-centric gravity | Compliance frameworks mapping |
| **AWS Inspector / GuardDuty** | Native AWS vuln + threat | AWS-only | Registry/image continuous re-eval idea |
| **GCP Security Command Center** | GCP posture + Mandiant | GCP-first | Posture scoring concepts |

#### C. Traditional vulnerability management (network/host)

| Product | Strengths | Gaps | Borrow / counter |
|---------|-----------|------|------------------|
| **Tenable Nessus / One** | Deep plugin DB, authenticated host scans | Weak modern AppSec/K8s DX | Asset discovery, credentialed checks (lite) |
| **Qualys VMDR** | Continuous assets + compliance + CMDB | Appliance-era UX | Asset inventory, SLA aging |
| **Rapid7 InsightVM** | Agent + EPSS-oriented prioritization | Broader Insight platform pull | EPSS-first sorting, asset tagging |

#### D. Secrets, DAST, IaC, SBOM, aggregation

| Product | Strengths | Gaps | Borrow / counter |
|---------|-----------|------|------------------|
| **GitGuardian / TruffleHog / Gitleaks** | Secrets depth, verify | Not full vuln platform | Adapters + **builtin-secrets** |
| **OWASP ZAP / Nuclei / Burp** | DAST / templates | Not inventory/ASPM | Adapters + **builtin-dast** |
| **Checkov / tfsec / Terrascan** | IaC rules | Narrow | **builtin-iac** rule packs |
| **Anchore / Syft / Grype** | SBOM-first scanning | Tooling not full product | SBOM generate + vuln-match |
| **Chainguard / Distroless** | Minimal base images | Image vendor, not scanner | Remediation: suggest minimal bases |
| **cosign / Sigstore** | Image signing & provenance | Not a scanner | **Signature/provenance verify** |
| **DefectDojo** | Multi-tool finding aggregation | Needs scanners feeding it | **Import SARIF/JSON** (ASPM-lite) |
| **HashiCorp Vault** | Secret *management* | Not detection | We detect leaks; link remediation to Vault |

### 17.2 Master capability matrix

Legend: ● strong · partial ○ weak/absent · ★ VulnScan differentiator or must-have

| Capability | Snyk | GHAS | Wiz | Prisma | CrowdStrike | Tenable | Trivy | GitLab Ult. | **VulnScan** |
|------------|------|------|-----|--------|-------------|---------|-------|-------------|--------------|
| Polyglot SCA | ● | · | · | · | ○ | ○ | ● | ● | ● + builtin |
| SAST | ● | ● | ○ | · | ○ | ○ | ○ | ● | · + builtin |
| Container CVE | ● | ○ | ● | ● | ● | · | ● | ● | ● + builtin |
| IaC | ● | ○ | · | ● | · | ○ | ● | ● | ● + builtin |
| Secrets | · | ● | ● | · | · | ○ | ● | ● | ● + builtin |
| DAST / web | ○ | ○ | ○ | · | ○ | · | ○ | ● | ● + builtin |
| K8s posture | ○ | ○ | ● | ● | ● | ○ | ● | · | ● + builtin |
| Network/host VM | ○ | ○ | · | · | · | ● | ○ | ○ | · builtin lite |
| Agent gap/health | ○ | ○ | ○ | · | ● | ○ | ○ | ○ | ★ first-party |
| Repo discovery | ● | ● | · | · | ○ | ○ | ○ | ● | ● |
| SBOM | ● | · | · | ● | · | ○ | ● | · | ● builtin |
| License compliance | · | ○ | ○ | ○ | ○ | ○ | ○ | · | ★ added |
| Malicious packages | · | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ★ builtin heuristics |
| EPSS / KEV risk | · | ○ | ● | ● | ● | ● | · | · | ● |
| Attack-path graph | ○ | ○ | ● | · | · | ○ | ○ | ○ | · correlation lite |
| Quality gates | ● | · | · | ● | · | · | ○ | ● | ● |
| Fix PRs | ● | · | · | ○ | ○ | ○ | ○ | · | later |
| Registry crawl | ● | ○ | ● | ● | · | ○ | · | · | ★ added |
| Image signature verify | ○ | ○ | · | · | ○ | ○ | · | ○ | ★ cosign/builtin |
| SARIF import (ASPM) | ○ | · | ○ | ○ | ○ | ○ | ○ | · | ★ aggregator |
| Scheduled re-scan | ● | · | ● | ● | ● | ● | ○ | · | ★ added |
| Air-gap / builtin | ○ | ○ | ○ | ○ | ○ | · | · | ○ | ★ mandatory |
| Self-hosted control plane | · | · | ○ | · | · | ● | CLI only | · | ★ Spring Boot |

### 17.3 What competitors do that we lacked — now accepted

| # | Competitor cue | New VulnScan functionality |
|---|----------------|----------------------------|
| 1 | Mend/FOSSA/Black Duck | **License compliance** (`LICENSE` findings, allow/deny policy) |
| 2 | Socket / Endor | **Malicious / typosquat package heuristics** (builtin) |
| 3 | Tenable/Qualys/Rapid7 | **Asset inventory** + scheduled scans + aging SLAs |
| 4 | AWS Inspector / Aqua | **Container registry scanning** (Harbor/ECR/ACR/GCR/Docker Hub) |
| 5 | Sigstore / enterprise CNAPP | **Image provenance** (`cosign verify` or builtin signature presence check) |
| 6 | DefectDojo / ASPM | **Import** SARIF/Trivy/Grype JSON; unify with native scans |
| 7 | GHAS push protection | **Wave 82** custom patterns + push-protection BLOCK/WARN evaluate (redacted); pre-commit / CI secret gate cue |
| 8 | GitLab / Snyk | **PR/branch diff scan** (changed files only) |
| 9 | Wiz toxic combo | **Correlation rules** (public + critical CVE + no agent → critical risk) |
| 10 | SonarQube | **Baseline vs previous scan** (new/fixed/regressed) |
| 11 | Rapid7/Tenable | **Authenticated NETWORK/WEB** optional credentials (stored as secrets) |
| 12 | Checkmarx ASPM | **Application** grouping (multi-repo app → one risk view) |
| 13 | Nuclei/ZAP | **API scan** from OpenAPI/Swagger (builtin + ZAP API scan) |
| 14 | Dependabot/Snyk | **Remediation suggestions** (upgrade version, minimal base image) |
| 15 | All enterprise | **RBAC, API keys, audit log, OIDC/SAML SSO** (shipped) |

### 17.4 Positioning statement

> VulnScan is the **self-hosted AppSec + cloud-native scanning control plane**: discover repos, scan any language, containers, IaC, K8s, secrets, network exposure, and **agent gaps/issues** — with **built-in engines when tools are absent**, and the ability to **aggregate** other scanners’ SARIF into one risk model. It does not replace a full Wiz/Tenable estate in year one; it replaces a brittle pile of uncoordinated CLIs.

### 17.5 Commercial readiness (sellable product bar)

| Question | Answer |
|----------|--------|
| Is DESIGN v1 functionally implemented? | **Yes** — scan surfaces, ToolResolver, team SPA, tenants/RBAC/SSO, suppressions/schedules/gates, SBOM/import/diff, webhooks/ticketing, inventory/EDR/IAST hooks |
| Is it sellable today? | **Yes**, as a **self-hosted AppSec control plane** (VPC, air-gap capable, API+CLI+dashboard) |
| Is it a Wiz / Snyk / CrowdStrike replacement? | **No** — depth of commercial SCA/SAST/CNAPP/EDR remains tool-assisted; builtins keep scans running, not matching vendor vuln DBs alone |
| PoC recommendation | Demo with **Trivy + Semgrep/osv-scanner + Gitleaks** installed; pitch builtins as resilience, not the only CVE engine |
| Buyer fit | Mid-market / regulated teams wanting **one control plane in their VPC**, not SaaS-only AppSec |
| Do not pitch as | Full CNAPP, Falcon-class EDR, or Snyk-class SCA without external scanners |

**Sell checklist (must stay true in marketing):**
1. Unified finding model + ToolResolver (external → builtin) — shipped
2. Secrets leak detection (hardcoded + printed/logged) — shipped
3. Repo discovery (FS + major VCS) — shipped
4. Team product (SPA, tenants, RBAC, audit, SSO) — shipped
5. Enterprise hooks (gates, suppressions, schedules, webhooks, Jira/SNOW tickets) — shipped
6. Competitive depth for CODE/CONTAINER CVE — **requires preferred external tools in customer env**

---

## 18. Expert design reviews

### 18.1 CISO review

| Ask | Verdict | Design change |
|-----|---------|---------------|
| Single pane of risk? | Needed | Add **Risk Score** + executive summary report (`/report?format=exec`) |
| Ownership & accountability? | Shipped | `Repository.owners`, finding `assignee` / CODEOWNERS hint, `POST /findings/{id}/assign` |
| Compliance evidence? | Shipped | `ComplianceTagger` stamps OWASP/CIS/PCI/SOC2/NIST/ISO labels on findings |
| Vendor lock-in / data residency? | Strength | Self-hosted default; no finding data leaves VPC |
| Board metrics? | Shipped | Coverage %, SLA overdue, EDR health, bare public compute, unassigned criticals |
| Acceptable risk / exceptions? | Shipped | Suppression + time-boxed waivers with `WaiverReasonCode` + ticket gates |

**CISO non-negotiables added:** audit log of who ran which scan; API auth before prod; secret redaction; policy gates for release; prod fail-fast on empty path roots / missing auth; EDR actions off by default in prod; SIEM NDJSON audit export.

### 18.2 Cloud security review

| Ask | Verdict | Design change |
|-----|---------|---------------|
| K8s misconfig + RBAC? | Shipped | Live kubectl RBAC inventory + CIS-inspired rules if Trivy absent |
| Workload identity / over-permission? | Shipped | Flag `cluster-admin` / privileged RoleBindings / default SA automount; graph `admin-of`/`assumes`/`runs-on` |
| Image + registry risk? | Yes | Container scan + optional registry crawl (Phase 3) |
| IaC before deploy? | Shipped | First-class **`IAC`** scans (TF/K8s/Helm/CFN) + live K8s |
| Runtime agents present? | Differentiator | Keep **AGENT_GAP** (missing + unhealthy) |
| Multi-cloud CSPM? | Out of v1 | Document as Phase 5+; do not block MVP |
| Attack path context? | Shipped | Ranked `/cnapp/attack-paths` (public × open-port × IAM × findings × agent gap) |

### 18.3 Network security review

| Ask | Verdict | Design change |
|-----|---------|---------------|
| External attack surface? | Missing | Add **`NETWORK`** target: ports, TLS grade, HTTP security headers |
| Lateral movement paths? | Shipped | Live kubectl: Ingress NS without NetworkPolicy → `K8S_LATERAL_NO_NETPOL` + `isolates` edges in attack paths |
| Weak crypto / TLS? | Missing | Built-in TLS checker (protocol, cipher, cert expiry) |
| DAST of web apps? | Yes | ZAP/Nuclei adapter + **built-in HTTP prober** |
| Safe scanning? | Needed | Rate limits, allowlist CIDRs, “owned target” attestation flag |

**Built-in network checks (no nmap required):** TCP connect on common ports, TLS handshake inspect, HTTP GET `/` security headers, optional Host header checks — never full adversarial exploit packs in built-in mode.

### 18.4 Vulnerability management expert review

| Ask | Verdict | Design change |
|-----|---------|---------------|
| Dedup across tools? | Needed | Strong **fingerprint** (package+cve+location+ecosystem) |
| Prioritization beyond CVSS? | Needed | Ingest **EPSS** + **CISA KEV**; boost exposed assets |
| SLA / aging? | Needed | Finding `firstSeen` / `lastSeen` / status OPEN–FIXED–ACCEPTED |
| False positive control? | Needed | Suppressions with expiry + evidence |
| SBOM for supply chain? | Needed | Generate/store CycloneDX per CODE/CONTAINER scan |
| Asset inventory? | Partial | Repositories + (later) images/clusters as Assets |
| Ticketing? | Yes | `POST /findings/{id}/ticket` → Jira / ServiceNow / local ref + scan webhooks (Slack/generic) |

**Risk formula (v1):**

```text
riskScore = baseSeverityWeight
          × exposureMultiplier      # public / internet-facing / privileged
          × exploitabilityMultiplier  # KEV=1.5, EPSS≥0.5 → 1.3, else 1.0
          × agentGapMultiplier      # unprotected workload → 1.2
```

### 18.5 Code scanning expert review

| Ask | Verdict | Design change |
|-----|---------|---------------|
| Language-independent SCA? | Yes | Trivy/OSV + **built-in manifest→OSV.dev** |
| Real SAST? | Partial | Semgrep adapter + **built-in Semgrep-like pattern pack** (regex/AST-lite) |
| Reachability? | Later | Phase 4; don’t block MVP |
| Lockfile accuracy? | Needed | Prefer lockfiles; warn when only manifests exist |
| Monorepo? | Yes | Subprojects already in design |
| PR/CI gating? | Needed | CLI exit codes + SARIF + severity fail thresholds |
| Autofix PRs? | Later | Phase 5 (Snyk-class); ship remediation text first |

**Built-in CODE engines must support at minimum:** Maven, npm, PyPI, Go modules, Cargo, NuGet — via lockfile/manifest parse + OSV API (or cached OSV DB for air-gap).

---

## 19. Enhanced functionality (accepted from full competitive review)

### 19.1 Built-in engine catalog (expanded)

| Engine ID | Replaces when missing | Capabilities |
|-----------|----------------------|--------------|
| `builtin-sca` | Trivy fs, OSV-Scanner, Dependency-Check | Manifests/lockfiles → OSV (online) or local cache |
| `builtin-sast` | Semgrep | Polyglot pattern rules (injection, traversal, weak crypto, SSRF) |
| `builtin-secrets` | Gitleaks, TruffleHog | Regex + entropy; always redact; CI fail-closed mode |
| `builtin-container` | Trivy, Grype | OCI config/layers → package list → OSV |
| `builtin-iac` | Checkov, Trivy config | TF/K8s/Helm/CFN misconfig rules |
| `builtin-k8s` | Trivy k8s, kube-bench | API inventory + CIS-inspired rules |
| `builtin-dast` | ZAP, Nuclei | HTTP probe, headers, cookies, basic paths |
| `builtin-api` | ZAP API scan | OpenAPI/Swagger path & auth-gap checks |
| `builtin-network` | nmap (subset) | Port connect + TLS + banner (safe mode) |
| `builtin-sbom` | syft | CycloneDX 1.5 / SPDX lite |
| `builtin-license` | FOSSA/Mend (subset) | Detect LICENSE / package license → policy |
| `builtin-malware-pkg` | Socket (subset) | Typosquat / homoglyph / brandjack heuristics |
| `builtin-registry` | Trivy/Aqua registry | List tags via registry API; enqueue image scans |
| `builtin-provenance` | cosign | Check signature annotations; cosign if installed |
| `builtin-agent-gap` | (none) | Inventory + policy (gaps **and** issues) |
| `builtin-correlate` | Wiz (lite) | Rule engine for toxic combinations |

```yaml
vulnscan:
  engines:
    prefer-external: true
    allow-builtin-fallback: true
    air-gap: false
    builtin:
      sast-rules-dir: ./rules/sast
      secrets-rules-dir: ./rules/secrets
      iac-rules-dir: ./rules/iac
      k8s-rules-dir: ./rules/k8s
      license-policy: ./policies/licenses.yaml
      malware-heuristics: true
      osv-cache-dir: ./data/osv
  schedule:
    enabled: true
    default-cron: "0 2 * * *"
  import:
    accept: [sarif, trivy-json, grype-json, semgrep-json]
```

### 19.2 Complete target types

| Type | Purpose | External preferred | Builtin fallback |
|------|---------|--------------------|------------------|
| `WEB_APP` | DAST | ZAP / Nuclei | `builtin-dast` |
| `API` | OpenAPI-driven API checks | ZAP API | `builtin-api` |
| `KUBERNETES` | Cluster posture | Trivy k8s | `builtin-k8s` |
| `CONTAINER` | Image CVE | Trivy / Grype | `builtin-container` |
| `REGISTRY` | Crawl registry → image scans | Trivy/Aqua | `builtin-registry` |
| `CODE` | Polyglot SCA+SAST | Trivy/OSV/Semgrep | `builtin-sca` + `builtin-sast` |
| `IAC` | TF/K8s/Helm/CFN | Checkov / Trivy | `builtin-iac` |
| `REPOSITORY` | Discover + fingerprint | Provider API | filesystem walk |
| `SECRETS` | Credential leak | Gitleaks / TruffleHog | `builtin-secrets` |
| `LICENSE` | OSS license policy | — | `builtin-license` |
| `NETWORK` | Host/CIDR surface | nmap (opt) | `builtin-network` |
| `SBOM` | Generate or vuln-match SBOM | syft | `builtin-sbom` |
| `PROVENANCE` | Image/repo signature verify | cosign | presence checks |
| `AGENT_GAP` | Agent missing + issues | — | `builtin-agent-gap` |
| `IMPORT` | Ingest external SARIF/JSON | — | normalizer |

### 19.3 Domain extensions

```text
Application                      # ASPM-lite grouping
├── id, name
├── repositoryIds[]
├── owners[]
└── riskScore (rollup)

Asset
├── type: REPO | IMAGE | CLUSTER | HOST | SERVICE | REGISTRY | APPLICATION
├── identifiers (purl, digests, hostname)
├── tags / businessUnit / criticality
├── lastScanJobId / lastSeen
└── slaDueAt?

Finding (+ prior fields)
├── licenseId?                   # e.g. GPL-3.0
├── packageMaliciousScore?       # 0–100 heuristics
├── correlationId?               # toxic combo group
├── regression: NEW | EXISTING | FIXED | REGRESSED
└── remediation:
      ├── summary
      ├── recommendedVersion?
      ├── suggestedBaseImage?
      └── references[]

ScanSchedule
├── cron, targetType, target, gatePolicyRef
└── enabled

ImportJob
├── format: SARIF | TRIVY_JSON | …
├── sourceTool
└── scanJobId (normalized into)
```

### 19.4 Policy & quality gates (enterprise)

```yaml
failOn:
  severityAtOrAbove: HIGH
  categories: [SECRET, AGENT_MISSING, LICENSE_DENIED, MALICIOUS_PACKAGE]
  maxCritical: 0
  minAgentCoveragePercent: 95
  blockUnsignedImages: true
licenses:
  allow: [Apache-2.0, MIT, BSD-3-Clause]
  deny: [GPL-3.0, AGPL-3.0]
  denySeverity: HIGH
correlations:
  - id: public-critical-no-agent
    when: [exposure==PUBLIC, severity==CRITICAL, agentMissing==true]
    raiseRiskTo: 100
suppressions:
  - fingerprint: "…"
    expiresOn: 2026-12-31
    reason: "Accepted risk — ticket SEC-123"
```

### 19.5 Competitive feature modules

| Module | Competitor cue | Function |
|--------|----------------|----------|
| **M1 License** | Mend/FOSSA/Black Duck | Package + LICENSE file → allow/deny policy |
| **M2 Malicious pkg** | Socket/Endor | Typosquat/homoglyph/brandjack heuristics |
| **M3 Registry** | Aqua/Inspector | Harbor/ECR/ACR/GHCR crawl → image scans |
| **M4 Provenance** | Sigstore/cosign | Verify signatures; gate unsigned images |
| **M5 Import/ASPM** | DefectDojo | Ingest SARIF/Trivy/Grype/Semgrep JSON |
| **M6 Diff/PR** | GitLab/Snyk | `--diff-base` changed-files scan; NEW/FIXED/REGRESSED |
| **M7 Re-eval** | Qualys/Inspector | Rematch stored SBOM to new OSV/KEV on schedule |
| **M8 Correlate** | Wiz toxic combo | Public + critical CVE + no agent → max risk |
| **M9 API security** | ZAP/Checkmarx | OpenAPI probe + unauthenticated privileged ops |
| **M10 Auth scan** | Tenable/ZAP | Optional credentials via secret ref |
| **M11 Applications** | ASPM | Multi-repo rollup risk view (`GET /applications/{id}` open/critical counts + top findings) |
| **M12 Metrics** | Enterprise dashboards | Coverage, open criticals, MTTR, agent %, secrets |

```http
POST /api/v1/imports
POST /api/v1/registries/scan
POST /api/v1/schedules
GET  /api/v1/applications
GET  /api/v1/metrics/overview
POST /api/v1/sboms/{id}/reeval
GET  /api/v1/scans/{id}/diff?against={otherScanId}
POST /api/v1/scans/{id}/correlate
```

```bash
vulnscan scan --type license --target .
vulnscan scan --type registry --target ghcr.io/my-org/app --tags latest
vulnscan scan --type api --target ./openapi.yaml --base-url https://api.staging.local
vulnscan scan --type provenance --target myimage@sha256:…
vulnscan import --format sarif --file semgrep.sarif
vulnscan schedule create --cron "0 2 * * *" --type code --target ./svc
vulnscan apps create --name payments --repos r1,r2
vulnscan metrics
```

### 19.6 Reports

| Report | Audience | Competitor cue |
|--------|----------|----------------|
| JSON / SARIF | CI | GHAS, Semgrep |
| CycloneDX / SPDX | Supply chain | Syft, Anchore |
| Executive HTML | CISO | Wiz/Prisma |
| Agent coverage | Platform | CrowdStrike |
| Secrets-only (redacted) | SecOps | GitGuardian |
| License inventory | Legal | FOSSA/Mend |
| Diff / regression | Dev leads | Snyk/GitLab |
| Imported tool merge | ASPM | DefectDojo |

---

## 20. Revised architecture (enhanced)

```text
            CLI / CI / IDE-later / Webhooks
                       │
                       ▼
         ┌──────────────────────────┐
         │ API · Auth · Audit · RBAC│
         │ Policies · Gates · SLAs  │
         └────────────┬─────────────┘
                      ▼
         ┌──────────────────────────┐
         │ Orchestrator             │
         │ ToolResolver (ext→built) │
         │ Scheduler · Diff mode    │
         └────────────┬─────────────┘
     ┌────────┬───────┼───────┬──────────┐
     ▼        ▼       ▼       ▼          ▼
 Discovery  Scanners Import  Correlate  Risk
 (repos/    adapters  SARIF  toxic      EPSS/KEV
  registry) +builtin         combos     exposure
     │        │       │       │          │
     └────────┴───────┴───────┴──────────┘
                      ▼
         Assets · Applications · Findings
         SBOMs · Licenses · Schedules
```

---

## 21. Revised delivery phases

| Phase | Focus | Competitive catch-up |
|-------|-------|----------------------|
| **0** | Design | Full competitive + expert review |
| **1** | Orchestrator + ToolResolver + Container + Secrets + builtins | Trivy/Gitleaks class without hard deps |
| **2** | CODE + repo discover + SBOM + license + malware heuristics | Snyk/Mend/Socket lite |
| **3** | IaC + K8s builtin + NETWORK + DAST/API builtin | Checkov/ZAP/Tenable lite |
| **4** | Registry + provenance + AGENT_GAP/issues + correlation | Aqua/Sigstore/CrowdStrike/Wiz lite |
| **5** | Schedules, reeval, diff/PR, gates, metrics, suppressions | Qualys/Sonar/Inspector program features |
| **6** | IMPORT aggregator + Applications + webhooks | DefectDojo/ASPM lite |
| **7** | Reachability, fix PRs, live AWS/Azure/GCP CLOUD_ZT, OIDC + tenants/RBAC, dashboard, Semgrep/ZAP/osv-scanner | Shipped in v1 development bar |

---

## 22. Success criteria (enhanced)

1. No external tools → `CODE`, `SECRETS`, `CONTAINER`, `IAC`, `LICENSE` still complete via builtins.
2. Trivy present → used and recorded as `engineUsed=trivy@…`.
3. License deny policy fails gate on GPL when configured.
4. Typosquat-like name emits `MALICIOUS_PACKAGE` heuristic finding.
5. Registry scan enqueues ≥1 image digest scan.
6. SARIF import normalizes findings with `engineUsed=import:…`.
7. Diff scan marks NEW / FIXED / REGRESSED.
8. Correlation elevates public + critical + agent-missing.
9. Metrics overview returns coverage and open-critical counts.
10. Agent scan reports gaps **and** issues.
11. SBOM reeval updates findings without recloning.
12. Unsigned image fails when `blockUnsignedImages: true`.

---

## 23. Summary — competitive review → functionality

| Competitor class | Products reviewed | Functionality added |
|------------------|-------------------|---------------------|
| Dev AppSec | Snyk, GHAS, GitLab, Semgrep, Sonar, Checkmarx, Veracode | Polyglot CODE, gates, diff/PR, remediation text |
| SCA / legal | Mend, FOSSA, Black Duck, Sonatype, Dependabot | **License**, SBOM, upgrade hints |
| Supply-chain threat | Socket, Endor | **Malicious package heuristics** |
| CNAPP / cloud | Wiz, Orca, Prisma, Defender, Inspector, SCC | Exposure risk, correlation, compliance tags |
| Runtime / agent | CrowdStrike, Sysdig, Aqua | **Agent gaps + issues** |
| Classic VM | Tenable, Qualys, Rapid7 | Assets, schedules, EPSS/KEV, auth scan lite |
| Secrets / DAST / IaC | GitGuardian, ZAP, Nuclei, Checkov | Secrets/DAST/API/IaC + builtins |
| SBOM / sign | Syft, Grype, Anchore, cosign, Chainguard | SBOM, provenance, base-image hints |
| Aggregation | DefectDojo, ASPM | **Import SARIF**, Applications rollup |
| **Cross-cutting** | All | **External→builtin ToolResolver (mandatory)** |

### 23.1 Explicit non-goals (still)

- Pixel-perfect clones of commercial Falcon/Defender/Wiz web UIs
- Non-Java IAST **runtime agents** (HTTP ingest contract + language tag shipped in Wave 22; agents not in-tree)

---

## 24. Production quality bar (mandatory)

### 24.1 No stubs

| Rule | Requirement |
|------|-------------|
| Invented findings | **Forbidden** — never fabricate CVEs from image names or random IDs |
| API endpoints | Every REST path must execute real service logic or return a documented 4xx; no acknowledgement-only stubs |
| External tools missing | Builtin engines run **real** analyzers (regex/AST/HTTP/policy), not placeholder strings |
| `demo-mode` | **Removed** from product configuration |

### 24.2 Security (runtime)

- API key required when `VULNSCAN_API_KEY` set; required in `prod` profile
- SSRF guards + `ownedTarget` for remote scans
- Secrets redacted before persistence; evidence never stores plaintext matches
- Concurrent scan limiter; audit events for create/complete/block/correlate/suppress

### 24.3 Agent gap honesty

- `AGENT_MISSING` only when Kubernetes inventory detected **or** `requireBaselineAgents=true`
- Unrelated source trees emit `AGENT_SKIPPED` (INFO), not false CRITICAL gaps

### 24.4 Secrets = leak detection

Detect hardcoded credentials and **printed/logged** secrets in repository code (`PRINTED_OR_LOGGED`). Not a vault product.

### 24.5 Test matrix (overall)

| Area | Cases |
|------|-------|
| TargetValidator | Metadata SSRF blocked; ownedTarget required; path exists; `/etc` blocked; API baseUrl checked |
| BuiltinSecretsEngine | AWS key redacted; Java `println(password)`; JS `console.log(apiKey)`; Python `logging.info(token)` |
| BuiltinZeroTrustEngine | Unprotected OpenAPI ops; Ingress without auth |
| BuiltinAgentGapEngine | K8s tree → missing Falco; plain Java tree → skipped; requireBaseline forces gaps |
| BuiltinLicenseEngine | YAML deny list loads; GPL LICENSE → LICENSE finding |
| CorrelationEngine | Toxic combos; stable fingerprints; live/embedded KEV + EPSS |
| ReachabilityAnalyzer | Package name appears in source → REACHABLE tag |
| ThreatIntelService | CISA KEV + FIRST EPSS fetch with offline fallback |
| Auth / tenants | API key + OIDC JWT; VIEWER/ANALYST/ADMIN; X-Tenant-Id |
| SuppressionService | Matching fingerprint removed; expired not applied |
| CoverageService | AGENT_GAP scan → percent; CODE scan → unavailable |
| RiskScorer / QualityGate | CRITICAL+SECRET fails gate; INFO does not; `blockUnsignedImages` fails PROVENANCE UNSIGNED |
| ScanService | CODE/SECRETS/ZERO_TRUST/IAC complete; recorrelate adds CORRELATION; diff NEW/FIXED |
| ReportService | json + sarif export |
| REST APIs | All `/api/v1/**` routes return real payloads; 401 without key when configured |
| Auth filter | Constant-time compare; health exempt |

CI gate: `mvn verify` green on Java 17 with the suite above.

### 24.6 Secrets product boundary

- Secret *management* replacing Vault is out of product scope (detection + optional rotate/revoke helpers only)

---

## 25. Go-to-market confirmation

**Product status vs this DESIGN:** Substantially complete for the scoped self-hosted control plane — the previously UI-ahead-of-server management routes (`POST /imports`, `POST /registries/scan`, `GET /policies/agents`, `DELETE /scans/{id}`, `DELETE /schedules/{id}`) now all ship server-side as of the wave-2 pass; see the "50-pass enhancement loop" bullet in §2 for remaining minor gaps (a few list/findings filters still partly client-side).

| Package | Status |
|---------|--------|
| MVP → Phase 7 development bar | Implemented |
| Phase 8 CISO program | Implemented (ownership, board metrics, waiver codes) |
| Wiz CNAPP control-plane depth | Implemented (inventory/CIEM/DSPM/graph query/ranked paths/entitlements/drift/Macie) — not proprietary agentless sensors |
| Team SPA (`vulnscan-ui`) | Implemented |
| Production quality bar (§24) | Met (no stubs / no demo-mode) |
| Explicit non-goals (§23.1) | Still excluded (correctly) |

**Competitive sell frame:** sell what DESIGN §17.4–§17.5 says — VPC control plane that unifies scanners and never no-ops — not year-one Wiz/Snyk/Falcon displacement.

### Evaluator / MQ narrative matrix (Wave 27)

Analyst Magic Quadrant placement needs market presence, customer references, and vendor viability — **out of product scope**. Use `/leadership`, `/leadership/depth`, `GET /cnapp/leadership/honest-gaps`, and `GET /cnapp/leadership/platform-completeness` for evaluator kits. Capability status for a self-hosted CNAPP/AppSec control plane:

| Capability area | VulnScan status | Honest non-goal |
|-----------------|-----------------|-----------------|
| CSPM / misconfig cues | Shipped (inventory + packs + Forty–Plus20) | Not proprietary cloud config sensors |
| CWPP / EDR join | Lite (sync + coverage + contain gated) | Not Falcon Cloud Security / sensor product |
| CIEM / access graph | Lite (edges + risky principals + Access UI) | Not Falcon Identity / live IdP SoD |
| DSPM | Lite (Macie/Purview/heuristic stamps) | Not commercial DSPM warehouse |
| ASPM / AppSec | Shipped (SCA/SAST/secrets/IAST Java + apps) | Not year-one Snyk/GitLab AppSec SaaS |
| KSPM cues | Lite (kube packs + lateral netpol) | Not full KSPM SaaS |
| Attack path / graph | Lite (BFS ranked paths + blast radius) | Not real Cypher / Wiz Security Graph DB |
| Compliance | Lite (CIS/PCI/SOC2/NIST/ISO + drift snapshots) | Not continuous enterprise GRC |
| Board / SLA / maturity | Shipped (digest HTML/PDF + Leadership Scorecard) | Not a Gartner ranking claim |
| Identity SoD | Deferred (heuristic CIEM only) | Falcon Identity Protection out of scope |
