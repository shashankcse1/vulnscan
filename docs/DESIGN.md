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

**Wave 21 (shipped):** Browser OIDC authorization-code UI lite — `VULNSCAN_OIDC_CLIENT_ID` (+ optional secret/redirect/scopes); `GET /api/v1/auth/oidc/login` → IdP authorize; `GET /api/v1/auth/oidc/callback` exchanges code, verifies ID token via JWKS, issues `sso_*` session (same path as SAML); Settings “Sign in with OIDC” when `authCodeEnabled`. JWT Bearer path unchanged.

**Wave 22 (shipped):** Non-Java IAST **contract stub** — optional `language` on `iast_events` (Flyway V15); ingest normalizes `js`→`node`, `csharp`→`dotnet`, etc.; samples `samples/iast/events-{node,dotnet,python}.json` + README; Java agent tags `language=java`; IAST UI Lang column; demo `samples/poc/wave22-iast-demo.sh`. **Not** shipped Node/.NET/Python agents.

**Wave 23 (shipped):** ASM long-retention analytics lite — `GET /cnapp/asm/timeline` (public/high-risk series); history window up to 365d + multi-batch listing + port `CHANGED` deltas (`openPortsJson`); `POST /cnapp/asm/prune` + `vulnscan.asm.retention-days` (Continuous Detect prune after capture); ASM UI timeline + window selector. Still not commercial ASM SaaS warehouse.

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

**Wave 36 (shipped):** **OSS policy & CI leadership** vs OPA / Semgrep / Faraday / Sonar / DefectDojo / Dependabot — **OPA/Rego gates** (`policies/opa/{release,strict}.rego`; `GET /policies/opa`; `GET|POST /scans/{id}/gate/opa?policy=` with `opa eval` or builtin semantics); **shipped SAST/secrets/IaC rule packs** (`rules/` + `GET /policies/rules`); **Faraday / SonarQube / DefectDojo import** adapters + samples; **GitLab CI Component** (`samples/ci/gitlab-ci/component/vulnscan-gate/`); **Dependabot-style auto Fix-PR plan** (`POST /remediation/auto-prs`, dry-run default). Demo `samples/poc/wave36-oss-policy-demo.sh`. Still not a full OPA control-plane product or multi-ecosystem scheduled Dependabot replacement.

**Wave 37 (shipped):** **OSS analysis leadership** — **rule packs execute in builtins** + `POST /policies/rules` custom YAML upload; **DT analysis policy** (`GET|PUT /analysis/policy`, `policyPassed` on BOM upload); **portfolio vulns** (`GET /portfolio/{id}/vulnerabilities`); **ignore rules** (`/policies/ignores` + `.vulnscanignore`/`.trivyignore` on scan root); **CI decorate** (`POST /scans/{id}/ci/decorate` GitHub Check/PR + GitLab MR note, dry-run default); **Nuclei import**; **Harbor project CVE summary** (`GET /registries/projects/{id}/vulnerabilities`); Jenkins + Azure Pipelines samples; UI Settings/Apps/Findings/Scan Detail wired. Flyway **V23**. Demo `samples/poc/wave37-oss-analysis-demo.sh`. Still not full DT analysis SaaS, Sonar Qube product, or Harbor blob daemon.

**Wave 38 (shipped):** **Market leadership pack** — **analysis policy enforces license deny-list + EPSS** (`forbiddenLicenses`, `blockEpssAbove`; `POST /analysis/policy/evaluate`); **auto-assignment rules** (`/policies/assign-rules` + `POST /cnapp/program/auto-triage/apply`); **findings query language** (`GET /findings?q=` / `POST /findings/query` — `severity:`, `kev:`, `assignee:none`, `epss:>0.5`, `cve:`, `license:`); **SBOM component diff** (`GET /sboms/{id}/diff?against=`, `/applications/{id}/sboms/diff`); Settings/Apps/Findings UX for policy, channels, baselines, query. Flyway **V24**. Demo `samples/poc/wave38-market-lead-demo.sh`. Honest scope: not FOSSA license graph, not Falcon QL, not Wiz/Snyk SaaS.

**Wave 39 (shipped):** **Program ops pack** — **scheduled Dependabot auto Fix-PRs** (`GET|PUT /remediation/auto-prs/config`, `/status`, `/run`; `VULNSCAN_CONTINUOUS_AUTO_PRS`); **license inventory + allow-list** (`GET /licenses`, `allowedLicenses` on analysis policy); **digest scheduler** (`GET /digests/status`, `POST /digests/run-scheduled`, `VULNSCAN_CONTINUOUS_DIGESTS`); **PR/branch `diffBase` CODE scan** (`options.diffBase` / `changedFiles` path filter — DESIGN M6); GH Action PR base SHA wiring; Settings program-ops UX. Flyway **V25**. Demo `samples/poc/wave39-program-ops-demo.sh`. Still not full Dependabot multi-ecosystem product or FOSSA license graph.

**Wave 40 (shipped):** **OSS program depth** — **multi-ecosystem auto-PRs** (`ecosystems` on config; `plannedByEcosystem` on run); **tenant SLA policy CRUD** (`GET|PUT /cnapp/sla/policy`); **exception renew + expire-sweep** (`POST /suppressions/{id}/renew`, `POST /exceptions/expire-sweep`, `exception.expired` webhook); **portfolio health grades** (`GET /portfolio/health`, `/portfolio/{id}/health`); **DefectDojo export/push** + **finding retest** (`POST /integrations/defectdojo/{export,push}`, `POST /findings/{id}/retest`). Flyway **V26**. Demo `samples/poc/wave40-oss-program-depth-demo.sh`. 2h agent run plan: `docs/AGENT_2H_RUN_PLAN.md`. Still not full Dependabot grouped PRs, FOSSA, or DD engagement SaaS.

**Wave 41 (shipped):** **Watch & schedule ops** — **CVE/package/repo watchlists** (`GET|POST /watchlists`, `DELETE /watchlists/{id}`, `GET /watchlists/matches`); **schedule PUT + run-now** (`PUT /schedules/{id}`, `POST /schedules/{id}/run-now`); Schedules UI last-run / Enable / Run now + watchlist panel + suppression `expiresOn`. Flyway **V27**. Demo `samples/poc/wave41-watch-schedule-ops-demo.sh`.

**Wave 42 (shipped):** **Supply-chain attest lite** — **SLSA/attestation cues** in `ProvenanceScanner` (`options.attestationJson` / cosign download) + `GET /supply-chain/attestations`; **SBOM freshness** on analysis policy (`maxSbomAgeDays` + evaluate `sbomStale`); **registry CVE trend** (`GET /registries/projects/{id}/vulnerabilities/trend`, `priorScanId`). Flyway **V28**. Demo `samples/poc/wave42-supply-chain-attest-demo.sh`. Structural SLSA verifier lite added in Wave 57.

**Wave 43 (shipped):** **ASPM triage depth** — **bulk reopen** (`POST /findings/bulk-reopen`); **risk explain** (`GET /findings/{id}/risk-explain`); **assign-rule templates** (`GET /policies/assign-rules/templates`, `POST .../templates/{id}`). Demo `samples/poc/wave43-aspm-triage-demo.sh`. RiskScorer weights configurable in Wave 53.

**Wave 44 (shipped):** **CI decorate leadership** — **Bitbucket + Gitea** decorate providers; **OPA pack gallery** (`GET /policies/opa/gallery`, new `ci.rego` pack); **gate SARIF annotations** (`GET /scans/{id}/gate/sarif`); decorate plan includes Check-style `annotations`. Samples: `samples/ci/bitbucket-pipelines/`, `samples/ci/gitea/`. Demo `samples/poc/wave44-ci-decorate-lead-demo.sh`.

**Wave 45 (shipped):** **Export & sync lite** — **DT BOM pull** (`GET|POST /bom/pull`; live via `VULNSCAN_DT_URL`/`VULNSCAN_DT_API_KEY`); **Faraday export** (`POST /integrations/faraday/export`); **OpenVEX push** (`POST /vex/push`, dry-run default; live `VULNSCAN_VEX_PUSH_URL` + `confirmAction`); **findings CSV** columns `license,epss,kev`. Demo `samples/poc/wave45-export-sync-demo.sh`. Still not full DT project sync SaaS or Faraday bidirectional product.

**Wave 46 (shipped):** **Dependabot grouped-PR lite** — **`groupRules`** on auto-PR config (ecosystem + dependencyType + maxMembers); **`POST /remediation/auto-prs/preview`** (deterministic group candidates + gate); run includes **`groups`**; **`GET /remediation/auto-prs/history`**. Flyway **V29**. Demo `samples/poc/wave46-grouped-auto-prs-demo.sh`. Multi-repo targets added in Wave 54.

**Wave 47 (shipped):** **Policy governance lite** — rule pack **`GET /policies/rules/health`**, **`POST /policies/rules/validate`**, **`POST /policies/rules/test`**; ignores gain **expiry/scope/justification**, **`POST /policies/ignores/preview`**, **`POST /policies/ignores/expire-sweep`** (+ `ignore-expiry` digest). Flyway **V30**. Demo `samples/poc/wave47-policy-governance-demo.sh`. Still not a Semgrep/Trivy SaaS rule registry.

**Wave 48 (shipped):** **Remediation closure lite** — **`GET /engagements/{id}/health`**, **`POST /engagements/{id}/retest`**, **`GET /campaigns/{id}/sla`** (+ `/cnapp/detect/campaigns/{id}/sla`), **`POST /campaigns/{id}/notify`** (SLA digest dry-run/live). Portfolio Health/SLA buttons. Demo `samples/poc/wave48-remediation-closure-demo.sh`. Engagement lifecycle/checklist added in Wave 56; still not full DefectDojo SaaS.

**Wave 49 (shipped):** **Registry vulnerability ops** — **`GET /registries/vulnerabilities/overview`**; project **`/vulnerabilities/metrics`**, **`/by-image`**, **`/delta`**, **`/export?format=csv`**. Registries UI Vulns panel. Demo `samples/poc/wave49-registry-vuln-ops-demo.sh`. Still not Harbor blob daemon / full DT analysis SaaS.

**Wave 50 (shipped):** **SBOM freshness ops** — **`GET /sboms/freshness`**, **`GET /sboms/stale`**, **`GET /sboms/{id}/freshness`**, **`POST /sboms/reeval-stale`**, **`POST /sboms/{id}/reeval/compare`** (fingerprint delta). Schedules UI freshness controls. Demo `samples/poc/wave50-sbom-freshness-demo.sh`. Still not FOSSA license graph / full DT analysis SaaS.

**Wave 51 (shipped):** **License compliance ops** — **`GET /licenses/summary`**, **`/violations`**, **`/packages`**, **`/export`**, **`POST /licenses/evaluate`** (analysis policy + builtin allow/deny). Settings license buttons. Demo `samples/poc/wave51-license-compliance-demo.sh`. Still not FOSSA/Mend SaaS license graph.

**Wave 52 (shipped):** **SARIF Code Scanning push** — **`GET /ci/sarif/status`**, **`GET /scans/{id}/sarif/preview`**, **`/sarif/bundle`**, **`POST /scans/{id}/sarif/push`** (dry-run default; live GitHub Code Scanning upload with `confirmAction` + `GITHUB_TOKEN` + `ownerRepo`/`commitSha`). Scan Detail SARIF preview/push buttons. Demo `samples/poc/wave52-sarif-push-demo.sh`. Complements GH Action `upload-code-scanning`; still not GHAS product UX.

**Wave 53 (shipped):** **Configurable RiskScorer weights** — **`GET|PUT /risk/weights`**, **`POST /reset`**, **`GET /presets`**, **`POST /presets/{id}`**, **`POST /preview`**, **`POST /rescore`** (Flyway **V31**). Settings risk-weight buttons; risk-explain uses active weights. Demo `samples/poc/wave53-risk-weights-demo.sh`. Still not commercial VPR / Wiz-class prioritization SaaS.

**Wave 54 (shipped):** **Dependabot multi-repo lite** — **`GET|PUT|POST|DELETE /remediation/auto-prs/repos`**, **`POST …/repos/discover`**, **`POST …/preview-multi`**; ticks emit **`plannedByRepo`** (Flyway **V32** `repos_json`). Settings multi-repo buttons. Demo `samples/poc/wave54-multi-repo-auto-prs-demo.sh`. Still not full Dependabot multi-org SaaS product.

**Wave 55 (shipped):** **DT analysis depth lite** — **`GET /portfolio/analysis/summary`**, **`/portfolio/cves/{cveId}`**, **`/portfolio/analysis/component-vulns`**, **`GET /portfolio/{id}/components`**, **`/vulnerabilities/metrics`**, **`/trend`**, **`POST …/snapshot`**, **`POST /analysis/policy/evaluate/portfolio`**. Portfolio UI analysis panel. Demo `samples/poc/wave55-dt-analysis-depth-demo.sh`. Still not full Dependency-Track vulnerability analysis SaaS.

**Wave 56 (shipped):** **Engagement program depth lite** — **`POST /engagements/{id}/transition`**, **`/reopen`**, **`GET /metrics`**, **`GET|POST /checklist`**, **`POST …/checklist/{itemId}/complete|reopen`** (Flyway **V33** lifecycle + checklist). Default checklist on create; Portfolio Start/Close/Reopen/Metrics. Demo `samples/poc/wave56-engagement-program-demo.sh`. Still not full DefectDojo Product/Engagement SaaS.

**Wave 57 (shipped):** **SLSA provenance verifier lite** — DSSE unwrap + subject/builder/level checks; **`POST /supply-chain/attestations/verify`**, **`/verify/batch`**, **`GET /policy`**, **`POST /policy/evaluate`**, **`GET /builders`**, **`GET /subjects/{digest}`** (summary enriched). Settings SLSA buttons. Demo `samples/poc/wave57-slsa-verifier-demo.sh`. Still not full Sigstore/SLSA reference verifier.

**Wave 58 (shipped):** **Quality gate history + baseline drift alerts** — persist gate evals (**`POST /scans/{id}/gate/evaluations`**, **`GET …/gate/history`**, **`GET /applications/{id}/gate-history`** + summary); baseline drift (**`GET …/baseline-drift`**, alerts **`PUT/GET …/baseline-drift/alerts`**, **`POST …/check`** dry-run default, fan-out `baseline.drift`) (Flyway **V34**). Apps + Scan Detail buttons. Demo `samples/poc/wave58-gate-history-drift-demo.sh`. Still not full SonarQube Quality Gate history SaaS.

**Wave 59 (shipped):** **DT vulnerability analysis state + VEX bridge** — component×CVE triage states (**`PUT/GET /portfolio/analysis/states`**, bulk, rollup, project-scoped); **`POST …/states/{id}/apply-vex`** (dry-run default → suppression + OpenVEX statement); **`GET /vex?source=analysis`**; summary/CVE enriched with `byAnalysisState` (Flyway **V35**). Portfolio + Settings buttons. Demo `samples/poc/wave59-dt-analysis-state-demo.sh`. Still not full Dependency-Track SaaS sync.

**Wave 60 (shipped):** **Dependabot Fix-PR lifecycle status lite** — persist ticks/PRs (**`GET /remediation/auto-prs/runs|prs`**, history DB-backed); **`POST /sync`** (GitHub PR state or `forceState` lab); **`POST …/prs/{id}/close-findings`** → FIXED (dry-run default) (Flyway **V36**). Settings lifecycle buttons. Demo `samples/poc/wave60-fix-pr-lifecycle-demo.sh`. Still not full Dependabot multi-org SaaS.

**Wave 61 (shipped):** **DefectDojo Test↔Finding + Notes lite** — bind/list/unbind under tests; **`POST …/tests/{testId}/import-from-scan`**; engagement **`GET|POST /notes`**; tree/detail enriched with `findingCount` / `noteCount` (Flyway **V37**). Portfolio Tree / Bind from scan / Note. Demo `samples/poc/wave61-engagement-test-findings-demo.sh`. Still not full DefectDojo Product/Engagement SaaS.

**Wave 62 (shipped):** **DefectDojo Endpoint↔Finding + findings report lite** — bind/list/unbind under endpoints; **`POST …/endpoints/{endpointId}/bind-from-scan`**; derive creates endpoints **and** binds by location; **`GET …/findings/report?format=json|csv`**; tree/detail enriched with `endpointFindingBindings` / live `findingCount` (Flyway **V38**). Portfolio Derive endpoints / Findings report. Demo `samples/poc/wave62-endpoint-findings-demo.sh`. Still not full DefectDojo Product/Engagement SaaS.

**Wave 63 (shipped):** **Dependabot security-alerts inbox lite** — mirrors GitHub Dependabot Alerts API (`GET/PATCH /repos/{owner}/{repo}/dependabot/alerts`): inbox **`GET /remediation/security-alerts`** (state/severity/repo/ecosystem filters), **`/summary`**, **`POST …/sync`** (live `GITHUB_TOKEN` or `forceSeed` lab), **`POST …/{id}/dismiss`** (reasons: `fix_started|inaccurate|no_bandwidth|not_used|tolerable_risk`), **`…/reopen`**, **`…/link-findings`** (CVE/package → findings) (Flyway **V39**). Settings sync/inbox/dismiss. Demo `samples/poc/wave63-security-alerts-demo.sh`. Still not full Dependabot multi-org SaaS.

**Wave 64 (shipped):** **Harbor CVE allowlist + project webhooks lite** — per-project allowlist (**`GET|PUT …/cve-allowlist`**, items CRUD, **`POST …/preview`**); project webhooks (**`GET|POST …/webhooks`**, update/delete/test, **`POST …/notify`** for `registry.scan.completed` / `registry.cve.high`); metrics gain `allowlisted` / `effectiveOpen`; sync scan fans out webhooks when `wait=true` (Flyway **V40**). Registries **Allowlist** button. Demo `samples/poc/wave64-harbor-cve-webhooks-demo.sh`. Still not Harbor blob registry daemon.

**Wave 65 (shipped):** **GitHub Code Scanning alerts inbox lite** — mirrors GHAS API (`GET/PATCH /repos/{owner}/{repo}/code-scanning/alerts`): **`GET /ci/code-scanning/alerts`** (state/severity/repo/tool/rule filters), **`/summary`**, **`POST …/sync`** (live `GITHUB_TOKEN` or `forceSeed`), **`POST …/{id}/dismiss`** (reasons: `false positive|won't fix|used in tests`), **`…/reopen`**, **`…/link-findings`** (Flyway **V41**). Complements Wave 52 SARIF push + Wave 63 Dependabot inbox. Settings sync/inbox/dismiss. Demo `samples/poc/wave65-code-scanning-alerts-demo.sh`. Still not full GHAS SaaS.

**Wave 66 (shipped):** **Jira custom-field sync lite** — map CRUD (`GET|POST /integrations/jira/field-maps`, get/put/delete, **`POST …/preview`**); outbound merge on Jira create + **`POST /integrations/tickets/{key}/fields`** (dry-run default; live PUT when `JIRA_*` set); inbound apply from webhook `issue.fields`; sync-state + attachment stubs (Flyway **V42**). Settings Ticketing buttons. Demo `samples/poc/wave66-jira-custom-field-sync-demo.sh`. Still not full Jira field catalog SaaS or binary attachment upload.

**Wave 67 (shipped):** **Semgrep project ruleset registry lite** — catalog CRUD (`GET|POST /policies/rulesets`, validate/resolve); bundled `auto`/`p/ci`/`p/security-audit`/`p/owasp-top-ten`/`p/secrets`; application bind/preview (`PUT|GET /applications/{id}/rulesets`); CODE scans honor `options.semgrepConfig`/`configs`/`applicationId` → Semgrep `--config` (Flyway **V43**). Settings + Apps buttons. Demo `samples/poc/wave67-semgrep-ruleset-demo.sh`. Still not Semgrep App / Registry SaaS sync.

**Wave 68 (shipped):** **Sonar quality profiles lite** — per-language rule activation (`GET|POST /policies/quality-profiles`, copy/validate/resolve, activate/deactivate, app bind/preview); bundled **Sonar Way lite** for java/javascript/python/go; `BuiltinSastEngine` filters by active rules + severity overrides + file language (Flyway **V44**). Complements quality **gates** (thresholds) and Semgrep **rulesets** (CLI configs). Demo `samples/poc/wave68-sonar-quality-profiles-demo.sh`. Still not SonarQube Quality Profile / rule DB sync.

**Wave 69 (shipped):** **GitHub Secret Scanning alerts inbox lite** — mirrors GHAS API (`GET/PATCH /repos/{owner}/{repo}/secret-scanning/alerts`): **`GET /ci/secret-scanning/alerts`** (state/secretType/validity/repo filters), **`/summary`**, **`POST …/sync`** (live `GITHUB_TOKEN` or `forceSeed`), **`POST …/{id}/resolve`** (reasons: `false_positive|wont_fix|revoked|used_in_tests`), **`…/reopen`**, **`…/link-findings`** (SECRETS findings; never stores secret plaintext) (Flyway **V45**). Completes GHAS trilogy with Dependabot (63) + Code Scanning (65). Settings sync/inbox/resolve. Demo `samples/poc/wave69-secret-scanning-alerts-demo.sh`. Still not GHAS push protection / custom patterns SaaS.

**Wave 70 (shipped):** **GitLab vulnerability findings inbox lite** — mirrors GitLab Project Vulnerabilities API: **`GET /ci/gitlab/vulnerability-findings`** (state/severity/reportType/project filters), **`/summary`**, **`POST …/sync`** (live `GITLAB_TOKEN` or `forceSeed`), **`…/dismiss`** (`acceptable_risk|false_positive|mitigating_control|used_in_tests|not_applicable`), **`…/confirm`**, **`…/resolve`**, **`…/reopen`**, **`…/link-findings`** (Flyway **V46**). Peer to GHAS trilogy. Settings sync/inbox/dismiss. Demo `samples/poc/wave70-gitlab-vulnerability-findings-demo.sh`. Still not GitLab Ultimate Security Dashboard SaaS.

**Wave 71 (shipped):** **Trivy/Checkov IaC ruleset registry lite** — Semgrep Wave 67 parallel for IaC: catalog CRUD (`GET|POST /policies/iac-rulesets`, validate/resolve); bundled `terraform-cis`/`kubernetes-cis`/`cloudformation-cis`/`dockerfile-cis`/`secrets-iac`/`medium-and-above`; application bind/preview (`PUT|GET /applications/{id}/iac-rulesets`); IAC scans honor `options.frameworks`/`checks`/`severity`/`applicationId` → Checkov `--framework|--check|--skip-check|--external-checks-dir` + Trivy `config --severity|--policy` (Flyway **V47**). Settings + Apps buttons. Demo `samples/poc/wave71-iac-ruleset-demo.sh`. Still not Bridgecrew / Prisma Cloud policy SaaS.

**Wave 72 (shipped):** **Sonar Security Hotspots inbox lite** — mirrors SonarQube hotspots search / change_status: **`GET /ci/security-hotspots`** (status/category/probability/project filters), **`/summary`**, **`POST …/sync`** (live `SONAR_TOKEN`+`SONAR_URL`, `fromFindings` SAST derivation, or `forceSeed`), **`…/review`** (`SAFE|FIXED|ACKNOWLEDGED` → `REVIEWED`), **`…/reopen`**, **`…/link-findings`** (Flyway **V48**). Complements quality profiles (Wave 68) + gates. Settings sync/inbox/review. Demo `samples/poc/wave72-security-hotspots-demo.sh`. Still not SonarQube Security Hotspots SaaS.

**Wave 73 (shipped):** **Nuclei template registry lite** — Semgrep/IaC ruleset parallel for DAST: catalog CRUD (`GET|POST /policies/nuclei-templatesets`, validate/resolve); bundled `cves`/`exposures`/`misconfiguration`/`vulnerabilities`/`technologies`/`critical-high`; application bind/preview (`PUT|GET /applications/{id}/nuclei-templatesets`); WEB_APP/NETWORK scans honor `options.nucleiTags`/`tags`/`severities`/`applicationId` → Nuclei `-tags|-t|-severity|-etags|-type` (Flyway **V49**). Settings + Apps buttons. Demo `samples/poc/wave73-nuclei-templateset-demo.sh`. Still not ProjectDiscovery Cloud / nuclei-templates SaaS sync.

**Wave 74 (shipped):** **Sonar Issues inbox lite** — mirrors SonarQube issues search + transitions: **`GET /ci/sonar-issues`** (status/type/severity/project filters), **`/summary`**, **`POST …/sync`** (live `SONAR_TOKEN`+`SONAR_URL`, `fromFindings`, or `forceSeed`), **`…/confirm`**, **`…/resolve`** (`FALSE_POSITIVE|WONTFIX|FIXED|REMOVED`), **`…/reopen`**, **`…/link-findings`** (Flyway **V50**). Types `BUG|VULNERABILITY|CODE_SMELL`. Complements Hotspots (Wave 72) + quality profiles (Wave 68). Settings sync/inbox/resolve. Demo `samples/poc/wave74-sonar-issues-demo.sh`. Still not SonarQube Issues SaaS.

**Wave 75 (shipped):** **OWASP ZAP policy / scan context registry lite** — Nuclei Wave 73 peer for ZAP: catalog CRUD (`GET|POST /policies/zap-policies`, validate/resolve); bundled `baseline-quick`/`baseline-ajax`/`api-openapi`/`full-active`/`ci-strict`/`passive-lean`; application bind/preview (`PUT|GET /applications/{id}/zap-policies`); WEB_APP scans honor `options.zapMode`/`alertThreshold`/`ajaxSpider`/`applicationId` → `zap-baseline.py` `-m|-l|-j|-I|-c|-n|-z` (Flyway **V51**). Settings + Apps buttons. Demo `samples/poc/wave75-zap-policy-demo.sh`. Still not ZAP Hub / full Automation Framework SaaS.

**Wave 76 (shipped):** **OSV.dev batch query cache / feed lite** — Dependency-Track peer for local OSV locality: **`POST /osv/query`**, **`/querybatch`**, **`GET /osv/vulns/{id}`**, **`GET /osv/cache`**, **`/cache/summary`**, **`POST /cache/warmup`**, **`/cache/seed`**, **`/cache/purge`**; Flyway **V52** (`osv_query_cache`, `osv_advisory_cache`). `OsvClient` checks cache before live `api.osv.dev` calls; air-gap uses seed/warmup only; CODE/SBOM scanners share the same path. Settings seed+query/summary. Demo `samples/poc/wave76-osv-feed-cache-demo.sh`. Still not full OSV mirror / DT SaaS feed sync.

**Wave 77 (shipped):** **FOSSA-class license dependency / attribution graph lite** — package↔license graph from CycloneDX `components`/`dependencies` + LICENSE findings: **`GET /licenses/graph`**, **`/graph/query`**, **`/attribution`**, **`POST /graph/rebuild`**, **`/graph/seed`**, **`GET /graph/export`** (CSV); Flyway **V53** (`license_graph_nodes`, `license_graph_edges`) with `depends-on` + `attributed-to` relations and policy compliance status. Settings seed/attribution/rebuild. Demo `samples/poc/wave77-license-attribution-graph-demo.sh`. Still not Mend/FOSSA SaaS license graph.

**Wave 78 (shipped):** **Dependabot multi-org lite** — org catalog above Wave 54 repos: **`GET|PUT|POST|DELETE /remediation/auto-prs/orgs`**, **`POST …/orgs/sync`** (`forceSeed` / `mergeRepos`), **`POST …/preview-by-org`**; config **`orgs_json`** allowlist filters repo targets; ticks emit **`plannedByOrg`**; security-alerts **`?org=`**, summary **`byOrg`**, sync body **`org`/`orgs`** (Flyway **V54** `github_orgs` + `org_login`). Settings sync/preview/alerts-by-org. Demo `samples/poc/wave78-multi-org-auto-prs-demo.sh`. Still not full Dependabot multi-org SaaS / GitHub App install matrix.

**Wave 79 (shipped):** **Jira field catalog + attachment depth lite** — discover/bind layer over Wave 66 maps: **`GET /integrations/jira/field-catalog`**, **`POST …/sync`** (`forceSeed` or live `JIRA_*` `/rest/api/2/field`), **`POST …/field-maps/{id}/bind`**; attachment stubs gain **`downloadCue`**, mime validation, optional checksum / jira attachment id; **`GET …/attachments/{id}`** metadata cue (Flyway **V55**). Settings sync/search/bind. Demo `samples/poc/wave79-jira-field-catalog-demo.sh`. Still not full Jira admin SaaS / binary attachment product.

**Wave 80 (shipped):** **Dependency-Track project catalog sync lite** — remote project list ↔ local app bind ↔ multi-BOM pull: **`GET /integrations/dependency-track/projects`**, **`/summary`**, **`POST …/sync`** (`forceSeed` or live `VULNSCAN_DT_*` `/api/v1/project`), **`POST …/{id}/bind`**, **`POST …/pull-mapped`** (reuses Wave 45 BOM pull; seed BOM when DT unset) (Flyway **V56** `dt_project_catalog`, `dt_sync_runs`). Settings sync/summary/bind+pull. Demo `samples/poc/wave80-dt-project-sync-demo.sh`. Still not full DT SaaS (ACL/teams/notifications/finding bidirectional sync).

### Cut list / Day 31+ (explicit backlog)

| Priority | Item | Why deferred |
|----------|------|--------------|
| P1 | ~~Real Cypher / graph DB~~ | **Optional Neo4j in Wave 35** (SQL graph remains default) |
| P1 | Cloud snapshot create/attach | Operator-mounted RO FS only (safety) |
| P1 | Falcon Identity Protection / live IdP SoD | Heuristic CIEM only |
| P2 | ~~Bidirectional Jira sync webhooks~~ | **Status Wave 17** + **comment/assignee lite Wave 24** + **custom-field maps Wave 66** + **field catalog Wave 79**; full binary attachment product still deferred |
| P2 | ~~Jira field catalog + attachment download cues~~ | **Done in Wave 79** (not full Jira admin / binary upload SaaS) |
| P2 | ~~Historical ASM exposure warehouse~~ | **Lite warehouse Wave 18** + **analytics lite Wave 23** (timeline/CHANGED/prune); commercial long-retention SaaS still deferred |
| P2 | ~~Browser OIDC auth-code UI~~ | **Lite in Wave 21** (authorize + callback → `sso_*`); full IdP product UX still deferred |
| P2 | ~~Non-Java IAST agents~~ | **Wave 35** Node/Python/.NET agents + registry |
| P2 | ~~API-token CRUD / DT portfolio / DD engagement lite~~ | **Done in Wave 30** |
| P2 | ~~YAML quality gates / OpenVEX / findings CSV+bulk+merge~~ | **Done in Wave 31** |
| P2 | ~~Harbor-lite projects + DD Test/Endpoint lite + GH Action~~ | **Done in Wave 31 DevEx** |
| P2 | ~~Prometheus + DT BOM upload + Code Scanning SARIF~~ | **Done in Wave 32** |
| P2 | ~~Webhook HMAC/retries · CIDR allowlist · rate limit · retention · dual-control · tenant export~~ | **Done in Wave 33** |
| P2 | ~~Baselines · rich diff · notification channels · finding comments~~ | **Done in Wave 34** |
| P2 | ~~Quality gate history + baseline drift alerts~~ | **Done in Wave 58** (Sonar-style history/drift lite; not full Sonar SaaS) |
| P2 | ~~Ingress mTLS + Harbor product (robots/repl/GC)~~ | **Done in Wave 35** |
| P3 | ~~Native board PDF renderer~~ | **Done in Wave 20** (minimal text PDF) |
| P3 | ~~OPA/Rego policy-as-code gates~~ | **Done in Wave 36** (opa CLI or builtin semantics) |
| P3 | ~~Dependabot-style auto Fix-PR plan~~ | **Lite in Wave 36** (`/remediation/auto-prs`); **multi-ecosystem schedule Wave 40**; **grouped-PR lite Wave 46**; **multi-repo lite Wave 54**; **multi-org lite Wave 78**; full Dependabot multi-org SaaS still deferred |
| P3 | ~~Dependabot multi-org catalog / preview-by-org / alerts byOrg~~ | **Done in Wave 78** (not GitHub App multi-org SaaS) |
| P3 | ~~Multi-repo auto-PR targets + discover + preview-multi~~ | **Done in Wave 54** |
| P3 | ~~Fix-PR lifecycle status (persist/sync/close-on-merge)~~ | **Done in Wave 60** |
| P3 | ~~Grouped auto-PR preview/history + groupRules~~ | **Done in Wave 46** |
| P3 | ~~Rule health/validate/test + ignore expiry/scope/preview~~ | **Done in Wave 47** |
| P3 | ~~Engagement health/retest + campaign SLA/notify~~ | **Done in Wave 48** |
| P3 | ~~Engagement lifecycle + metrics + checklist~~ | **Done in Wave 56** |
| P3 | ~~Test↔Finding bind + engagement notes~~ | **Done in Wave 61** |
| P3 | ~~Endpoint↔Finding bind + engagement findings report~~ | **Done in Wave 62** |
| P3 | ~~Dependabot security-alerts inbox (sync/dismiss/reopen/link)~~ | **Done in Wave 63** |
| P3 | ~~Harbor CVE allowlist + project webhooks~~ | **Done in Wave 64** |
| P3 | ~~GitHub Code Scanning alerts inbox (sync/dismiss/reopen/link)~~ | **Done in Wave 65** |
| P3 | ~~Jira custom-field maps + sync + attachment stubs~~ | **Done in Wave 66** |
| P3 | ~~Semgrep project ruleset registry (catalog/bind/resolve)~~ | **Done in Wave 67** |
| P3 | ~~Sonar quality profiles lite (activation per language)~~ | **Done in Wave 68** |
| P3 | ~~GitHub Secret Scanning alerts inbox (sync/resolve/reopen/link)~~ | **Done in Wave 69** |
| P3 | ~~GitLab vulnerability findings inbox (sync/dismiss/confirm/resolve)~~ | **Done in Wave 70** |
| P3 | ~~Trivy/Checkov IaC ruleset registry lite~~ | **Done in Wave 71** |
| P3 | ~~Sonar Security Hotspots lite~~ | **Done in Wave 72** |
| P3 | ~~Nuclei template registry lite~~ | **Done in Wave 73** |
| P3 | ~~Sonar Issues inbox lite (bugs/smells)~~ | **Done in Wave 74** |
| P3 | ~~ZAP policy / scan context registry lite~~ | **Done in Wave 75** |
| P3 | ~~OSV.dev batch query cache / feed lite~~ | **Done in Wave 76** (querybatch + advisory cache; not full OSV mirror SaaS) |
| P3 | ~~Registry vuln overview/metrics/by-image/delta/CSV~~ | **Done in Wave 49** |
| P3 | ~~SBOM freshness inventory + stale reeval + compare~~ | **Done in Wave 50** |
| P3 | ~~License summary/violations/evaluate/packages/export~~ | **Done in Wave 51** |
| P3 | ~~FOSSA-class license dependency / attribution graph lite~~ | **Done in Wave 77** (SBOM deps + attribution; not Mend/FOSSA SaaS) |
| P3 | ~~SARIF preview/bundle + GitHub Code Scanning push~~ | **Done in Wave 52** (dry-run default; live gated) |
| P3 | ~~Configurable RiskScorer weights~~ | **Done in Wave 53** (presets/preview/rescore; not full VPR SaaS) |
| P3 | ~~SLA policy CRUD + exception renew/sweep + portfolio health + DD export/retest~~ | **Done in Wave 40** |
| P3 | ~~Watchlists + schedule PUT/run-now~~ | **Done in Wave 41** |
| P3 | ~~SLSA/attestation cues + SBOM freshness + registry CVE trend~~ | **Done in Wave 42** |
| P3 | ~~SLSA provenance verifier lite (DSSE/subject/builder/policy)~~ | **Done in Wave 57** |
| P3 | ~~Bulk reopen + risk explain + assign-rule templates~~ | **Done in Wave 43** |
| P3 | ~~Bitbucket/Gitea decorate + OPA gallery + gate SARIF~~ | **Done in Wave 44** |
| P3 | ~~DT BOM pull + Faraday export + OpenVEX push + CSV license/EPSS/KEV~~ | **Done in Wave 45** |
| P3 | ~~Faraday / Sonar / DefectDojo import + GitLab Component~~ | **Done in Wave 36** |
| P3 | ~~Unified CNAPP limit property wiring into every pack controller~~ | **Done in Wave 16** |
| P3 | Harbor blob registry daemon | Control plane only (Wave 35) |
| P3 | ~~DT analysis policy + project vuln metrics~~ | **Lite in Wave 37** (`/analysis/policy`, `/portfolio/{id}/vulnerabilities`) |
| P3 | ~~DT analysis depth (summary/CVE/component/metrics/trend/evaluate)~~ | **Done in Wave 55** |
| P3 | ~~DT vulnerability analysis state + VEX bridge~~ | **Done in Wave 59** (component×CVE state/response → suppression/OpenVEX) |
| P3 | ~~DT project catalog sync + bind + pull-mapped~~ | **Done in Wave 80** (not full DT SaaS) |
| P3 | Full DT vulnerability analysis SaaS | BOM + OSV + analysis depth + state + project sync lite; finding bidirectional / ACL SaaS still deferred |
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
| 7 | GHAS push protection | **Pre-commit / CI secret gate** mode (fail closed) |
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
