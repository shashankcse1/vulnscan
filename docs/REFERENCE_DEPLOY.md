# Reference deployment acceptance

Reproducible kits under `samples/reference/{manufacturer,mssp,dora-fi}/` for the EU sovereign leadership proof board (Waves 203–279).

## Prerequisites

- VulnScan server running with API key auth
- Optional: `VULNSCAN_TENANT_KEK` (Base64 32-byte) for MSSP envelope demos
- Air-gap mode recommended (`vulnscan.air-gap=true`)

## Run

```bash
export VULNSCAN_URL=http://localhost:8080 VULNSCAN_API_KEY=...
./samples/reference/manufacturer/golden-path.sh
# includes: article hash sync · air-gap trust pin/receipt · 8-step path · isolation · acceptance · share · week-ops-close
# offline capsule verify: ./samples/poc/capsule-verify.sh --local export.json  (needs cryptography)
./samples/reference/mssp/golden-path.sh
./samples/reference/dora-fi/golden-path.sh
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"role":"manufacturer"}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/path/week-ops-close" | jq '.euPath|{wave,shareWave,skipAcceptance,pass,path}'
# optional live close (persists isolation + acceptance + share):
# curl ... -d '{"dryRun":false,"role":"manufacturer"}' .../week-ops-close
curl -sS -H "X-API-Key: $VULNSCAN_API_KEY" "$VULNSCAN_URL/api/v1/compliance/eu/proof" \
  | jq '.euProof|{wave,lastCloseShare,counselPackHref,offlineVerifyCue}'
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":true}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/path/weekly-digest" | jq '.euPath|{wave,weekOpsCloseHint,narrative}'
curl -sS -H "X-API-Key: $VULNSCAN_API_KEY" "$VULNSCAN_URL/api/v1/compliance/eu/proof" | jq .euProof
```

Acceptance API (Wave 213):

```bash
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer","runIsolationDrill":true}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/proof/reference-acceptance" | jq .euProof
```

Evaluator share pack (Wave 220):

```bash
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer","runIsolationDrill":false}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/proof/evaluator-share" | jq .euProof
```

## Acceptance thresholds

See each role’s `expected-thresholds.json`:

| Metric | Manufacturer | MSSP | DORA FI |
|--------|--------------|------|---------|
| Min grade | C | C | B |
| Min score % | 70 | 70 | 80 |
| Max article gaps | 3 | 4 | 2 |
| Air-gap freshness | GREEN | GREEN | GREEN |
| Path completion % | 100 | ≥83 | 100 |
| MSSP isolation | pass | pass | pass |
| Min bindings hashed | 1 | 1 | 1 |
| Portal customers | — | ≥1 | — |
| Require acceptance fresh | yes (≤168h) | yes (≤168h) | yes (≤168h) |
| Require air-gap receipt | yes | — | — |

## Threshold gate (Wave 239)

```bash
curl -sS -H "X-API-Key: $VULNSCAN_API_KEY" \
  "$VULNSCAN_URL/api/v1/compliance/eu/proof/gate?role=manufacturer" | jq .euProof
```

Roles: `manufacturer` | `mssp` | `dora-fi`. Failures list which checks missed acceptance. First acceptance bootstraps when none exists yet.

## QES handoff curls (Wave 214 / proof board)

```bash
# Prepare → mark sent → record return (returnedHash defaults to capsuleHash)
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' "$VULNSCAN_URL/api/v1/compliance/eu/qes-handoff/prepare" | jq .euQesHandoff
ID=$(curl -sS -H "X-API-Key: $VULNSCAN_API_KEY" "$VULNSCAN_URL/api/v1/compliance/eu/qes-handoff?limit=1" \
  | jq -r '.euQesHandoff.items[0].id // empty')
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' -d '{}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/qes-handoff/${ID}/mark-sent" | jq .euQesHandoff
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' -d '{}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/qes-handoff/${ID}/return" | jq .euQesHandoff
# Proof board surfaces the latest pack:
curl -sS -H "X-API-Key: $VULNSCAN_API_KEY" "$VULNSCAN_URL/api/v1/compliance/eu/proof" \
  | jq '.euProof|{qesReturn,airGapReceipt,acceptanceOpen}'
```

## Week-ops close (Wave 256)

```bash
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"role":"manufacturer"}' \
  "$VULNSCAN_URL/api/v1/compliance/eu/path/week-ops-close" | jq .euPath
```

## Closeout loops (Waves 214–223)

| Wave | Kit / API |
|------|-----------|
| 214 | QES `POST …/qes-handoff/{id}/mark-sent` → `…/return` |
| 215 | Offline PEM: `./samples/poc/capsule-verify.sh` |
| 216 | Gate `minBindingsHashed` / `requirePortalCustomers` |
| 217–229 | Week-ops isolation + acceptance freshness |
| 218 | Role kits at manufacturer thickness |
| 219 | `samples/reference/airgap-dual-host/run-dual-host.sh` |
| 220–227 | Evaluator share + `GET …/evaluator-shares` |
| 224 | `samples/reference/mssp/scoped-identity.sh` |
| 228 | `GET /path/status?role=mssp\|dora-fi` next-action cues |
| 231–237 | Journey role UI · proof acceptance freshness · MSSP fail-closed · `--local` verify · kit parity · share QES/receipt · HonestGaps |
| 238–244 | Share history detail · gate acceptance freshness · week-ops QES/share · Settings `--local` tip · deepen VIII · kit parity · docs/demo |
| 245–251 | Share wave unify · proof QES/receipt · gate UI · share age · week-ops ages · journey counsel/QES · docs/demo |
| 252–258 | Acceptance refresh · ops wave labels · proof QES actions · MSSP drill age · week-ops close · threshold parity · docs |
| 259–265 | Live close UI · acceptance dedupe · proof counsel/--local · gate failures export · close path echo · digest close cue · docs |
| 266–272 | Live close API · skipAcceptance history · close reload/deepen · proof subtitle/clipboard · continuous digest hint · kit Wave 264 labels · docs |
| 273–279 | Path-complete → week-ops-close · digest weekOpsCloseHint · proof-page close · durable lastCloseShare · copy/preview polish · kit envelope · docs |
| 280–286 | CVD reporter status · DORA concentration · counsel gap-brief · QES DoC attach · support-period ICS · NIS2 entity registry · capsule custody |
| 287–293 | Counsel i18n · NIS2 Art.21 measures · DORA TLPT/ICT-incident · CRA product-line rollup · week-ops close preview · entity×measures coverage · HonestGaps |
| 294–300 | Kubescape/KICS/Gatekeeper evaluate lite · Falco NIS2 early-warning · CRA SBOM freshness gate · Cosign DoC bind · HonestGaps · OSS vs Wiz/Falcon niche |
| 301–307 | Prowler evaluate · Prowler→DORA concentration · SARIF merge board + EU tags · sovereign offline pack · EU evidence CI gate · HonestGaps |
| 308–314 | Prowler→Art.21 · SARIF counsel/authority excerpt · GitLab EU gate + SARIF EU tags · Trivy/Grype evaluate · portal SBOM freshness · week-ops digest embeds · HonestGaps |
| 315–321 | Checkov/Semgrep→Art.13 · kube-bench→Art.21 · evidence-gate SARIF tags · Cosign/Syft attest · SARIF DefectDojo + MSSP counsel share · HonestGaps |
| 322–328 | Trivy/Grype→Art.20 · Gatekeeper/Kyverno→Art.21 · Hadolint/Dockle→Art.13 · HonestGaps |

```bash
./samples/poc/wave214-223-eu-leadership-closeout-demo.sh
./samples/poc/wave224-230-eu-leadership-polish-demo.sh
./samples/poc/wave231-237-eu-leadership-hardening-demo.sh
./samples/poc/wave238-244-eu-leadership-polish-demo.sh
./samples/poc/wave245-251-eu-leadership-polish-demo.sh
./samples/poc/wave252-258-eu-leadership-polish-demo.sh
./samples/poc/wave259-265-eu-leadership-polish-demo.sh
./samples/poc/wave266-272-eu-leadership-polish-demo.sh
./samples/poc/wave273-279-eu-leadership-polish-demo.sh
./samples/poc/wave280-286-eu-niche-ops-demo.sh
./samples/poc/wave287-293-eu-niche-leadership-demo.sh
./samples/poc/wave294-300-eu-oss-bridge-demo.sh
./samples/poc/wave301-307-eu-oss-evidence-bridge-demo.sh
./samples/poc/wave308-314-eu-oss-evidence-deepen-demo.sh
./samples/poc/wave315-321-eu-oss-evidence-deepen2-demo.sh
./samples/poc/wave322-328-eu-oss-evidence-deepen3-demo.sh
./samples/poc/wave329-335-eu-oss-evidence-deepen4-demo.sh
./samples/poc/wave336-342-eu-oss-evidence-deepen5-demo.sh
./samples/poc/wave343-349-aspm-parity-phase0-demo.sh
./samples/poc/wave350-356-sbom-sca-phase1-demo.sh
./samples/poc/wave357-363-sbom-sca-phase1b-demo.sh
./samples/poc/wave364-370-supply-chain-phase2-demo.sh
```

## OSS vs Wiz/Falcon niche

VulnScan orchestrates OSS sensors (Trivy, Grype, Semgrep, Kubescape, KICS, Gatekeeper/Kyverno, Falco, Syft, Cosign) into EU evidence (CRA/NIS2/DORA) — **not** Wiz/Falcon/Prisma CNAPP SaaS pixel parity. Evaluate-lite endpoints produce catalog-heuristic findings and evidence cues for dossiers and authority packs without requiring live cluster scans, admission webhooks, or national CSIRT portals.

## EU OSS bridge pack (Waves 294–300)

Operator demo for Kubescape/KICS/Gatekeeper evaluate lite, Falco NIS2 early-warning, CRA SBOM freshness gate, and Cosign DoC bind:

```bash
./samples/poc/wave294-300-eu-oss-bridge-demo.sh
```

Hard skips unchanged: ENISA live filing, eIDAS/HSM/Rekor, Wiz/Falcon SaaS clone, cloud snapshot create, SOAR.

## EU OSS evidence bridge pack (Waves 301–307)

```bash
./samples/poc/wave301-307-eu-oss-evidence-bridge-demo.sh
```

Prowler evaluate + DORA concentration bridge, SARIF merge board with EU article tags, sovereign Trivy/Grype+counsel offline pack, CRA/NIS2 evidence CI gate.

## EU OSS evidence deepen pack (Waves 308–314)

```bash
./samples/poc/wave308-314-eu-oss-evidence-deepen-demo.sh
```

Prowler→NIS2 Art.21 bridge, SARIF counsel/authority excerpts, GitLab EU evidence-gate sample + gate SARIF EU tags, Trivy/Grype evaluate lite, public portal SBOM freshness cue, week-ops digest SARIF/evidence-gate embeds.

## EU OSS evidence deepen II pack (Waves 315–321)

```bash
./samples/poc/wave315-321-eu-oss-evidence-deepen2-demo.sh
```

Checkov/Semgrep→CRA Art.13, kube-bench→NIS2 Art.21, evidence-gate SARIF tag dimension, Cosign/Syft evaluate + SBOM attest, SARIF DefectDojo-style export + MSSP counsel share.

## EU OSS evidence deepen III pack (Waves 322–328)

```bash
./samples/poc/wave322-328-eu-oss-evidence-deepen3-demo.sh
```

Trivy/Grype→CRA Art.20 SBOM obligations, Gatekeeper/Kyverno→NIS2 Art.21, Hadolint/Dockle→CRA Art.13 design tags.

## EU OSS evidence deepen IV pack (Waves 329–335)

```bash
./samples/poc/wave329-335-eu-oss-evidence-deepen4-demo.sh
```

Terrascan/tfsec/Gitleaks/TruffleHog→CRA Art.13, evidence-gate Art.20/SCA fail dimension, Nuclei→NIS2 Art.23 early-warning.

## EU OSS evidence deepen V pack (Waves 336–342)

```bash
./samples/poc/wave336-342-eu-oss-evidence-deepen5-demo.sh
```

kube-hunter/osquery/Falco→NIS2 Art.21, Wazuh→Art.23 early-warning, evidence-gate Art.21 fail dimension, OpenVEX→CRA Art.20.

## ASPM parity Phase 0 (Waves 343–349)

```bash
./samples/poc/wave343-349-aspm-parity-phase0-demo.sh
```

Auto-resolve on reimport, accepted-risk expiry+reopen, branch/version scoped findings, OpenVEX author-from-finding, SBOM delta alerts, import parser SPI (10 formats). HonestGaps: `FINDING_AUTO_RESOLVE_LITE`, `ACCEPTED_RISK_EXPIRY_LITE`, `BRANCH_SCOPED_FINDINGS_LITE`, `OPENVEX_AUTHOR_LITE`, `SBOM_DELTA_ALERT_LITE`, `IMPORT_PARSER_SPI_LITE`.

## SBOM/SCA Phase 1 (Waves 350–356)

```bash
./samples/poc/wave350-356-sbom-sca-phase1-demo.sh
```

BOM inventory + SPDX export, VDR export, CSAF VEX I/O, hash integrity, component policy CEL-lite, finding blast-radius, evidence-gate `failOn:["SBOM","VEX"]`. HonestGaps: `BOM_INVENTORY_SPDX_LITE`, `VDR_EXPORT_LITE`, `CSAF_VEX_IO_LITE`, `SBOM_HASH_INTEGRITY_LITE`, `COMPONENT_POLICY_CEL_LITE`, `FINDING_BLAST_SBOM_VEX_GATE_LITE`.

## SBOM/SCA Phase 1b (Waves 357–363)

```bash
./samples/poc/wave357-363-sbom-sca-phase1b-demo.sh
```

License groups, SPDX↔CycloneDX convert, freshness SLO, multi-feed provenance, SBOM explorer, evidence-gate `failOn:["LICENSE"]`. HonestGaps: `LICENSE_GROUPS_LITE`, `SPDX_CDX_CONVERT_LITE`, `SBOM_FRESHNESS_SLO_LITE`, `MULTI_FEED_PROVENANCE_LITE`, `SBOM_EXPLORER_LITE`, `EU_GATE_LICENSE_LITE`.

## Supply-chain Phase 2 (Waves 364–370)

```bash
./samples/poc/wave364-370-supply-chain-phase2-demo.sh
```

GUAC-lite collector, OpenSSF Scorecard, AllStar policy bridge, SLSA level tracker, attestation store lab, release checklist (+ air-gap verify cues). HonestGaps: `GUAC_COLLECTOR_LITE`, `OPENSF_SCORECARD_LITE`, `ALLSTAR_POLICY_LITE`, `SLSA_LEVEL_TRACKER_LITE`, `ATTESTATION_STORE_LAB_LITE`, `RELEASE_CHECKLIST_LITE`.

## Supply-chain Phase 2b (Waves 371–377)

```bash
./samples/poc/wave371-377-supply-chain-phase2b-demo.sh
```

Chainguard→Art.13 board, zizmor GHA evaluate, attack-path canvas, Scorecard→Art.13 evidence, GUAC blast-radius, evidence-gate `failOn:["SCORECARD","SLSA","RELEASE"]`. HonestGaps: `CHAINGUARD_ART13_BOARD_LITE`, `ZIZMOR_GHA_EVAL_LITE`, `ATTACK_PATH_CANVAS_LITE`, `SCORECARD_ART13_EVIDENCE_LITE`, `GUAC_BLAST_RADIUS_LITE`, `EU_GATE_SCORECARD_SLSA_RELEASE_LITE`.

## CSPM Phase 3 (Waves 378–391)

```bash
./samples/poc/wave378-391-cspm-phase3-demo.sh
```

Scout Suite, Steampipe queries, OpenSCAP ingest, Prowler/Kubescape LIVE deepen, asset timeline, ASM exposure watch, toxic-combo library, CIS/NIST/NIS2 control map, admission report-only collector, CSPM evidence board, attack-path CSPM export, evidence-gate `failOn:["CSPM","KSPM"]`. HonestGaps: `SCOUTSUITE_EVAL_LITE`, `STEAMPIPE_QUERY_LITE`, `OPENSCAP_INGEST_LITE`, `PROWLER_LIVE_EVAL_LITE`, `KUBESCAPE_LIVE_EVAL_LITE`, `CLOUD_ASSET_TIMELINE_LITE`, `ASM_EXPOSURE_WATCH_LITE`, `TOXIC_COMBO_LIBRARY_LITE`, `CSPM_CONTROL_MAP_LITE`, `ADMISSION_REPORT_COLLECTOR_LITE`, `CSPM_EVIDENCE_BOARD_LITE`, `ATTACK_PATH_CSPM_EXPORT_LITE`, `EU_GATE_CSPM_KSPM_LITE`.

## Runtime Phase 4 (Waves 392–405)

```bash
./samples/poc/wave392-405-runtime-phase4-demo.sh
```

Wazuh→Art.21, Falco CI gate, osquery job queue, join scores, kill-chain, eBPF ingest contract, container drift, suppression→ASPM, STIX export, ATT&CK heatmap, incident timeline, runtime evidence board, evidence-gate `failOn:["RUNTIME","CDR","FALCO"]`, CDR playbook templates. HonestGaps: `WAZUH_EVAL_ART21_LITE` … `RUNTIME_PLAYBOOK_TEMPLATES_LITE`, `EU_GATE_RUNTIME_CDR_LITE`.

## CI/DX Phase 5 (Waves 406–419)

```bash
./samples/poc/wave406-419-ci-dx-phase5-demo.sh
```

GH Actions/GitLab pipeline plan, PR annotate, path-owners, SCA cache, policy packs, break-glass, Fix-PR metrics, SCA reachability deepen, push-protection forge, DX SDK status, webhook outbox, CI/DX evidence board, evidence-gate `failOn:["CI","DX","PIPELINE"]`. HonestGaps: `CI_PIPELINE_PLAN_LITE` … `EU_GATE_CI_DX_PIPELINE_LITE`.

## EU productization Phase 6 (Waves 420–433)

```bash
./samples/poc/wave420-433-eu-productization-phase6-demo.sh
```

Evidence completeness scorer + wizard, CRA Art.11 binder, DORA TLPT campaigns, NIS2 CSIRT templates, auditor replay pack, counsel i18n completeness, MSSP PDF white-label, authority eDelivery sim, manufacturer portal board, multi-entity rollup, productization evidence board, evidence-gate `failOn:["DOC","PORTAL","AUTHORITY","TLPT"]`. HonestGaps: `EU_EVIDENCE_COMPLETENESS_LITE` … `EU_GATE_DOC_PORTAL_AUTHORITY_TLPT_LITE`.

## Scale & polish Phase 7 (Waves 434–447)

```bash
./samples/poc/wave434-447-scale-polish-phase7-demo.sh
```

Findings scale suite, keyset/batch, tenant backup/restore automation, multi-region health, Excel + CodeCharta exports, Slack/Teams digest deepen, finding notes, Faraday import deepen, list SLO, scale/polish board, evidence-gate `failOn:["SCALE","BACKUP","HEALTH","EXPORT"]`. HonestGaps: `FINDINGS_SCALE_SUITE_LITE` … `EU_GATE_SCALE_BACKUP_HEALTH_EXPORT_LITE`.

## Operator platform Phase 8 (Waves 448–461)

```bash
./samples/poc/wave448-461-operator-platform-phase8-demo.sh
```

Reference kit self-check, air-gap kit completeness, audit log export, Prometheus catalog, rate-limit board, tenant isolation probe, capsule verify-batch deepen, golden-path SLA, week-ops calendar, policy pack drift, finding dedupe deepen, operator board, evidence-gate `failOn:["OPS","AIRGAP","ISOLATION","METRICS"]`. HonestGaps: `REFERENCE_KIT_SELF_CHECK_LITE` … `EU_GATE_OPS_AIRGAP_ISOLATION_METRICS_LITE`.

## Integration health Phase 9 (Waves 462–475)

```bash
./samples/poc/wave462-475-integration-health-phase9-demo.sh
```

Connector health, evidence retention, capability matrix, DR runbook, secrets rotation, RBAC matrix, config drift, self-scan CVE board, shipped OSS licenses, support bundle, upgrade readiness, integration health board, evidence-gate `failOn:["CONNECTOR","RETENTION","RBAC","UPGRADE"]`. HonestGaps: `CONNECTOR_HEALTH_BOARD_LITE` … `EU_GATE_CONNECTOR_RETENTION_RBAC_UPGRADE_LITE`.

## EU Sovereign Trust Phase 10 (Waves 476–489)

```bash
./samples/poc/wave476-489-eu-sovereign-trust-phase10-demo.sh
```

Data residency, transfer-impact checklist, soft-boundary attest, backup custody, webhook delivery SLO, import parser coverage, ASPM correlation, portal artifact freshness, entity residency rollup, evaluator RFP pack, sovereign scorecard bridge, sovereign trust board, evidence-gate `failOn:["RESIDENCY","BOUNDARY","WEBHOOK","ASPM"]`. HonestGaps: `DATA_RESIDENCY_POLICY_LITE` … `EU_GATE_RESIDENCY_BOUNDARY_WEBHOOK_ASPM_LITE`.

## EU Continuous Assurance Phase 11 (Waves 490–503)

```bash
./samples/poc/wave490-503-eu-continuous-assurance-phase11-demo.sh
```

Assurance pulse, SLA board, counsel/QES/authority/auditor handoff packs, readiness trends, manufacturer continuous portal, article↔counsel bridge, golden-path assurance, capsule handoff verify, continuous assurance board, evidence-gate `failOn:["ASSURANCE","COUNSEL","HANDOFF","TREND"]`. HonestGaps: `CONTINUOUS_ASSURANCE_PULSE_LITE` … `EU_GATE_ASSURANCE_COUNSEL_HANDOFF_TREND_LITE`.

## CRA Manufacturer Continuity Phase 12 (Waves 504–517)

```bash
./samples/poc/wave504-517-cra-manufacturer-phase12-demo.sh
```

Art.13 checklist, Art.11 calendar, support countdown, product class taxonomy, DoC locale/revision, CVD intake/embargo, Art.14 publish, Art.21 templates, manufacturer RACI, CRA manufacturer board, evidence-gate `failOn:["ART13","CVD","DOCSHELL","SUPPORT"]` (maps E0001–E0015). HonestGaps: `CRA_ART13_CHECKLIST_LITE` … `EU_GATE_ART13_CVD_DOCSHELL_SUPPORT_LITE`.

## Enhancement backlog catalog Phase 13 (Waves 518–531)

```bash
./samples/poc/wave518-531-enhancement-backlog-catalog-phase13-demo.sh
```

Activates all **8000** niche enhancements from `enhancements-1000.json` as evaluable lite cues (sync/evaluate/range/domains/priority/progress/activate/gaps/CI/board). Gate `failOn:["ENH"]` (API wave **530**; Phase 15 catalog waves 727–740). Wave-2 backlog: `docs/ENHANCEMENTS_8000.md (and ENHANCEMENTS_2000.md)` (E1001–E3000). Phase 25 Runtime/CDR continuity: gate `failOn:["WAZUH","OSQUERY","ATTCK","DRIFT"]`. Phase 24 CSPM/KSPM continuity: gate `failOn:["SCOUT","STEAM","TOXIC","ADMITR"]`. Phase 23 Supply-chain continuity: gate `failOn:["GUAC","BLAST","ALLSTAR","ZIZMOR"]`. Phase 22 SBOM/VEX continuity: gate `failOn:["BOMINV","VDR","CSAF","CELIC"]`. Phase 21 ASPM finding lifecycle: gate `failOn:["TRIAGE","DEDUPE","OWNR","FSLA"]`. Phase 20 Sovereign continuity: gate `failOn:["LOCALITY","SCHREMS","EGRESS","OFFFEED"]`. Phase 19 DORA ICT continuity: gate `failOn:["ICTREG","TPP","MAJOR","RESIL"]`. Phase 18 NIS2 entity continuity: gate `failOn:["CLASSIF","ART23","CSIRT","XBORDER"]`. Phase 17 EVAL_BUYER: competitive/diligence/ROI/PoC/GA + gate `failOn:["EVAL","BUYER"]`. Batch enhance-all: `POST /api/v1/enhancements/batch/enhance-all` (Wave 1303). Master index: `docs/ENHANCEMENTS_ALL.md` (all lists complete). Dedicated deepen loop via `scripts/ship_enhancement_batch.py` + `docs/ENHANCEMENTS_PROGRESS.json`. HonestGaps: `ENHANCEMENT_BACKLOG_CATALOG_LITE` … `ENHANCEMENT_BACKLOG_WAVE2_LITE / WAVE3_LITE / WAVE4_5K_LITE` … `EU_GATE_ENH_LITE`. Demo: `samples/poc/wave833-846-enhancement-backlog-catalog-phase16-demo.sh`.

## EU niche ops (Waves 280–286)

Operator demo for CRA CVD tracking, DORA concentration board, counsel gap-brief, QES DoC attach cues, support-period ICS, NIS2 entity registry, and capsule custody chain:

```bash
./samples/poc/wave280-286-eu-niche-ops-demo.sh
```

## EU niche leadership (Waves 287–293)

Operator demo for counsel i18n, NIS2 Art.21 measures, DORA TLPT/ICT-incident packs, CRA product-line rollup, scheduled week-ops close preview, and entity×measures coverage:

```bash
./samples/poc/wave287-293-eu-niche-leadership-demo.sh
```

Hard skips unchanged: ENISA live filing, eIDAS/HSM/Rekor, notified-body, full MSSP SaaS/TDE, commercial CNAPP SaaS pixel-parity, Magic Quadrant claims, SOAR.

Continuity pack usage (Phases 17–24): `docs/CONTINUITY_USAGE.md`.

## Dual-host air-gap (Wave 219)

```bash
STAGING_URL=$VULNSCAN_URL ./samples/reference/airgap-dual-host/run-dual-host.sh
```

Non-allowlisted `keyId` must fail closed.

## Proof ops (Waves 204–207)

```bash
./samples/poc/wave204-208-eu-leadership-proof-ops-demo.sh
```

## Evaluator share-out (anonymized)

```bash
curl -sS -X POST -H "X-API-Key: $VULNSCAN_API_KEY" \
  "$VULNSCAN_URL/api/v1/compliance/eu/path/reference-export" | jq .euPath
```

Redacts tenant/org UUIDs and emails. Not a certification.

## GTM track (external)

Close one manufacturer, one MSSP, and one DORA entity design-partner; publish anonymized case studies from Wave 202/220 packs; counsel-review `policies/eu-counsel/`.

Hard skips remain: ENISA live filing, eIDAS/HSM/Rekor, notified-body product, full MSSP SaaS/TDE, Wiz/Falcon SaaS, Harbor blob daemon, Gartner MQ claims.
