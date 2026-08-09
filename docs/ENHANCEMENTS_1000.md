# VulnScan — 1000 niche value enhancements

Append-only backlog of **implementable** enhancements that deepen VulnScan's niche
(self-hosted EU CRA/NIS2/DORA evidence control plane over OSS sensors).

**Not in scope as product claims (hard skips):** ENISA live filing, eIDAS/HSM/Rekor product,
Harbor blob daemon, MSSP TDE SaaS, Wiz/Falcon pixel-parity, notified-body certification,
Gartner MQ placement, SOAR engine, cloud snapshot create/attach, Falcon Identity SoD,
live admission webhook product, Falco daemon product, GHAS Advanced Security clone.

**Count:** 1000 · **Domains:** 20 × 50 · Generated for planning after Wave 503.

**All-lists status:** COMPLETE — **8000/8000** catalog + dedicated + batch enhance-all.

**Loop progress:** catalog expanding to E2000 · dedicated next from PROGRESS.json.

**Phase 12 progress:** E0001–E0015 shipped as Waves 504–517 (`wave504-517-cra-manufacturer-phase12-demo.sh`).

**Phase 13 catalog:** All **E0001–E1000** evaluable via Waves 518–531 (`wave518-531-enhancement-backlog-catalog-phase13-demo.sh`, gate `ENH`).

**Completion (wave-1):** E0001–E1000 catalog + dedicated deepen done. **Wave-2:** see `docs/ENHANCEMENTS_2000.md` (E1001–E2000).

**Loop:** every 12m runs `scripts/ship_enhancement_batch.py --count 3` for dedicated deepen; tracker `docs/ENHANCEMENTS_PROGRESS.json`.

| Pri | Meaning |
|-----|---------|
| P0 | Highest niche/buyer leverage |
| P1 | Strong competitive or EU deepen |
| P2 | Polish / scale / parity depth |

| Effort | Meaning |
|--------|---------|
| S | ~1 wave lite pack piece |
| M | multi-endpoint pack slice |
| L | multi-wave theme |

## EU CRA manufacturer evidence (`EU_CRA`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0001 | P0 | S | EU-moat | Art.13 essential-requirements checklist generator per product SKU |
| E0002 | P0 | M | EU-moat | Art.11 manufacturer obligation calendar with ICS export |
| E0003 | P0 | L | EU-moat | Support-period countdown board with portal badge sync |
| E0004 | P0 | S | EU-moat | CRA product class taxonomy (default / important / critical) cue pack |
| E0005 | P0 | M | EU-moat | DoC multi-language shell (DE/FR/NL/ES/IT) without eIDAS claim |
| E0006 | P0 | L | EU-moat | DoC revision diff with hash chain for auditor replay |
| E0007 | P0 | S | EU-moat | CVD intake form → finding link with SLA clocks |
| E0008 | P0 | M | EU-moat | CVD coordinated disclosure embargo timer cues |
| E0009 | P0 | L | EU-moat | Security update publish checklist for CRA Art.14 cues |
| E0010 | P0 | S | EU-moat | Vulnerability handling policy template library (Art.21) |
| E0011 | P0 | M | EU-moat | Manufacturer contact registry with role RACI cues |
| E0012 | P0 | L | EU-moat | CRA conformity assessment route selector (self vs NB handoff checklist only) |
| E0013 | P0 | S | EU-moat | Notified-body document checklist (docs only, no cert claim) |
| E0014 | P0 | M | EU-moat | EU declaration annex auto-fill from SBOM inventory cues |
| E0015 | P0 | L | EU-moat | Product family rollup of CRA readiness scores |
| E0016 | P1 | S | EU-moat | CRA residual risk statement authoring workflow |
| E0017 | P1 | M | EU-moat | End-of-support sunset notice generator for customers |
| E0018 | P1 | L | EU-moat | CRA incident report crosswalk to NIS2 Art.23 timeline |
| E0019 | P1 | S | EU-moat | Lab signatory queue with dual-control approve cues |
| E0020 | P1 | M | EU-moat | CRA evidence completeness blocking CI dimension harden |
| E0021 | P1 | L | EU-moat | Manufacturer FAQ pack for buyer diligence questionnaires |
| E0022 | P1 | S | EU-moat | CRA vs RED/EMC overlap matrix for connected devices |
| E0023 | P1 | M | EU-moat | Industrial/OT CRA profile pack (ICS-aware cues) |
| E0024 | P1 | L | EU-moat | Consumer IoT CRA profile pack (EN 303 645 bridge) |
| E0025 | P1 | S | EU-moat | CRA free-text obligation tracker with due dates |
| E0026 | P1 | M | EU-moat | Product SBOM publication cadence planner |
| E0027 | P1 | L | EU-moat | CRA market surveillance response pack template |
| E0028 | P1 | S | EU-moat | Recall/withdraw decision tree cues (ops only) |
| E0029 | P1 | M | EU-moat | CRA training attestation log for manufacturer staff |
| E0030 | P1 | L | EU-moat | Third-party component CRA obligation inheritance cues |
| E0031 | P1 | S | EU-moat | CRA dossier ZIP with deterministic ordering |
| E0032 | P1 | M | EU-moat | Art.20 SBOM machine-readable publish dry-run |
| E0033 | P1 | L | EU-moat | CRA change-control board for security patches |
| E0034 | P1 | S | EU-moat | Manufacturer subcontractors security clause library |
| E0035 | P1 | M | EU-moat | CRA KPI dashboard (time-to-patch, CVD SLA) |
| E0036 | P2 | L | EU-moat | EU language pack for customer security notices |
| E0037 | P2 | S | EU-moat | CRA product registration number registry (local) |
| E0038 | P2 | M | EU-moat | DoC QR code to public portal meta (offline-capable) |
| E0039 | P2 | L | EU-moat | CRA risk class change impact analyzer |
| E0040 | P2 | S | EU-moat | Secure-by-design checklist library versioned |
| E0041 | P2 | M | EU-moat | CRA annex evidence auto-attach from scan families |
| E0042 | P2 | L | EU-moat | Manufacturer pen-test evidence binder index |
| E0043 | P2 | S | EU-moat | CRA software bill of materials freshness badge API |
| E0044 | P2 | M | EU-moat | User documentation security section generator |
| E0045 | P2 | L | EU-moat | CRA conformity statement for updates-only releases |
| E0046 | P2 | S | EU-moat | Legacy product CRA gap assessment wizard |
| E0047 | P2 | M | EU-moat | CRA OEM/white-label responsibility split matrix |
| E0048 | P2 | L | EU-moat | Import CRA obligations from Excel questionnaire |
| E0049 | P2 | S | EU-moat | Export CRA readiness to counsel markdown pack |
| E0050 | P2 | M | EU-moat | CRA weekly ops standup brief auto-compose |

## EU NIS2 entity & authority (`EU_NIS2`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0051 | P0 | S | EU-moat | Essential vs important entity classifier wizard |
| E0052 | P0 | M | EU-moat | NIS2 entity registry multi-country locale pack |
| E0053 | P0 | L | EU-moat | Art.21 measures maturity scorecard deepen |
| E0054 | P0 | S | EU-moat | Art.23 early-warning / notification / final-report SLA heatmaps |
| E0055 | P0 | M | EU-moat | Competent authority pack locale templates (20+ MS) |
| E0056 | P0 | L | EU-moat | CSIRT contact directory import (offline CSV) |
| E0057 | P0 | S | EU-moat | Supply-chain security measures evidence binder |
| E0058 | P0 | M | EU-moat | NIS2 board reporting PDF white-label (no TDE) |
| E0059 | P0 | L | EU-moat | Cross-border entity group rollup |
| E0060 | P0 | S | EU-moat | NIS2 incident tabletop scenario library |
| E0061 | P0 | M | EU-moat | Sector-specific measure packs (energy/health/digital) |
| E0062 | P0 | L | EU-moat | NIS2 risk assessment questionnaire engine |
| E0063 | P0 | S | EU-moat | Management body accountability attestation log |
| E0064 | P0 | M | EU-moat | NIS2 audit preparation checklist with owners |
| E0065 | P0 | L | EU-moat | Significant incident criteria decision tree |
| E0066 | P1 | S | EU-moat | NIS2 vs DORA overlap resolver for financial entities |
| E0067 | P1 | M | EU-moat | NIS2 vs CRA overlap for manufacturers that are entities |
| E0068 | P1 | L | EU-moat | Entity registration change history audit |
| E0069 | P1 | S | EU-moat | NIS2 policy document version control cues |
| E0070 | P1 | M | EU-moat | Outsourcing register with criticality tags |
| E0071 | P1 | L | EU-moat | NIS2 training completion evidence importer |
| E0072 | P1 | S | EU-moat | Penetration test evidence index for Art.21 |
| E0073 | P1 | M | EU-moat | Business continuity plan link to evidence capsules |
| E0074 | P1 | L | EU-moat | Cryptography policy cue pack (no HSM product) |
| E0075 | P1 | S | EU-moat | Access control measure evidence collectors |
| E0076 | P1 | M | EU-moat | Vulnerability handling measure ↔ ASPM bridge |
| E0077 | P1 | L | EU-moat | NIS2 multi-entity counsel gap-brief merge |
| E0078 | P1 | S | EU-moat | Authority notification dry-run with redaction profiles |
| E0079 | P1 | M | EU-moat | NIS2 KPI: MTTN (mean time to notify) board |
| E0080 | P1 | L | EU-moat | Entity asset inventory completeness scorer |
| E0081 | P1 | S | EU-moat | NIS2 essential services mapping pack |
| E0082 | P1 | M | EU-moat | Incident lessons-learned template library |
| E0083 | P1 | L | EU-moat | NIS2 supervisory dialogue prep pack |
| E0084 | P1 | S | EU-moat | National transposition note library (lite) |
| E0085 | P1 | M | EU-moat | NIS2 third-party ICT risk questionnaire |
| E0086 | P2 | L | EU-moat | Entity contact on-call roster ICS export |
| E0087 | P2 | S | EU-moat | NIS2 evidence retention schedule per article |
| E0088 | P2 | M | EU-moat | Coordinated vulnerability disclosure policy pack |
| E0089 | P2 | L | EU-moat | NIS2 gap-to-roadmap auto planner |
| E0090 | P2 | S | EU-moat | Sector CERT collaboration pack templates |
| E0091 | P2 | M | EU-moat | NIS2 annual statement of applicability cues |
| E0092 | P2 | L | EU-moat | Multi-language incident summary generator |
| E0093 | P2 | S | EU-moat | NIS2 control testing sampling planner |
| E0094 | P2 | M | EU-moat | Entity merger/acquisition NIS2 impact cue |
| E0095 | P2 | L | EU-moat | NIS2 cloud usage register with residency tags |
| E0096 | P2 | S | EU-moat | DNS/email hardening measure evidence cues |
| E0097 | P2 | M | EU-moat | NIS2 tabletop after-action report generator |
| E0098 | P2 | L | EU-moat | Authority Q&A tracker with due dates |
| E0099 | P2 | S | EU-moat | NIS2 continuous monitoring pulse (non-SOAR) |
| E0100 | P2 | M | EU-moat | Export NIS2 readiness for board pack PPTX cues |

## EU DORA ICT risk & TLPT (`EU_DORA`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0101 | P0 | S | EU-moat | DORA ICT risk register deepen with ownership |
| E0102 | P0 | M | EU-moat | TLPT scope planner with evidence binder |
| E0103 | P0 | L | EU-moat | TLPT purple-team findings import bridge |
| E0104 | P0 | S | EU-moat | ICT third-party register concentration board harden |
| E0105 | P0 | M | EU-moat | Critical ICT third-party exit strategy checklist |
| E0106 | P0 | L | EU-moat | DORA incident classification decision tree |
| E0107 | P0 | S | EU-moat | DORA major ICT-related incident reporting pack |
| E0108 | P0 | M | EU-moat | Digital operational resilience testing calendar |
| E0109 | P0 | L | EU-moat | Threat-led penetration testing readiness scorer |
| E0110 | P0 | S | EU-moat | ICT asset inventory ↔ finding join deepen |
| E0111 | P0 | M | EU-moat | DORA information register export (CSV/JSON) |
| E0112 | P0 | L | EU-moat | Outsourcing arrangement contract clause library |
| E0113 | P0 | S | EU-moat | DORA multi-entity financial group rollup |
| E0114 | P0 | M | EU-moat | ICT change management evidence collectors |
| E0115 | P0 | L | EU-moat | DORA business impact analysis template pack |
| E0116 | P1 | S | EU-moat | Resilience testing results capsule verify |
| E0117 | P1 | M | EU-moat | DORA ICT project risk gate for releases |
| E0118 | P1 | L | EU-moat | Third-party concentration heatmap by vendor |
| E0119 | P1 | S | EU-moat | DORA vs NIS2 dual-entity compliance bridge |
| E0120 | P1 | M | EU-moat | ICT service mapping to critical functions |
| E0121 | P1 | L | EU-moat | DORA supervisory RoI pack locale deepen |
| E0122 | P1 | S | EU-moat | Advanced testing (TLPT) findings correlation |
| E0123 | P1 | M | EU-moat | DORA board risk appetite statement cues |
| E0124 | P1 | L | EU-moat | ICT incident root-cause taxonomy pack |
| E0125 | P1 | S | EU-moat | DORA continuous monitoring indicators board |
| E0126 | P1 | M | EU-moat | Cloud concentration risk calculator cues |
| E0127 | P1 | L | EU-moat | DORA register of information validation rules |
| E0128 | P1 | S | EU-moat | ICT third-party audit rights checklist |
| E0129 | P1 | M | EU-moat | DORA tabletop exercise scenario library |
| E0130 | P1 | L | EU-moat | Payment/financial sector profile packs |
| E0131 | P1 | S | EU-moat | DORA ICT security awareness evidence log |
| E0132 | P1 | M | EU-moat | Resilience testing tool coverage matrix |
| E0133 | P1 | L | EU-moat | DORA major incident timeline builder |
| E0134 | P1 | S | EU-moat | ICT risk control effectiveness scoring |
| E0135 | P1 | M | EU-moat | DORA outsourcing notification draft cues |
| E0136 | P2 | L | EU-moat | Critical function RTO/RPO evidence board |
| E0137 | P2 | S | EU-moat | DORA ICT asset criticality classifier |
| E0138 | P2 | M | EU-moat | Third-party subcontracting transparency pack |
| E0139 | P2 | L | EU-moat | DORA annual resilience report outline |
| E0140 | P2 | S | EU-moat | ICT change freeze calendar with exceptions |
| E0141 | P2 | M | EU-moat | DORA vulnerability management SLA board |
| E0142 | P2 | L | EU-moat | Threat intelligence ingest cue (STIX lite) |
| E0143 | P2 | S | EU-moat | DORA ICT governance RACI matrix export |
| E0144 | P2 | M | EU-moat | Cross-border financial group evidence merge |
| E0145 | P2 | L | EU-moat | DORA register completeness CI gate dimension |
| E0146 | P2 | S | EU-moat | ICT legacy system risk flagger |
| E0147 | P2 | M | EU-moat | DORA testing remediation tracking board |
| E0148 | P2 | L | EU-moat | Supervisory dialogue Q&A binder |
| E0149 | P2 | S | EU-moat | DORA KPI pack for CRO dashboards |
| E0150 | P2 | M | EU-moat | Export DORA pack to counsel i18n markdown |

## Sovereign / air-gap / residency (`SOVEREIGN`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0151 | P0 | S | EU-moat | Data residency policy DSL with region allowlists |
| E0152 | P0 | M | EU-moat | Transfer-impact assessment wizard deepen |
| E0153 | P0 | L | EU-moat | Schrems-style checklist versioning |
| E0154 | P0 | S | EU-moat | EU-only object storage locality probe |
| E0155 | P0 | M | EU-moat | Backup region attestation with hash custody |
| E0156 | P0 | L | EU-moat | Air-gap update channel (USB manifest) harden |
| E0157 | P0 | S | EU-moat | Offline CVE feed mirror freshness SLO |
| E0158 | P0 | M | EU-moat | Offline OSV/NVD sync kit checksum verify |
| E0159 | P0 | L | EU-moat | Tenant soft-boundary stress suite expand |
| E0160 | P0 | S | EU-moat | Customer-managed encryption key rotate cues (no HSM product) |
| E0161 | P0 | M | EU-moat | Sovereign mode feature kill-switch board |
| E0162 | P0 | L | EU-moat | Egress allowlist auditor for control plane |
| E0163 | P0 | S | EU-moat | DNS pinning / offline name resolution cues |
| E0164 | P0 | M | EU-moat | Air-gap license key offline activate deepen |
| E0165 | P0 | L | EU-moat | Sovereign deploy Terraform/Helm reference deepen |
| E0166 | P1 | S | EU-moat | EU cloud marketplace listing meta pack |
| E0167 | P1 | M | EU-moat | Data classification labels on evidence exports |
| E0168 | P1 | L | EU-moat | Cross-border admin access break-glass log |
| E0169 | P1 | S | EU-moat | Residency drift alert when region cue changes |
| E0170 | P1 | M | EU-moat | Sovereign pen-test scope template |
| E0171 | P1 | L | EU-moat | Offline docs bundle generator for air-gap |
| E0172 | P1 | S | EU-moat | Local LLM assist toggle (optional, offline) |
| E0173 | P1 | M | EU-moat | Sovereign SSO bind without SaaS IdP claim |
| E0174 | P1 | L | EU-moat | Hardware root-of-trust attestation cue (docs) |
| E0175 | P1 | S | EU-moat | Customer HSM integrate checklist (not product) |
| E0176 | P1 | M | EU-moat | Sovereign log shipping allowlist board |
| E0177 | P1 | L | EU-moat | EU data processing agreement clause library |
| E0178 | P1 | S | EU-moat | Sub-processor transparency report generator |
| E0179 | P1 | M | EU-moat | Residency scorecard bridge to leadership |
| E0180 | P1 | L | EU-moat | Air-gap golden-path SLA board |
| E0181 | P1 | S | EU-moat | Offline capsule courier workflow cues |
| E0182 | P1 | M | EU-moat | Sovereign multi-site active/passive DR cues |
| E0183 | P1 | L | EU-moat | Tenant data export for exit (portability) |
| E0184 | P1 | S | EU-moat | Tenant data purge certificate cue |
| E0185 | P1 | M | EU-moat | Sovereign network policy reference (Cilium/Calico docs) |
| E0186 | P2 | L | EU-moat | FIPS mode documentation pack (honest) |
| E0187 | P2 | S | EU-moat | Sovereign CI runner air-gap image kit |
| E0188 | P2 | M | EU-moat | Offline Trivy DB update runbook automate |
| E0189 | P2 | L | EU-moat | Region pin for webhook delivery endpoints |
| E0190 | P2 | S | EU-moat | Sovereign secrets envelope deepen (app-level) |
| E0191 | P2 | M | EU-moat | Customer audit of admin actions export |
| E0192 | P2 | L | EU-moat | Sovereign mode UI banner + capability matrix |
| E0193 | P2 | S | EU-moat | EU residency RFP answer bank expand |
| E0194 | P2 | M | EU-moat | Air-gap support bundle redaction harden |
| E0195 | P2 | L | EU-moat | Offline identity (mTLS) client cert board |
| E0196 | P2 | S | EU-moat | Sovereign time-sync / NTP isolation cues |
| E0197 | P2 | M | EU-moat | Data residency per evidence artifact type |
| E0198 | P2 | L | EU-moat | Sovereign upgrade USB media builder |
| E0199 | P2 | S | EU-moat | Cross-tenant metadata leak fuzzer suite |
| E0200 | P2 | M | EU-moat | Sovereign trust board dimension expand |

## ASPM finding lifecycle (`ASPM`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0201 | P0 | S | OSS-parity | Universal parser SPI +40 high-value formats |
| E0202 | P0 | M | OSS-parity | Engagement/test/endpoint hierarchy deepen |
| E0203 | P0 | L | OSS-parity | Cross-scanner fingerprint v2 with analyst override |
| E0204 | P0 | S | OSS-parity | Auto-resolve confidence scores + audit |
| E0205 | P0 | M | OSS-parity | Severity/status rule DSL (condition engine) |
| E0206 | P0 | L | OSS-parity | Bulk risk acceptance with reason codes |
| E0207 | P0 | S | OSS-parity | Finding notes threaded discussion deepen |
| E0208 | P0 | M | OSS-parity | Duplicate merge UI with history timeline |
| E0209 | P0 | L | OSS-parity | Reimport idempotency keys harden |
| E0210 | P0 | S | OSS-parity | Active-set semantics for latest scan per product |
| E0211 | P1 | M | OSS-parity | False-positive heuristic assist (local rules) |
| E0212 | P1 | L | OSS-parity | Product-group ownership inheritance deepen |
| E0213 | P1 | S | OSS-parity | Weekly metrics API with trend series |
| E0214 | P1 | M | OSS-parity | Source-file deep-link generators per tool |
| E0215 | P1 | L | OSS-parity | Multi-tenant finding redaction stress tests |
| E0216 | P1 | S | OSS-parity | Finding SLA clocks by severity |
| E0217 | P1 | M | OSS-parity | Assignment queues with workload board |
| E0218 | P1 | L | OSS-parity | Finding tags taxonomy governance |
| E0219 | P1 | S | OSS-parity | Custom fields on findings (tenant-scoped) |
| E0220 | P1 | M | OSS-parity | Finding relationship graph (duplicate/related) |
| E0221 | P1 | L | OSS-parity | Import preview before commit |
| E0222 | P1 | S | OSS-parity | Scan comparison UI (added/removed/unchanged) |
| E0223 | P1 | M | OSS-parity | Vulnerability age aging report |
| E0224 | P1 | L | OSS-parity | KEV/EPSS overlay deepen on finding list |
| E0225 | P1 | S | OSS-parity | Reachability badge join (JVM/Node lite) |
| E0226 | P1 | M | OSS-parity | Fix availability detector (version cues) |
| E0227 | P1 | L | OSS-parity | Ticket bi-direction comment sync deepen |
| E0228 | P1 | S | OSS-parity | Finding export filters saved views |
| E0229 | P1 | M | OSS-parity | Analyst keyboard shortcuts pack |
| E0230 | P1 | L | OSS-parity | Finding watchlists / subscriptions |
| E0231 | P2 | S | OSS-parity | Suppression expiry calendar view |
| E0232 | P2 | M | OSS-parity | Risk acceptance evidence attachment |
| E0233 | P2 | L | OSS-parity | Finding quality score (incomplete data) |
| E0234 | P2 | S | OSS-parity | Multi-branch portfolio matrix view |
| E0235 | P2 | M | OSS-parity | Product security debt burndown API |
| E0236 | P2 | L | OSS-parity | Import mapping templates marketplace (local) |
| E0237 | P2 | S | OSS-parity | Finding cluster by CWE/OWASP |
| E0238 | P2 | M | OSS-parity | Auto-triage playbooks (templates, not SOAR) |
| E0239 | P2 | L | OSS-parity | Pentest Faraday workspace import deepen |
| E0240 | P2 | S | OSS-parity | Manual finding entry form with attachments |
| E0241 | P2 | M | OSS-parity | Finding retest workflow status |
| E0242 | P2 | L | OSS-parity | Customer-facing vulnerability advisory draft |
| E0243 | P2 | S | OSS-parity | ASPM data retention per finding class |
| E0244 | P2 | M | OSS-parity | Finding search full-text deepen |
| E0245 | P2 | L | OSS-parity | Bulk tag/assign/severity adjust |
| E0246 | P2 | S | OSS-parity | Import error quarantine queue |
| E0247 | P2 | M | OSS-parity | Scanner coverage heatmap by product |
| E0248 | P2 | L | OSS-parity | Finding ownership CODEOWNERS bridge |
| E0249 | P2 | S | OSS-parity | Nightly dedupe reconcile job cues |
| E0250 | P2 | M | OSS-parity | ASPM correlation board expand feeds |

## SBOM / SCA / VEX / license (`SBOM_SCA`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0251 | P0 | S | OSS-parity | Continuous BOM inventory graph deepen |
| E0252 | P0 | M | OSS-parity | CycloneDX VDR authoring polish |
| E0253 | P0 | L | OSS-parity | CSAF VEX round-trip harden |
| E0254 | P0 | S | OSS-parity | OpenVEX author UX with preview |
| E0255 | P0 | M | OSS-parity | Component hash integrity / typosquat cues |
| E0256 | P0 | L | OSS-parity | License policy CEL pack library |
| E0257 | P0 | S | OSS-parity | Multi-feed vuln match provenance UI |
| E0258 | P0 | M | OSS-parity | Affected-projects-by-CVE query deepen |
| E0259 | P0 | L | OSS-parity | HBOM/SaaSBOM cue support |
| E0260 | P0 | S | OSS-parity | Dependency path visualization UI |
| E0261 | P1 | M | OSS-parity | License groups from LicenseDB catalog |
| E0262 | P1 | L | OSS-parity | SPDX↔CycloneDX converter harden |
| E0263 | P1 | S | OSS-parity | SBOM freshness SLO portal badges |
| E0264 | P1 | M | OSS-parity | Private registry auth for BOM enrich |
| E0265 | P1 | L | OSS-parity | BOM diff PR annotation bridge |
| E0266 | P1 | S | OSS-parity | Component EOL/EOS calendar |
| E0267 | P1 | M | OSS-parity | Maven/npm/PyPI mirror offline enrich |
| E0268 | P1 | L | OSS-parity | SBOM signing checklist (cosign verify local) |
| E0269 | P1 | S | OSS-parity | VEX not_affected auto-suppress audit |
| E0270 | P1 | M | OSS-parity | Portfolio license risk rollup |
| E0271 | P1 | L | OSS-parity | Copyleft quarantine workflow |
| E0272 | P1 | S | OSS-parity | SBOM quality score (completeness) |
| E0273 | P1 | M | OSS-parity | Component rename/alias registry |
| E0274 | P1 | L | OSS-parity | Transitive vs direct dependency views |
| E0275 | P1 | S | OSS-parity | SBOM merge for multi-module monorepos |
| E0276 | P1 | M | OSS-parity | Container base-image lineage board |
| E0277 | P1 | L | OSS-parity | Chainguard/base → Art.13 design board bridge |
| E0278 | P1 | S | OSS-parity | SBOM attest store lab deepen |
| E0279 | P1 | M | OSS-parity | Vulnerability exploit maturity overlay |
| E0280 | P1 | L | OSS-parity | SCA reachability call-graph lite expand |
| E0281 | P2 | S | OSS-parity | License conflict detector |
| E0282 | P2 | M | OSS-parity | SBOM publish to manufacturer portal cadence |
| E0283 | P2 | L | OSS-parity | Component health score (scorecard join) |
| E0284 | P2 | S | OSS-parity | Internal package allowlist/denylist |
| E0285 | P2 | M | OSS-parity | SBOM CI gate failOn LICENSE harden |
| E0286 | P2 | L | OSS-parity | CPE matching improve offline |
| E0287 | P2 | S | OSS-parity | PURL normalization service |
| E0288 | P2 | M | OSS-parity | BOM retention & legal hold cues |
| E0289 | P2 | L | OSS-parity | SCA false-positive feedback loop |
| E0290 | P2 | S | OSS-parity | Component owner directory |
| E0291 | P2 | M | OSS-parity | SBOM for firmware/OTA cues |
| E0292 | P2 | L | OSS-parity | Service dependency SBOM (runtime) |
| E0293 | P2 | S | OSS-parity | SBOM delta alert severity tuning |
| E0294 | P2 | M | OSS-parity | License obligation task generator |
| E0295 | P2 | L | OSS-parity | SBOM evidence capsule for auditors |
| E0296 | P2 | S | OSS-parity | Multi-version component matrix |
| E0297 | P2 | M | OSS-parity | SCA fix-version recommender deepen |
| E0298 | P2 | L | OSS-parity | Offline vulnerability DB sync metrics |
| E0299 | P2 | S | OSS-parity | SBOM import from CI artifacts auto |
| E0300 | P2 | M | OSS-parity | SCA policy simulation dry-run |

## Supply-chain provenance & graph (`SUPPLY`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0301 | P0 | S | OSS-parity | GUAC collector adapter optional deepen |
| E0302 | P0 | M | OSS-parity | Blast-radius who-ships-X query API |
| E0303 | P0 | L | OSS-parity | SLSA level tracker per artifact harden |
| E0304 | P0 | S | OSS-parity | in-toto/DSSE attestation store lab expand |
| E0305 | P0 | M | OSS-parity | Cosign verify private keyring policy |
| E0306 | P0 | L | OSS-parity | Scorecard ingest trend per repo |
| E0307 | P0 | S | OSS-parity | AllStar/branch-protection posture sync |
| E0308 | P0 | M | OSS-parity | zizmor Actions workflow scan bridge |
| E0309 | P0 | L | OSS-parity | deps.dev enrichment certifier offline cache |
| E0310 | P0 | S | OSS-parity | Release attestation checklist deepen |
| E0311 | P1 | M | OSS-parity | Air-gap verify kit expand policies |
| E0312 | P1 | L | OSS-parity | Provenance missing alert on release |
| E0313 | P1 | S | OSS-parity | Build system inventory (GitHub/GitLab/Jenkins) |
| E0314 | P1 | M | OSS-parity | Artifact promotion gate evidence |
| E0315 | P1 | L | OSS-parity | Supply-chain incident response runbook pack |
| E0316 | P1 | S | OSS-parity | Dependency confusion canary cues |
| E0317 | P1 | M | OSS-parity | Typosquat watchlist board |
| E0318 | P1 | L | OSS-parity | Sigstore offline verify (no Rekor claim) |
| E0319 | P1 | S | OSS-parity | SBOM+SLSA+VEX release bundle |
| E0320 | P1 | M | OSS-parity | Source repo ↔ artifact linkage graph |
| E0321 | P1 | L | OSS-parity | Maintainer abandonment risk cues |
| E0322 | P1 | S | OSS-parity | Fork divergence detector |
| E0323 | P1 | M | OSS-parity | Critical package pin policy |
| E0324 | P1 | L | OSS-parity | Supply-chain tabletop scenarios |
| E0325 | P1 | S | OSS-parity | Attestation coverage heatmap |
| E0326 | P1 | M | OSS-parity | Release signer identity registry (lab) |
| E0327 | P1 | L | OSS-parity | Build reproducibility cue pack |
| E0328 | P1 | S | OSS-parity | Third-party Action allowlist |
| E0329 | P1 | M | OSS-parity | Container signing coverage board |
| E0330 | P1 | L | OSS-parity | Supply-chain KPI for leadership |
| E0331 | P2 | S | OSS-parity | Provenance policy-as-code pack |
| E0332 | P2 | M | OSS-parity | Git commit signing posture sync |
| E0333 | P2 | L | OSS-parity | Tag immutability checker cues |
| E0334 | P2 | S | OSS-parity | Release notes security section generator |
| E0335 | P2 | M | OSS-parity | Upstream advisory watch (RSS/offline) |
| E0336 | P2 | L | OSS-parity | Package mirror integrity verify |
| E0337 | P2 | S | OSS-parity | SLSA builder allowlist management |
| E0338 | P2 | M | OSS-parity | Artifact quarantine workflow |
| E0339 | P2 | L | OSS-parity | Supply-chain evidence for CRA Art.13 |
| E0340 | P2 | S | OSS-parity | Multi-repo org scorecard rollup |
| E0341 | P2 | M | OSS-parity | Dependency update PR risk scorer |
| E0342 | P2 | L | OSS-parity | Binary authorization report-only collector |
| E0343 | P2 | S | OSS-parity | OCI referrers discover cues |
| E0344 | P2 | M | OSS-parity | Supply-chain graph export Graphviz |
| E0345 | P2 | L | OSS-parity | Critical path component shortlist |
| E0346 | P2 | S | OSS-parity | OpenSSF Best Practices badge ingest |
| E0347 | P2 | M | OSS-parity | Security.md presence board |
| E0348 | P2 | L | OSS-parity | Codeowners coverage for critical pkgs |
| E0349 | P2 | S | OSS-parity | Release freeze break-glass dual control |
| E0350 | P2 | M | OSS-parity | Supply-chain counsel brief auto |

## Cloud / K8s posture (non-Wiz) (`CSPM_KSPM`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0351 | P1 | S | OSS-parity | Scout Suite multi-cloud import deepen |
| E0352 | P1 | M | OSS-parity | Steampipe saved SQL posture library |
| E0353 | P1 | L | OSS-parity | OpenSCAP host baseline ingest |
| E0354 | P1 | S | OSS-parity | Optional live Prowler evaluate path |
| E0355 | P1 | M | OSS-parity | Optional live Kubescape cluster scan mode |
| E0356 | P1 | L | OSS-parity | Cloud asset change timeline UI |
| E0357 | P1 | S | OSS-parity | Public exposure continuous watcher cues |
| E0358 | P1 | M | OSS-parity | IAM unused-permission decay jobs |
| E0359 | P1 | L | OSS-parity | Toxic combo YAML library editable UI |
| E0360 | P1 | S | OSS-parity | Attack-path export Graphviz deepen |
| E0361 | P1 | M | OSS-parity | Multi-account org tree OU inheritance |
| E0362 | P1 | L | OSS-parity | CSPM control→CIS/NIST mapping pack |
| E0363 | P1 | S | OSS-parity | K8s admission report-only collector |
| E0364 | P1 | M | OSS-parity | Cloud cost×risk FinOps cue (optional) |
| E0365 | P1 | L | OSS-parity | CIS benchmark pack versioning |
| E0366 | P1 | S | OSS-parity | KSPM namespace isolation board |
| E0367 | P1 | M | OSS-parity | Misconfig auto-ticket enrich |
| E0368 | P1 | L | OSS-parity | CSPM evidence board EU gate harden |
| E0369 | P1 | S | OSS-parity | Azure/GCP/AWS profile packs equalize |
| E0370 | P1 | M | OSS-parity | K8s PSA/PSS posture sync |
| E0371 | P2 | L | OSS-parity | Network exposure path heuristics |
| E0372 | P2 | S | OSS-parity | Storage public ACL detector cues |
| E0373 | P2 | M | OSS-parity | Secrets-in-cloud-config detectors |
| E0374 | P2 | L | OSS-parity | CSPM suppress with expiry |
| E0375 | P2 | S | OSS-parity | Multi-cloud inventory drift alerts |
| E0376 | P2 | M | OSS-parity | K8s RBAC least-privilege cues |
| E0377 | P2 | L | OSS-parity | Node CIS kube-bench import deepen |
| E0378 | P2 | S | OSS-parity | Terraform plan IaC gate deepen |
| E0379 | P2 | M | OSS-parity | CloudTrail/Activity log ingest lite |
| E0380 | P2 | L | OSS-parity | CSPM finding → CRA/NIS2 article tags |
| E0381 | P2 | S | OSS-parity | K8s network policy coverage board |
| E0382 | P2 | M | OSS-parity | Image pull secrets hygiene cues |
| E0383 | P2 | L | OSS-parity | Cluster upgrade readiness posture |
| E0384 | P2 | S | OSS-parity | CSPM exception dual-control |
| E0385 | P2 | M | OSS-parity | Resource tag governance board |
| E0386 | P2 | L | OSS-parity | Public S3/blob exposure watchlist |
| E0387 | P2 | S | OSS-parity | KSPM admission deny-report archive |
| E0388 | P2 | M | OSS-parity | CSPM weekly digest for cloud owners |
| E0389 | P2 | L | OSS-parity | Service control policy drift cues |
| E0390 | P2 | S | OSS-parity | K8s etcd/encryption posture cues |
| E0391 | P2 | M | OSS-parity | Workload identity misconfig cues |
| E0392 | P2 | L | OSS-parity | CSPM portfolio heatmaps |
| E0393 | P2 | S | OSS-parity | Cloud account onboarding wizard |
| E0394 | P2 | M | OSS-parity | IaC vs live drift reconcile |
| E0395 | P2 | L | OSS-parity | CSPM custom check SDK |
| E0396 | P2 | S | OSS-parity | KSPM Kyverno policy report ingest |
| E0397 | P2 | M | OSS-parity | Gatekeeper constraint report ingest |
| E0398 | P2 | L | OSS-parity | CSPM evidence for DORA ICT register |
| E0399 | P2 | S | OSS-parity | Air-gapped cloud inventory import |
| E0400 | P2 | M | OSS-parity | CSPM evaluator RFP answer bank |

## Runtime correlation (non-daemon) (`RUNTIME`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0401 | P1 | S | OSS-parity | Wazuh evaluate → Art.21 bridge deepen |
| E0402 | P1 | M | OSS-parity | Falco rule pack CI gate expand |
| E0403 | P1 | L | OSS-parity | Osquery scheduled pack job queue |
| E0404 | P1 | S | OSS-parity | Runtime↔finding join confidence UI |
| E0405 | P1 | M | OSS-parity | Process→image→CVE kill-chain view |
| E0406 | P1 | L | OSS-parity | eBPF sensor adapter contract (Tetragon/Tracee) |
| E0407 | P1 | S | OSS-parity | Container drift running vs image SBOM |
| E0408 | P1 | M | OSS-parity | Runtime suppression sync to ASPM |
| E0409 | P1 | L | OSS-parity | STIX/TAXII lite export deepen |
| E0410 | P1 | S | OSS-parity | MITRE ATT&CK heatmap expand |
| E0411 | P1 | M | OSS-parity | Incident timeline auto-builder multi-sensor |
| E0412 | P1 | L | OSS-parity | CDR playbook templates library expand |
| E0413 | P1 | S | OSS-parity | Runtime evidence board EU gate harden |
| E0414 | P1 | M | OSS-parity | Syscall anomaly cue ingest contract |
| E0415 | P1 | L | OSS-parity | K8s audit log ingest lite |
| E0416 | P1 | S | OSS-parity | Runtime alert dedupe across sensors |
| E0417 | P1 | M | OSS-parity | SOC handoff pack PDF/markdown |
| E0418 | P1 | L | OSS-parity | Runtime coverage matrix by cluster |
| E0419 | P1 | S | OSS-parity | Falco custom rule lint in CI |
| E0420 | P1 | M | OSS-parity | Wazuh agent inventory join (import) |
| E0421 | P2 | L | OSS-parity | Runtime MTTA/MTTR KPI board |
| E0422 | P2 | S | OSS-parity | Container escape heuristic cues |
| E0423 | P2 | M | OSS-parity | Runtime policy pack versioning |
| E0424 | P2 | L | OSS-parity | Network flow anomaly cue ingest |
| E0425 | P2 | S | OSS-parity | Runtime finding auto-enrich CVE |
| E0426 | P2 | M | OSS-parity | Canary process detection cues |
| E0427 | P2 | L | OSS-parity | Runtime evidence retention schedules |
| E0428 | P2 | S | OSS-parity | Multi-cluster runtime rollup |
| E0429 | P2 | M | OSS-parity | Runtime tabletop scenario packs |
| E0430 | P2 | L | OSS-parity | Alert severity calibration tools |
| E0431 | P2 | S | OSS-parity | Runtime ↔ CSPM toxic combo join |
| E0432 | P2 | M | OSS-parity | Image runtime SBOM verify on start cue |
| E0433 | P2 | L | OSS-parity | Runtime mute windows calendar |
| E0434 | P2 | S | OSS-parity | Syscall allowlist suggest (local) |
| E0435 | P2 | M | OSS-parity | Runtime sensor health board |
| E0436 | P2 | L | OSS-parity | eBPF program load audit cues |
| E0437 | P2 | S | OSS-parity | Runtime export to SIEM CEF deepen |
| E0438 | P2 | M | OSS-parity | Kubernetes runtime baseline profiles |
| E0439 | P2 | L | OSS-parity | Runtime incident postmortem template |
| E0440 | P2 | S | OSS-parity | Falco priority → finding severity map UI |
| E0441 | P2 | M | OSS-parity | Runtime air-gap rule pack sync |
| E0442 | P2 | L | OSS-parity | Process ancestry graph view |
| E0443 | P2 | S | OSS-parity | Runtime counsel pack for incidents |
| E0444 | P2 | M | OSS-parity | Suspicious cron/systemd unit cues |
| E0445 | P2 | L | OSS-parity | Runtime webhook outbox for alerts |
| E0446 | P2 | S | OSS-parity | Node compromise indicator pack |
| E0447 | P2 | M | OSS-parity | Runtime CAP_SYS_ADMIN watchlist |
| E0448 | P2 | L | OSS-parity | Container privilege escalation cues |
| E0449 | P2 | S | OSS-parity | Runtime ATT&CK technique coverage gaps |
| E0450 | P2 | M | OSS-parity | Honest: no Falco daemon product banner |

## CI / developer experience (`CI_DX`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0451 | P0 | S | OSS-parity | Maintained GitHub Action matrix expand |
| E0452 | P0 | M | OSS-parity | GitLab CI component library parity |
| E0453 | P0 | L | OSS-parity | PR annotation bot SARIF inline comments |
| E0454 | P0 | S | OSS-parity | IDE SARIF/LSP feedback bridge |
| E0455 | P0 | M | OSS-parity | Monorepo path filters + CODEOWNERS map |
| E0456 | P0 | L | OSS-parity | Scan caching / incremental SCA |
| E0457 | P0 | S | OSS-parity | Policy-as-code pack store versioned |
| E0458 | P0 | M | OSS-parity | Break-glass override dual-control+expiry |
| E0459 | P0 | L | OSS-parity | Developer self-service suppress queue |
| E0460 | P0 | S | OSS-parity | Fix-PR success metrics deepen |
| E0461 | P1 | M | OSS-parity | SCA reachability CI annotations |
| E0462 | P1 | L | OSS-parity | Secrets push-protection more forges |
| E0463 | P1 | S | OSS-parity | OpenAPI SDK generators (TS/Python/Go) |
| E0464 | P1 | M | OSS-parity | Webhook outbox UI deepen |
| E0465 | P1 | L | OSS-parity | CI gate failOn dimension cookbook |
| E0466 | P1 | S | OSS-parity | Local pre-commit VulnScan hook |
| E0467 | P1 | M | OSS-parity | Devcontainer scan recipe |
| E0468 | P1 | L | OSS-parity | PR risk summary comment template |
| E0469 | P1 | S | OSS-parity | Monorepo affected-packages detector |
| E0470 | P1 | M | OSS-parity | CI minutes/cost estimator cues |
| E0471 | P1 | L | OSS-parity | Reusable workflow marketplace (local) |
| E0472 | P1 | S | OSS-parity | Gradle/Maven plugin scan invoke |
| E0473 | P1 | M | OSS-parity | Nx/Turborepo path filter recipes |
| E0474 | P1 | L | OSS-parity | CI flake quarantine for scanners |
| E0475 | P1 | S | OSS-parity | Developer portal getting-started wizard |
| E0476 | P1 | M | OSS-parity | API token scoped to repo/product |
| E0477 | P1 | L | OSS-parity | CI evidence upload compression |
| E0478 | P1 | S | OSS-parity | Parallel scan orchestration cues |
| E0479 | P1 | M | OSS-parity | SARIF merge strategy UI |
| E0480 | P1 | L | OSS-parity | Quality gate required-check recipes |
| E0481 | P2 | S | OSS-parity | Bitbucket Pipelines component pack |
| E0482 | P2 | M | OSS-parity | Azure DevOps pipeline templates |
| E0483 | P2 | L | OSS-parity | Gitea/Forgejo action recipes |
| E0484 | P2 | S | OSS-parity | CI secret scanning allowlist UX |
| E0485 | P2 | M | OSS-parity | Developer suppress reason templates |
| E0486 | P2 | L | OSS-parity | Fix bot dry-run preview deepen |
| E0487 | P2 | S | OSS-parity | CI SBOM attach as build artifact |
| E0488 | P2 | M | OSS-parity | PR decoration rate-limit board |
| E0489 | P2 | L | OSS-parity | Developer NPS feedback widget (local) |
| E0490 | P2 | S | OSS-parity | CI policy simulation before merge |
| E0491 | P2 | M | OSS-parity | Ephemeral preview env scan cues |
| E0492 | P2 | L | OSS-parity | Test-impacted SCA only mode |
| E0493 | P2 | S | OSS-parity | CI cache poison detection cues |
| E0494 | P2 | M | OSS-parity | Developer CLI `vulnscan` polish |
| E0495 | P2 | L | OSS-parity | VS Code extension SARIF view |
| E0496 | P2 | S | OSS-parity | JetBrains plugin cue |
| E0497 | P2 | M | OSS-parity | CI job annotations for GitLab MRs |
| E0498 | P2 | L | OSS-parity | Required reviewers from finding owners |
| E0499 | P2 | S | OSS-parity | Developer docs i18n DE/FR |
| E0500 | P2 | M | OSS-parity | CI golden-path SLA for PRs |

## Policy-as-code & gates (`POLICY`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0501 | P1 | S | OSS-parity | Rego pack version pinning UI |
| E0502 | P1 | M | OSS-parity | CEL component policy playground |
| E0503 | P1 | L | OSS-parity | Policy pack drift alerts deepen |
| E0504 | P1 | S | OSS-parity | OPA decision log export deepen |
| E0505 | P1 | M | OSS-parity | Policy unit test harness |
| E0506 | P1 | L | OSS-parity | Policy pack signed checksum verify |
| E0507 | P1 | S | OSS-parity | Exception dual-control workflow |
| E0508 | P1 | M | OSS-parity | Policy simulation against historical scans |
| E0509 | P1 | L | OSS-parity | Policy coverage heatmap by product |
| E0510 | P1 | S | OSS-parity | Break-glass policy with timebox |
| E0511 | P1 | M | OSS-parity | Severity override policy DSL |
| E0512 | P1 | L | OSS-parity | License deny/allow policy wizard |
| E0513 | P1 | S | OSS-parity | CVE age SLA policy engine |
| E0514 | P1 | M | OSS-parity | KEV mandatory-fix policy |
| E0515 | P1 | L | OSS-parity | EPSS threshold policy packs |
| E0516 | P1 | S | OSS-parity | Branch protection policy sync |
| E0517 | P1 | M | OSS-parity | Admission report-only policy archive |
| E0518 | P1 | L | OSS-parity | Policy change CAB checklist |
| E0519 | P1 | S | OSS-parity | Multi-tenant policy inheritance |
| E0520 | P1 | M | OSS-parity | Policy pack marketplace (air-gap zip) |
| E0521 | P2 | L | OSS-parity | Rego lint in CI |
| E0522 | P2 | S | OSS-parity | Policy decision explain UI |
| E0523 | P2 | M | OSS-parity | Default-deny secure baselines |
| E0524 | P2 | L | OSS-parity | Policy effective-date scheduling |
| E0525 | P2 | S | OSS-parity | Conflict detector across packs |
| E0526 | P2 | M | OSS-parity | Policy owner CODEOWNERS |
| E0527 | P2 | L | OSS-parity | Audit of policy evaluates |
| E0528 | P2 | S | OSS-parity | Policy pack rollback |
| E0529 | P2 | M | OSS-parity | OPA bundle build for air-gap |
| E0530 | P2 | L | OSS-parity | Kyverno policy report → gate |
| E0531 | P2 | S | OSS-parity | Gatekeeper sync deepen |
| E0532 | P2 | M | OSS-parity | Quality profile Sonar bridge deepen |
| E0533 | P2 | L | OSS-parity | Custom risk score weights UI |
| E0534 | P2 | S | OSS-parity | Policy as evidence for CRA/NIS2 |
| E0535 | P2 | M | OSS-parity | Policy exception expiry calendar |
| E0536 | P2 | L | OSS-parity | Safe-list CVE with justification |
| E0537 | P2 | S | OSS-parity | Environment-aware policy (prod/stage) |
| E0538 | P2 | M | OSS-parity | Policy dry-run on PR |
| E0539 | P2 | L | OSS-parity | Rego library shared modules |
| E0540 | P2 | S | OSS-parity | Policy performance budget |
| E0541 | P2 | M | OSS-parity | Decision cache invalidation cues |
| E0542 | P2 | L | OSS-parity | Policy pack SBOM of rules |
| E0543 | P2 | S | OSS-parity | Human-readable policy summaries i18n |
| E0544 | P2 | M | OSS-parity | Policy training quiz for developers |
| E0545 | P2 | L | OSS-parity | Mandatory reviewers for policy PRs |
| E0546 | P2 | S | OSS-parity | Policy blast-radius preview |
| E0547 | P2 | M | OSS-parity | Shadow mode policies (alert-only) |
| E0548 | P2 | L | OSS-parity | Policy KPI: exception debt |
| E0549 | P2 | S | OSS-parity | Import OPA policies from git |
| E0550 | P2 | M | OSS-parity | Export policy decisions CEF |

## Manufacturer / public portal (`PORTAL`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0551 | P1 | S | EU-moat | Public DoC download analytics (privacy-safe) |
| E0552 | P1 | M | EU-moat | Public SBOM freshness badges deepen |
| E0553 | P1 | L | EU-moat | CSAF advisory public index |
| E0554 | P1 | S | EU-moat | Support-period ICS public feed |
| E0555 | P1 | M | EU-moat | Portal multi-product catalog UX |
| E0556 | P1 | L | EU-moat | Portal locale switcher DE/FR/NL |
| E0557 | P1 | S | EU-moat | Portal dark-print CSS for auditors |
| E0558 | P1 | M | EU-moat | Portal CAPTCHA-less rate limit board |
| E0559 | P1 | L | EU-moat | Portal artifact watermarking cues |
| E0560 | P1 | S | EU-moat | Portal downtime status page (local) |
| E0561 | P1 | M | EU-moat | Manufacturer news/security bulletin |
| E0562 | P1 | L | EU-moat | Portal search for advisories |
| E0563 | P1 | S | EU-moat | Portal API for partners (read-only) |
| E0564 | P1 | M | EU-moat | Portal theme white-label (MSSP lite) |
| E0565 | P1 | L | EU-moat | Portal accessibility WCAG checklist |
| E0566 | P1 | S | EU-moat | Portal mirror for air-gap customers |
| E0567 | P1 | M | EU-moat | Portal QR to DoC verify page |
| E0568 | P1 | L | EU-moat | Portal changelog of security updates |
| E0569 | P1 | S | EU-moat | Portal contact CSIRT form → CVD |
| E0570 | P1 | M | EU-moat | Portal SBOM hash verify widget |
| E0571 | P2 | L | EU-moat | Portal authenticity strip (no eIDAS claim) |
| E0572 | P2 | S | EU-moat | Portal multi-entity brand switch |
| E0573 | P2 | M | EU-moat | Portal CDN-less static export |
| E0574 | P2 | L | EU-moat | Portal preview before publish |
| E0575 | P2 | S | EU-moat | Portal publish approval dual-control |
| E0576 | P2 | M | EU-moat | Portal artifact retention policy |
| E0577 | P2 | L | EU-moat | Portal broken-link checker |
| E0578 | P2 | S | EU-moat | Portal SEO robots honest (no index option) |
| E0579 | P2 | M | EU-moat | Portal metrics for leadership |
| E0580 | P2 | L | EU-moat | Portal counsel review checklist |
| E0581 | P2 | S | EU-moat | Portal product end-of-support banners |
| E0582 | P2 | M | EU-moat | Portal vulnerability disclosure policy page |
| E0583 | P2 | L | EU-moat | Portal security.txt generator |
| E0584 | P2 | S | EU-moat | Portal PGP key publish cues (lab) |
| E0585 | P2 | M | EU-moat | Portal advisory severity legend |
| E0586 | P2 | L | EU-moat | Portal RSS for CSAF |
| E0587 | P2 | S | EU-moat | Portal embed widgets for OEM sites |
| E0588 | P2 | M | EU-moat | Portal staging vs prod sync |
| E0589 | P2 | L | EU-moat | Portal audit of public changes |
| E0590 | P2 | S | EU-moat | Portal i18n content freeze dates |
| E0591 | P2 | M | EU-moat | Portal customer notification opt-in |
| E0592 | P2 | L | EU-moat | Portal SBOM SPDX download |
| E0593 | P2 | S | EU-moat | Portal CycloneDX download |
| E0594 | P2 | M | EU-moat | Portal DoC PDF print polish |
| E0595 | P2 | L | EU-moat | Portal authenticity FAQ |
| E0596 | P2 | S | EU-moat | Portal load-test recipe |
| E0597 | P2 | M | EU-moat | Portal WAF-agnostic headers pack |
| E0598 | P2 | L | EU-moat | Portal continuous cue board expand |
| E0599 | P2 | S | EU-moat | Portal link to private evidence (auth) |
| E0600 | P2 | M | EU-moat | Portal evaluator sandbox mode |

## Counsel / auditor / authority handoff (`COUNSEL`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0601 | P0 | S | EU-moat | Counsel gap-brief i18n harden DE/FR/NL |
| E0602 | P0 | M | EU-moat | Counsel handoff pack PDF cues |
| E0603 | P0 | L | EU-moat | Article↔counsel bridge narrative expand |
| E0604 | P0 | S | EU-moat | QES attach workflow deepen (no TSP) |
| E0605 | P0 | M | EU-moat | Auditor replay pack hash verify UI |
| E0606 | P0 | L | EU-moat | Auditor sampling planner |
| E0607 | P0 | S | EU-moat | Counsel privilege marking on exports |
| E0608 | P0 | M | EU-moat | Legal hold on evidence artifacts |
| E0609 | P0 | L | EU-moat | Counsel questionnaire import (Excel) |
| E0610 | P0 | S | EU-moat | Outside counsel share link (timeboxed) |
| E0611 | P0 | M | EU-moat | Matter/case ID tagging on packs |
| E0612 | P0 | L | EU-moat | Counsel redaction profiles library |
| E0613 | P0 | S | EU-moat | Authority handoff pack locale expand |
| E0614 | P0 | M | EU-moat | Notified-body handoff checklist expand |
| E0615 | P0 | L | EU-moat | Counsel calendar of regulatory deadlines |
| E0616 | P1 | S | EU-moat | Privilege log generator |
| E0617 | P1 | M | EU-moat | Counsel vs auditor pack splitter |
| E0618 | P1 | L | EU-moat | eDiscovery export format (CSV/JSON) |
| E0619 | P1 | S | EU-moat | Counsel comment threads on gaps |
| E0620 | P1 | M | EU-moat | Regulatory change watch notes (manual) |
| E0621 | P1 | L | EU-moat | Counsel approval gates before portal publish |
| E0622 | P1 | S | EU-moat | Litigation hold workflow cues |
| E0623 | P1 | M | EU-moat | Counsel RACI for CRA/NIS2/DORA |
| E0624 | P1 | L | EU-moat | Multi-jurisdiction pack merge |
| E0625 | P1 | S | EU-moat | Counsel evidence index searchable |
| E0626 | P1 | M | EU-moat | Attorney work-product banner |
| E0627 | P1 | L | EU-moat | Counsel SLA for brief turnaround |
| E0628 | P1 | S | EU-moat | Gap severity legal risk scoring (heuristic) |
| E0629 | P1 | M | EU-moat | Counsel template clause library |
| E0630 | P1 | L | EU-moat | Authority Q&A binder deepen |
| E0631 | P1 | S | EU-moat | Counsel export watermarking |
| E0632 | P1 | M | EU-moat | Dual-control for counsel pack release |
| E0633 | P1 | L | EU-moat | Counsel offline USB courier mode |
| E0634 | P1 | S | EU-moat | Board counsel summary one-pager |
| E0635 | P1 | M | EU-moat | Counsel training pack for product owners |
| E0636 | P2 | L | EU-moat | Contractual flow-down obligation tracker |
| E0637 | P2 | S | EU-moat | Counsel DPIA assist checklist |
| E0638 | P2 | M | EU-moat | Transfer-impact counsel annex |
| E0639 | P2 | L | EU-moat | Counsel compare two readiness snapshots |
| E0640 | P2 | S | EU-moat | Settlement/remediation commitment tracker |
| E0641 | P2 | M | EU-moat | Counsel integration with matter mgmt CSV |
| E0642 | P2 | L | EU-moat | Privilege-aware audit log views |
| E0643 | P2 | S | EU-moat | Counsel pack version diff |
| E0644 | P2 | M | EU-moat | Expert witness evidence binder index |
| E0645 | P2 | L | EU-moat | Counsel multilingual glossary |
| E0646 | P2 | S | EU-moat | Regulatory correspondence archive |
| E0647 | P2 | M | EU-moat | Counsel sign-off attestation log |
| E0648 | P2 | L | EU-moat | Outside counsel NDA tracking cues |
| E0649 | P2 | S | EU-moat | Counsel metrics: open legal gaps |
| E0650 | P2 | M | EU-moat | Continuous assurance counsel sensor |

## Multi-tenant ops (no TDE claim) (`MSSP_LITE`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0651 | P1 | S | OSS-parity | Tenant onboarding wizard deepen |
| E0652 | P1 | M | OSS-parity | Tenant capability matrix per SKU |
| E0653 | P1 | L | OSS-parity | White-label PDF covers (no TDE) |
| E0654 | P1 | S | OSS-parity | Per-tenant branding tokens |
| E0655 | P1 | M | OSS-parity | Tenant isolation probe expand cases |
| E0656 | P1 | L | OSS-parity | Cross-tenant admin audit trail |
| E0657 | P1 | S | OSS-parity | Tenant backup/restore custody deepen |
| E0658 | P1 | M | OSS-parity | Tenant quota / rate-limit board |
| E0659 | P1 | L | OSS-parity | Partner tier role templates |
| E0660 | P1 | S | OSS-parity | Tenant health scorecard for MSSP ops |
| E0661 | P1 | M | OSS-parity | Bulk tenant report scheduler |
| E0662 | P1 | L | OSS-parity | Tenant impersonation break-glass log |
| E0663 | P1 | S | OSS-parity | Reseller margin cues (optional FinOps) |
| E0664 | P1 | M | OSS-parity | Tenant offboarding data purge cert |
| E0665 | P1 | L | OSS-parity | Multi-tenant leadership rollup |
| E0666 | P1 | S | OSS-parity | Tenant feature flags matrix |
| E0667 | P1 | M | OSS-parity | Support bundle per-tenant scoped |
| E0668 | P1 | L | OSS-parity | Tenant SSO bind recipes |
| E0669 | P1 | S | OSS-parity | Tenant residency pin enforce |
| E0670 | P1 | M | OSS-parity | MSSP runbook library |
| E0671 | P2 | L | OSS-parity | Tenant ticket routing rules |
| E0672 | P2 | S | OSS-parity | Customer success QBR pack generator |
| E0673 | P2 | M | OSS-parity | Tenant SLA definitions board |
| E0674 | P2 | L | OSS-parity | Alert fan-out per tenant channels |
| E0675 | P2 | S | OSS-parity | Tenant API key rotation campaigns |
| E0676 | P2 | M | OSS-parity | Soft-tenant boundary attest expand |
| E0677 | P2 | L | OSS-parity | Tenant config drift compare |
| E0678 | P2 | S | OSS-parity | MSSP operator week calendar |
| E0679 | P2 | M | OSS-parity | Tenant evidence retention overrides |
| E0680 | P2 | L | OSS-parity | Cross-tenant leak fuzzer CI job |
| E0681 | P2 | S | OSS-parity | Tenant onboarding checklist PDF |
| E0682 | P2 | M | OSS-parity | Partner portal read-only views |
| E0683 | P2 | L | OSS-parity | Tenant upgrade readiness batch |
| E0684 | P2 | S | OSS-parity | MSSP incident war-room pack |
| E0685 | P2 | M | OSS-parity | Tenant cost allocation tags |
| E0686 | P2 | L | OSS-parity | Delegated admin scopes |
| E0687 | P2 | S | OSS-parity | Tenant demo data seeder |
| E0688 | P2 | M | OSS-parity | MSSP training environment reset |
| E0689 | P2 | L | OSS-parity | Tenant contract meta (non-billing SaaS) |
| E0690 | P2 | S | OSS-parity | Multi-tenant search with hard filters |
| E0691 | P2 | M | OSS-parity | Tenant encryption envelope status |
| E0692 | P2 | L | OSS-parity | Customer advisory shared templates |
| E0693 | P2 | S | OSS-parity | MSSP metric: tenants below gate |
| E0694 | P2 | M | OSS-parity | Tenant clone for staging |
| E0695 | P2 | L | OSS-parity | Reseller hierarchy (org→tenant) |
| E0696 | P2 | S | OSS-parity | Tenant notification digests |
| E0697 | P2 | M | OSS-parity | MSSP air-gap multi-tenant kit |
| E0698 | P2 | L | OSS-parity | Tenant RBAC matrix export batch |
| E0699 | P2 | S | OSS-parity | Customer exit pack generator |
| E0700 | P2 | M | OSS-parity | Honest: no MSSP TDE claim banner |

## Operator / control-plane ops (`OPS_PLATFORM`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0701 | P1 | S | OSS-parity | Reference kit self-check expand |
| E0702 | P1 | M | OSS-parity | Air-gap kit completeness expand |
| E0703 | P1 | L | OSS-parity | Audit log NDJSON/CEF export harden |
| E0704 | P1 | S | OSS-parity | Prometheus metrics catalog expand |
| E0705 | P1 | M | OSS-parity | Rate-limit abuse board expand |
| E0706 | P1 | L | OSS-parity | Golden-path SLA board expand |
| E0707 | P1 | S | OSS-parity | Week-ops calendar ICS deepen |
| E0708 | P1 | M | OSS-parity | Support bundle redact PII harden |
| E0709 | P1 | L | OSS-parity | Upgrade readiness Flyway checks expand |
| E0710 | P1 | S | OSS-parity | Config drift gitops diff deepen |
| E0711 | P1 | M | OSS-parity | Secrets rotation checklist expand |
| E0712 | P1 | L | OSS-parity | DR runbook automate dry-runs |
| E0713 | P1 | S | OSS-parity | Backup verify job schedule |
| E0714 | P1 | M | OSS-parity | Multi-region peer health deepen |
| E0715 | P1 | L | OSS-parity | Chaos/failover tabletop pack |
| E0716 | P1 | S | OSS-parity | Operator evidence board expand sensors |
| E0717 | P1 | M | OSS-parity | Control-plane self-scan CVE board expand |
| E0718 | P1 | L | OSS-parity | Shipped OSS license board expand |
| E0719 | P1 | S | OSS-parity | Capability matrix versioned |
| E0720 | P1 | M | OSS-parity | Ops runbook markdown generator |
| E0721 | P2 | L | OSS-parity | On-call handover brief auto |
| E0722 | P2 | S | OSS-parity | Disk/DB capacity forecast cues |
| E0723 | P2 | M | OSS-parity | JVM/GC ops dashboard cues |
| E0724 | P2 | L | OSS-parity | Connection pool exhaustion alerts |
| E0725 | P2 | S | OSS-parity | Job queue depth board |
| E0726 | P2 | M | OSS-parity | Stuck scan sweeper harden |
| E0727 | P2 | L | OSS-parity | Ops feature kill-switches UI |
| E0728 | P2 | S | OSS-parity | Maintenance window calendar |
| E0729 | P2 | M | OSS-parity | Certificate expiry board (TLS) |
| E0730 | P2 | L | OSS-parity | DNS health checks for portals |
| E0731 | P2 | S | OSS-parity | SMTP deliverability probe |
| E0732 | P2 | M | OSS-parity | Object storage connectivity probe |
| E0733 | P2 | L | OSS-parity | Ops SLO error budget board |
| E0734 | P2 | S | OSS-parity | Post-incident review template |
| E0735 | P2 | M | OSS-parity | Change calendar integration ICS |
| E0736 | P2 | L | OSS-parity | Blue/green cutover checklist |
| E0737 | P2 | S | OSS-parity | Canary release health cues |
| E0738 | P2 | M | OSS-parity | Ops ansible/helm values linter |
| E0739 | P2 | L | OSS-parity | Database vacuum/analyze schedule cues |
| E0740 | P2 | S | OSS-parity | Log volume budget board |
| E0741 | P2 | M | OSS-parity | Ops access review quarterly |
| E0742 | P2 | L | OSS-parity | Break-glass admin session recording cue |
| E0743 | P2 | S | OSS-parity | Ops capacity planning worksheet |
| E0744 | P2 | M | OSS-parity | Warm standby promote runbook |
| E0745 | P2 | L | OSS-parity | Ops metrics cardinality guard |
| E0746 | P2 | S | OSS-parity | Synthetic probe for golden path |
| E0747 | P2 | M | OSS-parity | Ops status page generator |
| E0748 | P2 | L | OSS-parity | Dependency service mesh docs (honest) |
| E0749 | P2 | S | OSS-parity | Ops training lab scenarios |
| E0750 | P2 | M | OSS-parity | Operator platform EU gate expand |

## Ticketing / notify / forge (`INTEGRATIONS`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0751 | P1 | S | OSS-parity | Jira field map UI deepen |
| E0752 | P1 | M | OSS-parity | ServiceNow field catalog expand |
| E0753 | P1 | L | OSS-parity | Slack Block Kit digest templates |
| E0754 | P1 | S | OSS-parity | Teams Adaptive Card digest templates |
| E0755 | P1 | M | OSS-parity | Webhook signing rotate UX |
| E0756 | P1 | L | OSS-parity | Webhook delivery SLO expand |
| E0757 | P1 | S | OSS-parity | Outbox poison-queue replay UI |
| E0758 | P1 | M | OSS-parity | GitHub App install wizard |
| E0759 | P1 | L | OSS-parity | GitLab OAuth app wizard |
| E0760 | P1 | S | OSS-parity | Bitbucket/Gitea forge parity |
| E0761 | P1 | M | OSS-parity | Email SMTP template i18n |
| E0762 | P1 | L | OSS-parity | PagerDuty/Opsgenie notify cues (optional) |
| E0763 | P1 | S | OSS-parity | Generic webhook transform DSL |
| E0764 | P1 | M | OSS-parity | Integration health board expand connectors |
| E0765 | P1 | L | OSS-parity | OAuth token vault rotate cues |
| E0766 | P1 | S | OSS-parity | Forge PR decorate rate limits |
| E0767 | P1 | M | OSS-parity | Jira epic/story hierarchy map |
| E0768 | P1 | L | OSS-parity | ServiceNow CMDB CI link cues |
| E0769 | P1 | S | OSS-parity | Integration dry-run simulators |
| E0770 | P1 | M | OSS-parity | Connector credential expiry board |
| E0771 | P2 | L | OSS-parity | Multi-workspace Slack routing |
| E0772 | P2 | S | OSS-parity | Integration audit of outbound payloads |
| E0773 | P2 | M | OSS-parity | SARIF upload to forges deepen |
| E0774 | P2 | L | OSS-parity | DefectDojo push adapter deepen |
| E0775 | P2 | S | OSS-parity | Dependency-Track push adapter deepen |
| E0776 | P2 | M | OSS-parity | Faraday push/pull deepen |
| E0777 | P2 | L | OSS-parity | SIEM HEC/CEF connectors deepen |
| E0778 | P2 | S | OSS-parity | S3/MinIO evidence export connector |
| E0779 | P2 | M | OSS-parity | SFTP sneakernet export connector |
| E0780 | P2 | L | OSS-parity | Integration retry budgets UI |
| E0781 | P2 | S | OSS-parity | mTLS client cert for webhooks |
| E0782 | P2 | M | OSS-parity | Integration sandbox tenants |
| E0783 | P2 | L | OSS-parity | Connector version compatibility matrix |
| E0784 | P2 | S | OSS-parity | Integration error taxonomy |
| E0785 | P2 | M | OSS-parity | Forge CODEOWNERS sync |
| E0786 | P2 | L | OSS-parity | Issue auto-close on resolve deepen |
| E0787 | P2 | S | OSS-parity | Comment sync conflict resolver |
| E0788 | P2 | M | OSS-parity | Integration secrets in support bundle redaction |
| E0789 | P2 | L | OSS-parity | Webhook schema registry |
| E0790 | P2 | S | OSS-parity | Integration load-test recipes |
| E0791 | P2 | M | OSS-parity | Custom connector SPI |
| E0792 | P2 | L | OSS-parity | Zapier-like local recipe engine (lite) |
| E0793 | P2 | S | OSS-parity | Integration health EU gate dimension |
| E0794 | P2 | M | OSS-parity | Notify quiet hours calendar |
| E0795 | P2 | L | OSS-parity | Digest aggregation rules |
| E0796 | P2 | S | OSS-parity | Integration onboarding checklist |
| E0797 | P2 | M | OSS-parity | Partner API keys scoped |
| E0798 | P2 | L | OSS-parity | Integration metrics Prometheus |
| E0799 | P2 | S | OSS-parity | Dead-letter alert channels |
| E0800 | P2 | M | OSS-parity | Honest: not ITSM SaaS banner |

## Export / replay / custody (`DATA_EXPORT`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0801 | P1 | S | OSS-parity | Excel findings export polish |
| E0802 | P1 | M | OSS-parity | CodeCharta metrics pack deepen |
| E0803 | P1 | L | OSS-parity | Auditor replay pack UI |
| E0804 | P1 | S | OSS-parity | Hash-chained export verify CLI |
| E0805 | P1 | M | OSS-parity | Evidence capsule batch verify expand |
| E0806 | P1 | L | OSS-parity | Export watermarking deepen |
| E0807 | P1 | S | OSS-parity | Redaction profile library |
| E0808 | P1 | M | OSS-parity | Export scheduling (cron) board |
| E0809 | P1 | L | OSS-parity | Large export streaming/pagination |
| E0810 | P1 | S | OSS-parity | Parquet/CSV analytics export |
| E0811 | P1 | M | OSS-parity | GraphML supply-chain export |
| E0812 | P1 | L | OSS-parity | STIX bundle export deepen |
| E0813 | P1 | S | OSS-parity | CSAF export queue |
| E0814 | P1 | M | OSS-parity | OpenVEX batch export |
| E0815 | P1 | L | OSS-parity | SBOM zip multi-product export |
| E0816 | P1 | S | OSS-parity | Counsel markdown pack zip |
| E0817 | P1 | M | OSS-parity | Authority pack sneakernet USB layout |
| E0818 | P1 | L | OSS-parity | Export encryption at rest cues |
| E0819 | P1 | S | OSS-parity | Export custody receipt generator |
| E0820 | P1 | M | OSS-parity | Diff two exports |
| E0821 | P2 | L | OSS-parity | Export retention & legal hold |
| E0822 | P2 | S | OSS-parity | Export access audit |
| E0823 | P2 | M | OSS-parity | Signed export manifest (local keys) |
| E0824 | P2 | L | OSS-parity | Export format versioning |
| E0825 | P2 | S | OSS-parity | Partial export by article/tag |
| E0826 | P2 | M | OSS-parity | Export performance SLO |
| E0827 | P2 | L | OSS-parity | Air-gap export media builder |
| E0828 | P2 | S | OSS-parity | Export virus-scan hook cue |
| E0829 | P2 | M | OSS-parity | Customer data portability pack |
| E0830 | P2 | L | OSS-parity | GDPR erase export exceptions log |
| E0831 | P2 | S | OSS-parity | Export template marketplace (local) |
| E0832 | P2 | M | OSS-parity | PDF board pack generator deepen |
| E0833 | P2 | L | OSS-parity | PPTX exec summary cues |
| E0834 | P2 | S | OSS-parity | HTML offline dossier viewer |
| E0835 | P2 | M | OSS-parity | Export include HonestGaps always |
| E0836 | P2 | L | OSS-parity | Export schema JSON Schema publish |
| E0837 | P2 | S | OSS-parity | Delta export since timestamp |
| E0838 | P2 | M | OSS-parity | Export compress zstd/gzip options |
| E0839 | P2 | L | OSS-parity | Multi-tenant batch export jobs |
| E0840 | P2 | S | OSS-parity | Export failure quarantine |
| E0841 | P2 | M | OSS-parity | Export metrics for ops |
| E0842 | P2 | L | OSS-parity | Capsule handoff verify expand |
| E0843 | P2 | S | OSS-parity | Export preview before download |
| E0844 | P2 | M | OSS-parity | Watermark per recipient |
| E0845 | P2 | L | OSS-parity | Export password-protect ZIP (local) |
| E0846 | P2 | S | OSS-parity | Export chain-of-custody PDF |
| E0847 | P2 | M | OSS-parity | Re-import exported capsules test |
| E0848 | P2 | L | OSS-parity | Export for eDiscovery hold |
| E0849 | P2 | S | OSS-parity | Export i18n filenames |
| E0850 | P2 | M | OSS-parity | Export CI artifact attach |

## UI / workflow / accessibility (`UI_UX`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0851 | P1 | S | OSS-parity | Findings saved views deepen |
| E0852 | P1 | M | OSS-parity | Keyboard-first triage mode |
| E0853 | P1 | L | OSS-parity | Bulk actions progress toasts |
| E0854 | P1 | S | OSS-parity | Dark/light theme polish (product tokens) |
| E0855 | P1 | M | OSS-parity | EU Compliance deepen actions IA cleanup |
| E0856 | P1 | L | OSS-parity | Onboarding empty-state tours |
| E0857 | P1 | S | OSS-parity | Command palette for operators |
| E0858 | P1 | M | OSS-parity | Global search across findings/products |
| E0859 | P1 | L | OSS-parity | Accessible tables (ARIA) harden |
| E0860 | P1 | S | OSS-parity | Mobile-responsive triage (limited) |
| E0861 | P1 | M | OSS-parity | Density settings compact/comfy |
| E0862 | P1 | L | OSS-parity | Column picker persistence |
| E0863 | P1 | S | OSS-parity | Inline severity edit with audit |
| E0864 | P1 | M | OSS-parity | Finding detail split view |
| E0865 | P1 | L | OSS-parity | Graph canvas for attack paths MVP |
| E0866 | P1 | S | OSS-parity | SBOM explorer tree virtualized |
| E0867 | P1 | M | OSS-parity | Portal preview iframe |
| E0868 | P1 | L | OSS-parity | Counsel pack wizard stepper |
| E0869 | P1 | S | OSS-parity | Gate evaluate result explain panel |
| E0870 | P1 | M | OSS-parity | HonestGaps searchable UI |
| E0871 | P2 | L | OSS-parity | Leadership scorecard charts |
| E0872 | P2 | S | OSS-parity | Trend sparklines on product cards |
| E0873 | P2 | M | OSS-parity | Notification center in-app |
| E0874 | P2 | L | OSS-parity | Job progress center |
| E0875 | P2 | S | OSS-parity | Error boundary with support bundle link |
| E0876 | P2 | M | OSS-parity | i18n UI DE/FR/NL packs |
| E0877 | P2 | L | OSS-parity | Date/time locale formatting |
| E0878 | P2 | S | OSS-parity | Copy deep-link buttons everywhere |
| E0879 | P2 | M | OSS-parity | Undo for bulk tag/assign |
| E0880 | P2 | L | OSS-parity | Diff view for policy packs |
| E0881 | P2 | S | OSS-parity | Markdown notes with attachments |
| E0882 | P2 | M | OSS-parity | Avatar/owner picker |
| E0883 | P2 | L | OSS-parity | Filter chips UX polish |
| E0884 | P2 | S | OSS-parity | Sticky action bars |
| E0885 | P2 | M | OSS-parity | Print styles for dossiers |
| E0886 | P2 | L | OSS-parity | Empty-state sample data loaders |
| E0887 | P2 | S | OSS-parity | UI performance: virtual lists |
| E0888 | P2 | M | OSS-parity | Optimistic UI for dry-run toggles |
| E0889 | P2 | L | OSS-parity | Form validation consistency |
| E0890 | P2 | S | OSS-parity | Role-aware nav hiding |
| E0891 | P2 | M | OSS-parity | Tenant switcher UX |
| E0892 | P2 | L | OSS-parity | Wizard for first scan |
| E0893 | P2 | S | OSS-parity | Compare two scans UI |
| E0894 | P2 | M | OSS-parity | Heatmap calendar for incidents |
| E0895 | P2 | L | OSS-parity | Drag-drop SARIF upload |
| E0896 | P2 | S | OSS-parity | UI checklist for WCAG AA |
| E0897 | P2 | M | OSS-parity | Customizable home dashboard |
| E0898 | P2 | L | OSS-parity | Pinned products |
| E0899 | P2 | S | OSS-parity | Recent activity feed |
| E0900 | P2 | M | OSS-parity | UI cue banners for lite vs SaaS |

## Scale / SLO / reliability (`PERF_SCALE`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0901 | P1 | S | OSS-parity | 1M findings scale suite expand |
| E0902 | P1 | M | OSS-parity | Keyset pagination everywhere audit |
| E0903 | P1 | L | OSS-parity | Finding list p95 SLO board |
| E0904 | P1 | S | OSS-parity | DB index advisor cues |
| E0905 | P1 | M | OSS-parity | Read replica routing docs/cues |
| E0906 | P1 | L | OSS-parity | Cache layer for leadership scorecards |
| E0907 | P1 | S | OSS-parity | Async export workers deepen |
| E0908 | P1 | M | OSS-parity | Scan ingest backpressure |
| E0909 | P1 | L | OSS-parity | Bulk import streaming parser |
| E0910 | P1 | S | OSS-parity | Search index (optional OpenSearch) adapter |
| E0911 | P1 | M | OSS-parity | Query timeout budgets |
| E0912 | P1 | L | OSS-parity | N+1 query hunters in CI |
| E0913 | P1 | S | OSS-parity | Connection pool tuning recipes |
| E0914 | P1 | M | OSS-parity | Hot partition tenant isolation tests |
| E0915 | P1 | L | OSS-parity | Archive cold findings tier |
| E0916 | P1 | S | OSS-parity | Vacuum/analyze automation cues |
| E0917 | P1 | M | OSS-parity | Prometheus cardinality budget |
| E0918 | P1 | L | OSS-parity | Load-test k6 recipes expand |
| E0919 | P1 | S | OSS-parity | Chaos disk-full drills |
| E0920 | P1 | M | OSS-parity | Backup restore time SLO |
| E0921 | P2 | L | OSS-parity | Multi-region lag metrics |
| E0922 | P2 | S | OSS-parity | API rate limit fairness |
| E0923 | P2 | M | OSS-parity | Webhook fan-out concurrency limits |
| E0924 | P2 | L | OSS-parity | UI bundle size budget |
| E0925 | P2 | S | OSS-parity | SSR/CSR split for heavy pages |
| E0926 | P2 | M | OSS-parity | Image/SBOM blob storage lifecycle |
| E0927 | P2 | L | OSS-parity | Compression for large JSON APIs |
| E0928 | P2 | S | OSS-parity | gRPC optional internal bus (lab) |
| E0929 | P2 | M | OSS-parity | Batch gate evaluate API |
| E0930 | P2 | L | OSS-parity | Materialized rollups for boards |
| E0931 | P2 | S | OSS-parity | Incremental scorecard recompute |
| E0932 | P2 | M | OSS-parity | Job queue priority lanes |
| E0933 | P2 | L | OSS-parity | Sticky sessions docs for HA |
| E0934 | P2 | S | OSS-parity | JVM heap recipes for 1M findings |
| E0935 | P2 | M | OSS-parity | Postgres tuning checklist |
| E0936 | P2 | L | OSS-parity | H2→Postgres migration verify |
| E0937 | P2 | S | OSS-parity | Flyway migration performance tests |
| E0938 | P2 | M | OSS-parity | Large tenant clone performance |
| E0939 | P2 | L | OSS-parity | Delete cascade performance |
| E0940 | P2 | S | OSS-parity | Orphan scan cleanup jobs |
| E0941 | P2 | M | OSS-parity | Metrics for GC pause p99 |
| E0942 | P2 | L | OSS-parity | Thread dump capture in support bundle |
| E0943 | P2 | S | OSS-parity | Slow query log exporter |
| E0944 | P2 | M | OSS-parity | CDN-less static asset caching |
| E0945 | P2 | L | OSS-parity | API pagination cursor tokens harden |
| E0946 | P2 | S | OSS-parity | Idempotency-Key support expand |
| E0947 | P2 | M | OSS-parity | Write-ahead audit buffer |
| E0948 | P2 | L | OSS-parity | Scale polish EU gate expand |
| E0949 | P2 | S | OSS-parity | Capacity calculator worksheet |
| E0950 | P2 | M | OSS-parity | Horizontal pod autoscaling recipes |

## Evaluator / procurement niche (`EVAL_BUYER`)

| ID | Pri | Eff | Niche | Enhancement |
|----|-----|-----|-------|-------------|
| E0951 | P0 | S | EU-moat | Evaluator RFP pack expand to 200 Qs |
| E0952 | P0 | M | EU-moat | Competitive matrix auto from HonestGaps |
| E0953 | P0 | L | EU-moat | Buyer diligence data room generator |
| E0954 | P0 | S | EU-moat | PoC success criteria checklist |
| E0955 | P0 | M | EU-moat | Reference architecture one-pager pack |
| E0956 | P0 | L | EU-moat | Security questionnaire CSV importer |
| E0957 | P0 | S | EU-moat | SOC2-mapping cues (honest, no cert) |
| E0958 | P0 | M | EU-moat | ISO27001 control mapping cues (honest) |
| E0959 | P0 | L | EU-moat | TISAX/ISA mapping cues (honest) |
| E0960 | P0 | S | EU-moat | Buyer air-gap PoC kit |
| E0961 | P0 | M | EU-moat | 30/60/90 day adoption plan generator |
| E0962 | P0 | L | EU-moat | ROI calculator cues (time saved) |
| E0963 | P0 | S | EU-moat | Replacement guide vs DefectDojo |
| E0964 | P0 | M | EU-moat | Replacement guide vs Dependency-Track |
| E0965 | P0 | L | EU-moat | Replacement guide vs Wiz (honest niche) |
| E0966 | P1 | S | EU-moat | EU sovereignty pitch deck outline |
| E0967 | P1 | M | EU-moat | Technical win themes library |
| E0968 | P1 | L | EU-moat | Objection handling playbook |
| E0969 | P1 | S | EU-moat | PoC dataset lab pack versioned |
| E0970 | P1 | M | EU-moat | Demo script library expand |
| E0971 | P1 | L | EU-moat | Video storyboard scripts (docs) |
| E0972 | P1 | S | EU-moat | Partner enablement kit |
| E0973 | P1 | M | EU-moat | Public sector tender annex templates |
| E0974 | P1 | L | EU-moat | Framework agreement schedule cues |
| E0975 | P1 | S | EU-moat | Data processing agreement pack |
| E0976 | P1 | M | EU-moat | Sub-processor list generator |
| E0977 | P1 | L | EU-moat | Penetration test summary redacted pack |
| E0978 | P1 | S | EU-moat | Architecture threat model one-pager |
| E0979 | P1 | M | EU-moat | Buyer reference call brief |
| E0980 | P1 | L | EU-moat | Success metrics baseline capture |
| E0981 | P1 | S | EU-moat | Gap closure commitment tracker |
| E0982 | P1 | M | EU-moat | Procurement BOM of software |
| E0983 | P1 | L | EU-moat | License compliance for buyer legal |
| E0984 | P1 | S | EU-moat | Export control / dual-use FAQ |
| E0985 | P1 | M | EU-moat | Accessibility statement generator |
| E0986 | P2 | L | EU-moat | Support SLAs menu (docs) |
| E0987 | P2 | S | EU-moat | Training curriculum for admins |
| E0988 | P2 | M | EU-moat | Certification path honest FAQ (no NB claim) |
| E0989 | P2 | L | EU-moat | Roadmap themes public (high-level) |
| E0990 | P2 | S | EU-moat | Release notes security-relevant filter |
| E0991 | P2 | M | EU-moat | CVE self-scan transparency report |
| E0992 | P2 | L | EU-moat | Third-party sensor attribution page |
| E0993 | P2 | S | EU-moat | Open-source credits deepen |
| E0994 | P2 | M | EU-moat | Contributor guide for parsers SPI |
| E0995 | P2 | L | EU-moat | Bug bounty scope template |
| E0996 | P2 | S | EU-moat | Responsible disclosure inbound |
| E0997 | P2 | M | EU-moat | Customer advisory board pack |
| E0998 | P2 | L | EU-moat | Case study outline templates |
| E0999 | P2 | S | EU-moat | Analyst briefing (honest, no MQ) |
| E1000 | P2 | M | EU-moat | Final freeze checklist for GA cut |
