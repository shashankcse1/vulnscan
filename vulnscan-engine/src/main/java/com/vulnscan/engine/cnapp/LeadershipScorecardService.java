package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.entity.ScheduleEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.repository.ScheduleRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.compliance.ComplianceDriftDeltaService;
import com.vulnscan.engine.sla.FindingSlaService;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 27 — Leadership Scorecard: evaluator-facing maturity narrative over existing
 * CNAPP cues. VPC control-plane maturity — not Wiz/Falcon SaaS parity / not a Gartner ranking claim.
 */
@Service
public class LeadershipScorecardService {

    private static final String CUE =
            "VPC control-plane maturity scorecard — not Wiz/Falcon SaaS parity / not a Gartner ranking claim";

    private final PostureScoreService postureScoreService;
    private final HygienePostureService hygienePostureService;
    private final VulnPrioritizationService vulnPrioritizationService;
    private final AttackPathRankerService attackPathRankerService;
    private final CompliancePackService compliancePackService;
    private final ComplianceDriftDeltaService complianceDriftDeltaService;
    private final FindingSlaService findingSlaService;
    private final BoardDigestService boardDigestService;
    private final CloudEdrCoverageService cloudEdrCoverageService;
    private final CloudAssetRepository assetRepository;
    private final ApplicationRepository applicationRepository;
    private final RepositoryRepository repositoryRepository;
    private final ScheduleRepository scheduleRepository;

    public LeadershipScorecardService(PostureScoreService postureScoreService,
                                      HygienePostureService hygienePostureService,
                                      VulnPrioritizationService vulnPrioritizationService,
                                      AttackPathRankerService attackPathRankerService,
                                      CompliancePackService compliancePackService,
                                      ComplianceDriftDeltaService complianceDriftDeltaService,
                                      FindingSlaService findingSlaService,
                                      BoardDigestService boardDigestService,
                                      CloudEdrCoverageService cloudEdrCoverageService,
                                      CloudAssetRepository assetRepository,
                                      ApplicationRepository applicationRepository,
                                      RepositoryRepository repositoryRepository,
                                      ScheduleRepository scheduleRepository) {
        this.postureScoreService = postureScoreService;
        this.hygienePostureService = hygienePostureService;
        this.vulnPrioritizationService = vulnPrioritizationService;
        this.attackPathRankerService = attackPathRankerService;
        this.compliancePackService = compliancePackService;
        this.complianceDriftDeltaService = complianceDriftDeltaService;
        this.findingSlaService = findingSlaService;
        this.boardDigestService = boardDigestService;
        this.cloudEdrCoverageService = cloudEdrCoverageService;
        this.assetRepository = assetRepository;
        this.applicationRepository = applicationRepository;
        this.repositoryRepository = repositoryRepository;
        this.scheduleRepository = scheduleRepository;
    }

    public Map<String, Object> brief(UUID tenantId) {
        Map<String, Object> scorecard = scorecard(tenantId);
        List<Map<String, Object>> caps = new ArrayList<>();
        caps.add(cap(1, "SCORECARD", "maturity", scorecard, "/scorecard"));
        caps.add(cap(2, "COVERAGE_COMPLETENESS", "coverage", coverageCompleteness(tenantId), "/coverage-completeness"));
        caps.add(cap(3, "RISK_PRIORITIES", "risk", riskPriorities(10, tenantId), "/risk-priorities"));
        caps.add(cap(4, "ATTACK_PATH_SUMMARY", "paths", attackPathSummary(tenantId), "/attack-path-summary"));
        caps.add(cap(5, "COMPLIANCE_MATURITY", "compliance", complianceMaturity(tenantId), "/compliance-maturity"));
        caps.add(cap(6, "BOARD_PACK", "board", boardPack(tenantId), "/board-pack"));
        caps.add(cap(7, "HONEST_GAPS", "honest", honestGaps(), "/honest-gaps"));
        // Brief itself is capability 8 in the catalog sense — include TREND-like signal from scorecard drivers
        Map<String, Object> recsPayload = new LinkedHashMap<>();
        recsPayload.put("count", ((List<?>) scorecard.getOrDefault("recommendations", List.of())).size());
        caps.add(cap(8, "RECOMMENDATIONS", "program", recsPayload, "/scorecard"));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tid(tenantId));
        out.put("capabilityCount", caps.size());
        out.put("compositeScore", scorecard.get("compositeScore"));
        out.put("grade", scorecard.get("grade"));
        out.put("capabilities", caps);
        out.put("recommendations", scorecard.get("recommendations"));
        out.put("cue", CUE);
        return out;
    }

    /** Six-dimension composite maturity scorecard. */
    public Map<String, Object> scorecard(UUID tenantId) {
        Map<String, Object> posture = postureScoreService.score(tenantId);
        Map<String, Object> sensor = hygienePostureService.sensorHealth(25, tenantId);
        Map<String, Object> policy = hygienePostureService.policyCoverage(25, tenantId);
        Map<String, Object> uncovered = cloudEdrCoverageService.uncoveredPublicCompute(25, tenantId);
        Map<String, Object> paths = attackPathRankerService.rankedPaths(25, tenantId);
        Map<String, Object> compliance = compliancePackService.summary();
        Map<String, Object> sla = findingSlaService.dashboard();
        Map<String, Object> stale = hygienePostureService.staleAssets(30, 25, tenantId);

        int coverageScore = dimCoverage(uncovered, stale, posture);
        int riskHygiene = dimRiskHygiene(posture);
        int attackPathExposure = dimAttackPaths(paths);
        int complianceDrift = dimCompliance(compliance);
        int sensorHealth = dimSensor(sensor, policy);
        int programOps = dimProgramOps(sla);

        // Equal weight average
        int composite = (int) Math.round((coverageScore + riskHygiene + attackPathExposure
                + complianceDrift + sensorHealth + programOps) / 6.0);
        String grade = gradeFor(composite);

        List<Map<String, Object>> dimensions = new ArrayList<>();
        dimensions.add(dimension("COVERAGE", "Coverage", coverageScore,
                "Inventory completeness + public compute EDR join"));
        dimensions.add(dimension("RISK_HYGIENE", "Risk Hygiene", riskHygiene,
                "Open critical / KEV / public exposure posture"));
        dimensions.add(dimension("ATTACK_PATH_EXPOSURE", "Attack Path Exposure", attackPathExposure,
                "Ranked path density and sensitive reach"));
        dimensions.add(dimension("COMPLIANCE_DRIFT", "Compliance Drift", complianceDrift,
                "Framework control pass rates"));
        dimensions.add(dimension("SENSOR_HEALTH", "Sensor Health", sensorHealth,
                "EDR agent health + prevention/response policy coverage"));
        dimensions.add(dimension("PROGRAM_OPS_SLA", "Program Ops / SLA", programOps,
                "SLA overdue and due-soon load"));

        List<Map<String, Object>> drivers = new ArrayList<>();
        addDriver(drivers, "UNCOVERED_PUBLIC", num(uncovered, "uncoveredPublicCompute"),
                "public compute without EDR", -12);
        addDriver(drivers, "OPEN_CRITICAL", num(posture, "openCritical"),
                "open critical findings", -6);
        addDriver(drivers, "KEV_OPEN", num(posture, "kevOpen"),
                "open KEV vulnerabilities", -8);
        addDriver(drivers, "SLA_OVERDUE", num(sla, "overdue"),
                "SLA-overdue findings", -5);
        addDriver(drivers, "PATHS", num(paths, "count"),
                "ranked attack paths in sample", -3);
        addDriver(drivers, "COMPLIANCE_FAIL", num(compliance, "failedControls"),
                "failing compliance controls", -2);
        addDriver(drivers, "SENSOR_ISSUES", num(sensor, "count"),
                "unhealthy / RFM / stale sensors", -4);
        drivers.sort(Comparator.comparingInt(d -> ((Number) d.getOrDefault("impact", 0)).intValue()));
        if (drivers.size() > 3) {
            drivers = new ArrayList<>(drivers.subList(0, 3));
        }

        List<String> recommendations = new ArrayList<>();
        for (Map<String, Object> d : drivers) {
            if (recommendations.size() >= 6) break;
            recommendations.add("Address " + d.get("code") + ": " + d.get("label") + ".");
        }
        if (recommendations.isEmpty()) {
            recommendations.add("Maintain continuous inventory enrich + EDR sync; re-check Leadership Scorecard weekly.");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("compositeScore", composite);
        out.put("grade", grade);
        out.put("dimensions", dimensions);
        out.put("drivers", drivers);
        out.put("recommendations", recommendations);
        out.put("postureScore", posture.get("score"));
        out.put("postureGrade", posture.get("grade"));
        out.put("tenantId", tid(tenantId));
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> coverageCompleteness(UUID tenantId) {
        List<CloudAssetEntity> assets = assets(tenantId);
        Map<String, Integer> byProvider = new LinkedHashMap<>();
        Map<String, Integer> byAccount = new LinkedHashMap<>();
        Instant freshest = null;
        Instant oldest = null;
        int compute = 0;
        for (CloudAssetEntity a : assets) {
            String p = a.getProvider() == null ? "unknown" : a.getProvider().toLowerCase(Locale.ROOT);
            byProvider.merge(p, 1, Integer::sum);
            String acct = a.getAccountId() == null || a.getAccountId().isBlank() ? "unknown" : a.getAccountId();
            byAccount.merge(acct, 1, Integer::sum);
            Instant seen = a.getLastSeenAt();
            if (seen != null) {
                if (freshest == null || seen.isAfter(freshest)) freshest = seen;
                if (oldest == null || seen.isBefore(oldest)) oldest = seen;
            }
            if (isCompute(a.getAssetType())) compute++;
        }

        Map<String, Object> uncovered = cloudEdrCoverageService.uncoveredPublicCompute(25, tenantId);
        Map<String, Object> multi = hygienePostureService.multiCloudComparison(tenantId);
        Map<String, Object> stale = hygienePostureService.staleAssets(30, 10, tenantId);

        int neverScannedRepos = 0;
        List<Map<String, Object>> repoSamples = new ArrayList<>();
        for (RepositoryEntity r : repositoryRepository.findAll()) {
            if (r.getLastScannedAt() != null) continue;
            neverScannedRepos++;
            if (repoSamples.size() < 10) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("repositoryId", r.getId().toString());
                row.put("name", r.getName());
                row.put("reason", "never scanned");
                repoSamples.add(row);
            }
        }
        int neverRunSchedules = 0;
        List<Map<String, Object>> scheduleSamples = new ArrayList<>();
        Instant grace = Instant.now().minus(Duration.ofDays(7));
        for (ScheduleEntity s : scheduleRepository.findAll()) {
            if (!s.isEnabled() || s.getLastRunAt() != null) continue;
            if (s.getCreatedAt() != null && s.getCreatedAt().isAfter(grace)) continue;
            neverRunSchedules++;
            if (scheduleSamples.size() < 10) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("scheduleId", s.getId().toString());
                row.put("cron", s.getCron());
                row.put("reason", "enabled schedule never run");
                scheduleSamples.add(row);
            }
        }

        Long syncAgeHours = freshest == null ? null
                : Duration.between(freshest, Instant.now()).toHours();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("assetCount", assets.size());
        out.put("computeCount", compute);
        out.put("byProvider", byProvider);
        out.put("accountCount", byAccount.size());
        out.put("byAccountSample", byAccount.entrySet().stream().limit(20)
                .collect(LinkedHashMap::new, (m, e) -> m.put(e.getKey(), e.getValue()), Map::putAll));
        out.put("freshestLastSeenAt", freshest == null ? null : freshest.toString());
        out.put("oldestLastSeenAt", oldest == null ? null : oldest.toString());
        out.put("syncAgeHours", syncAgeHours);
        out.put("staleAssets30d", stale.get("count"));
        out.put("uncoveredPublicCompute", uncovered.get("uncoveredPublicCompute"));
        out.put("uncoveredSample", uncovered.get("uncovered"));
        out.put("multiCloud", multi.get("clouds") != null ? multi.get("clouds") : multi);
        out.put("reposNeverScanned", neverScannedRepos);
        out.put("reposNeverScannedSample", repoSamples);
        out.put("schedulesNeverRun", neverRunSchedules);
        out.put("schedulesNeverRunSample", scheduleSamples);
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Inventory completeness / discovery confidence cues — " + CUE);
        return out;
    }

    public Map<String, Object> riskPriorities(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        Map<String, Object> vpr = vulnPrioritizationService.prioritized(cap, tenantId);
        List<Map<String, Object>> apps = new ArrayList<>();
        List<ApplicationEntity> allApps = new ArrayList<>(applicationRepository.findAll());
        allApps.sort(Comparator.comparingInt(ApplicationEntity::getRiskScore).reversed());
        for (ApplicationEntity app : allApps) {
            if (app.getRiskScore() < 50 && apps.size() >= 3) continue;
            if (apps.size() >= Math.min(10, cap)) break;
            if (app.getRiskScore() < 40 && !apps.isEmpty()) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("applicationId", app.getId().toString());
            row.put("name", app.getName());
            row.put("riskScore", app.getRiskScore());
            row.put("owners", app.getOwners());
            apps.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("vulns", vpr.get("vulnerabilities"));
        out.put("kevCount", vpr.get("kevCount"));
        out.put("reachableCount", vpr.get("reachableCount"));
        out.put("publicCount", vpr.get("publicCount"));
        out.put("highRiskApplications", apps);
        out.put("count", num(vpr, "count") + apps.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Board-sized VPR + high-risk applications — " + CUE);
        return out;
    }

    public Map<String, Object> attackPathSummary(UUID tenantId) {
        Map<String, Object> ranked = attackPathRankerService.rankedPaths(25, tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> paths = ranked.get("paths") instanceof List<?> list
                ? (List<Map<String, Object>>) list : List.of();
        int reachingSensitive = 0;
        List<Map<String, Object>> top = new ArrayList<>();
        for (Map<String, Object> p : paths) {
            boolean sensitive = reachesSensitive(p);
            if (sensitive) reachingSensitive++;
            if (top.size() < 5) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("score", p.get("score"));
                row.put("severity", p.get("severity"));
                row.put("hops", p.get("hops"));
                row.put("path", p.get("path"));
                row.put("signals", p.get("signals"));
                row.put("reachesSensitive", sensitive);
                row.put("rationale", p.get("rationale"));
                top.add(row);
            }
        }
        double pct = paths.isEmpty() ? 0.0
                : Math.round(1000.0 * reachingSensitive / paths.size()) / 10.0;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("pathCount", paths.size());
        out.put("reachingSensitive", reachingSensitive);
        out.put("percentReachingSensitive", pct);
        out.put("topPaths", top);
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Ranked attack-path rollup (BFS inventory graph) — " + CUE);
        return out;
    }

    public Map<String, Object> complianceMaturity(UUID tenantId) {
        Map<String, Object> summary = compliancePackService.summary();
        Map<String, Object> history = complianceDriftDeltaService.history(40);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> frameworks = summary.get("frameworks") instanceof List<?> list
                ? (List<Map<String, Object>>) list : List.of();
        List<Map<String, Object>> packRates = new ArrayList<>();
        for (Map<String, Object> pack : frameworks) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", pack.getOrDefault("id", pack.get("packId")));
            row.put("name", pack.getOrDefault("name", pack.get("id")));
            row.put("passed", pack.getOrDefault("passed", 0));
            row.put("failed", pack.getOrDefault("failed", 0));
            row.put("scorePercent", pack.get("scorePercent") != null ? pack.get("scorePercent")
                    : packScore(pack));
            packRates.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", summary.get("scorePercent"));
        out.put("passedControls", summary.get("passedControls"));
        out.put("failedControls", summary.get("failedControls"));
        out.put("packs", packRates);
        out.put("recentSnapshots", history.get("snapshots"));
        out.put("snapshotCount", history.get("count"));
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Compliance pack pass rates + snapshot history — not continuous GRC SaaS; " + CUE);
        return out;
    }

    public Map<String, Object> boardPack(UUID tenantId) {
        Map<String, Object> scorecard = scorecard(tenantId);
        Map<String, Object> board = boardDigestService.boardJson(tenantId);
        Map<String, Object> sla = findingSlaService.dashboard();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("generatedAt", Instant.now().toString());
        out.put("scorecard", Map.of(
                "compositeScore", scorecard.get("compositeScore"),
                "grade", scorecard.get("grade"),
                "dimensions", scorecard.get("dimensions"),
                "drivers", scorecard.get("drivers")
        ));
        out.put("board", board);
        out.put("sla", Map.of(
                "overdue", sla.getOrDefault("overdue", 0),
                "dueSoon7d", sla.getOrDefault("dueSoon7d", 0),
                "openSampled", sla.getOrDefault("openSampled", 0)
        ));
        out.put("nextActions", scorecard.get("recommendations"));
        out.put("htmlDigest", "/api/v1/cnapp/board/digest.html");
        out.put("pdfDigest", "/api/v1/cnapp/board/digest.pdf");
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Single board-pack JSON for eval demos — " + CUE);
        return out;
    }

    public Map<String, Object> honestGaps() {
        List<Map<String, Object>> gaps = new ArrayList<>();
        gaps.add(gap("CYPHER_GRAPH_DB", "deferred",
                "Security graph is BFS/filter Cypher-lite — not a real graph database."));
        gaps.add(gap("FALCON_IDENTITY", "deferred",
                "No Falcon Identity Protection / live IdP segregation-of-duties product."));
        gaps.add(gap("DISK_SNAPSHOT_CREATE", "deferred",
                "Cloud snapshot create/attach not shipped — operator-mounted RO FS only."));
        gaps.add(gap("PROPRIETARY_AGENTLESS", "non-goal",
                "No Wiz-style proprietary agentless sensors — inventory/collector control plane only."));
        gaps.add(gap("SAAS_PIXEL_PARITY", "non-goal",
                "Not year-one Wiz / Prisma / Falcon Cloud Security SaaS pixel-parity."));
        gaps.add(gap("GARTNER_MQ", "out-of-scope",
                "Magic Quadrant placement requires market presence/references — not a product feature claim."));
        gaps.add(gap("NON_JAVA_IAST_AGENTS", "stub",
                "Non-Java IAST is a contract stub — real Node/.NET/Python agents deferred."));
        gaps.add(gap("FULL_JIRA_SYNC", "lite",
                "Ticket sync is status/comment/assignee lite — not full custom-field/attachment SaaS."));
        gaps.add(gap("ENISA_LIVE_FILING", "non-goal",
                "No ENISA live incident/advisory filing SaaS — authority packs are export cues only."));
        gaps.add(gap("EIDAS_QES_TSP", "non-goal",
                "QES handoff is a return-receipt cue — not an eIDAS QTSP / HSM / Rekor product."));
        gaps.add(gap("MSSP_SAAS_TDE", "non-goal",
                "MSSP portal is tenant-scoped lite — not encrypted multi-tenant SaaS / DB TDE."));
        gaps.add(gap("OFFLINE_VERIFY_REKOR", "lite",
                "Capsule offline verify is Ed25519 PEM (server or --local) — not Rekor/Fulcio transparency."));
        gaps.add(gap("NOTIFIED_BODY_CERT", "non-goal",
                "Reference acceptance / evaluator share are self-attested kits — not notified-body certification."));
        gaps.add(gap("GATE_ACCEPTANCE_FRESHNESS", "lite",
                "Gate requireAcceptanceFresh / share history detail cues are self-attested freshness floors — not accreditation."));
        gaps.add(gap("PROOF_QES_RECEIPT_LITE", "lite",
                "Proof-board QES/receipt excerpts are operator cues — not eIDAS QTSP return or Rekor transparency."));
        gaps.add(gap("WEEK_OPS_CLOSE_LITE", "lite",
                "Week-ops close orchestrates isolation + acceptance + share — not a SOAR/incident playbook product."));
        gaps.add(gap("PATH_COMPLETE_WEEK_OPS_LITE", "lite",
                "Path-complete nextAction and digest weekOpsCloseHint are operator cues — not auto-scheduled close."));
        gaps.add(gap("CVD_REPORTER_STATUS_LITE", "lite",
                "Public CVD tracking token status is hash-only redacted lookup — not bug-bounty platform / not ENISA filing."));
        gaps.add(gap("DORA_CONCENTRATION_LITE", "lite",
                "DORA ICT concentration board is heuristic provider roll-up — not ESMA/ECB supervisory filing SaaS."));
        gaps.add(gap("COUNSEL_GAP_BRIEF_LITE", "lite",
                "Counsel gap-brief memo is operator briefing — not legal advice / not outside-counsel work product."));
        gaps.add(gap("QES_DOC_ATTACH_LITE", "lite",
                "QES handoff DoC attach is export-hash cue — not eIDAS QES / not HSM / not Rekor."));
        gaps.add(gap("NIS2_ENTITY_REGISTRY_LITE", "lite",
                "NIS2 entity registry is in-memory per-JVM lab list — not national entity registry SaaS."));
        gaps.add(gap("CAPSULE_CUSTODY_LITE", "lite",
                "Capsule custody chain is SEALED→EXPORT→RECEIPT→WAREHOUSE cue — not full chain-of-custody product."));
        gaps.add(gap("COUNSEL_I18N_LITE", "lite",
                "Counsel pack DE/FR/NL stubs fall back to EN — not certified legal translation."));
        gaps.add(gap("NIS2_ART21_MEASURES_LITE", "lite",
                "NIS2 Art.21 measures library is in-memory lab catalog — not full ISMS / not ENISA filing."));
        gaps.add(gap("DORA_TLPT_ICT_INCIDENT_LITE", "lite",
                "DORA TLPT/ICT-incident packs are campaign shells — not ESMA/ECB live filing."));
        gaps.add(gap("CRA_PRODUCT_LINE_ROLLUP_LITE", "lite",
                "CRA product-line rollup groups lab products — not notified-body / not full Annex VII CMS."));
        gaps.add(gap("SCHEDULED_WEEK_OPS_LITE", "lite",
                "Scheduled week-ops close preview is dry-run only — not auto-scheduled SOAR close."));
        gaps.add(gap("NIS2_ENTITY_MEASURES_COVERAGE_LITE", "lite",
                "NIS2 entity × Art.21 coverage matrix is heuristic — not national registry SaaS."));
        gaps.add(gap("KUBESCAPE_EVAL_LITE", "lite",
                "Kubescape evaluate is catalog-heuristic + optional binary — not live KSPM SaaS / not Wiz KSPM."));
        gaps.add(gap("KICS_EVAL_LITE", "lite",
                "KICS evaluate is seed IaC heuristics — not Checkov replacement SaaS / not Wiz IaC."));
        gaps.add(gap("GATEKEEPER_EVAL_LITE", "lite",
                "Gatekeeper evaluate is offline catalog heuristics — not live admission webhook product."));
        gaps.add(gap("FALCO_NIS2_EARLY_WARNING_LITE", "lite",
                "Falco early-warning cue is draft pack — not Falco daemon / not national CSIRT portal."));
        gaps.add(gap("CRA_SBOM_FRESHNESS_GATE_LITE", "lite",
                "CRA SBOM freshness gate is age check — not Dependency-Track SaaS."));
        gaps.add(gap("COSIGN_DOC_BIND_LITE", "lite",
                "Cosign DoC bind is lab stub hash — not Sigstore Rekor transparency / not eIDAS."));
        gaps.add(gap("PROWLER_EVAL_LITE", "lite",
                "Prowler evaluate is catalog-heuristic CSPM — not Wiz CSPM / not live Prowler Cloud."));
        gaps.add(gap("PROWLER_DORA_CONCENTRATION_LITE", "lite",
                "Prowler→DORA concentration bridge is overlay cues — not ESMA/ECB supervisory filing."));
        gaps.add(gap("SARIF_MERGE_BOARD_LITE", "lite",
                "SARIF merge board is fingerprint multi-scanner merge — not full DefectDojo SaaS."));
        gaps.add(gap("SARIF_EU_ARTICLE_TAGS_LITE", "lite",
                "SARIF EU article tags are heuristic CRA/NIS2/DORA cues — not notified-body opinion."));
        gaps.add(gap("SOVEREIGN_OFFLINE_PACK_LITE", "lite",
                "Sovereign offline pack is Trivy/Grype+counsel digest cue — not accredited air-gap certification."));
        gaps.add(gap("EU_EVIDENCE_CI_GATE_LITE", "lite",
                "EU evidence gap CI gate fails builds on readiness gaps — not SOAR / not notified-body."));
        gaps.add(gap("PROWLER_NIS2_ART21_LITE", "lite",
                "Prowler→NIS2 Art.21 evidence bridge is catalog-heuristic — not ENISA filing / not Wiz CSPM."));
        gaps.add(gap("SARIF_COUNSEL_AUTHORITY_EXCERPT_LITE", "lite",
                "SARIF merge counsel/authority excerpt is operator briefing — not outside-counsel work product."));
        gaps.add(gap("EU_EVIDENCE_GITLAB_GATE_LITE", "lite",
                "GitLab EU evidence-gate sample + gate SARIF EU tags — not GitLab Ultimate SaaS / not SOAR."));
        gaps.add(gap("TRIVY_GRYPE_EVAL_LITE", "lite",
                "Trivy/Grype evaluate is catalog-heuristic — not Aqua/Anchore Enterprise / not Wiz SCA."));
        gaps.add(gap("CRA_PORTAL_SBOM_FRESHNESS_CUE_LITE", "lite",
                "Public CRA portal SBOM freshness cue is age check — not Dependency-Track / not notified-body portal."));
        gaps.add(gap("WEEK_OPS_SARIF_EVIDENCE_DIGEST_LITE", "lite",
                "Week-ops digest SARIF/evidence-gate embeds are rollups — not PagerDuty/SIEM / not GRC engine."));
        gaps.add(gap("CHECKOV_EVAL_ART13_LITE", "lite",
                "Checkov→Art.13 evaluate is catalog-heuristic — not Prisma/Bridgecrew SaaS."));
        gaps.add(gap("SEMGREP_EVAL_ART13_LITE", "lite",
                "Semgrep→Art.13 evaluate is catalog-heuristic — not Semgrep Cloud SaaS."));
        gaps.add(gap("KUBE_BENCH_ART21_LITE", "lite",
                "kube-bench→Art.21 evidence bridge is catalog CIS — not Aqua KSPM / not ENISA filing."));
        gaps.add(gap("EU_GATE_SARIF_TAGS_LITE", "lite",
                "EU evidence gate SARIF tag dimension is CI heuristic — not SOAR."));
        gaps.add(gap("COSIGN_SYFT_ATTEST_LITE", "lite",
                "Cosign/Syft attest deepen is lab hash cue — not Rekor / not eIDAS."));
        gaps.add(gap("SARIF_DD_MSSP_COUNSEL_LITE", "lite",
                "SARIF→DefectDojo export + MSSP counsel share — not DD/MSSP SaaS / not TDE."));
        gaps.add(gap("TRIVY_ART20_LITE", "lite",
                "Trivy→CRA Art.20 evidence is catalog-heuristic — not Aqua Enterprise / not notified-body."));
        gaps.add(gap("GRYPE_ART20_LITE", "lite",
                "Grype→CRA Art.20 evidence is catalog-heuristic — not Anchore Enterprise / not notified-body."));
        gaps.add(gap("GATEKEEPER_ART21_LITE", "lite",
                "Gatekeeper→Art.21 evidence is offline catalog — not live admission webhook."));
        gaps.add(gap("KYVERNO_EVAL_ART21_LITE", "lite",
                "Kyverno evaluate→Art.21 is catalog-heuristic — not Kyverno Enterprise / not ENISA."));
        gaps.add(gap("HADOLINT_EVAL_ART13_LITE", "lite",
                "Hadolint→Art.13 design tags are catalog heuristics — not Hadolint Cloud."));
        gaps.add(gap("DOCKLE_EVAL_ART13_LITE", "lite",
                "Dockle→Art.13 design tags are catalog CIS cues — not Dockle Cloud / not Aqua CIS."));
        gaps.add(gap("TERRASCAN_EVAL_ART13_LITE", "lite",
                "Terrascan→Art.13 evaluate is catalog-heuristic — not Accurics/Tenable SaaS."));
        gaps.add(gap("TFSEC_EVAL_ART13_LITE", "lite",
                "tfsec→Art.13 evaluate is catalog-heuristic — not Aqua tfsec Cloud."));
        gaps.add(gap("GITLEAKS_EVAL_ART13_LITE", "lite",
                "Gitleaks→Art.13 evaluate is catalog-heuristic — not GitGuardian SaaS."));
        gaps.add(gap("EU_GATE_ART20_SCA_LITE", "lite",
                "EU evidence gate Art.20/SCA fail dimension is CI heuristic — not SOAR / not notified-body."));
        gaps.add(gap("NUCLEI_NIS2_EARLY_WARNING_LITE", "lite",
                "Nuclei→NIS2 Art.23 early-warning is draft cue — not ProjectDiscovery Cloud / not CSIRT portal."));
        gaps.add(gap("TRUFFLEHOG_EVAL_ART13_LITE", "lite",
                "TruffleHog→Art.13 evaluate is catalog-heuristic — not TruffleHog Enterprise."));
        gaps.add(gap("KUBE_HUNTER_ART21_LITE", "lite",
                "kube-hunter→Art.21 evidence is catalog-heuristic — not Aqua SaaS / not ENISA."));
        gaps.add(gap("OSQUERY_ART21_LITE", "lite",
                "osquery→Art.21 evidence is catalog-heuristic — not FleetDM SaaS / not ENISA."));
        gaps.add(gap("WAZUH_NIS2_EARLY_WARNING_LITE", "lite",
                "Wazuh→NIS2 Art.23 early-warning is draft cue — not Wazuh Cloud / not CSIRT portal."));
        gaps.add(gap("EU_GATE_ART21_LITE", "lite",
                "EU evidence gate Art.21 fail dimension is CI heuristic — not SOAR / not ISMS."));
        gaps.add(gap("FALCO_EVAL_ART21_LITE", "lite",
                "Falco evaluate→Art.21 is catalog-heuristic — not Falco daemon / not ENISA."));
        gaps.add(gap("OPENVEX_ART20_LITE", "lite",
                "OpenVEX→CRA Art.20 evidence is catalog VEX cues — not OpenVEX SaaS / not notified-body."));
        gaps.add(gap("FINDING_AUTO_RESOLVE_LITE", "lite",
                "Auto-resolve on reimport is fingerprint FIXED/reopen — not full DefectDojo engagement engine."));
        gaps.add(gap("ACCEPTED_RISK_EXPIRY_LITE", "lite",
                "Accepted-risk expiry + reopen is waiver sweep heuristic — not full GRC exception workflow."));
        gaps.add(gap("BRANCH_SCOPED_FINDINGS_LITE", "lite",
                "Branch/version scoped findings use scan optionsJson — not full product-branch CMS."));
        gaps.add(gap("OPENVEX_AUTHOR_LITE", "lite",
                "OpenVEX author-from-finding is suppression + statement cue — not OpenVEX SaaS authoring UI."));
        gaps.add(gap("SBOM_DELTA_ALERT_LITE", "lite",
                "SBOM delta alert is threshold on diff metrics — not Dependency-Track SaaS alerts."));
        gaps.add(gap("IMPORT_PARSER_SPI_LITE", "lite",
                "Import parser SPI v1 covers 10 high-value formats — not DefectDojo 200+ parser parity."));
        gaps.add(gap("BOM_INVENTORY_SPDX_LITE", "lite",
                "BOM inventory + SPDX export is component rollup cue — not Dependency-Track SaaS."));
        gaps.add(gap("VDR_EXPORT_LITE", "lite",
                "VDR export is finding-derived disclosure cue — not ENISA EVD / not notified-body."));
        gaps.add(gap("CSAF_VEX_IO_LITE", "lite",
                "CSAF VEX I/O is import/export cue — not CSAF provider network / not OpenVEX Hub."));
        gaps.add(gap("SBOM_HASH_INTEGRITY_LITE", "lite",
                "SBOM hash integrity is presence cue — not binary verify / not Rekor."));
        gaps.add(gap("COMPONENT_POLICY_CEL_LITE", "lite",
                "Component policy CEL-lite is rule evaluate — not OPA/Rego SaaS / not DT policy engine."));
        gaps.add(gap("FINDING_BLAST_SBOM_VEX_GATE_LITE", "lite",
                "Finding blast + gate failOn SBOM/VEX is CI heuristic — not Wiz attack-path / not SOAR."));
        gaps.add(gap("LICENSE_GROUPS_LITE", "lite",
                "License groups are permissive/copyleft cues — not FOSSA/Mend SaaS policy packs."));
        gaps.add(gap("SPDX_CDX_CONVERT_LITE", "lite",
                "SPDX↔CycloneDX convert is structural JSON — not full SPDX tooling / not DT SaaS."));
        gaps.add(gap("SBOM_FRESHNESS_SLO_LITE", "lite",
                "SBOM freshness SLO is target % / max stale — not Dependency-Track SaaS alerts."));
        gaps.add(gap("MULTI_FEED_PROVENANCE_LITE", "lite",
                "Multi-feed provenance is engine agreement cue — not DT multi-analyzer SaaS."));
        gaps.add(gap("SBOM_EXPLORER_LITE", "lite",
                "SBOM explorer is component search across BOMs — not DT portfolio UI SaaS."));
        gaps.add(gap("EU_GATE_LICENSE_LITE", "lite",
                "EU evidence gate failOn LICENSE is denied-license heuristic — not SOAR / not FOSSA."));
        gaps.add(gap("GUAC_COLLECTOR_LITE", "lite",
                "GUAC collector is in-memory SBOM/VEX edges — not GUAC Neo4j / not Cypher required."));
        gaps.add(gap("OPENSF_SCORECARD_LITE", "lite",
                "OpenSSF Scorecard evaluate is seeded check scores — not scorecard.dev SaaS / not GitHub App."));
        gaps.add(gap("ALLSTAR_POLICY_LITE", "lite",
                "AllStar policy bridge is seeded org policy cues — not live AllStar GitHub App."));
        gaps.add(gap("SLSA_LEVEL_TRACKER_LITE", "lite",
                "SLSA level tracker is per-subject board — not Sigstore Rekor / not Fulcio SaaS."));
        gaps.add(gap("ATTESTATION_STORE_LAB_LITE", "lite",
                "Attestation store lab is Cosign/Syft/SLSA cue inventory — not Rekor transparency."));
        gaps.add(gap("RELEASE_CHECKLIST_LITE", "lite",
                "Release checklist orchestrates Scorecard/AllStar/SLSA/air-gap cues — not CD release SaaS."));
        gaps.add(gap("CHAINGUARD_ART13_BOARD_LITE", "lite",
                "Chainguard→Art.13 board is minimal-base recommendation cue — not Chainguard Enforce SaaS."));
        gaps.add(gap("ZIZMOR_GHA_EVAL_LITE", "lite",
                "zizmor GHA evaluate is seeded workflow findings — not zizmor SaaS / not GHAS."));
        gaps.add(gap("ATTACK_PATH_CANVAS_LITE", "lite",
                "Attack-path canvas is nodes/edges from ranked paths — not Neo4j product / not Wiz canvas."));
        gaps.add(gap("SCORECARD_ART13_EVIDENCE_LITE", "lite",
                "Scorecard→Art.13 evidence tags failing checks — not scorecard.dev SaaS."));
        gaps.add(gap("GUAC_BLAST_RADIUS_LITE", "lite",
                "GUAC blast-radius is BFS on in-memory edges — not Neo4j Cypher / not Wiz blast."));
        gaps.add(gap("EU_GATE_SCORECARD_SLSA_RELEASE_LITE", "lite",
                "EU evidence gate failOn SCORECARD|SLSA|RELEASE is CI heuristic — not SOAR / not CD SaaS."));
        gaps.add(gap("SCOUTSUITE_EVAL_LITE", "lite",
                "Scout Suite evaluate is seeded multi-cloud findings — not Scout Suite SaaS / not Wiz CSPM."));
        gaps.add(gap("STEAMPIPE_QUERY_LITE", "lite",
                "Steampipe query is seeded SQL posture catalog — not live Steampipe / not Powerpipe SaaS."));
        gaps.add(gap("OPENSCAP_INGEST_LITE", "lite",
                "OpenSCAP ingest is XCCDF/XML cue + seeded baselines — not OpenSCAP SaaS / not SCAP workbench."));
        gaps.add(gap("PROWLER_LIVE_EVAL_LITE", "lite",
                "Prowler LIVE evaluate is optional binary + catalog fallback — not Prowler Cloud / not Wiz."));
        gaps.add(gap("KUBESCAPE_LIVE_EVAL_LITE", "lite",
                "Kubescape LIVE evaluate is optional cluster binary + catalog fallback — not Wiz KSPM / not ARMO."));
        gaps.add(gap("CLOUD_ASSET_TIMELINE_LITE", "lite",
                "Cloud asset timeline merges inventory + ASM history — not Wiz asset CRM / not commercial ASM."));
        gaps.add(gap("ASM_EXPOSURE_WATCH_LITE", "lite",
                "ASM exposure watch is snapshot + high-risk public cues — not continuous commercial ASM SaaS."));
        gaps.add(gap("TOXIC_COMBO_LIBRARY_LITE", "lite",
                "Toxic-combo library is editable in-memory YAML rules — not Wiz rule editor SaaS."));
        gaps.add(gap("CSPM_CONTROL_MAP_LITE", "lite",
                "CSPM control map is CIS/NIST/NIS2 crosswalk cues — not GRC SaaS / not notified-body."));
        gaps.add(gap("ADMISSION_REPORT_COLLECTOR_LITE", "lite",
                "Admission report collector is report-only Gatekeeper/Kyverno cues — not live admission webhook."));
        gaps.add(gap("CSPM_EVIDENCE_BOARD_LITE", "lite",
                "CSPM evidence board aggregates multi-sensor Art.21 cues — not Wiz CSPM board SaaS."));
        gaps.add(gap("ATTACK_PATH_CSPM_EXPORT_LITE", "lite",
                "Attack-path CSPM export is Graphviz/JSON cue — not Neo4j / not Wiz export SaaS."));
        gaps.add(gap("EU_GATE_CSPM_KSPM_LITE", "lite",
                "EU evidence gate failOn CSPM|KSPM is CI heuristic — not SOAR / not Wiz policy engine."));
        gaps.add(gap("WAZUH_EVAL_ART21_LITE", "lite",
                "Wazuh evaluate→Art.21 is catalog-heuristic — not Wazuh Cloud / not ENISA."));
        gaps.add(gap("FALCO_CI_GATE_LITE", "lite",
                "Falco CI gate is CRITICAL/HIGH fail threshold — not Falco daemon / not SOAR."));
        gaps.add(gap("OSQUERY_JOB_QUEUE_LITE", "lite",
                "osquery job queue is in-memory schedule + evaluate run — not FleetDM / not Kolide."));
        gaps.add(gap("RUNTIME_JOIN_SCORE_LITE", "lite",
                "Runtime join scores are confidence heuristics — not Falcon sensor correlation SaaS."));
        gaps.add(gap("RUNTIME_KILL_CHAIN_LITE", "lite",
                "Runtime kill-chain is process→image→CVE cue — not Falcon OverWatch / not Wiz kill-chain."));
        gaps.add(gap("EBPF_INGEST_CONTRACT_LITE", "lite",
                "eBPF ingest contract normalizes Tetragon/Tracee events — not Tetragon SaaS / not Falco daemon."));
        gaps.add(gap("CONTAINER_DRIFT_LITE", "lite",
                "Container drift compares running image vs SBOM — not Wiz drift SaaS."));
        gaps.add(gap("RUNTIME_SUPPRESSION_SYNC_LITE", "lite",
                "Runtime suppression sync maps FP cues to ASPM status — not SOAR / not full ASPM SaaS."));
        gaps.add(gap("RUNTIME_STIX_EXPORT_LITE", "lite",
                "Runtime STIX export is indicator bundle cue — not TAXII server / not MISP SaaS."));
        gaps.add(gap("RUNTIME_ATTACK_HEATMAP_LITE", "lite",
                "Runtime ATT&CK heatmap is tactic counts — not ATT&CK Navigator SaaS."));
        gaps.add(gap("RUNTIME_INCIDENT_TIMELINE_LITE", "lite",
                "Runtime incident timeline merges multi-sensor events — not SOAR / not Falcon timeline."));
        gaps.add(gap("RUNTIME_EVIDENCE_BOARD_LITE", "lite",
                "Runtime evidence board aggregates multi-sensor Art.21 cues — not Falcon/Sysdig console."));
        gaps.add(gap("EU_GATE_RUNTIME_CDR_LITE", "lite",
                "EU evidence gate failOn RUNTIME|CDR|FALCO is CI heuristic — not SOAR / not Falcon policy."));
        gaps.add(gap("RUNTIME_PLAYBOOK_TEMPLATES_LITE", "lite",
                "Runtime playbook templates are CDR response cues — not SOAR engine / not Falcon Fusion."));
        gaps.add(gap("CI_PIPELINE_PLAN_LITE", "lite",
                "CI pipeline plan is forge-agnostic step cues — not GHAS SaaS / not SecObserve Cloud."));
        gaps.add(gap("CI_PR_ANNOTATE_LITE", "lite",
                "PR annotate is Check/SARIF annotation cues — not GHAS PR UX / dryRun default."));
        gaps.add(gap("CI_PATH_OWNERS_LITE", "lite",
                "Path-owners map is CODEOWNERS + path filter cues — not GitHub CODEOWNERS SaaS."));
        gaps.add(gap("CI_SCA_CACHE_LITE", "lite",
                "Incremental SCA cache is fingerprint reuse cues — not Dependabot cache / not GHAS."));
        gaps.add(gap("CI_POLICY_PACK_STORE_LITE", "lite",
                "Policy pack store is versioned Rego/CEL cues — not OPA SaaS / not Styra."));
        gaps.add(gap("CI_BREAK_GLASS_LITE", "lite",
                "Break-glass is dual-control timed override — not SOAR / not permanent bypass SaaS."));
        gaps.add(gap("FIX_PR_METRICS_LITE", "lite",
                "Fix-PR metrics are merge-rate / time-to-fix cues — not Dependabot analytics SaaS."));
        gaps.add(gap("SCA_REACHABILITY_DEEPEN_LITE", "lite",
                "SCA reachability deepen is JVM/Node call-graph cues — not Snyk Reachability SaaS."));
        gaps.add(gap("PUSH_PROTECTION_FORGE_LITE", "lite",
                "Push-protection forge is Gitea/Bitbucket secret cues — not GHAS secret scanning SaaS."));
        gaps.add(gap("DX_SDK_STATUS_LITE", "lite",
                "DX SDK status is OpenAPI/SDK stub cues — not full springdoc portal / not GHAS DX."));
        gaps.add(gap("WEBHOOK_OUTBOX_LITE", "lite",
                "Webhook outbox is poison-queue list/replay cues — not full event-bus SaaS."));
        gaps.add(gap("CI_DX_EVIDENCE_BOARD_LITE", "lite",
                "CI/DX evidence board aggregates pipeline+annotate+break-glass cues — not GHAS / not SOAR."));
        gaps.add(gap("EU_GATE_CI_DX_PIPELINE_LITE", "lite",
                "EU evidence gate failOn CI|DX|PIPELINE is CI heuristic — not GHAS policy / not SOAR."));
        gaps.add(gap("EU_EVIDENCE_COMPLETENESS_LITE", "lite",
                "EU evidence completeness scorer is CRA/NIS2/DORA cues — not notified-body / not ENISA."));
        gaps.add(gap("EU_EVIDENCE_WIZARD_LITE", "lite",
                "EU evidence wizard is journey step cues — not GRC SaaS / not notified-body workflow."));
        gaps.add(gap("CRA_ART11_BINDER_LITE", "lite",
                "CRA Art.11 binder is CVD/incident→DoC cues — not ENISA filing / not PSIRT SaaS."));
        gaps.add(gap("DORA_TLPT_CAMPAIGN_LITE", "lite",
                "DORA TLPT campaign is supervisory pack lifecycle cues — not ESMA/ECB live filing."));
        gaps.add(gap("NIS2_CSIRT_TEMPLATES_LITE", "lite",
                "NIS2 CSIRT templates are Art.23 early-warning shells — not ENISA / not live CSIRT filing."));
        gaps.add(gap("EU_AUDITOR_REPLAY_PACK_LITE", "lite",
                "Auditor replay pack is sneakernet kit cues — not GRC auditor SaaS / not eIDAS."));
        gaps.add(gap("EU_COUNSEL_I18N_COMPLETENESS_LITE", "lite",
                "Counsel i18n completeness is DE/FR/NL coverage cues — not TMS / not legal translation SaaS."));
        gaps.add(gap("MSSP_WHITELABEL_PDF_LITE", "lite",
                "MSSP PDF white-label is brand/header cues — not MSSP SaaS / not TDE multi-tenant."));
        gaps.add(gap("EU_AUTHORITY_EDELIVERY_SIM_LITE", "lite",
                "Authority eDelivery sim is AS4 dry-run cues — not live eDelivery / not ENISA gateway."));
        gaps.add(gap("CRA_MANUFACTURER_PORTAL_BOARD_LITE", "lite",
                "CRA manufacturer portal board is public link-map cues — not CMS / not ERP / not PLM."));
        gaps.add(gap("EU_MULTI_ENTITY_ROLLUP_LITE", "lite",
                "EU multi-entity rollup is entity×product×readiness cues — not national registry / not ISMS."));
        gaps.add(gap("EU_PRODUCTIZATION_BOARD_LITE", "lite",
                "EU productization board aggregates DOC/PORTAL/AUTHORITY/TLPT cues — not notified-body."));
        gaps.add(gap("EU_GATE_DOC_PORTAL_AUTHORITY_TLPT_LITE", "lite",
                "EU evidence gate failOn DOC|PORTAL|AUTHORITY|TLPT is CI heuristic — not ENISA / not eIDAS."));
        gaps.add(gap("FINDINGS_SCALE_SUITE_LITE", "lite",
                "Findings scale suite is 1M-class plan/run cues — not real 1M CI / not perf SaaS."));
        gaps.add(gap("FINDING_KEYSET_BATCH_LITE", "lite",
                "Finding keyset/batch is cursor + seed cues — not search SaaS / not Elasticsearch."));
        gaps.add(gap("TENANT_BACKUP_AUTOMATION_LITE", "lite",
                "Tenant backup automation is export/schedule cues — not Velero / not pgBackRest SaaS."));
        gaps.add(gap("TENANT_RESTORE_AUTOMATION_LITE", "lite",
                "Tenant restore automation is NDJSON replay dry-run — not PG dump SaaS / not Velero."));
        gaps.add(gap("MULTI_REGION_HEALTH_LITE", "lite",
                "Multi-region health is peer/actuator cues — not global LB SaaS / not mesh product."));
        gaps.add(gap("FINDINGS_EXCEL_EXPORT_LITE", "lite",
                "Findings Excel export is xlsx/CSV-wrap cues — not Apache POI Excel SaaS."));
        gaps.add(gap("CODECHARTA_EXPORT_LITE", "lite",
                "CodeCharta export is cc.json-ish finding cues — not CodeCharta SaaS product."));
        gaps.add(gap("SLACK_TEAMS_DIGEST_DEEPEN_LITE", "lite",
                "Slack/Teams digest deepen is Block Kit/Adaptive Card cues — not Enterprise Grid SaaS."));
        gaps.add(gap("FINDING_NOTES_LITE", "lite",
                "Finding notes are pinned/private note-type cues — not DefectDojo notes SaaS."));
        gaps.add(gap("FARADAY_IMPORT_DEEPEN_LITE", "lite",
                "Faraday import deepen is import-mapped cues — not agent dispatcher / not bi-sync SaaS."));
        gaps.add(gap("FINDING_LIST_SLO_LITE", "lite",
                "Finding list SLO is latency/page-budget cues — not APM SaaS / not Datadog."));
        gaps.add(gap("SCALE_POLISH_BOARD_LITE", "lite",
                "Scale/polish board aggregates SCALE|BACKUP|HEALTH|EXPORT cues — not DR SaaS."));
        gaps.add(gap("EU_GATE_SCALE_BACKUP_HEALTH_EXPORT_LITE", "lite",
                "EU evidence gate failOn SCALE|BACKUP|HEALTH|EXPORT is CI heuristic — not DR / not APM."));
        gaps.add(gap("REFERENCE_KIT_SELF_CHECK_LITE", "lite",
                "Reference kit self-check is samples/reference acceptance cues — not notified-body / not ENISA."));
        gaps.add(gap("AIRGAP_KIT_COMPLETENESS_LITE", "lite",
                "Air-gap kit completeness is trust-root/offline-pack cues — not accredited air-gap cert."));
        gaps.add(gap("AUDIT_LOG_EXPORT_LITE", "lite",
                "Audit log export is NDJSON/CEF SIEM cues — not Splunk / not SIEM SaaS."));
        gaps.add(gap("PROMETHEUS_METRICS_CATALOG_LITE", "lite",
                "Prometheus metrics catalog is actuator metric cues — not Grafana Cloud / not Datadog."));
        gaps.add(gap("RATE_LIMIT_ABUSE_BOARD_LITE", "lite",
                "Rate-limit abuse board is API quota/CIDR cues — not WAF SaaS / not bot management."));
        gaps.add(gap("TENANT_ISOLATION_PROBE_LITE", "lite",
                "Tenant isolation probe is MSSP fail-closed cues — not MSSP SaaS / not TDE."));
        gaps.add(gap("CAPSULE_VERIFY_BATCH_DEEPEN_LITE", "lite",
                "Capsule verify-batch deepen is offline/--local batch cues — not eIDAS / not Rekor."));
        gaps.add(gap("GOLDEN_PATH_SLA_BOARD_LITE", "lite",
                "Golden-path SLA board is step latency/SLA cues — not SOAR / not journey SaaS."));
        gaps.add(gap("WEEK_OPS_CALENDAR_DEEPEN_LITE", "lite",
                "Week-ops calendar deepen is ICS event cues — not calendar SaaS / not Exchange."));
        gaps.add(gap("POLICY_PACK_DRIFT_LITE", "lite",
                "Policy pack drift is Rego/CEL version drift cues — not OPA SaaS / not Styra."));
        gaps.add(gap("FINDING_DEDUPE_DEEPEN_LITE", "lite",
                "Finding dedupe deepen is fingerprint merge cues — not DefectDojo dedupe SaaS."));
        gaps.add(gap("OPERATOR_EVIDENCE_BOARD_LITE", "lite",
                "Operator evidence board aggregates OPS|AIRGAP|ISOLATION|METRICS cues — not SOAR."));
        gaps.add(gap("EU_GATE_OPS_AIRGAP_ISOLATION_METRICS_LITE", "lite",
                "EU evidence gate failOn OPS|AIRGAP|ISOLATION|METRICS is CI heuristic — not Datadog / not TDE."));
        gaps.add(gap("CONNECTOR_HEALTH_BOARD_LITE", "lite",
                "Connector health board is Jira/SNOW/Slack/forge status cues — not ITSM SaaS / not Enterprise Grid."));
        gaps.add(gap("EVIDENCE_RETENTION_POLICY_LITE", "lite",
                "Evidence retention policy is retention/purge plan cues — not DLP / not legal-hold SaaS."));
        gaps.add(gap("CAPABILITY_MATRIX_LITE", "lite",
                "Capability matrix is shipped capability cues — not feature-flag SaaS / not LaunchDarkly."));
        gaps.add(gap("DR_RUNBOOK_LITE", "lite",
                "DR runbook is failover/restore checklist cues — not Velero / not multi-region DR SaaS."));
        gaps.add(gap("SECRETS_ROTATION_CHECKLIST_LITE", "lite",
                "Secrets rotation checklist is API/DB/forge token cues — not vault SaaS / not HSM."));
        gaps.add(gap("RBAC_MATRIX_EXPORT_LITE", "lite",
                "RBAC matrix export is role×endpoint coverage cues — not full IAM / not IdP directory SaaS."));
        gaps.add(gap("CONFIG_DRIFT_LITE", "lite",
                "Config drift is application.yml/env cue diffs — not GitOps SaaS / not Consul."));
        gaps.add(gap("SELF_SCAN_CVE_BOARD_LITE", "lite",
                "Self-scan CVE board is control-plane dependency CVE cues — not full self-SCA SaaS."));
        gaps.add(gap("SHIPPED_OSS_LICENSE_BOARD_LITE", "lite",
                "Shipped OSS license board is bundled OSS license cues — not FOSSA / not license SaaS."));
        gaps.add(gap("SUPPORT_BUNDLE_LITE", "lite",
                "Support bundle is logs/config/version manifest cues — not remote support SaaS / not RMM."));
        gaps.add(gap("UPGRADE_READINESS_LITE", "lite",
                "Upgrade readiness is Flyway/schema/API compatibility cues — not CD upgrade SaaS."));
        gaps.add(gap("INTEGRATION_HEALTH_BOARD_LITE", "lite",
                "Integration health board aggregates CONNECTOR|RETENTION|RBAC|UPGRADE cues — not ITSM."));
        gaps.add(gap("EU_GATE_CONNECTOR_RETENTION_RBAC_UPGRADE_LITE", "lite",
                "EU evidence gate failOn CONNECTOR|RETENTION|RBAC|UPGRADE is CI heuristic — not CD / not IAM SaaS."));
        gaps.add(gap("DATA_RESIDENCY_POLICY_LITE", "lite",
                "Data residency policy is EU locality/region cues — not GDPR SaaS / not DPA product."));
        gaps.add(gap("TRANSFER_IMPACT_CHECKLIST_LITE", "lite",
                "Transfer-impact checklist is Schrems/TIA documentation cues — not DPIA SaaS / not SCCs product."));
        gaps.add(gap("TENANT_SOFT_BOUNDARY_ATTEST_LITE", "lite",
                "Tenant soft-boundary attest is row/API scope cues — not MSSP SaaS / not TDE."));
        gaps.add(gap("TENANT_BACKUP_CUSTODY_LITE", "lite",
                "Tenant backup custody is hash/chain/restore attest cues — not Velero / not DR SaaS."));
        gaps.add(gap("WEBHOOK_DELIVERY_SLO_LITE", "lite",
                "Webhook delivery SLO is outbox latency/retry cues — not EventBridge / not webhook SaaS."));
        gaps.add(gap("IMPORT_PARSER_COVERAGE_LITE", "lite",
                "Import parser coverage is SPI format coverage cues — not DefectDojo 200+ parsers."));
        gaps.add(gap("ASPM_CORRELATION_BOARD_LITE", "lite",
                "ASPM correlation board is multi-feed/fingerprint join cues — not DefectDojo SaaS."));
        gaps.add(gap("CRA_PORTAL_ARTIFACT_FRESHNESS_LITE", "lite",
                "CRA portal artifact freshness is DoC/SBOM/CSAF age cues — not CMS / not portal SaaS."));
        gaps.add(gap("EU_ENTITY_RESIDENCY_ROLLUP_LITE", "lite",
                "EU entity residency rollup is entity×region cues — not MSSP SaaS / not TDE."));
        gaps.add(gap("EU_EVALUATOR_RFP_PACK_LITE", "lite",
                "Evaluator RFP pack is procurement questionnaire cues — not Gartner MQ / not notified-body."));
        gaps.add(gap("EU_SOVEREIGN_SCORECARD_BRIDGE_LITE", "lite",
                "Sovereign scorecard bridge is leadership→sovereign narrative cues — not Gartner MQ."));
        gaps.add(gap("SOVEREIGN_TRUST_BOARD_LITE", "lite",
                "Sovereign trust board aggregates RESIDENCY|BOUNDARY|WEBHOOK|ASPM cues — not Gartner."));
        gaps.add(gap("EU_GATE_RESIDENCY_BOUNDARY_WEBHOOK_ASPM_LITE", "lite",
                "EU evidence gate failOn RESIDENCY|BOUNDARY|WEBHOOK|ASPM is CI heuristic — not Gartner / not TDE."));
        gaps.add(gap("CONTINUOUS_ASSURANCE_PULSE_LITE", "lite",
                "Continuous assurance pulse is freshness/SLA pulse cues — not SOAR / not ENISA."));
        gaps.add(gap("EU_SLA_ASSURANCE_BOARD_LITE", "lite",
                "EU SLA assurance board is SLA/ops pulse cues — not PagerDuty / not SOAR."));
        gaps.add(gap("COUNSEL_HANDOFF_PACK_LITE", "lite",
                "Counsel handoff pack is gap-brief/handoff cues — not law-firm DMS / not eIDAS."));
        gaps.add(gap("QES_HANDOFF_DEEPEN_LITE", "lite",
                "QES handoff deepen is QES attach/handoff cues — not eIDAS TSP / not HSM."));
        gaps.add(gap("AUTHORITY_HANDOFF_PACK_LITE", "lite",
                "Authority handoff pack is NIS2 notify/capsule cues — not ENISA live filing."));
        gaps.add(gap("AUDITOR_HANDOFF_ENRICH_LITE", "lite",
                "Auditor handoff enrich is bundle/replay enrich cues — not notified-body cert."));
        gaps.add(gap("READINESS_TREND_ASSURANCE_LITE", "lite",
                "Readiness trend assurance is trend/alert cues — not BI SaaS / not Gartner."));
        gaps.add(gap("MANUFACTURER_CONTINUOUS_PORTAL_LITE", "lite",
                "Manufacturer continuous portal is portal refresh cues — not CMS / not marketing SaaS."));
        gaps.add(gap("ARTICLE_COUNSEL_BRIDGE_LITE", "lite",
                "Article counsel bridge is Art.↔counsel narrative cues — not law-firm DMS."));
        gaps.add(gap("GOLDEN_PATH_ASSURANCE_LITE", "lite",
                "Golden-path assurance is golden-path step cues — not SOAR / not journey SaaS."));
        gaps.add(gap("CAPSULE_HANDOFF_VERIFY_LITE", "lite",
                "Capsule handoff verify is offline/--local verify cues — not eIDAS / not Rekor."));
        gaps.add(gap("CONTINUOUS_ASSURANCE_BOARD_LITE", "lite",
                "Continuous assurance board aggregates ASSURANCE|COUNSEL|HANDOFF|TREND cues — not SOAR."));
        gaps.add(gap("EU_GATE_ASSURANCE_COUNSEL_HANDOFF_TREND_LITE", "lite",
                "EU evidence gate failOn ASSURANCE|COUNSEL|HANDOFF|TREND is CI heuristic — not ENISA / not SOAR."));
        gaps.add(gap("CRA_ART13_CHECKLIST_LITE", "lite",
                "Art.13 checklist is essential-requirements per SKU cues — not notified-body cert."));
        gaps.add(gap("CRA_ART11_OBLIGATION_CALENDAR_LITE", "lite",
                "Art.11 obligation calendar is manufacturer ICS cues — not calendar SaaS."));
        gaps.add(gap("CRA_SUPPORT_PERIOD_COUNTDOWN_LITE", "lite",
                "Support-period countdown is portal badge sync cues — not CMS SaaS."));
        gaps.add(gap("CRA_PRODUCT_CLASS_TAXONOMY_LITE", "lite",
                "CRA product class taxonomy is default/important/critical cues — not market surveillance SaaS."));
        gaps.add(gap("CRA_DOC_LOCALE_SHELL_LITE", "lite",
                "DoC locale shell is DE/FR/NL/ES/IT shells — not eIDAS / not TSP."));
        gaps.add(gap("CRA_DOC_REVISION_DIFF_LITE", "lite",
                "DoC revision diff is hash-chain auditor replay cues — not eIDAS seal."));
        gaps.add(gap("CRA_CVD_INTAKE_SLA_LITE", "lite",
                "CVD intake SLA is intake→finding + SLA clock cues — not CVD platform SaaS."));
        gaps.add(gap("CRA_CVD_EMBARGO_TIMER_LITE", "lite",
                "CVD embargo timer is coordinated disclosure embargo cues — not CVD SaaS / not ENISA."));
        gaps.add(gap("CRA_ART14_UPDATE_PUBLISH_LITE", "lite",
                "Art.14 update publish is security update checklist cues — not app-store SaaS."));
        gaps.add(gap("CRA_ART21_POLICY_TEMPLATES_LITE", "lite",
                "Art.21 policy templates are vuln handling policy cues — not GRC SaaS."));
        gaps.add(gap("CRA_MANUFACTURER_RACI_LITE", "lite",
                "Manufacturer RACI is contact/role registry cues — not CRM SaaS."));
        gaps.add(gap("CRA_MANUFACTURER_BOARD_LITE", "lite",
                "CRA manufacturer board aggregates ART13|CVD|DOC|SUPPORT cues — not notified-body."));
        gaps.add(gap("EU_GATE_ART13_CVD_DOCSHELL_SUPPORT_LITE", "lite",
                "EU evidence gate failOn ART13|CVD|DOCSHELL|SUPPORT is CI heuristic — not notified-body / not ENISA."));
        gaps.add(gap("ENHANCEMENT_BACKLOG_CATALOG_LITE", "lite",
                "Enhancement backlog catalog activates 8000 niche cues — not Gartner / not full dedicated deepen."));
        gaps.add(gap("ENHANCEMENT_BACKLOG_BOARD_LITE", "lite",
                "Enhancement backlog board aggregates ENH catalog sensors — not SOAR / not MQ."));
        gaps.add(gap("EU_GATE_ENH_LITE", "lite",
                "EU evidence gate failOn ENH is CI heuristic over 8000-item catalog — not Gartner."));
        gaps.add(gap("ENHANCEMENT_BACKLOG_WAVE2_LITE", "lite",
                "E1001–E2000 wave-2 catalog cues deepen niche backlog — not Gartner / not SOAR."));
        gaps.add(gap("ENHANCEMENT_BACKLOG_WAVE3_LITE", "lite",
                "E2001–E3000 wave-3 catalog cues deepen niche backlog — not Gartner / not SOAR."));
        gaps.add(gap("ENHANCEMENT_BACKLOG_WAVE4_5K_LITE", "lite",
                "E3001–E8000 next-5000 catalog cues deepen niche backlog — not Gartner / not SOAR."));
        gaps.add(gap("ENHANCEMENT_BATCH_ENHANCE_ALL_LITE", "lite",
                "Batch enhance-all walks E0001–E8000 evaluate+deepen chunks — not full REST packs / not Gartner."));
        gaps.add(gap("ENHANCEMENT_EVAL_BUYER_LITE", "lite",
                "EVAL_BUYER Phase 17 is competitive/diligence/ROI/PoC/GA cue packs — not Gartner MQ / not SOAR."));
        gaps.add(gap("EU_GATE_EVAL_BUYER_LITE", "lite",
                "EU evidence gate failOn EVAL|BUYER is CI heuristic over EVAL_BUYER board — not Gartner."));
        gaps.add(gap("NIS2_ENTITY_CLASSIFIER_LITE", "lite",
                "NIS2 entity classifier wizard is local classification cues — not ENISA filing."));
        gaps.add(gap("NIS2_ENTITY_CONTINUITY_BOARD_LITE", "lite",
                "NIS2 entity continuity board aggregates CLASSIF|ART23|CSIRT|XBORDER — not national CSIRT sync."));
        gaps.add(gap("EU_GATE_CLASSIF_ART23_CSIRT_XBORDER_LITE", "lite",
                "EU evidence gate failOn CLASSIF|ART23|CSIRT|XBORDER is CI heuristic — not ENISA / not eDelivery."));
        gaps.add(gap("DORA_ICT_REGISTER_LITE", "lite",
                "DORA ICT risk register deepen is ownership cues — not GRC SaaS / not ESMA filing."));
        gaps.add(gap("DORA_ICT_CONTINUITY_BOARD_LITE", "lite",
                "DORA ICT continuity board aggregates ICTREG|TPP|MAJOR|RESIL — not TLPT consultancy SaaS."));
        gaps.add(gap("EU_GATE_ICTREG_TPP_MAJOR_RESIL_LITE", "lite",
                "EU evidence gate failOn ICTREG|TPP|MAJOR|RESIL is CI heuristic — not ESMA/ECB live filing."));
        gaps.add(gap("SOVEREIGN_RESIDENCY_DSL_LITE", "lite",
                "Sovereign residency policy DSL is region allowlist cues — not GDPR SaaS / not DPA product."));
        gaps.add(gap("SOVEREIGN_CONTINUITY_BOARD_LITE", "lite",
                "Sovereign continuity board aggregates LOCALITY|SCHREMS|EGRESS|OFFFEED — not HSM / not eIDAS."));
        gaps.add(gap("EU_GATE_LOCALITY_SCHREMS_EGRESS_OFFFEED_LITE", "lite",
                "EU evidence gate failOn LOCALITY|SCHREMS|EGRESS|OFFFEED is CI heuristic — not Schrems legal advice."));
        gaps.add(gap("ASPM_FINDING_LIFECYCLE_LITE", "lite",
                "ASPM finding lifecycle deepen is triage/dedupe/ownership cues — not SOAR / not GHAS Advanced Security."));
        gaps.add(gap("ASPM_FINDING_LIFECYCLE_BOARD_LITE", "lite",
                "ASPM finding lifecycle board aggregates TRIAGE|DEDUPE|OWNR|FSLA — not ticket SaaS bi-sync product."));
        gaps.add(gap("EU_GATE_TRIAGE_DEDUPE_OWNR_FSLA_LITE", "lite",
                "EU evidence gate failOn TRIAGE|DEDUPE|OWNR|FSLA is CI heuristic — not GHAS / not DefectDojo SaaS."));
        gaps.add(gap("SBOM_VEX_CONTINUITY_LITE", "lite",
                "SBOM/VEX continuity deepen is BOM/VDR/CSAF/CEL cues — not Dependency-Track SaaS / not Rekor."));
        gaps.add(gap("SBOM_VEX_CONTINUITY_BOARD_LITE", "lite",
                "SBOM/VEX continuity board aggregates BOMINV|VDR|CSAF|CELIC — not SCA marketplace product."));
        gaps.add(gap("EU_GATE_BOMINV_VDR_CSAF_CELIC_LITE", "lite",
                "EU evidence gate failOn BOMINV|VDR|CSAF|CELIC is CI heuristic — not live NVD/OSV SaaS."));
        gaps.add(gap("SUPPLY_CHAIN_CONTINUITY_LITE", "lite",
                "Supply-chain continuity deepen is GUAC/blast/AllStar/zizmor cues — not Neo4j SaaS / not Rekor."));
        gaps.add(gap("SUPPLY_CHAIN_CONTINUITY_BOARD_LITE", "lite",
                "Supply-chain continuity board aggregates GUAC|BLAST|ALLSTAR|ZIZMOR — not GUAC SaaS product."));
        gaps.add(gap("EU_GATE_GUAC_BLAST_ALLSTAR_ZIZMOR_LITE", "lite",
                "EU evidence gate failOn GUAC|BLAST|ALLSTAR|ZIZMOR is CI heuristic — not Sigstore Rekor."));
        gaps.add(gap("CSPM_KSPM_CONTINUITY_LITE", "lite",
                "CSPM/KSPM continuity deepen is Scout/Steampipe/toxic/admission cues — not Wiz SaaS."));
        gaps.add(gap("CSPM_KSPM_CONTINUITY_BOARD_LITE", "lite",
                "CSPM/KSPM continuity board aggregates SCOUT|STEAM|TOXIC|ADMITR — not live admission webhook."));
        gaps.add(gap("EU_GATE_SCOUT_STEAM_TOXIC_ADMITR_LITE", "lite",
                "EU evidence gate failOn SCOUT|STEAM|TOXIC|ADMITR is CI heuristic — not commercial CNAPP SaaS / not Falco daemon."));
        gaps.add(gap("RUNTIME_CDR_CONTINUITY_LITE", "lite",
                "Runtime/CDR continuity deepen is Wazuh/osquery/ATT&CK/drift cues — not Falco daemon product / not SOAR."));
        gaps.add(gap("RUNTIME_CDR_CONTINUITY_BOARD_LITE", "lite",
                "Runtime/CDR continuity board aggregates WAZUH|OSQUERY|ATTCK|DRIFT — not SOC SaaS."));
        gaps.add(gap("EU_GATE_WAZUH_OSQUERY_ATTCK_DRIFT_LITE", "lite",
                "EU evidence gate failOn WAZUH|OSQUERY|ATTCK|DRIFT is CI heuristic — not live Falco daemon."));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("gaps", gaps);
        out.put("count", gaps.size());
        out.put("cue", "Honest non-goals for evaluator kits — " + CUE);
        return out;
    }

    // --- dimension scorers ---

    private static int dimCoverage(Map<String, Object> uncovered, Map<String, Object> stale,
                                   Map<String, Object> posture) {
        int bare = num(uncovered, "uncoveredPublicCompute");
        int staleN = num(stale, "count");
        int compute = num(posture, "compute");
        int score = 100;
        score -= Math.min(40, bare * 8);
        score -= Math.min(25, staleN * 2);
        if (compute == 0) score -= 10; // no inventory yet
        return clamp(score);
    }

    private static int dimRiskHygiene(Map<String, Object> posture) {
        int score = 100;
        score -= Math.min(40, num(posture, "openCritical") * 6);
        score -= Math.min(25, num(posture, "kevOpen") * 8);
        score -= Math.min(20, num(posture, "openHigh") * 2);
        score -= Math.min(15, (int) Math.round(num(posture, "publicAssets") * 1.5));
        return clamp(score);
    }

    private static int dimAttackPaths(Map<String, Object> paths) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> list = paths.get("paths") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        int score = 100;
        score -= Math.min(40, list.size() * 4);
        int sensitive = 0;
        int critical = 0;
        for (Map<String, Object> p : list) {
            if (reachesSensitive(p)) sensitive++;
            if ("CRITICAL".equals(String.valueOf(p.get("severity")))) critical++;
        }
        score -= Math.min(30, sensitive * 6);
        score -= Math.min(20, critical * 5);
        return clamp(score);
    }

    private static int dimCompliance(Map<String, Object> compliance) {
        Object pct = compliance.get("scorePercent");
        if (pct instanceof Number n) return clamp((int) Math.round(n.doubleValue()));
        int pass = num(compliance, "passedControls");
        int fail = num(compliance, "failedControls");
        if (pass + fail == 0) return 100;
        return clamp((int) Math.round(100.0 * pass / (pass + fail)));
    }

    private static int dimSensor(Map<String, Object> sensor, Map<String, Object> policy) {
        int agents = num(sensor, "agents");
        if (agents == 0) return 55; // no agents synced — neutral-low
        int online = num(sensor, "online");
        int rfm = num(sensor, "reducedFunctionality");
        int stale = num(sensor, "stale7d");
        int offline = num(sensor, "offline");
        double onlinePct = 100.0 * online / agents;
        int score = (int) Math.round(onlinePct);
        score -= Math.min(25, rfm * 5);
        score -= Math.min(15, stale * 3);
        score -= Math.min(15, offline * 2);
        Object cov = policy.get("coverageScore");
        if (cov instanceof Number n) {
            score = (int) Math.round(score * 0.7 + n.doubleValue() * 0.3);
        }
        return clamp(score);
    }

    private static int dimProgramOps(Map<String, Object> sla) {
        int overdue = num(sla, "overdue");
        int dueSoon = num(sla, "dueSoon7d");
        int open = num(sla, "openSampled");
        int score = 100;
        score -= Math.min(50, overdue * 8);
        score -= Math.min(25, dueSoon * 3);
        if (open == 0) score = Math.max(score, 90);
        return clamp(score);
    }

    private static boolean reachesSensitive(Map<String, Object> path) {
        Object signals = path.get("signals");
        if (signals instanceof List<?> list) {
            for (Object s : list) {
                String t = String.valueOf(s).toLowerCase(Locale.ROOT);
                if (t.contains("reaches-data") || t.contains("classified") || t.contains("secrets")
                        || t.contains("contains-sensitive")) {
                    return true;
                }
            }
        }
        Object hops = path.get("path");
        if (hops instanceof List<?> list) {
            for (Object s : list) {
                String t = String.valueOf(s).toLowerCase(Locale.ROOT);
                if (t.contains("reaches-data") || t.contains("contains-sensitive")
                        || t.contains("secret") || t.contains("pii") || t.contains("pci")) {
                    return true;
                }
            }
        }
        return false;
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private static boolean isCompute(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("ec2") || t.contains("instance") || t.contains("vm")
                || t.contains("gce") || t.contains("compute") || t.contains("node")
                || t.contains("ecs") || t.contains("eks") || t.contains("aks") || t.contains("gke");
    }

    private static Map<String, Object> dimension(String code, String name, int score, String description) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("name", name);
        m.put("score", score);
        m.put("grade", gradeFor(score));
        m.put("description", description);
        return m;
    }

    private static void addDriver(List<Map<String, Object>> drivers, String code, int metric,
                                  String label, int impactPer) {
        if (metric <= 0) return;
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("code", code);
        d.put("label", metric + " " + label);
        d.put("metric", metric);
        d.put("impact", impactPer * Math.min(metric, 5));
        drivers.add(d);
    }

    private static Map<String, Object> gap(String code, String status, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("status", status);
        m.put("detail", detail);
        return m;
    }

    private static Map<String, Object> cap(int id, String code, String group,
                                           Map<String, Object> result, String path) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("code", code);
        m.put("group", group);
        Object metric = result.get("compositeScore");
        if (metric == null) metric = result.get("count");
        if (metric == null) metric = result.get("pathCount");
        if (metric == null) metric = result.get("scorePercent");
        if (metric == null) metric = result.get("assetCount");
        m.put("metric", metric == null ? 0 : metric);
        m.put("path", path);
        return m;
    }

    private static double packScore(Map<String, Object> pack) {
        int pass = num(pack, "passed");
        int fail = num(pack, "failed");
        if (pass + fail == 0) return 100.0;
        return Math.round(1000.0 * pass / (pass + fail)) / 10.0;
    }

    private static String gradeFor(int score) {
        if (score >= 85) return "A";
        if (score >= 70) return "B";
        if (score >= 55) return "C";
        if (score >= 40) return "D";
        return "F";
    }

    private static int clamp(int score) {
        return Math.max(0, Math.min(100, score));
    }

    private static int num(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (v instanceof Number n) return n.intValue();
        return 0;
    }

    private static String tid(UUID tenantId) {
        return tenantId == null ? null : tenantId.toString();
    }
}
