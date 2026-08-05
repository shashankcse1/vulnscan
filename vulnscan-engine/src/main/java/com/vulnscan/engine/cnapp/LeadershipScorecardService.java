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
