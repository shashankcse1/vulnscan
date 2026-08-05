package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.engine.external.AirGapCatalogApplianceService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 128 — Executive blind-spot coverage scorecard (lite).
 * Best-effort heuristics — not Wiz coverage SaaS / not a commercial blind-spot product.
 */
@Service
public class BlindSpotCoverageService {

    private static final String CUE =
            "Executive blind-spot scorecard (0–100, higher=worse) — not Wiz coverage SaaS / heuristic only";

    private final LeadershipScorecardService leadershipScorecardService;
    private final HygienePostureService hygienePostureService;
    private final CloudEdrCoverageService cloudEdrCoverageService;
    private final RepositoryRepository repositoryRepository;
    private final FindingRepository findingRepository;
    private final AirGapCatalogApplianceService airGapCatalogApplianceService;

    public BlindSpotCoverageService(LeadershipScorecardService leadershipScorecardService,
                                    HygienePostureService hygienePostureService,
                                    CloudEdrCoverageService cloudEdrCoverageService,
                                    RepositoryRepository repositoryRepository,
                                    FindingRepository findingRepository,
                                    @Autowired(required = false) AirGapCatalogApplianceService airGapCatalogApplianceService) {
        this.leadershipScorecardService = leadershipScorecardService;
        this.hygienePostureService = hygienePostureService;
        this.cloudEdrCoverageService = cloudEdrCoverageService;
        this.repositoryRepository = repositoryRepository;
        this.findingRepository = findingRepository;
        this.airGapCatalogApplianceService = airGapCatalogApplianceService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        Map<String, Object> coverage = safe(() -> leadershipScorecardService.coverageCompleteness(tenantId));
        Map<String, Object> sensor = safe(() -> hygienePostureService.sensorHealth(25, tenantId));
        Map<String, Object> stale = safe(() -> hygienePostureService.staleAssets(30, 25, tenantId));
        Map<String, Object> uncovered = safe(() -> cloudEdrCoverageService.uncoveredPublicCompute(25, tenantId));
        Map<String, Object> airgap = airGapCatalogApplianceService == null
                ? Map.of("missing", 0, "stale", 0, "ready", 0)
                : safe(() -> airGapCatalogApplianceService.summary(tenantId));

        int unscannedRepos = countUnscannedRepos();
        int missingAgents = num(sensor, "missingAgents") + num(sensor, "staleAgents");
        if (missingAgents == 0) missingAgents = num(stale, "agentGapCount");
        int unsignedImages = (int) findingRepository.countByCategory(FindingCategory.PROVENANCE);
        int staleInventory = num(stale, "count");
        int unboundCatalogs = num(airgap, "missing") + num(airgap, "stale");
        int publicWithoutEdr = num(uncovered, "uncoveredPublicCompute");

        List<Map<String, Object>> drivers = buildDrivers(
                unscannedRepos, missingAgents, unsignedImages, staleInventory, unboundCatalogs, publicWithoutEdr,
                coverage, uncovered, airgap);
        int blindSpotScore = computeScore(drivers);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("blindSpotScore", blindSpotScore);
        out.put("scoreScale", "0-100 higher=worse");
        out.put("grade", grade(blindSpotScore));
        out.put("driverCount", drivers.size());
        out.put("topDrivers", drivers.stream().limit(5).toList());
        out.put("unscannedRepos", unscannedRepos);
        out.put("missingAgents", missingAgents);
        out.put("unsignedImagesCue", unsignedImages);
        out.put("staleInventory", staleInventory);
        out.put("unboundCatalogs", unboundCatalogs);
        out.put("publicWithoutEdr", publicWithoutEdr);
        out.put("coverageCompleteness", coverage);
        out.put("airGapSummary", airgap);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> drivers(UUID tenantId) {
        Map<String, Object> sum = summary(tenantId);
        List<Map<String, Object>> all = buildDriversFromSummary(sum);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("blindSpotScore", sum.get("blindSpotScore"));
        out.put("scoreScale", sum.get("scoreScale"));
        out.put("count", all.size());
        out.put("items", all);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportAuditor(UUID tenantId) {
        Map<String, Object> sum = summary(tenantId);
        Map<String, Object> drivers = drivers(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("exportedAt", Instant.now().toString());
        out.put("tenantId", sum.get("tenantId"));
        out.put("blindSpotScore", sum.get("blindSpotScore"));
        out.put("scoreScale", sum.get("scoreScale"));
        out.put("grade", sum.get("grade"));
        out.put("drivers", drivers.get("items"));
        out.put("metrics", Map.of(
                "unscannedRepos", sum.get("unscannedRepos"),
                "missingAgents", sum.get("missingAgents"),
                "unsignedImagesCue", sum.get("unsignedImagesCue"),
                "staleInventory", sum.get("staleInventory"),
                "unboundCatalogs", sum.get("unboundCatalogs"),
                "publicWithoutEdr", sum.get("publicWithoutEdr")));
        out.put("coverageCompleteness", sum.get("coverageCompleteness"));
        out.put("airGapSummary", sum.get("airGapSummary"));
        out.put("cue", "Auditor export JSON — heuristic blind-spot pack lite, not Wiz coverage SaaS");
        return out;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> buildDriversFromSummary(Map<String, Object> sum) {
        List<Map<String, Object>> drivers = new ArrayList<>();
        addDriver(drivers, "UNSCANNED_REPOS", "Repositories never scanned",
                num(sum, "unscannedRepos"), 8, "Enable repo discovery + scheduled CODE/SECRETS scans");
        addDriver(drivers, "MISSING_AGENTS", "Missing or stale runtime agents",
                num(sum, "missingAgents"), 10, "Deploy EDR/CNAPP agents on compute — agent-gap scan cue");
        addDriver(drivers, "UNSIGNED_IMAGES", "Unsigned / weak provenance image cues",
                num(sum, "unsignedImagesCue"), 6, "Run PROVENANCE scans + Cosign trust-policy catalog (Wave 115)");
        addDriver(drivers, "STALE_INVENTORY", "Stale cloud inventory (>30d lastSeen)",
                num(sum, "staleInventory"), 7, "Re-ingest cloud inventory + continuous sync");
        addDriver(drivers, "UNBOUND_CATALOGS", "Air-gap catalog domains missing/stale",
                num(sum, "unboundCatalogs"), 5, "Settings → Air-gap bundle sync forceSeed offline catalogs");
        addDriver(drivers, "PUBLIC_NO_EDR", "Internet-exposed compute without EDR",
                num(sum, "publicWithoutEdr"), 12, "Prioritize EDR on public compute — CloudEdrCoverage cue");
        Object cov = sum.get("coverageCompleteness");
        if (cov instanceof Map<?, ?> m) {
            addDriver(drivers, "REPOS_NEVER_SCANNED", "Leadership reposNeverScanned signal",
                    num((Map<String, Object>) m, "reposNeverScanned"), 4, "Wraps leadership coverage-completeness");
        }
        drivers.sort(Comparator.comparingInt((Map<String, Object> d) -> num(d, "weight")).reversed());
        return drivers;
    }

    private List<Map<String, Object>> buildDrivers(int unscannedRepos, int missingAgents, int unsignedImages,
                                                   int staleInventory, int unboundCatalogs, int publicWithoutEdr,
                                                   Map<String, Object> coverage, Map<String, Object> uncovered,
                                                   Map<String, Object> airgap) {
        List<Map<String, Object>> drivers = new ArrayList<>();
        addDriver(drivers, "UNSCANNED_REPOS", "Repositories never scanned", unscannedRepos, 8,
                "Enable repo discovery + scheduled CODE/SECRETS scans");
        addDriver(drivers, "MISSING_AGENTS", "Missing or stale runtime agents", missingAgents, 10,
                "Deploy EDR/CNAPP agents on compute — agent-gap scan cue");
        addDriver(drivers, "UNSIGNED_IMAGES", "Unsigned / weak provenance image cues", unsignedImages, 6,
                "Run PROVENANCE scans + Cosign trust-policy catalog (Wave 115)");
        addDriver(drivers, "STALE_INVENTORY", "Stale cloud inventory (>30d lastSeen)", staleInventory, 7,
                "Re-ingest cloud inventory + continuous sync");
        addDriver(drivers, "UNBOUND_CATALOGS", "Air-gap catalog domains missing/stale", unboundCatalogs, 5,
                "Settings → Air-gap bundle sync forceSeed offline catalogs");
        addDriver(drivers, "PUBLIC_NO_EDR", "Internet-exposed compute without EDR", publicWithoutEdr, 12,
                "Prioritize EDR on public compute — CloudEdrCoverage cue");
        addDriver(drivers, "REPOS_NEVER_SCANNED", "Leadership reposNeverScanned signal",
                num(coverage, "reposNeverScanned"), 4, "Wraps leadership coverage-completeness");
        if (uncovered.get("uncovered") instanceof List<?> list && !list.isEmpty()) {
            addDriver(drivers, "UNCovered_SAMPLE", "Sample public compute without EDR", list.size(), 3,
                    "See /cnapp/edr/uncovered-compute for details");
        }
        if (airgap.get("missing") != null && num(airgap, "missing") > 0) {
            addDriver(drivers, "AIRGAP_MISSING", "Offline catalog domains not seeded",
                    num(airgap, "missing"), 4, "POST /integrations/airgap/bundle/sync forceSeed");
        }
        drivers.sort(Comparator.comparingInt((Map<String, Object> d) -> num(d, "weight")).reversed());
        return drivers;
    }

    private static void addDriver(List<Map<String, Object>> drivers, String id, String title, int count,
                                  int weightPer, String recommendation) {
        if (count <= 0) return;
        int weight = Math.min(100, count * weightPer);
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", id);
        row.put("title", title);
        row.put("count", count);
        row.put("weight", weight);
        row.put("recommendation", recommendation);
        drivers.add(row);
    }

    private static int computeScore(List<Map<String, Object>> drivers) {
        int total = 0;
        for (Map<String, Object> d : drivers) total += num(d, "weight");
        return Math.min(100, total);
    }

    private static String grade(int score) {
        if (score <= 20) return "A";
        if (score <= 40) return "B";
        if (score <= 60) return "C";
        if (score <= 80) return "D";
        return "F";
    }

    private int countUnscannedRepos() {
        int n = 0;
        for (RepositoryEntity r : repositoryRepository.findAll()) {
            if (r.getLastScannedAt() == null) n++;
        }
        return n;
    }

    private static int num(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return 0;
        if (m.get(key) instanceof Number n) return n.intValue();
        try {
            return Integer.parseInt(String.valueOf(m.get(key)));
        } catch (Exception e) {
            return 0;
        }
    }

    private static Map<String, Object> safe(java.util.concurrent.Callable<Map<String, Object>> fn) {
        try {
            Map<String, Object> m = fn.call();
            return m == null ? Map.of() : m;
        } catch (Exception e) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("error", e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            return out;
        }
    }
}
