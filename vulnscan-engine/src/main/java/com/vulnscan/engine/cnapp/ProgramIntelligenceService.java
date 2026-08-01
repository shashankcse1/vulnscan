package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Program / ASPM intelligence pack: remediation campaigns, MTTR trend, finding clusters,
 * auto-triage, criticality heatmap, toxic feed, supply-chain risk, compliance drift cues,
 * webhook alert preview.
 */
@Service
public class ProgramIntelligenceService {

    private final FindingRepository findingRepository;
    private final CloudAssetRepository assetRepository;
    private final SbomRepository sbomRepository;
    private final PathToxicComboService pathToxicComboService;
    private final CompliancePackService compliancePackService;

    public ProgramIntelligenceService(FindingRepository findingRepository,
                                      CloudAssetRepository assetRepository,
                                      SbomRepository sbomRepository,
                                      PathToxicComboService pathToxicComboService,
                                      CompliancePackService compliancePackService) {
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
        this.sbomRepository = sbomRepository;
        this.pathToxicComboService = pathToxicComboService;
        this.compliancePackService = compliancePackService;
    }

    /** 16) Remediation campaigns — group open findings by category/package. */
    public Map<String, Object> remediationCampaigns(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        Map<String, Campaign> byKey = new LinkedHashMap<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String cat = f.getCategory() == null ? "OTHER" : f.getCategory().name();
            String pkg = f.getPackageName() == null || f.getPackageName().isBlank()
                    ? (f.getCveId() == null ? "general" : f.getCveId())
                    : f.getPackageName();
            String key = cat + "::" + pkg;
            Campaign c = byKey.computeIfAbsent(key, k -> new Campaign(cat, pkg));
            c.count++;
            c.maxRisk = Math.max(c.maxRisk, f.getRiskScore());
            if (f.getSeverity() == Severity.CRITICAL) c.critical++;
            if (f.isKev()) c.kev++;
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Campaign c : byKey.values()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("campaign", c.category + " / " + c.packageOrCve);
            row.put("category", c.category);
            row.put("target", c.packageOrCve);
            row.put("findingCount", c.count);
            row.put("critical", c.critical);
            row.put("kev", c.kev);
            row.put("maxRisk", c.maxRisk);
            row.put("priority", c.kev > 0 || c.critical >= 3 ? "P0" : c.critical > 0 ? "P1" : "P2");
            row.put("playbookHint", playbookHint(c.category));
            rows.add(row);
        }
        rows.sort((a, b) -> Integer.compare(
                ((Number) b.get("maxRisk")).intValue() * 10 + ((Number) b.get("findingCount")).intValue(),
                ((Number) a.get("maxRisk")).intValue() * 10 + ((Number) a.get("findingCount")).intValue()));
        if (rows.size() > cap) rows = new ArrayList<>(rows.subList(0, cap));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("campaigns", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Remediation campaigns grouped by category + package/CVE");
        return out;
    }

    /** 17) MTTR / aging trend buckets. */
    public Map<String, Object> mttrTrend(UUID tenantId) {
        Instant now = Instant.now();
        Map<String, Integer> aging = new TreeMap<>();
        aging.put("0-7d", 0);
        aging.put("8-30d", 0);
        aging.put("31-90d", 0);
        aging.put("90d+", 0);
        int open = 0;
        long ageSum = 0;
        int fixed = 0;
        long fixDaysSum = 0;
        for (FindingEntity f : findings(tenantId)) {
            Instant first = f.getFirstSeen() == null ? now : f.getFirstSeen();
            long age = Math.max(0, Duration.between(first, now).toDays());
            if (f.getStatus() == FindingStatus.FIXED) {
                fixed++;
                Instant last = f.getLastSeen() == null ? now : f.getLastSeen();
                fixDaysSum += Math.max(0, Duration.between(first, last).toDays());
                continue;
            }
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            open++;
            ageSum += age;
            if (age <= 7) aging.merge("0-7d", 1, Integer::sum);
            else if (age <= 30) aging.merge("8-30d", 1, Integer::sum);
            else if (age <= 90) aging.merge("31-90d", 1, Integer::sum);
            else aging.merge("90d+", 1, Integer::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("openSampled", open);
        out.put("fixedSampled", fixed);
        out.put("avgOpenAgeDays", open == 0 ? 0 : Math.round((double) ageSum / open));
        out.put("mttrDays", fixed == 0 ? 0 : Math.round((double) fixDaysSum / fixed));
        out.put("agingBuckets", aging);
        out.put("tenantId", tid(tenantId));
        out.put("cue", "MTTR / open-aging trend from finding firstSeen/lastSeen");
        return out;
    }

    /** 18) Finding dedup clusters by fingerprint prefix / package. */
    public Map<String, Object> findingClusters(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        Map<String, Cluster> clusters = new LinkedHashMap<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String fp = f.getFingerprint() == null ? "" : f.getFingerprint();
            String key = f.getPackageName() != null && !f.getPackageName().isBlank()
                    ? "pkg:" + f.getPackageName()
                    : (fp.length() >= 12 ? "fp:" + fp.substring(0, 12) : "title:" + safe(f.getTitle()));
            Cluster c = clusters.computeIfAbsent(key, k -> new Cluster(key));
            c.count++;
            c.maxRisk = Math.max(c.maxRisk, f.getRiskScore());
            if (c.sampleTitle == null) c.sampleTitle = f.getTitle();
            if (c.severity == null && f.getSeverity() != null) c.severity = f.getSeverity().name();
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Cluster c : clusters.values()) {
            if (c.count < 2) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("clusterKey", c.key);
            row.put("title", c.sampleTitle);
            row.put("count", c.count);
            row.put("maxRisk", c.maxRisk);
            row.put("severity", c.severity == null ? "UNKNOWN" : c.severity);
            rows.add(row);
        }
        rows.sort((a, b) -> Integer.compare(
                ((Number) b.get("count")).intValue(),
                ((Number) a.get("count")).intValue()));
        if (rows.size() > cap) rows = new ArrayList<>(rows.subList(0, cap));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("clusters", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Dedup clusters of open findings (package/fingerprint)");
        return out;
    }

    /** 19) Auto-triage suggestions (assignee / accept / prioritize). */
    public Map<String, Object> autoTriage(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<Map<String, Object>> rows = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            if (rows.size() >= cap) break;
            String action;
            String reason;
            if (f.isKev() || (f.getSeverity() == Severity.CRITICAL && f.getExposure() == Exposure.PUBLIC)) {
                action = "PRIORITIZE_P0";
                reason = "KEV or critical+public exposure";
            } else if (f.getCategory() == FindingCategory.SECRET) {
                action = "ROTATE_AND_REVOKE";
                reason = "Secret finding — rotate credential and scrub source";
            } else if (f.getSeverity() == Severity.INFO || f.getSeverity() == Severity.LOW) {
                action = "ACCEPT_OR_DEFER";
                reason = "Low informational noise — waive with expiry or defer";
            } else if (f.getAssignee() == null || f.getAssignee().isBlank()) {
                action = "ASSIGN_OWNER";
                reason = "Open finding without assignee";
            } else {
                action = "TRACK_SLA";
                reason = "Keep on SLA clock with current assignee";
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("title", f.getTitle());
            row.put("severity", f.getSeverity() == null ? "UNKNOWN" : f.getSeverity().name());
            row.put("suggestedAction", action);
            row.put("reason", reason);
            row.put("assignee", f.getAssignee());
            row.put("ownerHint", f.getOwnerHint());
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("suggestions", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Auto-triage suggestions from severity/exposure/KEV/category heuristics");
        return out;
    }

    /** 20) Asset criticality × exposure heatmap. */
    public Map<String, Object> criticalityHeatmap(UUID tenantId) {
        // rows: criticality 1..5, cols: private / public
        Map<String, Integer> cells = new LinkedHashMap<>();
        for (int c = 1; c <= 5; c++) {
            cells.put(c + ":private", 0);
            cells.put(c + ":public", 0);
        }
        int total = 0;
        for (CloudAssetEntity a : assets(tenantId)) {
            total++;
            int crit = Math.max(1, Math.min(5, a.getCriticality()));
            String key = crit + ":" + (a.isPublicExposure() ? "public" : "private");
            cells.merge(key, 1, Integer::sum);
        }
        List<Map<String, Object>> matrix = new ArrayList<>();
        for (int c = 5; c >= 1; c--) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("criticality", c);
            row.put("private", cells.get(c + ":private"));
            row.put("public", cells.get(c + ":public"));
            row.put("hot", cells.get(c + ":public") > 0 && c >= 4);
            matrix.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("assets", total);
        out.put("matrix", matrix);
        out.put("hotCells", matrix.stream().filter(m -> Boolean.TRUE.equals(m.get("hot"))).count());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Criticality × public/private exposure heatmap");
        return out;
    }

    /** 21) Live toxic-combo feed (path toxic evaluation summary). */
    public Map<String, Object> toxicComboFeed(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        Map<String, Object> evaluated;
        try {
            evaluated = pathToxicComboService.evaluateReport(tenantId);
        } catch (Exception e) {
            evaluated = Map.of("toxicPaths", List.of(), "toxicPathCount", 0, "error", e.getMessage());
        }
        Object paths = evaluated.get("toxicPaths");
        List<?> list = paths instanceof List<?> l ? l : List.of();
        List<Object> clipped = list.size() > cap ? new ArrayList<>(list.subList(0, cap)) : new ArrayList<>(list);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("toxicPathCount", evaluated.getOrDefault("toxicPathCount", clipped.size()));
        out.put("items", clipped);
        out.put("count", clipped.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Toxic combo / path feed from PathToxicComboService");
        return out;
    }

    /** 22) Supply-chain risk rollup (SBOM + provenance/malicious findings). */
    public Map<String, Object> supplyChainRisk(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<SbomEntity> sboms = sbomRepository.findAll();
        int sca = 0;
        int malicious = 0;
        int provenance = 0;
        List<Map<String, Object>> rows = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            FindingCategory cat = f.getCategory();
            boolean supply = cat == FindingCategory.SCA || cat == FindingCategory.MALICIOUS_PACKAGE
                    || cat == FindingCategory.PROVENANCE || cat == FindingCategory.LICENSE;
            if (!supply) continue;
            if (cat == FindingCategory.SCA) sca++;
            if (cat == FindingCategory.MALICIOUS_PACKAGE) malicious++;
            if (cat == FindingCategory.PROVENANCE) provenance++;
            if (rows.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("title", f.getTitle());
            row.put("category", cat.name());
            row.put("packageName", f.getPackageName());
            row.put("severity", f.getSeverity() == null ? "UNKNOWN" : f.getSeverity().name());
            row.put("riskScore", f.getRiskScore());
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sboms", sboms.size());
        out.put("scaFindings", sca);
        out.put("maliciousFindings", malicious);
        out.put("provenanceFindings", provenance);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Supply-chain risk from SBOM inventory + SCA/malicious/provenance findings");
        return out;
    }

    /** 23) Compliance drift — packs with failing controls. */
    public Map<String, Object> complianceDrift(UUID tenantId) {
        Map<String, Object> summary;
        try {
            summary = compliancePackService.summary();
        } catch (Exception e) {
            summary = Map.of("error", e.getMessage(), "packs", List.of());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("summary", summary);
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Compliance pack summary used as drift/failing-control cue");
        return out;
    }

    /** 24) Webhook alert preview — which open findings would notify. */
    public Map<String, Object> webhookAlertPreview(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<Map<String, Object>> rows = new ArrayList<>();
        int wouldFire = 0;
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            boolean fire = f.getSeverity() == Severity.CRITICAL || f.getSeverity() == Severity.HIGH
                    || f.isKev() || f.isSlaBreached() || f.getCategory() == FindingCategory.SECRET;
            if (!fire) continue;
            wouldFire++;
            if (rows.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("title", f.getTitle());
            row.put("severity", f.getSeverity() == null ? "UNKNOWN" : f.getSeverity().name());
            row.put("kev", f.isKev());
            row.put("slaBreached", f.isSlaBreached());
            row.put("category", f.getCategory() == null ? null : f.getCategory().name());
            row.put("event", f.isSlaBreached() ? "sla.breached" : "finding.high_risk");
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("wouldFire", wouldFire);
        out.put("preview", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Preview of findings that would trigger HIGH/CRITICAL/KEV/SLA/SECRET webhooks");
        return out;
    }

    private List<FindingEntity> findings(UUID tenantId) {
        return tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private static String playbookHint(String category) {
        return switch (category) {
            case "SECRET" -> "rotate-revoke";
            case "CVE", "SCA" -> "patch-upgrade";
            case "MISCONFIG", "ZERO_TRUST" -> "harden-config";
            case "AGENT_GAP" -> "deploy-agent";
            default -> "triage";
        };
    }

    private static String safe(String title) {
        if (title == null) return "unknown";
        return title.length() <= 40 ? title : title.substring(0, 40);
    }

    private static String tid(UUID tenantId) {
        return tenantId == null ? null : tenantId.toString();
    }

    private static final class Campaign {
        final String category;
        final String packageOrCve;
        int count;
        int critical;
        int kev;
        int maxRisk;

        Campaign(String category, String packageOrCve) {
            this.category = category;
            this.packageOrCve = packageOrCve;
        }
    }

    private static final class Cluster {
        final String key;
        int count;
        int maxRisk;
        String sampleTitle;
        String severity;

        Cluster(String key) {
            this.key = key;
        }
    }
}
