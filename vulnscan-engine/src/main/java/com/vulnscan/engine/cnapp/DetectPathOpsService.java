package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Wave 7 — path evidence enrichment, owner coverage, toxic scoreboard, sensor version drift.
 */
@Service
public class DetectPathOpsService {

    private static final Pattern VERSION = Pattern.compile("(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?");

    private final AttackPathRankerService attackPathRankerService;
    private final PathToxicComboService pathToxicComboService;
    private final CloudAssetRepository assetRepository;
    private final EdrAgentRepository agentRepository;
    private final FindingRepository findingRepository;

    public DetectPathOpsService(AttackPathRankerService attackPathRankerService,
                                PathToxicComboService pathToxicComboService,
                                CloudAssetRepository assetRepository,
                                EdrAgentRepository agentRepository,
                                FindingRepository findingRepository) {
        this.attackPathRankerService = attackPathRankerService;
        this.pathToxicComboService = pathToxicComboService;
        this.assetRepository = assetRepository;
        this.agentRepository = agentRepository;
        this.findingRepository = findingRepository;
    }

    /** 3) Path evidence drawer — ranked paths with hopDetails + findingRefs expanded. */
    public Map<String, Object> pathEvidence(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 25));
        Map<String, Object> ranked = attackPathRankerService.rankedPaths(cap, tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> paths = (List<Map<String, Object>>) ranked.getOrDefault("paths", List.of());
        List<Map<String, Object>> enriched = new ArrayList<>();
        for (Map<String, Object> p : paths) {
            Map<String, Object> row = new LinkedHashMap<>(p);
            Object hops = p.get("hopDetails");
            if (hops == null) {
                Object path = p.get("path");
                if (path instanceof List<?> list) {
                    List<Map<String, Object>> hopDetails = new ArrayList<>();
                    for (Object step : list) {
                        Map<String, Object> h = new LinkedHashMap<>();
                        h.put("label", String.valueOf(step));
                        hopDetails.add(h);
                    }
                    row.put("hopDetails", hopDetails);
                }
            }
            if (row.get("findingRefs") == null) row.put("findingRefs", List.of());
            if (row.get("evidenceSummary") == null) {
                row.put("evidenceSummary", buildEvidenceSummary(row));
            }
            enriched.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("paths", enriched);
        out.put("count", enriched.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Wiz Issues-style path evidence over ranked attack paths");
        return out;
    }

    /** 5) Asset owner coverage %. */
    public Map<String, Object> ownerCoverage(UUID tenantId) {
        List<CloudAssetEntity> assets = assets(tenantId);
        int total = assets.size();
        int owned = 0;
        int publicUnowned = 0;
        List<Map<String, Object>> gaps = new ArrayList<>();
        for (CloudAssetEntity a : assets) {
            List<String> owners = AttackPathRankerService.ownersFromTags(a.getTagsJson());
            if (!owners.isEmpty()) {
                owned++;
                continue;
            }
            if (a.isPublicExposure()) publicUnowned++;
            if (gaps.size() < 40) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("assetId", a.getId().toString());
                row.put("name", a.getName());
                row.put("type", a.getAssetType());
                row.put("provider", a.getProvider());
                row.put("public", a.isPublicExposure());
                row.put("criticality", a.getCriticality());
                row.put("severity", a.isPublicExposure() && a.getCriticality() >= 4 ? "CRITICAL" : "HIGH");
                gaps.add(row);
            }
        }
        double pct = total == 0 ? 100.0 : (100.0 * owned / total);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("assets", total);
        out.put("owned", owned);
        out.put("unowned", total - owned);
        out.put("publicUnowned", publicUnowned);
        out.put("coveragePercent", Math.round(pct * 10) / 10.0);
        out.put("gaps", gaps);
        out.put("count", gaps.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Owner coverage from asset tags (owners/assignee)");
        return out;
    }

    /** 6) Public + KEV toxic scoreboard. */
    public Map<String, Object> toxicScoreboard(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        Map<String, Object> toxic = pathToxicComboService.evaluateReport(tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> paths = toxic.get("toxicPaths") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        int kevPublic = 0;
        List<Map<String, Object>> kevRows = new ArrayList<>();
        for (FindingEntity f : findings) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            boolean pub = f.getExposure() != null && f.getExposure().name().contains("PUBLIC");
            if (!(f.isKev() && (pub || f.getSeverity() == Severity.CRITICAL))) continue;
            kevPublic++;
            if (kevRows.size() < cap) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("kind", "KEV_FINDING");
                row.put("findingId", f.getId().toString());
                row.put("title", f.getTitle());
                row.put("cveId", f.getCveId());
                row.put("severity", f.getSeverity() == null ? "UNKNOWN" : f.getSeverity().name());
                row.put("score", Math.min(100, 70 + (pub ? 20 : 0) + (f.isKev() ? 10 : 0)));
                kevRows.add(row);
            }
        }
        List<Map<String, Object>> board = new ArrayList<>();
        for (Map<String, Object> p : paths) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("kind", "TOXIC_PATH");
            row.put("title", p.getOrDefault("title", p.getOrDefault("ruleId", "toxic path")));
            row.put("score", p.getOrDefault("score", p.getOrDefault("riskScore", 80)));
            row.put("severity", p.getOrDefault("severity", "CRITICAL"));
            row.put("path", p.get("path"));
            row.put("hopDetails", p.get("hopDetails"));
            board.add(row);
        }
        board.addAll(kevRows);
        board.sort(Comparator.comparingInt(a -> -((Number) a.getOrDefault("score", 0)).intValue()));
        if (board.size() > cap) board = new ArrayList<>(board.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("toxicPathCount", paths.size());
        out.put("kevPublicOrCritical", kevPublic);
        out.put("scoreboard", board);
        out.put("count", board.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Toxic scoreboard: path toxics + KEV/public critical findings");
        return out;
    }

    /** 7) Sensor version drift (agents behind median version). */
    public Map<String, Object> sensorVersionDrift(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<EdrAgentEntity> agents = agentRepository.findAll();
        List<long[]> versions = new ArrayList<>();
        Map<UUID, long[]> byAgent = new LinkedHashMap<>();
        for (EdrAgentEntity a : agents) {
            long[] v = parseVersion(a.getAgentVersion());
            if (v == null) continue;
            versions.add(v);
            byAgent.put(a.getId(), v);
        }
        versions.sort(DetectPathOpsService::compareVer);
        long[] median = versions.isEmpty() ? null : versions.get(versions.size() / 2);
        List<Map<String, Object>> behind = new ArrayList<>();
        int driftCount = 0;
        for (EdrAgentEntity a : agents) {
            long[] v = byAgent.get(a.getId());
            if (v == null || median == null) continue;
            if (compareVer(v, median) >= 0) continue;
            driftCount++;
            if (behind.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("agentId", a.getId().toString());
            row.put("hostname", a.getHostname());
            row.put("provider", a.getProvider());
            row.put("agentVersion", a.getAgentVersion());
            row.put("medianVersion", formatVer(median));
            row.put("status", a.getStatus());
            row.put("severity", "MEDIUM");
            behind.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("agents", agents.size());
        out.put("versioned", versions.size());
        out.put("medianVersion", median == null ? null : formatVer(median));
        out.put("behindMedian", driftCount);
        out.put("items", behind);
        out.put("count", behind.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Falcon-style sensor version drift vs median synced version");
        return out;
    }

    private static String buildEvidenceSummary(Map<String, Object> path) {
        StringBuilder sb = new StringBuilder();
        Object signals = path.get("signals");
        if (signals instanceof List<?> list && !list.isEmpty()) {
            sb.append("signals=").append(list);
        }
        Object score = path.get("score");
        if (score != null) {
            if (sb.length() > 0) sb.append("; ");
            sb.append("score=").append(score);
        }
        Object refs = path.get("findingRefs");
        if (refs instanceof List<?> list) {
            if (sb.length() > 0) sb.append("; ");
            sb.append("findingRefs=").append(list.size());
        }
        return sb.length() == 0 ? "ranked attack path" : sb.toString();
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private static long[] parseVersion(String ver) {
        if (ver == null || ver.isBlank()) return null;
        Matcher m = VERSION.matcher(ver);
        if (!m.find()) return null;
        long major = Long.parseLong(m.group(1));
        long minor = m.group(2) == null ? 0 : Long.parseLong(m.group(2));
        long patch = m.group(3) == null ? 0 : Long.parseLong(m.group(3));
        return new long[]{major, minor, patch};
    }

    private static int compareVer(long[] a, long[] b) {
        for (int i = 0; i < 3; i++) {
            int c = Long.compare(a[i], b[i]);
            if (c != 0) return c;
        }
        return 0;
    }

    private static String formatVer(long[] v) {
        return v[0] + "." + v[1] + "." + v[2];
    }

    private static String tid(UUID tenantId) {
        return tenantId == null ? null : tenantId.toString();
    }
}
