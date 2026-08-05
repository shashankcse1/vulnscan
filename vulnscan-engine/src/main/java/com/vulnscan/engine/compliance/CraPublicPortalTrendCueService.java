package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraPublicPortalTrendCueEntity;
import com.vulnscan.core.entity.CraPublicPortalTrendCueSyncRunEntity;
import com.vulnscan.core.repository.CraPublicPortalTrendCueRepository;
import com.vulnscan.core.repository.CraPublicPortalTrendCueSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 178 — CRA public portal readiness trend cue lite.
 * Mirrors Wave 174 EU readiness trend board score series into a public-safe cue
 * (trend direction, score delta, sparkline points) for the anonymous manufacturer portal.
 * Not public dashboard SaaS / not Grafana.
 */
@Service
public class CraPublicPortalTrendCueService {

    public static final String CUE =
            "CRA public portal trend cue lite — not public dashboard SaaS / not Grafana";

    private static final double FLAT_EPSILON = 0.01;

    private final CraPublicPortalTrendCueRepository cueRepository;
    private final CraPublicPortalTrendCueSyncRunRepository syncRunRepository;
    private final AuditService auditService;
    private final ObjectProvider<EuReadinessTrendBoardService> trendBoardProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraPublicPortalTrendCueService(CraPublicPortalTrendCueRepository cueRepository,
                                          CraPublicPortalTrendCueSyncRunRepository syncRunRepository,
                                          AuditService auditService,
                                          ObjectProvider<EuReadinessTrendBoardService> trendBoardProvider) {
        this.cueRepository = cueRepository;
        this.syncRunRepository = syncRunRepository;
        this.auditService = auditService;
        this.trendBoardProvider = trendBoardProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CraPublicPortalTrendCueEntity> all = cuesFor(tenantId);
        CraPublicPortalTrendCueEntity latest = all.isEmpty() ? null : all.get(0);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cuesTotal", all.size());
        out.put("trendDirection", latest == null ? null : latest.getTrendDirection());
        out.put("scoreDelta", latest == null ? null : latest.getScoreDelta());
        out.put("sparklinePoints", latest == null ? List.of() : parseJsonList(latest.getSparklinePointsJson()));
        out.put("latestSource", latest == null ? null : latest.getSource());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 178);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<CraPublicPortalTrendCueEntity> all = cuesFor(tenantId);
        EuReadinessTrendBoardService trendBoard = trendBoardProvider.getIfAvailable();
        List<String> gaps = new ArrayList<>();
        if (trendBoard == null) {
            gaps.add("EuReadinessTrendBoardService unavailable");
        }
        if (all.isEmpty()) {
            gaps.add("No portal trend cue yet — run sync/forceSeed");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cuesTotal", all.size());
        out.put("canSync", trendBoard != null);
        out.put("gaps", gaps);
        out.put("gapCount", gaps.size());
        out.put("wave", 178);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        EuReadinessTrendBoardService trendBoard = trendBoardProvider.getIfAvailable();
        if (forceSeed && !dryRun && trendBoard != null) {
            trendBoard.refresh(Map.of("forceSeed", true, "dryRun", false, "limit", 12), tenantId, actor);
        }
        Map<String, Object> trendSummary = trendBoard == null ? Map.of() : trendBoard.summary(tenantId);
        List<Map<String, Object>> scoreSeries = listOf(trendSummary.get("scoreSeries"));

        if (scoreSeries.isEmpty()) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", dryRun);
            out.put("synced", false);
            out.put("reason", "no EU readiness trend board series — run refresh or forceSeed");
            out.put("wave", 178);
            out.put("cue", CUE);
            return out;
        }

        double first = doubleVal(scoreSeries.get(0).get("scorePercent"));
        double last = doubleVal(scoreSeries.get(scoreSeries.size() - 1).get("scorePercent"));
        double delta = round2(last - first);
        String direction = delta > FLAT_EPSILON ? "UP" : delta < -FLAT_EPSILON ? "DOWN" : "FLAT";

        List<Map<String, Object>> sparkline = new ArrayList<>();
        for (Map<String, Object> p : scoreSeries) {
            Map<String, Object> pt = new LinkedHashMap<>();
            pt.put("at", p.get("at"));
            pt.put("scorePercent", p.get("scorePercent"));
            sparkline.add(pt);
        }

        CraPublicPortalTrendCueEntity saved = null;
        if (!dryRun) {
            saved = new CraPublicPortalTrendCueEntity();
            saved.setId(UUID.randomUUID());
            saved.setTenantId(tenantId);
            saved.setTrendDirection(direction);
            saved.setScoreDelta(delta);
            saved.setSparklinePointsJson(writeJson(sparkline));
            saved.setDetailJson(writeJson(Map.of("points", sparkline.size())));
            saved.setSource(forceSeed ? "SEED" : "SYNC");
            saved.setCreatedAt(Instant.now());
            cueRepository.save(saved);
            recordRun(tenantId, forceSeed ? "cue-forceSeed" : "cue-sync", false, 1,
                    "direction=" + direction + " delta=" + delta, actor);
            auditService.record("CRA_PUBLIC_PORTAL_TREND_CUE_SYNC", actor, "CraPublicPortalTrendCue",
                    saved.getId().toString(), "direction=" + direction, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("synced", !dryRun);
        out.put("trendDirection", direction);
        out.put("scoreDelta", delta);
        out.put("sparklinePoints", sparkline);
        if (saved != null) out.put("cueId", saved.getId().toString());
        out.put("wave", 178);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to persist trend cue" : CUE);
        return out;
    }

    /** Public-safe cue for the anonymous CRA portal — never includes internal UUIDs. */
    @Transactional(readOnly = true)
    public Map<String, Object> publicCue(UUID tenantId) {
        CraPublicPortalTrendCueEntity latest = cuesFor(tenantId).stream().findFirst().orElse(null);
        Map<String, Object> out = new LinkedHashMap<>();
        if (latest == null) {
            out.put("available", false);
            out.put("trendDirection", "FLAT");
            out.put("scoreDelta", 0.0);
            out.put("sparklinePoints", List.of());
        } else {
            out.put("available", true);
            out.put("trendDirection", latest.getTrendDirection());
            out.put("scoreDelta", latest.getScoreDelta());
            out.put("sparklinePoints", parseJsonList(latest.getSparklinePointsJson()));
            out.put("updatedAt", latest.getCreatedAt() == null ? null : latest.getCreatedAt().toString());
        }
        return out;
    }

    private List<CraPublicPortalTrendCueEntity> cuesFor(UUID tenantId) {
        return tenantId == null
                ? cueRepository.findAllByOrderByCreatedAtDesc()
                : cueRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int cuesCreated, String detail, String actor) {
        CraPublicPortalTrendCueSyncRunEntity run = new CraPublicPortalTrendCueSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setCuesCreated(cuesCreated);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraPublicPortalTrendCueSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraPublicPortalTrendCueSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("cuesCreated", r.getCuesCreated());
            m.put("detail", r.getDetail());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> listOf(Object v) {
        if (v instanceof List<?> list) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) out.add((Map<String, Object>) m);
            }
            return out;
        }
        return List.of();
    }

    private List<Map<String, Object>> parseJsonList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return mapper.readValue(json, new TypeReference<List<Map<String, Object>>>() { });
        } catch (JsonProcessingException e) {
            return List.of();
        }
    }

    private String writeJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            return "[]";
        }
    }

    private static double round2(double d) {
        return Math.round(d * 100.0) / 100.0;
    }

    private static double doubleVal(Object v) {
        if (v instanceof Number n) return n.doubleValue();
        if (v == null) return 0.0;
        try { return Double.parseDouble(String.valueOf(v)); }
        catch (NumberFormatException e) { return 0.0; }
    }

    private static boolean flag(Map<String, Object> body, String key, boolean defaultValue) {
        if (body == null || !body.containsKey(key) || body.get(key) == null) return defaultValue;
        Object v = body.get(key);
        if (v instanceof Boolean b) return b;
        String s = String.valueOf(v).trim();
        if (s.isEmpty()) return defaultValue;
        return "true".equalsIgnoreCase(s) || "1".equals(s);
    }
}
