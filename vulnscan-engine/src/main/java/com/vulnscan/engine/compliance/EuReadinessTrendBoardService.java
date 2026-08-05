package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuComplianceSnapshotEntity;
import com.vulnscan.core.entity.EuReadinessTrendSnapshotEntity;
import com.vulnscan.core.repository.EuComplianceSnapshotRepository;
import com.vulnscan.core.repository.EuReadinessTrendSnapshotRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 174 — EU readiness historical trend board lite.
 * Sparklines from Wave 135 eu_compliance_snapshots (grade/score + module gap series).
 * Not BI SaaS / not GRC analytics product.
 */
@Service
public class EuReadinessTrendBoardService {

    public static final String CUE =
            "EU readiness historical trend board lite — not BI SaaS / not GRC analytics product";

    private static final int DEFAULT_LIMIT = 12;
    private static final int MAX_LIMIT = 50;

    private final EuReadinessTrendSnapshotRepository trendRepository;
    private final EuComplianceSnapshotRepository snapshotRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public EuReadinessTrendBoardService(EuReadinessTrendSnapshotRepository trendRepository,
                                        EuComplianceSnapshotRepository snapshotRepository,
                                        AuditService auditService) {
        this.trendRepository = trendRepository;
        this.snapshotRepository = snapshotRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuReadinessTrendSnapshotEntity t : trendsFor(tenantId)) {
            items.add(trendView(t));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 174);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuReadinessTrendSnapshotEntity> all = trendsFor(tenantId);
        EuReadinessTrendSnapshotEntity latest = all.isEmpty() ? null : all.get(0);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("trendSnapshots", all.size());
        if (latest != null) {
            out.put("latestId", latest.getId().toString());
            out.put("latestSnapshotCount", latest.getSnapshotCount());
            out.put("latestCreatedAt", latest.getCreatedAt().toString());
            out.put("gradeSeries", parseJsonList(latest.getGradeSeriesJson()));
            out.put("scoreSeries", parseJsonList(latest.getScoreSeriesJson()));
            out.put("moduleGapSeries", parseJsonList(latest.getModuleGapSeriesJson()));
        }
        out.put("sourceSnapshots", snapshotsFor(tenantId).size());
        out.put("wave", 174);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<EuComplianceSnapshotEntity> snaps = snapshotsFor(tenantId);
        List<String> gaps = new ArrayList<>();
        if (snaps.isEmpty()) {
            gaps.add("No EU readiness snapshots — run sync/snapshot or refresh with forceSeed");
        } else if (snaps.size() < 2) {
            gaps.add("Need ≥2 EU readiness snapshots for meaningful sparklines");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sourceSnapshotCount", snaps.size());
        out.put("trendSnapshotCount", trendsFor(tenantId).size());
        out.put("canRefresh", !snaps.isEmpty());
        out.put("gaps", gaps);
        out.put("gapCount", gaps.size());
        out.put("wave", 174);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> refresh(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = flag(body, "forceSeed", false);
        int limit = intParam(body, "limit", DEFAULT_LIMIT);

        if (forceSeed && !dryRun) {
            seedSourceSnapshots(tenantId);
        }

        List<EuComplianceSnapshotEntity> snaps = snapshotsFor(tenantId);
        int take = Math.min(Math.max(limit, 1), MAX_LIMIT);
        List<EuComplianceSnapshotEntity> window = snaps.size() <= take
                ? snaps : snaps.subList(0, take);
        Collections.reverse(window);

        if (window.isEmpty()) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", dryRun);
            out.put("refreshed", false);
            out.put("reason", "no EU readiness snapshots — run sync/snapshot or forceSeed");
            out.put("wave", 174);
            out.put("cue", CUE);
            return out;
        }

        List<Map<String, Object>> gradeSeries = new ArrayList<>();
        List<Map<String, Object>> scoreSeries = new ArrayList<>();
        List<Map<String, Object>> moduleGapSeries = new ArrayList<>();

        for (EuComplianceSnapshotEntity s : window) {
            String at = s.getCreatedAt() == null ? Instant.now().toString() : s.getCreatedAt().toString();
            gradeSeries.add(Map.of("at", at, "grade", s.getGrade() == null ? "?" : s.getGrade()));
            scoreSeries.add(Map.of("at", at, "scorePercent", s.getScorePercent()));
            moduleGapSeries.add(Map.of("at", at, "gapCount", gapCount(s)));
        }

        Map<String, Object> board = new LinkedHashMap<>();
        board.put("gradeSeries", gradeSeries);
        board.put("scoreSeries", scoreSeries);
        board.put("moduleGapSeries", moduleGapSeries);
        board.put("sourceSnapshotCount", window.size());
        board.put("computedAt", Instant.now().toString());

        EuReadinessTrendSnapshotEntity saved = null;
        if (!dryRun) {
            saved = new EuReadinessTrendSnapshotEntity();
            saved.setId(UUID.randomUUID());
            saved.setTenantId(tenantId);
            saved.setSnapshotCount(window.size());
            saved.setGradeSeriesJson(writeJson(gradeSeries));
            saved.setScoreSeriesJson(writeJson(scoreSeries));
            saved.setModuleGapSeriesJson(writeJson(moduleGapSeries));
            saved.setDetailJson(writeJson(board));
            saved.setCreatedAt(Instant.now());
            trendRepository.save(saved);
            auditService.record("EU_READINESS_TREND_REFRESH", actor, "EuReadinessTrendSnapshot",
                    saved.getId().toString(), "points=" + window.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("refreshed", true);
        out.put("limit", take);
        out.put("points", window.size());
        out.put("gradeSeries", gradeSeries);
        out.put("scoreSeries", scoreSeries);
        out.put("moduleGapSeries", moduleGapSeries);
        if (saved != null) {
            out.put("trendSnapshotId", saved.getId().toString());
        }
        out.put("wave", 174);
        out.put("cue", dryRun ? "Refresh dry-run — set dryRun:false to persist trend snapshot" : CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId) {
        EuReadinessTrendSnapshotEntity latest = trendsFor(tenantId).stream().findFirst().orElse(null);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("kind", "eu-readiness-trend-export");
        payload.put("wave", 174);
        payload.put("exportedAt", Instant.now().toString());
        payload.put("tenantId", tenantId == null ? null : tenantId.toString());
        if (latest != null) {
            payload.put("trendSnapshotId", latest.getId().toString());
            payload.put("snapshotCount", latest.getSnapshotCount());
            payload.put("gradeSeries", parseJsonList(latest.getGradeSeriesJson()));
            payload.put("scoreSeries", parseJsonList(latest.getScoreSeriesJson()));
            payload.put("moduleGapSeries", parseJsonList(latest.getModuleGapSeriesJson()));
            payload.put("createdAt", latest.getCreatedAt().toString());
        } else {
            payload.put("gradeSeries", List.of());
            payload.put("scoreSeries", List.of());
            payload.put("moduleGapSeries", List.of());
            payload.put("note", "No trend snapshot yet — run POST /refresh");
        }
        payload.put("cue", CUE);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("export", payload);
        out.put("wave", 174);
        out.put("cue", CUE);
        return out;
    }

    private void seedSourceSnapshots(UUID tenantId) {
        Instant now = Instant.now();
        double[] scores = {88.0, 85.0, 82.0, 79.0, 76.0};
        String[] grades = {"B", "B", "C", "C", "D"};
        for (int i = 0; i < scores.length; i++) {
            EuComplianceSnapshotEntity snap = new EuComplianceSnapshotEntity();
            snap.setId(UUID.randomUUID());
            snap.setTenantId(tenantId);
            snap.setScorePercent(scores[i]);
            snap.setGrade(grades[i]);
            snap.setSource("TREND_SEED");
            snap.setGapsJson("[{\"code\":\"CRA\",\"status\":\"PARTIAL\"}]");
            snap.setCreatedAt(now.minusSeconds((scores.length - i) * 3600L));
            snapshotRepository.save(snap);
        }
    }

    private List<EuComplianceSnapshotEntity> snapshotsFor(UUID tenantId) {
        return tenantId == null
                ? snapshotRepository.findAllByOrderByCreatedAtDesc()
                : snapshotRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<EuReadinessTrendSnapshotEntity> trendsFor(UUID tenantId) {
        return tenantId == null
                ? trendRepository.findAllByOrderByCreatedAtDesc()
                : trendRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private static int gapCount(EuComplianceSnapshotEntity snap) {
        if (snap.getGapsJson() == null || snap.getGapsJson().isBlank()) return 0;
        try {
            List<?> gaps = new ObjectMapper().readValue(snap.getGapsJson(), new TypeReference<List<?>>() {});
            return gaps == null ? 0 : gaps.size();
        } catch (Exception e) {
            return 0;
        }
    }

    private Map<String, Object> trendView(EuReadinessTrendSnapshotEntity t) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", t.getId().toString());
        m.put("snapshotCount", t.getSnapshotCount());
        m.put("gradeSeries", parseJsonList(t.getGradeSeriesJson()));
        m.put("scoreSeries", parseJsonList(t.getScoreSeriesJson()));
        m.put("moduleGapSeries", parseJsonList(t.getModuleGapSeriesJson()));
        m.put("createdAt", t.getCreatedAt() == null ? null : t.getCreatedAt().toString());
        return m;
    }

    private List<?> parseJsonList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return mapper.readValue(json, new TypeReference<List<Map<String, Object>>>() {});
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

    private static boolean flag(Map<String, Object> body, String key, boolean defaultValue) {
        if (body == null || !body.containsKey(key) || body.get(key) == null) return defaultValue;
        Object v = body.get(key);
        if (v instanceof Boolean b) return b;
        return "true".equalsIgnoreCase(String.valueOf(v).trim()) || "1".equals(String.valueOf(v).trim());
    }

    private static int intParam(Map<String, Object> body, String key, int defaultValue) {
        if (body == null || !body.containsKey(key) || body.get(key) == null) return defaultValue;
        Object v = body.get(key);
        if (v instanceof Number n) return n.intValue();
        try {
            return Integer.parseInt(String.valueOf(v).trim());
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }
}
