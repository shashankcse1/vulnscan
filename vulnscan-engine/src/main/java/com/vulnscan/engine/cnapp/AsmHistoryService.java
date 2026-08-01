package com.vulnscan.engine.cnapp;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.AsmExposureSnapshotEntity;
import com.vulnscan.core.repository.AsmExposureSnapshotRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Wave 18 — ASM exposure history warehouse lite.
 * Wave 23 — long-retention analytics lite: timeline, port CHANGED deltas, retention prune.
 */
@Service
public class AsmHistoryService {

    private static final int MAX_WINDOW_DAYS = 365;
    private static final int HIGH_RISK_THRESHOLD = 70;

    private final AsmDepthService asmDepthService;
    private final AsmExposureSnapshotRepository snapshotRepository;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public AsmHistoryService(AsmDepthService asmDepthService,
                             AsmExposureSnapshotRepository snapshotRepository,
                             VulnScanProperties properties) {
        this.asmDepthService = asmDepthService;
        this.snapshotRepository = snapshotRepository;
        this.properties = properties;
    }

    @Transactional
    public Map<String, Object> capture(UUID tenantId) {
        Map<String, Object> ranked = asmDepthService.ranked(100, tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> surfaces = ranked.get("surfaces") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        UUID batchId = UUID.randomUUID();
        Instant now = Instant.now();
        int saved = 0;
        for (Map<String, Object> row : surfaces) {
            AsmExposureSnapshotEntity e = new AsmExposureSnapshotEntity();
            e.setId(UUID.randomUUID());
            e.setBatchId(batchId);
            e.setCapturedAt(now);
            e.setTenantId(TenantScope.normalize(tenantId));
            try {
                e.setAssetId(UUID.fromString(String.valueOf(row.get("assetId"))));
            } catch (Exception ignored) {
                e.setAssetId(null);
            }
            e.setAssetName(str(row.get("name")));
            e.setAssetType(str(row.get("type")));
            e.setProvider(str(row.get("provider")));
            e.setPublicExposure(Boolean.TRUE.equals(row.get("public")) || "true".equalsIgnoreCase(str(row.get("public"))));
            e.setRiskScore(row.get("riskScore") instanceof Number n ? n.intValue() : 0);
            try {
                e.setOpenPortsJson(mapper.writeValueAsString(row.getOrDefault("openPorts", List.of())));
            } catch (Exception ex) {
                e.setOpenPortsJson("[]");
            }
            snapshotRepository.save(e);
            saved++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("batchId", batchId.toString());
        out.put("capturedAt", now.toString());
        out.put("rows", saved);
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "ASM exposure snapshot — warehouse lite, not commercial historical ASM SaaS");
        return out;
    }

    public Map<String, Object> history(int days, int limit, UUID tenantId) {
        int window = clampWindow(days);
        int cap = CnappQueryLimits.clamp(limit);
        Instant since = Instant.now().minus(Duration.ofDays(window));
        List<AsmExposureSnapshotEntity> rows = loadRows(since, tenantId);

        Map<UUID, List<AsmExposureSnapshotEntity>> byBatch = groupBatches(rows);
        List<UUID> batchOrder = new ArrayList<>(byBatch.keySet());

        List<Map<String, Object>> appeared = new ArrayList<>();
        List<Map<String, Object>> disappeared = new ArrayList<>();
        List<Map<String, Object>> changed = new ArrayList<>();
        List<Map<String, Object>> batches = new ArrayList<>();

        // List up to 30 newest batches for operator browsing
        int batchCap = Math.min(batchOrder.size(), 30);
        for (int i = 0; i < batchCap; i++) {
            List<AsmExposureSnapshotEntity> batch = byBatch.get(batchOrder.get(i));
            batches.add(batchSummary(batchOrder.get(i), batch));
        }

        if (batchOrder.size() >= 2) {
            List<AsmExposureSnapshotEntity> newest = byBatch.get(batchOrder.get(0));
            List<AsmExposureSnapshotEntity> prev = byBatch.get(batchOrder.get(1));
            Map<String, AsmExposureSnapshotEntity> newMap = index(newest);
            Map<String, AsmExposureSnapshotEntity> oldMap = index(prev);
            Set<String> all = new HashSet<>();
            all.addAll(newMap.keySet());
            all.addAll(oldMap.keySet());
            for (String k : all) {
                boolean inNew = newMap.containsKey(k);
                boolean inOld = oldMap.containsKey(k);
                if (inNew && !inOld && appeared.size() < cap) {
                    appeared.add(view(newMap.get(k), "APPEARED"));
                } else if (!inNew && inOld && disappeared.size() < cap) {
                    disappeared.add(view(oldMap.get(k), "DISAPPEARED"));
                } else if (inNew && inOld && changed.size() < cap) {
                    AsmExposureSnapshotEntity n = newMap.get(k);
                    AsmExposureSnapshotEntity o = oldMap.get(k);
                    Set<String> portsNew = ports(n.getOpenPortsJson());
                    Set<String> portsOld = ports(o.getOpenPortsJson());
                    if (!portsNew.equals(portsOld)) {
                        Map<String, Object> row = view(n, "CHANGED");
                        row.put("portsAdded", diff(portsNew, portsOld));
                        row.put("portsRemoved", diff(portsOld, portsNew));
                        row.put("openPorts", new ArrayList<>(portsNew));
                        changed.add(row);
                    }
                }
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("windowDays", window);
        out.put("batches", batches);
        out.put("appeared", appeared);
        out.put("disappeared", disappeared);
        out.put("changed", changed);
        out.put("appearedCount", appeared.size());
        out.put("disappearedCount", disappeared.size());
        out.put("changedCount", changed.size());
        out.put("snapshotRows", rows.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Wave 23 ASM history — appeared/disappeared/CHANGED ports vs prior batch; timeline at GET /cnapp/asm/timeline");
        return out;
    }

    /** Wave 23 — per-batch public/high-risk series for charts. */
    public Map<String, Object> timeline(int days, UUID tenantId) {
        int window = clampWindow(days);
        Instant since = Instant.now().minus(Duration.ofDays(window));
        List<AsmExposureSnapshotEntity> rows = loadRows(since, tenantId);
        Map<UUID, List<AsmExposureSnapshotEntity>> byBatch = groupBatches(rows);
        // Chronological (oldest first) for charts
        List<UUID> order = new ArrayList<>(byBatch.keySet());
        java.util.Collections.reverse(order);

        List<Map<String, Object>> points = new ArrayList<>();
        Map<String, Number> publicSeries = new LinkedHashMap<>();
        Map<String, Number> highRiskSeries = new LinkedHashMap<>();
        for (UUID batchId : order) {
            List<AsmExposureSnapshotEntity> batch = byBatch.get(batchId);
            Map<String, Object> p = batchSummary(batchId, batch);
            points.add(p);
            String label = p.get("capturedAt") == null ? batchId.toString().substring(0, 8)
                    : String.valueOf(p.get("capturedAt")).substring(0, Math.min(16, String.valueOf(p.get("capturedAt")).length()));
            // Disambiguate identical second-precision labels
            String key = label;
            int n = 1;
            while (publicSeries.containsKey(key)) {
                key = label + "#" + (++n);
            }
            publicSeries.put(key, (Number) p.get("publicCount"));
            highRiskSeries.put(key, (Number) p.get("highRiskCount"));
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("windowDays", window);
        out.put("points", points);
        out.put("publicCountByBatch", publicSeries);
        out.put("highRiskCountByBatch", highRiskSeries);
        out.put("batchCount", points.size());
        out.put("retentionDays", retentionDays());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "ASM snapshot timeline lite — not commercial long-retention ASM analytics SaaS");
        return out;
    }

    /** Wave 23 — drop snapshot rows older than retention window (default 365d). */
    @Transactional
    public Map<String, Object> prune(Integer retentionDaysOverride) {
        int days = retentionDaysOverride != null && retentionDaysOverride > 0
                ? Math.min(retentionDaysOverride, MAX_WINDOW_DAYS * 10)
                : retentionDays();
        Instant cutoff = Instant.now().minus(Duration.ofDays(days));
        long deleted = snapshotRepository.deleteByCapturedAtBefore(cutoff);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("deleted", deleted);
        out.put("retentionDays", days);
        out.put("cutoff", cutoff.toString());
        out.put("cue", "ASM snapshot prune — keeps warehouse lite bounded");
        return out;
    }

    public int retentionDays() {
        int configured = properties.getAsm() == null ? 365 : properties.getAsm().getRetentionDays();
        return Math.max(1, Math.min(configured, MAX_WINDOW_DAYS * 10));
    }

    private List<AsmExposureSnapshotEntity> loadRows(Instant since, UUID tenantId) {
        return tenantId == null
                ? snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(since)
                : snapshotRepository.findByTenantIdAndCapturedAtAfterOrderByCapturedAtDesc(
                        TenantScope.normalize(tenantId), since);
    }

    private static Map<UUID, List<AsmExposureSnapshotEntity>> groupBatches(List<AsmExposureSnapshotEntity> rows) {
        Map<UUID, List<AsmExposureSnapshotEntity>> byBatch = new LinkedHashMap<>();
        for (AsmExposureSnapshotEntity e : rows) {
            if (e.getBatchId() == null) continue;
            byBatch.computeIfAbsent(e.getBatchId(), k -> new ArrayList<>()).add(e);
        }
        return byBatch;
    }

    private Map<String, Object> batchSummary(UUID batchId, List<AsmExposureSnapshotEntity> batch) {
        Map<String, Object> b = new LinkedHashMap<>();
        b.put("batchId", batchId.toString());
        b.put("capturedAt", batch.isEmpty() || batch.get(0).getCapturedAt() == null
                ? null : batch.get(0).getCapturedAt().toString());
        b.put("rows", batch.size());
        int pub = 0;
        int high = 0;
        for (AsmExposureSnapshotEntity e : batch) {
            if (e.isPublicExposure()) {
                pub++;
                if (e.getRiskScore() >= HIGH_RISK_THRESHOLD) high++;
            }
        }
        b.put("publicCount", pub);
        b.put("highRiskCount", high);
        return b;
    }

    private static int clampWindow(int days) {
        return Math.max(1, Math.min(days, MAX_WINDOW_DAYS));
    }

    private Set<String> ports(String json) {
        Set<String> out = new TreeSet<>();
        if (json == null || json.isBlank()) return out;
        try {
            List<Object> list = mapper.readValue(json, new TypeReference<>() {});
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) {
                    out.add(String.valueOf(o).trim());
                }
            }
        } catch (Exception ignored) {
            // keep empty
        }
        return out;
    }

    private static List<String> diff(Set<String> a, Set<String> b) {
        List<String> out = new ArrayList<>();
        for (String s : a) {
            if (!b.contains(s)) out.add(s);
        }
        return out;
    }

    private static Map<String, AsmExposureSnapshotEntity> index(List<AsmExposureSnapshotEntity> list) {
        Map<String, AsmExposureSnapshotEntity> m = new HashMap<>();
        for (AsmExposureSnapshotEntity e : list) {
            if (!e.isPublicExposure()) continue;
            String key = e.getAssetId() != null ? e.getAssetId().toString()
                    : (e.getProvider() + ":" + e.getAssetName());
            m.put(key, e);
        }
        return m;
    }

    private static Map<String, Object> view(AsmExposureSnapshotEntity e, String kind) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("kind", kind);
        row.put("assetId", e.getAssetId() == null ? null : e.getAssetId().toString());
        row.put("name", e.getAssetName());
        row.put("type", e.getAssetType());
        row.put("provider", e.getProvider());
        row.put("riskScore", e.getRiskScore());
        row.put("capturedAt", e.getCapturedAt() == null ? null : e.getCapturedAt().toString());
        return row;
    }

    private static String str(Object o) {
        return o == null ? "" : String.valueOf(o);
    }
}
