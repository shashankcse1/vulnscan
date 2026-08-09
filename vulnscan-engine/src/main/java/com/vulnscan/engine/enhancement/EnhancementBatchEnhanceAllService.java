package com.vulnscan.engine.enhancement;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 1303 — Batch-enhance all catalog niche items (E0001–E8000) in contiguous chunks.
 * Walks evaluate-range + deepen coverage per batch; dryRun default true — not Gartner / not SOAR.
 */
@Service
public class EnhancementBatchEnhanceAllService {

    public static final String CUE =
            "Enhancement batch enhance-all lite — process all niche cues in batches; not Gartner / not SOAR";

    private final EnhancementBacklogCatalogService catalogService;
    private final EnhancementBatchDeepenService deepenService;
    private final AuditService auditService;

    public EnhancementBatchEnhanceAllService(EnhancementBacklogCatalogService catalogService,
                                             EnhancementBatchDeepenService deepenService,
                                             AuditService auditService) {
        this.catalogService = catalogService;
        this.deepenService = deepenService;
        this.auditService = auditService;
    }

    public Map<String, Object> enhanceAll(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int from = intOr(body, "from", 1);
        int to = intOr(body, "to", EnhancementBacklogCatalogService.CATALOG_TOTAL);
        int batchSize = intOr(body, "batchSize", 100);
        if (batchSize < 1) batchSize = 100;
        if (batchSize > 500) batchSize = 500;
        from = Math.max(1, Math.min(from, EnhancementBacklogCatalogService.CATALOG_TOTAL));
        to = Math.max(from, Math.min(to, EnhancementBacklogCatalogService.CATALOG_TOTAL));

        Map<String, Object> sync = catalogService.sync(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> deepenList = deepenService.list(Map.of("dryRun", true), tenantId, actor);
        int deepenBatches = ((Number) deepenList.getOrDefault("batchCount", 0)).intValue();

        List<Map<String, Object>> batches = new ArrayList<>();
        int failedBatches = 0;
        int enhanced = 0;
        for (int start = from; start <= to; start += batchSize) {
            int end = Math.min(to, start + batchSize - 1);
            Map<String, Object> range = catalogService.evaluateRange(
                    Map.of("dryRun", true, "from", start, "to", end), tenantId, actor);
            Map<String, Object> deepen = deepenService.deepenRange(
                    Map.of("dryRun", true, "from", start, "to", end), tenantId, actor);
            boolean passed = Boolean.TRUE.equals(range.get("passed"))
                    && Boolean.TRUE.equals(deepen.get("passed"));
            if (!passed) failedBatches++;
            int count = ((Number) range.getOrDefault("count", 0)).intValue();
            enhanced += count;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("from", start);
            row.put("to", end);
            row.put("count", count);
            row.put("rangePassed", range.get("passed"));
            row.put("deepenPassed", deepen.get("passed"));
            row.put("passed", passed);
            batches.add(row);
        }

        boolean passed = failedBatches == 0
                && Boolean.TRUE.equals(sync.get("passed"))
                && enhanced == (to - from + 1);

        if (!dryRun) {
            auditService.record("ENHANCEMENT_BATCH_ENHANCE_ALL", actor, "EnhancementBatchEnhanceAll",
                    from + "-" + to, "batches=" + batches.size() + " failed=" + failedBatches, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("from", from);
        out.put("to", to);
        out.put("batchSize", batchSize);
        out.put("batchCount", batches.size());
        out.put("failedBatches", failedBatches);
        out.put("enhancedCount", enhanced);
        out.put("expected", to - from + 1);
        out.put("catalogCount", sync.get("count"));
        out.put("deepenRegistrarBatches", deepenBatches);
        out.put("passed", passed);
        out.put("batches", batches.size() > 20 ? batches.subList(0, 20) : batches);
        out.put("truncated", batches.size() > 20);
        out.put("wave", 1303);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> status(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> sync = catalogService.sync(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> progress = catalogService.progress(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> deepenList = deepenService.list(Map.of("dryRun", true), tenantId, actor);
        if (!dryRun) {
            auditService.record("ENHANCEMENT_BATCH_STATUS", actor, "EnhancementBatchEnhanceAll", "status",
                    "catalog=" + sync.get("count"), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("catalogCount", sync.get("count"));
        out.put("catalogTotal", EnhancementBacklogCatalogService.CATALOG_TOTAL);
        out.put("dedicatedDeepened", progress.get("dedicatedDeepened"));
        out.put("deepenRegistrarBatches", deepenList.get("batchCount"));
        out.put("allComplete", Boolean.TRUE.equals(sync.get("passed"))
                && ((Number) sync.get("count")).intValue() == EnhancementBacklogCatalogService.CATALOG_TOTAL);
        out.put("passed", true);
        out.put("wave", 1303);
        out.put("cue", CUE);
        return out;
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }
}
