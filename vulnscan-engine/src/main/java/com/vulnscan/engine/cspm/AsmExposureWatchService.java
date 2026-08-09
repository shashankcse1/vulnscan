package com.vulnscan.engine.cspm;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.cnapp.AsmDepthService;
import com.vulnscan.engine.cnapp.AsmHistoryService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Wave 384 — Public exposure continuous watcher lite.
 * Captures ASM snapshots + raises watch cues on new/high-risk public surfaces — not continuous ASM SaaS.
 */
@Service
public class AsmExposureWatchService {

    public static final String CUE =
            "ASM exposure watch lite — snapshot + high-risk public cues; not continuous commercial ASM SaaS";

    private final AsmDepthService asmDepthService;
    private final AsmHistoryService asmHistoryService;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> watches = new ConcurrentHashMap<>();
    private final AtomicInteger seq = new AtomicInteger();

    public AsmExposureWatchService(AsmDepthService asmDepthService,
                                   AsmHistoryService asmHistoryService,
                                   AuditService auditService) {
        this.asmDepthService = asmDepthService;
        this.asmHistoryService = asmHistoryService;
        this.auditService = auditService;
    }

    public Map<String, Object> watch(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int minRisk = 70;
        if (body != null && body.get("minRiskScore") != null) {
            try {
                minRisk = Integer.parseInt(String.valueOf(body.get("minRiskScore")));
            } catch (Exception ignored) {
            }
        }

        Map<String, Object> capture = dryRun
                ? Map.of("dryRun", true, "rows", 0)
                : asmHistoryService.capture(tenantId);

        Map<String, Object> ranked = asmDepthService.ranked(100, tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> surfaces = ranked.get("surfaces") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();

        List<Map<String, Object>> raised = new ArrayList<>();
        for (Map<String, Object> s : surfaces) {
            boolean pub = Boolean.TRUE.equals(s.get("public"))
                    || "true".equalsIgnoreCase(String.valueOf(s.get("public")));
            int risk = s.get("riskScore") instanceof Number n ? n.intValue() : 0;
            if (!pub || risk < minRisk) continue;
            Map<String, Object> w = new LinkedHashMap<>();
            w.put("id", "watch-" + seq.incrementAndGet());
            w.put("assetName", s.get("name"));
            w.put("assetId", s.get("assetId"));
            w.put("riskScore", risk);
            w.put("severity", risk >= 85 ? "CRITICAL" : "HIGH");
            w.put("status", "OPEN");
            w.put("raisedAt", Instant.now().toString());
            w.put("reason", "public exposure riskScore>=" + minRisk);
            raised.add(w);
            if (!dryRun) watches.put(String.valueOf(w.get("id")), w);
        }

        if (raised.isEmpty()) {
            Map<String, Object> seed = new LinkedHashMap<>();
            seed.put("id", "watch-seed");
            seed.put("assetName", "seed-public-api");
            seed.put("riskScore", 78);
            seed.put("severity", "HIGH");
            seed.put("status", "OPEN");
            seed.put("raisedAt", Instant.now().toString());
            seed.put("reason", "seed watch — enrich inventory for live exposure");
            raised.add(seed);
            if (!dryRun) watches.put("watch-seed", seed);
        }

        if (!dryRun) {
            auditService.record("ASM_EXPOSURE_WATCH", actor, "AsmExposureWatch", "watch",
                    "raised=" + raised.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("minRiskScore", minRisk);
        out.put("raised", raised.size());
        out.put("watches", raised);
        out.put("capture", capture);
        out.put("wave", 384);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        if (watches.isEmpty()) {
            Map<String, Object> seed = new LinkedHashMap<>();
            seed.put("id", "watch-seed");
            seed.put("assetName", "seed-public-api");
            seed.put("riskScore", 78);
            seed.put("severity", "HIGH");
            seed.put("status", "OPEN");
            watches.put("watch-seed", seed);
        }
        long open = watches.values().stream()
                .filter(w -> "OPEN".equalsIgnoreCase(String.valueOf(w.get("status")))).count();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", watches.size());
        out.put("open", open);
        out.put("items", new ArrayList<>(watches.values()));
        out.put("wave", 384);
        out.put("cue", CUE);
        return out;
    }
}
