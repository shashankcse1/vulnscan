package com.vulnscan.engine.cspm;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.cnapp.AsmHistoryService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 383 — Cloud asset change timeline lite.
 * Merges inventory assets + ASM history points — not Wiz asset CRM / not commercial ASM SaaS.
 */
@Service
public class CloudAssetTimelineService {

    public static final String CUE =
            "Cloud asset timeline lite — inventory + ASM history merge; not Wiz asset CRM / not commercial ASM";

    private final CloudAssetRepository assetRepository;
    private final AsmHistoryService asmHistoryService;
    private final AuditService auditService;

    public CloudAssetTimelineService(CloudAssetRepository assetRepository,
                                     AsmHistoryService asmHistoryService,
                                     AuditService auditService) {
        this.assetRepository = assetRepository;
        this.asmHistoryService = asmHistoryService;
        this.auditService = auditService;
    }

    public Map<String, Object> timeline(Map<String, Object> body, UUID tenantId, String actor) {
        int days = 30;
        int limit = 50;
        if (body != null && body.get("days") != null) {
            try {
                days = Math.max(1, Math.min(365, Integer.parseInt(String.valueOf(body.get("days")))));
            } catch (Exception ignored) {
            }
        }
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(200, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }
        boolean capture = body != null && Boolean.parseBoolean(String.valueOf(body.getOrDefault("capture", "false")));
        if (capture) {
            asmHistoryService.capture(tenantId);
        }

        Map<String, Object> asm = asmHistoryService.timeline(days, tenantId);
        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));

        List<Map<String, Object>> events = new ArrayList<>();
        for (CloudAssetEntity a : assets) {
            if (events.size() >= limit) break;
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("kind", "ASSET");
            e.put("assetId", a.getId().toString());
            e.put("name", a.getName());
            e.put("type", a.getAssetType());
            e.put("provider", a.getProvider());
            e.put("public", a.isPublicExposure());
            e.put("updatedAt", a.getLastSeenAt() != null ? a.getLastSeenAt().toString()
                    : Instant.now().toString());
            events.add(e);
        }
        Object points = asm.get("points");
        if (points instanceof List<?> list) {
            for (Object o : list) {
                if (!(o instanceof Map<?, ?> p) || events.size() >= limit) continue;
                Map<String, Object> e = new LinkedHashMap<>();
                e.put("kind", "ASM_BATCH");
                e.put("batchId", p.get("batchId"));
                e.put("capturedAt", p.get("capturedAt"));
                e.put("publicCount", p.get("publicCount"));
                e.put("highRiskCount", p.get("highRiskCount"));
                events.add(e);
            }
        }
        events.sort(Comparator.comparing(e -> String.valueOf(
                e.getOrDefault("updatedAt", e.getOrDefault("capturedAt", "")))));

        // Seed cue when empty inventory + no ASM batches
        if (events.isEmpty()) {
            events.add(Map.of(
                    "kind", "SEED",
                    "name", "no-inventory-yet",
                    "public", false,
                    "updatedAt", Instant.now().toString(),
                    "cue", "ingest cloud assets or capture ASM exposure for live timeline"));
        }

        auditService.record("CLOUD_ASSET_TIMELINE", actor, "CloudAssetTimeline", "timeline",
                "events=" + events.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("days", days);
        out.put("eventCount", events.size());
        out.put("events", events.size() > limit ? events.subList(0, limit) : events);
        out.put("asmTimeline", Map.of(
                "batchCount", asm.get("batchCount"),
                "windowDays", asm.get("windowDays")));
        out.put("assetCount", assets.size());
        out.put("wave", 383);
        out.put("cue", CUE);
        return out;
    }
}
