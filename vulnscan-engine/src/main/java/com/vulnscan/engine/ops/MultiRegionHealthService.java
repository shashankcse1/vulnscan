package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 438 — Multi-region control-plane health lite.
 * Peer URL + actuator cues — not global LB SaaS / not multi-region mesh product.
 */
@Service
public class MultiRegionHealthService {

    public static final String CUE =
            "Multi-region health lite — peer/actuator cues; not global LB SaaS / not mesh product";

    private final AuditService auditService;

    public MultiRegionHealthService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> regions = new ArrayList<>();
        if (body != null && body.get("regions") instanceof List<?> list && !list.isEmpty()) {
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) {
                    Object idObj = m.get("id");
                    Object urlObj = m.get("url");
                    Object statusObj = m.get("status");
                    regions.add(region(
                            idObj == null ? "r" : String.valueOf(idObj),
                            urlObj == null ? "http://localhost:8080" : String.valueOf(urlObj),
                            statusObj == null ? "UP" : String.valueOf(statusObj)));
                } else if (o != null) {
                    regions.add(region(String.valueOf(o), "http://localhost:8080", "UP"));
                }
            }
        }
        if (regions.isEmpty()) {
            regions.add(region("eu-central-1", "http://localhost:8080", "UP"));
            regions.add(region("eu-west-1", "http://localhost:8081", "DEGRADED"));
            regions.add(region("lab-airgap", "http://127.0.0.1:8080", "UP"));
        }

        int down = 0;
        for (Map<String, Object> r : regions) {
            String st = String.valueOf(r.get("status")).toUpperCase(Locale.ROOT);
            if (!"UP".equals(st)) down++;
            r.put("actuatorPath", "/actuator/health");
            r.put("probeMode", "CUE");
        }

        if (!dryRun) {
            auditService.record("MULTI_REGION_HEALTH", actor, "MultiRegionHealth", "evaluate",
                    "regions=" + regions.size() + " down=" + down, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("regionCount", regions.size());
        out.put("degradedOrDown", down);
        out.put("passed", down <= 1);
        out.put("regions", regions);
        out.put("checkedAt", Instant.now().toString());
        out.put("wave", 438);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        return evaluate(Map.of("dryRun", true), tenantId, "system");
    }

    private static Map<String, Object> region(String id, String url, String status) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("url", url);
        m.put("status", status.toUpperCase(Locale.ROOT));
        return m;
    }
}
