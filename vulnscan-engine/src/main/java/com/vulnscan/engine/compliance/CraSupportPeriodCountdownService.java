package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 506 — Support-period countdown board lite.
 * Support-period countdown lite — portal badge sync cues; not CMS SaaS
 */
@Service
public class CraSupportPeriodCountdownService {

    public static final String CUE =
            "Support-period countdown lite — portal badge sync cues; not CMS SaaS";

    private final AuditService auditService;

    public CraSupportPeriodCountdownService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> products = new ArrayList<>();
        products.add(product("sku-a", true, "daysRemaining=400 badge cue"));
        products.add(product("sku-b", true, "daysRemaining=120 badge cue"));
        products.add(product("sku-c", true, "daysRemaining=45 badge cue"));
        products.add(product("portal-sync", true, "portal badge sync cue"));

        int failed = 0;
        for (Map<String, Object> row : products) {
            if (!Boolean.TRUE.equals(row.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRASUPPORTPERIODCOUNTDOWN", actor, "CraSupportPeriodCountdownService", "board",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("productCount", products.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("products", products);
        out.put("wave", 506);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> product(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
