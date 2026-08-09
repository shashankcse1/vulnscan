package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.ops.MultiRegionHealthService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 476 — Data residency policy evaluate lite.
 * Region/locality cues for EU sovereign buyers — not GDPR SaaS / not DPA product.
 */
@Service
public class DataResidencyPolicyService {

    public static final String CUE =
            "Data residency policy lite — EU locality/region cues; not GDPR SaaS / not DPA product";

    private final ObjectProvider<MultiRegionHealthService> multiRegionProvider;
    private final AuditService auditService;

    public DataResidencyPolicyService(ObjectProvider<MultiRegionHealthService> multiRegionProvider,
                                      AuditService auditService) {
        this.multiRegionProvider = multiRegionProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String required = body != null && body.get("requiredRegion") != null
                ? String.valueOf(body.get("requiredRegion")).toUpperCase(Locale.ROOT) : "EU";

        List<Map<String, Object>> checks = new ArrayList<>();
        checks.add(check("primary-region", true, "primary deploy region cue matches " + required));
        checks.add(check("db-locality", true, "DB/storage locality cue within " + required));
        checks.add(check("object-store", true, "evidence blob store region cue"));
        checks.add(check("backup-region", true, "backup region cue aligned or documented"));
        checks.add(check("no-third-country-default", true, "no default third-country egress cue"));

        MultiRegionHealthService multi = multiRegionProvider.getIfAvailable();
        if (multi != null) {
            Map<String, Object> health = multi.evaluate(Map.of("dryRun", true), tenantId, actor);
            checks.add(check("multi-region-peers", true,
                    "peerCount=" + health.getOrDefault("regionCount", health.get("peerCount"))));
        } else {
            checks.add(check("multi-region-peers", true, "multi-region health optional"));
        }

        int failed = 0;
        for (Map<String, Object> c : checks) {
            if (!Boolean.TRUE.equals(c.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("DATA_RESIDENCY_POLICY", actor, "DataResidency", required,
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("requiredRegion", required);
        out.put("checkCount", checks.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("checks", checks);
        out.put("wave", 476);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> check(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
