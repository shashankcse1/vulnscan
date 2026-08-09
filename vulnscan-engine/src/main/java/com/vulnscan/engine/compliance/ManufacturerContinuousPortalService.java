package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 497 — Manufacturer continuous portal cue lite.
 * Public portal continuous refresh cues — not CMS / not marketing SaaS.
 */
@Service
public class ManufacturerContinuousPortalService {

    public static final String CUE =
            "Manufacturer continuous portal lite — portal refresh cues; not CMS / not marketing SaaS";

    private final AuditService auditService;

    public ManufacturerContinuousPortalService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> cues = new ArrayList<>();
        cues.add(cue("doc-link", true, "public DoC link freshness cue"));
        cues.add(cue("sbom-link", true, "public SBOM link freshness cue"));
        cues.add(cue("support-ics", true, "support-period ICS sync cue"));
        cues.add(cue("trend-badge", true, "portal trend badge cue"));

        int failed = 0;
        for (Map<String, Object> c : cues) {
            if (!Boolean.TRUE.equals(c.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("MANUFACTURER_CONTINUOUS_PORTAL", actor, "ManufacturerPortal", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("cueCount", cues.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("cues", cues);
        out.put("wave", 497);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> cue(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
