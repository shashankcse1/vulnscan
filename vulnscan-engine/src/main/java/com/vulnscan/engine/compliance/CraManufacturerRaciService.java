package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 514 — Manufacturer contact registry with RACI lite.
 * Contact/RACI cues — not CRM SaaS / not HR directory.
 */
@Service
public class CraManufacturerRaciService {

    public static final String CUE =
            "Manufacturer RACI lite — contact/role registry cues; not CRM SaaS";

    private final AuditService auditService;

    public CraManufacturerRaciService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> registry(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> roles = new ArrayList<>();
        roles.add(role("product-owner", true, "R — product security owner cue"));
        roles.add(role("security-lead", true, "A — vulnerability handling lead cue"));
        roles.add(role("counsel", true, "C — counsel consult cue"));
        roles.add(role("portal-ops", true, "R — portal publish ops cue"));
        roles.add(role("exec-sponsor", true, "I — executive sponsor cue"));

        int failed = 0;
        for (Map<String, Object> r : roles) {
            if (!Boolean.TRUE.equals(r.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRA_MANUFACTURER_RACI", actor, "ManufacturerRaci", "registry",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("roleCount", roles.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("roles", roles);
        out.put("wave", 514);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> role(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
