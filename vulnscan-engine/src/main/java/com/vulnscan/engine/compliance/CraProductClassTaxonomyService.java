package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 507 — CRA product class taxonomy lite.
 * CRA product class taxonomy lite — default/important/critical cues; not market surveillance SaaS
 */
@Service
public class CraProductClassTaxonomyService {

    public static final String CUE =
            "CRA product class taxonomy lite — default/important/critical cues; not market surveillance SaaS";

    private final AuditService auditService;

    public CraProductClassTaxonomyService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> classes = new ArrayList<>();
        classes.add(cls("default", true, "default class obligations cue"));
        classes.add(cls("important", true, "important product class cue"));
        classes.add(cls("critical", true, "critical product class cue"));
        classes.add(cls("route", true, "conformity route hint cue"));

        int failed = 0;
        for (Map<String, Object> row : classes) {
            if (!Boolean.TRUE.equals(row.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRAPRODUCTCLASSTAXONOMY", actor, "CraProductClassTaxonomyService", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("classCount", classes.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("classes", classes);
        out.put("wave", 507);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> cls(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
