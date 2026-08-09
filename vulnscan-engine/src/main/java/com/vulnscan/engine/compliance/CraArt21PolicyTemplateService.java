package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 513 — Art.21 vulnerability handling policy template library lite.
 * Policy template cues — not GRC SaaS / not ServiceNow.
 */
@Service
public class CraArt21PolicyTemplateService {

    public static final String CUE =
            "Art.21 policy templates lite — vuln handling policy cues; not GRC SaaS";

    private final AuditService auditService;

    public CraArt21PolicyTemplateService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> library(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> templates = new ArrayList<>();
        templates.add(tmpl("intake", true, "vulnerability intake policy cue"));
        templates.add(tmpl("triage", true, "triage & severity policy cue"));
        templates.add(tmpl("disclosure", true, "coordinated disclosure policy cue"));
        templates.add(tmpl("patch", true, "patch & communicate policy cue"));
        templates.add(tmpl("metrics", true, "SLA metrics policy cue"));

        int failed = 0;
        for (Map<String, Object> t : templates) {
            if (!Boolean.TRUE.equals(t.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRA_ART21_POLICY_TEMPLATES", actor, "Art21Policies", "library",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("templateCount", templates.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("templates", templates);
        out.put("wave", 513);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> tmpl(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
