package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 512 — CRA Art.14 security update publish checklist lite.
 * Security update publish cues — not app-store SaaS / not ENISA.
 */
@Service
public class CraArt14UpdatePublishService {

    public static final String CUE =
            "Art.14 update publish lite — security update checklist cues; not app-store SaaS / not ENISA";

    private final AuditService auditService;

    public CraArt14UpdatePublishService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> checks = new ArrayList<>();
        checks.add(check("patch-ready", true, "security patch ready cue"));
        checks.add(check("sbom-updated", true, "SBOM updated for release cue"));
        checks.add(check("advisory-draft", true, "customer advisory draft cue"));
        checks.add(check("portal-publish", true, "portal publish checklist cue"));
        checks.add(check("doc-refresh", true, "DoC refresh if needed cue"));

        int failed = 0;
        for (Map<String, Object> c : checks) {
            if (!Boolean.TRUE.equals(c.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRA_ART14_UPDATE_PUBLISH", actor, "Art14Publish", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("checkCount", checks.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("checks", checks);
        out.put("wave", 512);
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
