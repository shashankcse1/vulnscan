package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 508 — DoC multi-language shell lite.
 * DoC locale shell lite — DE/FR/NL/ES/IT shells; not eIDAS / not TSP
 */
@Service
public class CraDocLocaleShellService {

    public static final String CUE =
            "DoC locale shell lite — DE/FR/NL/ES/IT shells; not eIDAS / not TSP";

    private final AuditService auditService;

    public CraDocLocaleShellService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> generate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> locales = new ArrayList<>();
        locales.add(locale("en", true, "English DoC shell cue"));
        locales.add(locale("de", true, "German DoC shell cue"));
        locales.add(locale("fr", true, "French DoC shell cue"));
        locales.add(locale("nl", true, "Dutch DoC shell cue"));
        locales.add(locale("es", true, "Spanish DoC shell cue"));
        locales.add(locale("it", true, "Italian DoC shell cue"));

        int failed = 0;
        for (Map<String, Object> row : locales) {
            if (!Boolean.TRUE.equals(row.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRADOCLOCALESHELL", actor, "CraDocLocaleShellService", "generate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("localeCount", locales.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("locales", locales);
        out.put("wave", 508);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> locale(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
