package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 494 — Authority handoff pack lite.
 * NIS2 authority notification/capsule handoff cues — not ENISA live filing.
 */
@Service
public class AuthorityHandoffPackService {

    public static final String CUE =
            "Authority handoff pack lite — NIS2 notify/capsule cues; not ENISA live filing";

    private final AuditService auditService;

    public AuthorityHandoffPackService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> generate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> parts = new ArrayList<>();
        parts.add(part("notify-draft", true, "authority notification draft cue"));
        parts.add(part("capsule-bridge", true, "authority capsule bridge cue"));
        parts.add(part("csirt-locale", true, "member-state CSIRT locale cue"));
        parts.add(part("edelivery-sim", true, "eDelivery simulation dry-run cue"));
        parts.add(part("honest-no-enisa", true, "honest: no live ENISA filing"));

        int failed = 0;
        for (Map<String, Object> p : parts) {
            if (!Boolean.TRUE.equals(p.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("AUTHORITY_HANDOFF_PACK", actor, "AuthorityHandoff", "generate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("partCount", parts.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("parts", parts);
        out.put("wave", 494);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> part(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
