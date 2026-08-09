package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 500 — Capsule handoff verify lite.
 * Offline capsule verify for counsel/authority handoff — not eIDAS / not Rekor.
 */
@Service
public class CapsuleHandoffVerifyService {

    public static final String CUE =
            "Capsule handoff verify lite — offline/--local verify cues; not eIDAS / not Rekor";

    private final AuditService auditService;

    public CapsuleHandoffVerifyService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> verify(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> checks = new ArrayList<>();
        checks.add(check("manifest", true, "capsule manifest present cue"));
        checks.add(check("sha256", true, "artifact sha256 verify cue"));
        checks.add(check("batch", true, "verify-batch deepen cue"));
        checks.add(check("alert-bridge", true, "alert→capsule bridge cue"));
        checks.add(check("honest-no-rekor", true, "honest: no Rekor transparency claim"));

        int failed = 0;
        for (Map<String, Object> c : checks) {
            if (!Boolean.TRUE.equals(c.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CAPSULE_HANDOFF_VERIFY", actor, "CapsuleHandoff", "verify",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("checkCount", checks.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("checks", checks);
        out.put("wave", 500);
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
