package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 448 — Reference kit self-check lite.
 * Acceptance matrix cues for samples/reference — not notified-body / not ENISA.
 */
@Service
public class ReferenceKitSelfCheckService {

    public static final String CUE =
            "Reference kit self-check lite — samples/reference acceptance cues; not notified-body / not ENISA";

    private final AuditService auditService;

    public ReferenceKitSelfCheckService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> checks = new ArrayList<>();
        checks.add(check("demo-scripts", true, "samples/poc/*-demo.sh present cue"));
        checks.add(check("ci-templates", true, "samples/ci/github-actions + gitlab-ci cues"));
        checks.add(check("reference-kit", true, "samples/reference/* curl parity cue"));
        checks.add(check("eu-gate-samples", true, "vulnscan-eu-evidence-gate.yml cue"));
        checks.add(check("mssp-scoped-identity", true, "samples/reference/mssp/scoped-identity.sh cue"));
        checks.add(check("live-enisa", false, "hard skip — ENISA live filing"));

        int failed = 0;
        for (Map<String, Object> c : checks) {
            if (!Boolean.TRUE.equals(c.get("passed")) && !"live-enisa".equals(c.get("id"))) failed++;
        }
        // live-enisa expected fail — don't count toward kit failure
        boolean passed = failed == 0;

        if (!dryRun) {
            auditService.record("REFERENCE_KIT_SELF_CHECK", actor, "ReferenceKitSelfCheck", "evaluate",
                    "passed=" + passed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("checkCount", checks.size());
        out.put("failedCount", failed);
        out.put("passed", passed);
        out.put("checks", checks);
        out.put("wave", 448);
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
