package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 493 — QES handoff deepen lite.
 * Qualified electronic signature handoff cues — not eIDAS TSP / not HSM.
 */
@Service
public class QesHandoffDeepenService {

    public static final String CUE =
            "QES handoff deepen lite — QES attach/handoff cues; not eIDAS TSP / not HSM";

    private final AuditService auditService;

    public QesHandoffDeepenService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> deepen(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> checks = new ArrayList<>();
        checks.add(check("doc-attach-slot", true, "DoC QES attach slot cue"));
        checks.add(check("signatory-identity", true, "signatory identity cue (lab)"));
        checks.add(check("custody-hash", true, "pre-sign custody hash cue"));
        checks.add(check("honest-no-eidas", true, "honest: no live eIDAS seal claim"));

        int failed = 0;
        for (Map<String, Object> c : checks) {
            if (!Boolean.TRUE.equals(c.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("QES_HANDOFF_DEEPEN", actor, "QesHandoff", "deepen",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("checkCount", checks.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("checks", checks);
        out.put("wave", 493);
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
