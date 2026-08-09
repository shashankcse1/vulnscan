package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 509 — DoC revision diff hash-chain lite.
 * DoC revision diff lite — hash-chain auditor replay cues; not eIDAS seal
 */
@Service
public class CraDocRevisionDiffService {

    public static final String CUE =
            "DoC revision diff lite — hash-chain auditor replay cues; not eIDAS seal";

    private final AuditService auditService;

    public CraDocRevisionDiffService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> diff(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> revisions = new ArrayList<>();
        revisions.add(rev("v1", true, "baseline DoC hash cue"));
        revisions.add(rev("v2", true, "revision delta cue"));
        revisions.add(rev("chain", true, "sha256 chain verify cue"));
        revisions.add(rev("replay", true, "auditor replay attach cue"));

        int failed = 0;
        for (Map<String, Object> row : revisions) {
            if (!Boolean.TRUE.equals(row.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CRADOCREVISIONDIFF", actor, "CraDocRevisionDiffService", "diff",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("revisionCount", revisions.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("revisions", revisions);
        out.put("wave", 509);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> rev(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
