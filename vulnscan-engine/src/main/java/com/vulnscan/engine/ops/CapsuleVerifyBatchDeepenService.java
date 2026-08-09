package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 454 — Capsule verify-batch deepen lite.
 * Offline/--local verify batch cues — not eIDAS / not Rekor transparency.
 */
@Service
public class CapsuleVerifyBatchDeepenService {

    public static final String CUE =
            "Capsule verify-batch deepen lite — offline/--local batch cues; not eIDAS / not Rekor";

    private final AuditService auditService;

    public CapsuleVerifyBatchDeepenService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> deepen(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean local = body == null || body.get("local") == null
                || Boolean.parseBoolean(String.valueOf(body.get("local")));

        List<Map<String, Object>> items = new ArrayList<>();
        items.add(item("cap-seed-1", "VALID", "Ed25519 signature OK cue"));
        items.add(item("cap-seed-2", "VALID", "hash chain custody OK cue"));
        items.add(item("cap-seed-3", "SKIPPED", "missing capsule — lab seed"));

        int invalid = 0;
        for (Map<String, Object> i : items) {
            if ("INVALID".equalsIgnoreCase(String.valueOf(i.get("status")))) invalid++;
        }

        if (!dryRun) {
            auditService.record("CAPSULE_VERIFY_BATCH_DEEPEN", actor, "CapsuleVerifyBatch", "deepen",
                    "items=" + items.size() + " local=" + local, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("local", local);
        out.put("count", items.size());
        out.put("invalidCount", invalid);
        out.put("passed", invalid == 0);
        out.put("items", items);
        out.put("endpointCue", "POST /api/v1/capsules/verify-batch");
        out.put("wave", 454);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> item(String id, String status, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("capsuleId", id);
        m.put("status", status);
        m.put("detail", detail);
        return m;
    }
}
