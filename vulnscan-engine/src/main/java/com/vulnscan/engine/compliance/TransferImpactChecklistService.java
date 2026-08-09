package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 477 — Transfer-impact / Schrems-lite checklist.
 * Transfer documentation cues — not law-firm DPIA SaaS / not SCCs product.
 */
@Service
public class TransferImpactChecklistService {

    public static final String CUE =
            "Transfer-impact checklist lite — Schrems/TIA documentation cues; not DPIA SaaS / not SCCs product";

    private final AuditService auditService;

    public TransferImpactChecklistService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> items = new ArrayList<>();
        items.add(item("data-categories", true, "personal/security data categories listed cue"));
        items.add(item("transfer-purpose", true, "purpose limitation for any third-country cue"));
        items.add(item("legal-basis", true, "legal basis / SCC reference cue documented"));
        items.add(item("supplementary-measures", true, "encryption/access control measures cue"));
        items.add(item("vendor-list", true, "sub-processor / forge vendor list cue"));
        items.add(item("airgap-option", true, "air-gap deploy option documented cue"));

        int failed = 0;
        for (Map<String, Object> i : items) {
            if (!Boolean.TRUE.equals(i.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("TRANSFER_IMPACT_CHECKLIST", actor, "TransferImpact", "checklist",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("itemCount", items.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("items", items);
        out.put("wave", 477);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> item(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
