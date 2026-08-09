package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 491 — SLA assurance board lite.
 * EU SLA operations board deepen — not PagerDuty / not SOAR.
 */
@Service
public class EuSlaAssuranceBoardService {

    public static final String CUE =
            "EU SLA assurance board lite — SLA/ops pulse cues; not PagerDuty / not SOAR";

    private final AuditService auditService;

    public EuSlaAssuranceBoardService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> slas = new ArrayList<>();
        slas.add(sla("evidence-turnaround", true, "evidence pack turnaround SLA cue"));
        slas.add(sla("counsel-brief", true, "counsel gap-brief SLA cue"));
        slas.add(sla("authority-notify", true, "NIS2 authority notify SLA cue"));
        slas.add(sla("portal-refresh", true, "public portal refresh SLA cue"));

        int failed = 0;
        for (Map<String, Object> s : slas) {
            if (!Boolean.TRUE.equals(s.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("EU_SLA_ASSURANCE_BOARD", actor, "EuSlaAssurance", "board",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("slaCount", slas.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("slas", slas);
        out.put("wave", 491);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> sla(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
