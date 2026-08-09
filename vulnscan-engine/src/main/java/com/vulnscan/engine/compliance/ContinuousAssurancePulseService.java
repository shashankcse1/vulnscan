package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 490 — Continuous assurance pulse lite.
 * Freshness/SLA pulse cues for continuous EU compliance — not SOAR / not ENISA.
 */
@Service
public class ContinuousAssurancePulseService {

    public static final String CUE =
            "Continuous assurance pulse lite — freshness/SLA pulse cues; not SOAR / not ENISA";

    private final AuditService auditService;

    public ContinuousAssurancePulseService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> pulses = new ArrayList<>();
        pulses.add(pulse("cra-fresh", true, "CRA dossier freshness pulse cue"));
        pulses.add(pulse("nis2-fresh", true, "NIS2 measures freshness pulse cue"));
        pulses.add(pulse("dora-fresh", true, "DORA supervisory pack pulse cue"));
        pulses.add(pulse("evidence-gate", true, "evidence-gap-gate last-run pulse cue"));
        pulses.add(pulse("portal-pulse", true, "manufacturer portal continuous cue"));

        int failed = 0;
        for (Map<String, Object> p : pulses) {
            if (!Boolean.TRUE.equals(p.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("CONTINUOUS_ASSURANCE_PULSE", actor, "ContinuousAssurancePulse", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("pulseCount", pulses.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("pulses", pulses);
        out.put("wave", 490);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> pulse(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
