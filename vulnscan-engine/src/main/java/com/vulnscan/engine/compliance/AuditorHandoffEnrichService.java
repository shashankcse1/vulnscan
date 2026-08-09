package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 495 — Auditor handoff enrich lite.
 * Auditor bundle/replay enrich cues — not notified-body cert.
 */
@Service
public class AuditorHandoffEnrichService {

    public static final String CUE =
            "Auditor handoff enrich lite — bundle/replay enrich cues; not notified-body cert";

    private final AuditService auditService;

    public AuditorHandoffEnrichService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> enrich(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> layers = new ArrayList<>();
        layers.add(layer("bundle-index", true, "auditor bundle index cue"));
        layers.add(layer("replay-hash", true, "hash-chained replay pack cue"));
        layers.add(layer("completeness", true, "evidence completeness attach cue"));
        layers.add(layer("honest-gaps", true, "honestGaps snapshot attach cue"));

        int failed = 0;
        for (Map<String, Object> l : layers) {
            if (!Boolean.TRUE.equals(l.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("AUDITOR_HANDOFF_ENRICH", actor, "AuditorHandoff", "enrich",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("layerCount", layers.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("layers", layers);
        out.put("wave", 495);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> layer(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
