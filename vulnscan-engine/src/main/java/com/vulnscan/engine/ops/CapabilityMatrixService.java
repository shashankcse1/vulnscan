package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 464 — Capability / feature matrix lite.
 * Documents shipped capability cues — not feature-flag SaaS / not LaunchDarkly.
 */
@Service
public class CapabilityMatrixService {

    public static final String CUE =
            "Capability matrix lite — shipped capability cues; not feature-flag SaaS / not LaunchDarkly";

    private final AuditService auditService;

    public CapabilityMatrixService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> matrix(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> caps = new ArrayList<>();
        caps.add(cap("EU_EVIDENCE", true, "CRA/NIS2/DORA packs"));
        caps.add(cap("CI_DX", true, "pipeline/annotate/gate"));
        caps.add(cap("CSPM_KSPM", true, "catalog evaluate lite"));
        caps.add(cap("RUNTIME_CDR", true, "Wazuh/Falco/osquery cues"));
        caps.add(cap("SCALE_POLISH", true, "backup/export/SLO"));
        caps.add(cap("OPERATOR_PLATFORM", true, "air-gap/isolation/metrics"));
        caps.add(cap("ENISA_LIVE", false, "hard skip"));
        caps.add(cap("EIDAS_HSM", false, "hard skip"));

        int enabled = 0;
        for (Map<String, Object> c : caps) {
            if (Boolean.TRUE.equals(c.get("enabled"))) enabled++;
        }

        if (!dryRun) {
            auditService.record("CAPABILITY_MATRIX", actor, "CapabilityMatrix", "matrix",
                    "enabled=" + enabled, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("capabilityCount", caps.size());
        out.put("enabledCount", enabled);
        out.put("capabilities", caps);
        out.put("wave", 464);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> cap(String id, boolean enabled, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("enabled", enabled);
        m.put("detail", detail);
        return m;
    }
}
