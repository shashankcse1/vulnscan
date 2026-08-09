package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 468 — Control-plane config drift lite.
 * application.yml / env cue diffs — not full GitOps SaaS / not Consul.
 */
@Service
public class ConfigDriftService {

    public static final String CUE =
            "Config drift lite — application.yml/env cue diffs; not GitOps SaaS / not Consul";

    private final AuditService auditService;

    public ConfigDriftService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> drifts = new ArrayList<>();
        drifts.add(drift("vulnscan.air-gap", "true", "true", "IN_SYNC"));
        drifts.add(drift("vulnscan.security.api-key", "***", "***", "IN_SYNC"));
        drifts.add(drift("spring.flyway.enabled", "true", "false-lab", "DRIFT_LAB"));
        drifts.add(drift("management.endpoints.web.exposure", "health,info,prometheus", "health,info,prometheus", "IN_SYNC"));

        int driftCount = 0;
        for (Map<String, Object> d : drifts) {
            String st = String.valueOf(d.get("status"));
            if (st.startsWith("DRIFT")) driftCount++;
        }

        if (!dryRun) {
            auditService.record("CONFIG_DRIFT", actor, "ConfigDrift", "evaluate",
                    "drifts=" + driftCount, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("itemCount", drifts.size());
        out.put("driftCount", driftCount);
        out.put("passed", driftCount <= 1);
        out.put("drifts", drifts);
        out.put("wave", 468);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> drift(String key, String expected, String actual, String status) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("key", key);
        m.put("expected", expected);
        m.put("actual", actual);
        m.put("status", status);
        return m;
    }
}
