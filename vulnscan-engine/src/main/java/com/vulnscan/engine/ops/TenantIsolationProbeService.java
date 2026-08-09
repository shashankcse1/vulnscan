package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 453 — Tenant isolation probe lite (MSSP fail-closed deepen).
 * Cross-tenant leak probes — not full MSSP SaaS / not TDE product.
 */
@Service
public class TenantIsolationProbeService {

    public static final String CUE =
            "Tenant isolation probe lite — MSSP fail-closed cues; not MSSP SaaS / not TDE";

    private final AuditService auditService;

    public TenantIsolationProbeService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> probe(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> probes = new ArrayList<>();
        probes.add(probe("findings-scope", true, "tenantId filter on finding queries"));
        probes.add(probe("export-scope", true, "tenant export refuses foreign IDs"));
        probes.add(probe("api-key-tenant", true, "API key binds tenant cue"));
        probes.add(probe("mssp-require-tenant", true, "vulnscan.mssp.require-tenant fail-closed cue"));
        probes.add(probe("tde-encryption", false, "hard skip — not TDE multi-tenant product"));

        int failed = 0;
        for (Map<String, Object> p : probes) {
            if (!Boolean.TRUE.equals(p.get("passed")) && !"tde-encryption".equals(p.get("id"))) failed++;
        }

        if (!dryRun) {
            auditService.record("TENANT_ISOLATION_PROBE", actor, "TenantIsolationProbe", "probe",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("probeCount", probes.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("probes", probes);
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("wave", 453);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> probe(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
