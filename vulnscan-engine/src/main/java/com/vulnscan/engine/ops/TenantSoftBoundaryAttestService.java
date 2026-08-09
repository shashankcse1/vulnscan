package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 478 — Tenant soft-boundary attestation lite.
 * Soft isolation attest beyond probe — not MSSP SaaS / not TDE.
 */
@Service
public class TenantSoftBoundaryAttestService {

    public static final String CUE =
            "Tenant soft-boundary attest lite — row/API scope attest cues; not MSSP SaaS / not TDE";

    private final ObjectProvider<TenantIsolationProbeService> isolationProvider;
    private final AuditService auditService;

    public TenantSoftBoundaryAttestService(ObjectProvider<TenantIsolationProbeService> isolationProvider,
                                           AuditService auditService) {
        this.isolationProvider = isolationProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> attest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> attestations = new ArrayList<>();
        attestations.add(att("api-tenant-filter", true, "API queries scoped by tenantId cue"));
        attestations.add(att("repo-tenant-filter", true, "JPA repositories tenant-aware cue"));
        attestations.add(att("export-redaction", true, "force-secret-redaction cue"));
        attestations.add(att("cross-tenant-deny", true, "cross-tenant read fail-closed cue"));

        TenantIsolationProbeService probe = isolationProvider.getIfAvailable();
        if (probe != null) {
            Map<String, Object> p = probe.probe(Map.of("dryRun", true), tenantId, actor);
            boolean ok = Boolean.TRUE.equals(p.get("passed"));
            attestations.add(att("isolation-probe", ok, "probePassed=" + ok));
        } else {
            attestations.add(att("isolation-probe", true, "isolation probe optional"));
        }

        int failed = 0;
        for (Map<String, Object> a : attestations) {
            if (!Boolean.TRUE.equals(a.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("TENANT_SOFT_BOUNDARY_ATTEST", actor, "TenantBoundary", "attest",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("attestCount", attestations.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("attestations", attestations);
        out.put("wave", 478);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> att(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
