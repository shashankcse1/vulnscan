package com.vulnscan.engine.ops;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 467 — RBAC matrix export lite.
 * Role×endpoint coverage cues — not full IAM / not IdP directory SaaS.
 */
@Service
public class RbacMatrixExportService {

    public static final String CUE =
            "RBAC matrix export lite — role×endpoint coverage cues; not full IAM / not IdP directory SaaS";

    private final AuditService auditService;

    public RbacMatrixExportService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> export(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> rows = new ArrayList<>();
        rows.add(row(Role.VIEWER.name(), "GET /findings", true));
        rows.add(row(Role.ANALYST.name(), "POST /scans", true));
        rows.add(row(Role.ADMIN.name(), "POST /tenants/backup/run", true));
        rows.add(row(Role.VIEWER.name(), "POST /tenants/restore/run", false));
        rows.add(row(Role.ANALYST.name(), "POST /ops/tenant-isolation/probe", false));
        rows.add(row(Role.ADMIN.name(), "POST /ops/tenant-isolation/probe", true));

        int denied = 0;
        for (Map<String, Object> r : rows) {
            if (!Boolean.TRUE.equals(r.get("allowed"))) denied++;
        }

        if (!dryRun) {
            auditService.record("RBAC_MATRIX_EXPORT", actor, "RbacMatrixExport", "export",
                    "rows=" + rows.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("rowCount", rows.size());
        out.put("denyCount", denied);
        out.put("rows", rows);
        out.put("roles", List.of(Role.VIEWER.name(), Role.ANALYST.name(), Role.ADMIN.name()));
        out.put("wave", 467);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> row(String role, String endpoint, boolean allowed) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("role", role);
        m.put("endpoint", endpoint);
        m.put("allowed", allowed);
        return m;
    }
}
