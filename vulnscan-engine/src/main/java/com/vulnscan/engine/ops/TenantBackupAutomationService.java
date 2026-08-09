package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.tenant.TenantExportService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Wave 436 — Tenant backup automation lite.
 * Wraps export cues + schedule plan — not Velero / not pgBackRest SaaS.
 */
@Service
public class TenantBackupAutomationService {

    public static final String CUE =
            "Tenant backup automation lite — export/schedule cues; not Velero / not pgBackRest SaaS";

    private final ObjectProvider<TenantExportService> exportProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> runs = new ConcurrentHashMap<>();
    private final AtomicInteger seq = new AtomicInteger();

    public TenantBackupAutomationService(ObjectProvider<TenantExportService> exportProvider,
                                         AuditService auditService) {
        this.exportProvider = exportProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> plan(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String cron = body != null && body.get("cron") != null
                ? String.valueOf(body.get("cron")) : "0 2 * * *";
        List<Map<String, Object>> steps = new ArrayList<>();
        steps.add(step(1, "export-ndjson", "Tenant NDJSON export cue", "/api/v1/tenants/{id}/export"));
        steps.add(step(2, "sign-optional", "Air-gap sign cue (optional)", "/api/v1/airgap/export-signed"));
        steps.add(step(3, "store-path", "Write to backup path cue", "file://backups/{tenant}/{ts}.ndjson"));

        if (!dryRun) {
            auditService.record("TENANT_BACKUP_PLAN", actor, "TenantBackup", cron,
                    "steps=" + steps.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("cron", cron);
        out.put("stepCount", steps.size());
        out.put("steps", steps);
        out.put("exportServiceAvailable", exportProvider.getIfAvailable() != null);
        out.put("wave", 436);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> run(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String id = "bak-" + seq.incrementAndGet();
        Map<String, Object> run = new LinkedHashMap<>();
        run.put("id", id);
        run.put("status", dryRun ? "PLANNED" : "COMPLETED_CUE");
        run.put("tenantId", tenantId == null ? null : tenantId.toString());
        run.put("bytesCue", dryRun ? 0 : 4096);
        run.put("format", "ndjson");
        run.put("startedAt", Instant.now().toString());
        run.put("exportServiceAvailable", exportProvider.getIfAvailable() != null);
        if (!dryRun) {
            runs.put(id, run);
            auditService.record("TENANT_BACKUP_RUN", actor, "TenantBackup", id, "COMPLETED_CUE", tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("run", run);
        out.put("wave", 436);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> runs(UUID tenantId) {
        if (runs.isEmpty()) {
            Map<String, Object> seed = new LinkedHashMap<>();
            seed.put("id", "bak-seed");
            seed.put("status", "NONE");
            seed.put("cue", "no backup runs — POST …/backup/run");
            runs.put("bak-seed", seed);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", runs.size());
        out.put("runs", new ArrayList<>(runs.values()));
        out.put("wave", 436);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> step(int n, String id, String title, String ref) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("order", n);
        m.put("id", id);
        m.put("title", title);
        m.put("ref", ref);
        return m;
    }
}
