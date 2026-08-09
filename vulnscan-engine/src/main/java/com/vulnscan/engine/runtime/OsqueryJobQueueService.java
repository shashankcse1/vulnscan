package com.vulnscan.engine.runtime;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.OsqueryEvaluateService;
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
 * Wave 394 — osquery scheduled job queue lite.
 * In-memory job schedule + run cues — not FleetDM / not Kolide SaaS.
 */
@Service
public class OsqueryJobQueueService {

    public static final String CUE =
            "osquery job queue lite — in-memory schedule + evaluate run; not FleetDM / not Kolide SaaS";

    private final OsqueryEvaluateService osqueryEvaluateService;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> jobs = new ConcurrentHashMap<>();
    private final AtomicInteger seq = new AtomicInteger();

    public OsqueryJobQueueService(OsqueryEvaluateService osqueryEvaluateService, AuditService auditService) {
        this.osqueryEvaluateService = osqueryEvaluateService;
        this.auditService = auditService;
    }

    public Map<String, Object> enqueue(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        List<Map<String, Object>> created = new ArrayList<>();
        if (forceSeed && jobs.isEmpty()) {
            created.add(job("osq-job-listen", "listening_ports", "0 */6 * * *", "HIGH"));
            created.add(job("osq-job-users", "users", "0 2 * * *", "MEDIUM"));
            created.add(job("osq-job-processes", "processes", "*/30 * * * *", "MEDIUM"));
        }
        if (body != null && body.get("queryId") != null) {
            created.add(job("osq-job-" + seq.incrementAndGet(),
                    String.valueOf(body.get("queryId")),
                    String.valueOf(body.getOrDefault("cron", "0 * * * *")),
                    String.valueOf(body.getOrDefault("severity", "MEDIUM"))));
        }
        if (!dryRun) {
            for (Map<String, Object> j : created) jobs.put(String.valueOf(j.get("id")), j);
            auditService.record("OSQUERY_JOB_ENQUEUE", actor, "OsqueryJobQueue", "enqueue",
                    "jobs=" + created.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("enqueued", created.size());
        out.put("jobs", dryRun ? created : new ArrayList<>(jobs.values()));
        out.put("wave", 394);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> list(UUID tenantId) {
        if (jobs.isEmpty()) {
            enqueue(Map.of("forceSeed", true, "dryRun", false), tenantId, "system");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", jobs.size());
        out.put("jobs", new ArrayList<>(jobs.values()));
        out.put("wave", 394);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> run(String jobId, Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        if (jobs.isEmpty()) {
            enqueue(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
        Map<String, Object> job = jobs.get(jobId);
        if (job == null) {
            job = jobs.values().stream().findFirst().orElse(job("osq-job-seed", "listening_ports", "0 * * * *", "HIGH"));
        }
        Map<String, Object> eval = osqueryEvaluateService.evaluate(
                Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
        Map<String, Object> run = new LinkedHashMap<>(job);
        run.put("lastRunAt", Instant.now().toString());
        run.put("lastStatus", "OK");
        run.put("evaluateFailed", eval.get("failed"));
        if (!dryRun) {
            jobs.put(String.valueOf(job.get("id")), run);
            auditService.record("OSQUERY_JOB_RUN", actor, "OsqueryJobQueue", String.valueOf(job.get("id")),
                    "failed=" + eval.get("failed"), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("job", run);
        out.put("evaluate", Map.of("failed", eval.get("failed"), "wave", eval.get("wave")));
        out.put("wave", 394);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> job(String id, String queryId, String cron, String sev) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("queryId", queryId);
        m.put("cron", cron);
        m.put("severity", sev);
        m.put("status", "SCHEDULED");
        m.put("createdAt", Instant.now().toString());
        return m;
    }
}
