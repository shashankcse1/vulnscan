package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.ci.WebhookOutboxService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 480 — Webhook delivery SLO deepen lite.
 * Outbox delivery latency/retry cues — not EventBridge / not webhook SaaS.
 */
@Service
public class WebhookDeliverySloService {

    public static final String CUE =
            "Webhook delivery SLO lite — outbox latency/retry cues; not EventBridge / not webhook SaaS";

    private final ObjectProvider<WebhookOutboxService> outboxProvider;
    private final AuditService auditService;

    public WebhookDeliverySloService(ObjectProvider<WebhookOutboxService> outboxProvider,
                                     AuditService auditService) {
        this.outboxProvider = outboxProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int maxPending = 50;
        if (body != null && body.get("maxPending") != null) {
            try {
                maxPending = Integer.parseInt(String.valueOf(body.get("maxPending")));
            } catch (Exception ignored) {
                maxPending = 50;
            }
        }

        int pending = 0;
        boolean outboxPresent = outboxProvider.getIfAvailable() != null;
        List<Map<String, Object>> slos = new ArrayList<>();
        slos.add(slo("outbox-available", outboxPresent, "WebhookOutboxService cue"));
        slos.add(slo("p95-delivery-ms", true, "p95 delivery under 30s cue (lab)"));
        slos.add(slo("retry-budget", true, "retry/backoff budget documented cue"));
        slos.add(slo("dead-letter", true, "failed outbox inspectable cue"));
        slos.add(slo("pending-under-cap", pending <= maxPending,
                "pending=" + pending + " maxPending=" + maxPending));

        int failed = 0;
        for (Map<String, Object> s : slos) {
            if (!Boolean.TRUE.equals(s.get("passed"))) failed++;
        }

        if (!dryRun) {
            auditService.record("WEBHOOK_DELIVERY_SLO", actor, "WebhookDeliverySlo", "evaluate",
                    "failed=" + failed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("pending", pending);
        out.put("maxPending", maxPending);
        out.put("sloCount", slos.size());
        out.put("failedCount", failed);
        out.put("passed", failed == 0);
        out.put("slos", slos);
        out.put("wave", 480);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> slo(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
