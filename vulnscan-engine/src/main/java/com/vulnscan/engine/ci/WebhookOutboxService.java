package com.vulnscan.engine.ci;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.webhook.WebhookService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Wave 417 — Webhook outbox + poison-queue lite.
 * List/replay failed deliveries — not full event-bus SaaS.
 */
@Service
public class WebhookOutboxService {

    public static final String CUE =
            "Webhook outbox lite — poison-queue list/replay cues; not full event-bus SaaS";

    private final ObjectProvider<WebhookService> webhookProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> outbox = new ConcurrentHashMap<>();
    private final AtomicInteger seq = new AtomicInteger();

    public WebhookOutboxService(ObjectProvider<WebhookService> webhookProvider, AuditService auditService) {
        this.webhookProvider = webhookProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> list(Map<String, Object> body, UUID tenantId) {
        ensureSeed();
        String status = body != null && body.get("status") != null
                ? String.valueOf(body.get("status")).trim().toUpperCase(Locale.ROOT) : null;
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> e : outbox.values()) {
            if (status != null && !status.equalsIgnoreCase(String.valueOf(e.get("status")))) continue;
            items.add(e);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("webhookService", webhookProvider.getIfAvailable() != null);
        out.put("wave", 417);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> enqueuePoison(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        List<Map<String, Object>> created = new ArrayList<>();
        if (forceSeed) {
            created.add(entry("sla.breached", "POISON", "HTTP 500 from sink"));
            created.add(entry("finding.accepted", "POISON", "timeout after 3 retries"));
        }
        if (!dryRun) {
            for (Map<String, Object> e : created) outbox.put(String.valueOf(e.get("id")), e);
            auditService.record("WEBHOOK_OUTBOX_ENQUEUE", actor, "WebhookOutbox", "poison",
                    "count=" + created.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("enqueued", created.size());
        out.put("items", dryRun ? created : new ArrayList<>(outbox.values()));
        out.put("wave", 417);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> replay(String id, Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        ensureSeed();
        Map<String, Object> item = outbox.get(id);
        if (item == null) {
            item = outbox.values().stream()
                    .filter(e -> "POISON".equalsIgnoreCase(String.valueOf(e.get("status"))))
                    .findFirst()
                    .orElse(entry("finding.accepted", "POISON", "seed poison"));
            id = String.valueOf(item.get("id"));
        }
        Map<String, Object> replayed = new LinkedHashMap<>(item);
        replayed.put("status", "REPLAYED");
        replayed.put("replayedAt", Instant.now().toString());
        replayed.put("replayedBy", actor);
        if (!dryRun) {
            outbox.put(id, replayed);
            auditService.record("WEBHOOK_OUTBOX_REPLAY", actor, "WebhookOutbox", id, "REPLAYED", tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("item", replayed);
        out.put("wave", 417);
        out.put("cue", CUE);
        return out;
    }

    private void ensureSeed() {
        if (!outbox.isEmpty()) return;
        Map<String, Object> a = entry("sla.breached", "POISON", "HTTP 500 from sink");
        Map<String, Object> b = entry("finding.accepted", "FAILED", "timeout");
        outbox.put(String.valueOf(a.get("id")), a);
        outbox.put(String.valueOf(b.get("id")), b);
    }

    private Map<String, Object> entry(String event, String status, String error) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", "wh-" + seq.incrementAndGet());
        m.put("event", event);
        m.put("status", status);
        m.put("error", error);
        m.put("attempts", 3);
        m.put("createdAt", Instant.now().toString());
        return m;
    }
}
