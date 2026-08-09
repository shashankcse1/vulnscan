package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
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
 * Wave 422 — CRA Art.11 incident / CVD binder lite.
 * Binds incident cues to DoC/dossier — not ENISA live filing / not full PSIRT SaaS.
 */
@Service
public class CraArt11BinderService {

    public static final String CUE =
            "CRA Art.11 binder lite — CVD/incident→DoC cues; not ENISA filing / not PSIRT SaaS";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> binders = new ConcurrentHashMap<>();
    private final AtomicInteger seq = new AtomicInteger();

    public CraArt11BinderService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> bind(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> items = new ArrayList<>();
        if (forceSeed || binders.isEmpty()) {
            items.add(entry("CVD-2026-001", "actively-exploited cue", "OPEN", "doc-bind-pending"));
            items.add(entry("INC-LAB-42", "coordinated disclosure window", "TRACKING", "portal-cue"));
        } else {
            items.addAll(binders.values());
        }

        String productLine = body != null && body.get("productLine") != null
                ? String.valueOf(body.get("productLine")) : "Lab IoT Gateway";

        if (!dryRun && forceSeed) {
            for (Map<String, Object> e : items) binders.put(String.valueOf(e.get("id")), e);
            auditService.record("CRA_ART11_BINDER", actor, "CraArt11Binder", productLine,
                    "bound=" + items.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("productLine", productLine);
        out.put("article", "CRA-Art.11");
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 422);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> list(UUID tenantId) {
        if (binders.isEmpty()) {
            bind(Map.of("dryRun", false, "forceSeed", true), tenantId, "system");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", binders.size());
        out.put("items", new ArrayList<>(binders.values()));
        out.put("wave", 422);
        out.put("cue", CUE);
        return out;
    }

    private Map<String, Object> entry(String ref, String summary, String status, String next) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", "art11-" + seq.incrementAndGet());
        m.put("reference", ref);
        m.put("summary", summary);
        m.put("status", status.toUpperCase(Locale.ROOT));
        m.put("nextAction", next);
        m.put("boundAt", Instant.now().toString());
        return m;
    }
}
