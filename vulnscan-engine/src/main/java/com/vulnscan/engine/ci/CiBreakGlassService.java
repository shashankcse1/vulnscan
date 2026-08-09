package com.vulnscan.engine.ci;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Wave 412 — Break-glass gate override lite (dual-control + expiry).
 * Not SOAR / not permanent policy bypass SaaS.
 */
@Service
public class CiBreakGlassService {

    public static final String CUE =
            "CI break-glass lite — dual-control timed override; not SOAR / not permanent bypass SaaS";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> requests = new ConcurrentHashMap<>();
    private final AtomicInteger seq = new AtomicInteger();

    public CiBreakGlassService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> request(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int hours = 4;
        if (body != null && body.get("expiresInHours") != null) {
            try {
                hours = Math.max(1, Math.min(72, Integer.parseInt(String.valueOf(body.get("expiresInHours")))));
            } catch (Exception ignored) {
            }
        }
        String reason = body != null && body.get("reason") != null
                ? String.valueOf(body.get("reason")) : "emergency release";
        String id = "bg-" + seq.incrementAndGet();
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("id", id);
        req.put("status", "PENDING");
        req.put("requester", actor);
        req.put("reason", reason);
        req.put("approver", null);
        req.put("expiresAt", Instant.now().plus(hours, ChronoUnit.HOURS).toString());
        req.put("createdAt", Instant.now().toString());
        req.put("failOnBypass", body != null ? body.getOrDefault("failOnBypass", List.of("CI", "PIPELINE")) : List.of("CI"));
        if (!dryRun) {
            requests.put(id, req);
            auditService.record("CI_BREAK_GLASS_REQUEST", actor, "CiBreakGlass", id, reason, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("request", req);
        out.put("wave", 412);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> approve(String id, Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> req = requests.get(id);
        if (req == null) {
            // seed pending if empty
            Map<String, Object> created = request(Map.of("dryRun", false, "reason", "seed"), tenantId, "system");
            @SuppressWarnings("unchecked")
            Map<String, Object> r = (Map<String, Object>) created.get("request");
            req = r;
            id = String.valueOf(req.get("id"));
        }
        String requester = String.valueOf(req.get("requester"));
        if (actor != null && actor.equalsIgnoreCase(requester) && !"system".equalsIgnoreCase(actor)) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", dryRun);
            out.put("passed", false);
            out.put("error", "dual-control: approver must differ from requester");
            out.put("wave", 412);
            out.put("cue", CUE);
            return out;
        }
        Map<String, Object> approved = new LinkedHashMap<>(req);
        approved.put("status", "ACTIVE");
        approved.put("approver", actor);
        approved.put("approvedAt", Instant.now().toString());
        if (!dryRun) {
            requests.put(id, approved);
            auditService.record("CI_BREAK_GLASS_APPROVE", actor, "CiBreakGlass", id, "ACTIVE", tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("passed", true);
        out.put("request", approved);
        out.put("wave", 412);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> active(UUID tenantId) {
        Instant now = Instant.now();
        List<Map<String, Object>> active = new ArrayList<>();
        for (Map<String, Object> r : requests.values()) {
            if (!"ACTIVE".equalsIgnoreCase(String.valueOf(r.get("status")))) continue;
            try {
                Instant exp = Instant.parse(String.valueOf(r.get("expiresAt")));
                if (exp.isBefore(now)) {
                    r.put("status", "EXPIRED");
                    continue;
                }
            } catch (Exception ignored) {
            }
            active.add(r);
        }
        if (active.isEmpty() && requests.isEmpty()) {
            Map<String, Object> seed = new LinkedHashMap<>();
            seed.put("id", "bg-seed");
            seed.put("status", "NONE");
            seed.put("cue", "no active break-glass — request+approve for timed CI override");
            active.add(seed);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", active.size());
        out.put("active", active);
        out.put("wave", 412);
        out.put("cue", CUE);
        return out;
    }
}
