package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 285 — NIS2 entity registry lite (in-memory per tenant JVM).
 * ESSENTIAL/IMPORTANT entity roll-up for authority packs — not national registry SaaS / not Flyway.
 */
@Service
public class Nis2EntityRegistryService {

    public static final String CUE =
            "NIS2 entity registry lite — in-memory lab registry; not national entity registry SaaS";

    private final ConcurrentHashMap<UUID, List<Map<String, Object>>> registry = new ConcurrentHashMap<>();
    private final ObjectProvider<Nis2IncidentNotificationService> incidentServiceProvider;
    private final AuditService auditService;

    public Nis2EntityRegistryService(ObjectProvider<Nis2IncidentNotificationService> incidentServiceProvider,
                                     AuditService auditService) {
        this.incidentServiceProvider = incidentServiceProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> list(UUID tenantId) {
        List<Map<String, Object>> entities = entitiesFor(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", entities.size());
        out.put("entities", entities);
        out.put("wave", 285);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        List<Map<String, Object>> entities = entitiesFor(tenantId);
        int essential = 0, important = 0, other = 0;
        for (Map<String, Object> e : entities) {
            switch (String.valueOf(e.get("criticality"))) {
                case "ESSENTIAL" -> essential++;
                case "IMPORTANT" -> important++;
                default -> other++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entities", entities.size());
        out.put("essential", essential);
        out.put("important", important);
        out.put("other", other);
        out.put("wave", 285);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> seeds = forceSeed ? seedEntities() : List.of();
        int incidentsEnsured = 0;

        if (!dryRun && forceSeed) {
            UUID key = tenantKey(tenantId);
            registry.put(key, copyEntities(seeds));
            Nis2IncidentNotificationService incidents = incidentServiceProvider.getIfAvailable();
            if (incidents != null) {
                try {
                    Map<String, Object> sync = incidents.syncIncidents(
                            Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
                    incidentsEnsured = sync.get("upserted") instanceof Number n ? n.intValue() : 0;
                } catch (Exception ignored) {
                }
            }
            auditService.record("NIS2_ENTITY_REGISTRY_SYNC", actor, "Nis2EntityRegistry", null,
                    "entities=" + seeds.size() + " incidents=" + incidentsEnsured, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("entitiesUpserted", dryRun ? 0 : seeds.size());
        out.put("incidentsEnsured", dryRun ? 0 : incidentsEnsured);
        out.put("entities", dryRun ? seeds : entitiesFor(tenantId));
        out.put("wave", 285);
        out.put("cue", dryRun
                ? "Would seed NIS2 entity registry (in-memory lab lite)"
                : CUE);
        return out;
    }

    /** Excerpt for authority pack payloads. */
    public Map<String, Object> excerpt(UUID tenantId) {
        List<Map<String, Object>> entities = entitiesFor(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", entities.size());
        out.put("items", entities.subList(0, Math.min(10, entities.size())));
        out.put("wave", 285);
        return out;
    }

    private List<Map<String, Object>> entitiesFor(UUID tenantId) {
        List<Map<String, Object>> stored = registry.get(tenantKey(tenantId));
        if (stored != null && !stored.isEmpty()) return copyEntities(stored);
        return copyEntities(seedEntities());
    }

    private static UUID tenantKey(UUID tenantId) {
        return tenantId == null ? UUID.fromString("00000000-0000-0000-0000-000000000000") : tenantId;
    }

    private static List<Map<String, Object>> seedEntities() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(entity("essential-core-banking", "Core Banking Platform", "ESSENTIAL", "ACTIVE"));
        out.add(entity("essential-payments-hub", "SEPA Payments Hub", "ESSENTIAL", "ACTIVE"));
        out.add(entity("important-hr-portal", "HR Self-Service Portal", "IMPORTANT", "ACTIVE"));
        out.add(entity("important-vendor-portal", "Supplier Portal", "IMPORTANT", "ACTIVE"));
        return out;
    }

    private static Map<String, Object> entity(String id, String name, String criticality, String status) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("name", name);
        m.put("criticality", criticality);
        m.put("status", status);
        m.put("seededAt", Instant.now().toString());
        return m;
    }

    private static List<Map<String, Object>> copyEntities(List<Map<String, Object>> source) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> e : source) {
            out.add(new LinkedHashMap<>(e));
        }
        return out;
    }
}
