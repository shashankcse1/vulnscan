package com.vulnscan.engine.sbom;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 347 — BOM delta alerts (Dependency-Track compare deepen).
 * Evaluates SbomDiff thresholds and stores last-fired alert cues in-memory per JVM.
 */
@Service
public class SbomDeltaAlertService {

    public static final String CUE =
            "SBOM delta alert lite — threshold on added/removed/upgraded; not Dependency-Track SaaS alerts";

    private final SbomDiffService diffService;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> lastAlerts = new ConcurrentHashMap<>();

    public SbomDeltaAlertService(SbomDiffService diffService, AuditService auditService) {
        this.diffService = diffService;
        this.auditService = auditService;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        UUID baseId = parseUuid(body == null ? null : body.get("baseId"));
        UUID againstId = parseUuid(body == null ? null : body.get("againstId"));
        if (baseId == null || againstId == null) {
            throw new IllegalArgumentException("baseId and againstId are required");
        }
        int maxAdded = intOr(body, "maxAdded", 0);
        int maxRemoved = intOr(body, "maxRemoved", 0);
        int maxUpgraded = intOr(body, "maxUpgraded", 50);

        Map<String, Object> diff = diffService.diff(baseId, againstId);
        int added = intVal(diff.get("added"));
        int removed = intVal(diff.get("removed"));
        int upgraded = intVal(diff.get("upgraded"));

        List<Map<String, Object>> breaches = new ArrayList<>();
        if (added > maxAdded) {
            breaches.add(Map.of("metric", "added", "value", added, "threshold", maxAdded));
        }
        if (removed > maxRemoved) {
            breaches.add(Map.of("metric", "removed", "value", removed, "threshold", maxRemoved));
        }
        if (upgraded > maxUpgraded) {
            breaches.add(Map.of("metric", "upgraded", "value", upgraded, "threshold", maxUpgraded));
        }
        boolean fired = !breaches.isEmpty();
        String key = baseId + ":" + againstId;

        Map<String, Object> alert = new LinkedHashMap<>();
        alert.put("fired", fired);
        alert.put("baseId", baseId.toString());
        alert.put("againstId", againstId.toString());
        alert.put("added", added);
        alert.put("removed", removed);
        alert.put("upgraded", upgraded);
        alert.put("breaches", breaches);
        alert.put("evaluatedAt", Instant.now().toString());
        alert.put("dryRun", dryRun);
        alert.put("wave", 347);
        alert.put("cue", CUE);

        if (!dryRun) {
            lastAlerts.put(key, alert);
            if (fired) {
                auditService.record("SBOM_DELTA_ALERT", actor, "SbomDeltaAlert", key,
                        "breaches=" + breaches.size(), tenantId);
            }
        }

        Map<String, Object> out = new LinkedHashMap<>(alert);
        out.put("diff", Map.of(
                "addedComponents", diff.get("addedComponents"),
                "removedComponents", diff.get("removedComponents"),
                "upgradedComponents", diff.get("upgradedComponents")));
        return out;
    }

    public Map<String, Object> recent(int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> items = new ArrayList<>(lastAlerts.values());
        items.sort((a, b) -> String.valueOf(b.get("evaluatedAt")).compareTo(String.valueOf(a.get("evaluatedAt"))));
        if (items.size() > lim) items = items.subList(0, lim);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 347);
        out.put("cue", CUE);
        return out;
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }

    private static UUID parseUuid(Object o) {
        if (o == null) return null;
        try {
            return UUID.fromString(String.valueOf(o).trim());
        } catch (Exception e) {
            return null;
        }
    }
}
