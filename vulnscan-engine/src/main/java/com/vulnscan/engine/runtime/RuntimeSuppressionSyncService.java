package com.vulnscan.engine.runtime;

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

/**
 * Wave 399 — Runtime suppression → ASPM status sync lite.
 * Maps runtime false-positive cues to finding status hints — not SOAR / not full ASPM SaaS.
 */
@Service
public class RuntimeSuppressionSyncService {

    public static final String CUE =
            "Runtime suppression sync lite — FP cues → ASPM status hints; not SOAR / not full ASPM SaaS";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> suppressions = new ConcurrentHashMap<>();

    public RuntimeSuppressionSyncService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> items = new ArrayList<>();
        if (body != null && body.get("suppressions") instanceof List<?> list) {
            for (Object o : list) {
                if (!(o instanceof Map<?, ?> m)) continue;
                items.add(normalize(m));
            }
        }
        if (forceSeed && items.isEmpty()) {
            items.addAll(seed());
        }
        if (!dryRun) {
            for (Map<String, Object> s : items) suppressions.put(String.valueOf(s.get("id")), s);
            auditService.record("RUNTIME_SUPPRESSION_SYNC", actor, "RuntimeSuppression", "sync",
                    "count=" + items.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("synced", items.size());
        out.put("suppressions", dryRun ? items : new ArrayList<>(suppressions.values()));
        out.put("aspmHints", items.stream().map(s -> Map.of(
                "findingFingerprint", s.get("fingerprint"),
                "suggestedStatus", s.get("suggestedStatus"),
                "reason", s.get("reason"))).toList());
        out.put("wave", 399);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> normalize(Map<?, ?> m) {
        Map<String, Object> s = new LinkedHashMap<>();
        Object id = m.get("id");
        s.put("id", id != null ? id : "sup-" + Math.abs(m.hashCode()));
        s.put("fingerprint", m.get("fingerprint") != null ? m.get("fingerprint") : m.get("ruleId"));
        Object status = m.get("suggestedStatus");
        s.put("suggestedStatus", status != null ? String.valueOf(status).toUpperCase(Locale.ROOT) : "FALSE_POSITIVE");
        s.put("reason", m.get("reason") != null ? m.get("reason") : "runtime-suppression");
        s.put("syncedAt", Instant.now().toString());
        return s;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(Map.of("id", "sup-1", "fingerprint", "falco:WriteBelowEtc", "suggestedStatus", "FALSE_POSITIVE",
                "reason", "lab config volume — accepted", "syncedAt", Instant.now().toString()));
        list.add(Map.of("id", "sup-2", "fingerprint", "osquery:listening_ports:22", "suggestedStatus", "ACCEPTED_RISK",
                "reason", "bastion SSH expected", "syncedAt", Instant.now().toString()));
        return list;
    }
}
