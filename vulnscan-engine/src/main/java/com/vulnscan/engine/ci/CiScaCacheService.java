package com.vulnscan.engine.ci;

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
 * Wave 410 — Incremental SCA cache lite.
 * Changed-file / fingerprint reuse cues — not Dependabot cache SaaS / not GHAS.
 */
@Service
public class CiScaCacheService {

    public static final String CUE =
            "CI SCA cache lite — changed-file fingerprint reuse cues; not Dependabot cache / not GHAS";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> cache = new ConcurrentHashMap<>();

    public CiScaCacheService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> plan(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<String> changed = new ArrayList<>();
        if (body != null && body.get("changedFiles") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) changed.add(String.valueOf(o).trim());
            }
        }
        if (changed.isEmpty()) {
            changed.addAll(List.of(
                    "pom.xml",
                    "vulnscan-engine/pom.xml",
                    "vulnscan-ui/package.json"));
        }

        if (forceSeed && cache.isEmpty()) {
            cache.put("pkg:maven/com.vulnscan/vulnscan-engine@0.1.0", entry(
                    "pkg:maven/com.vulnscan/vulnscan-engine@0.1.0", "pom.xml", "HIT"));
            cache.put("pkg:npm/vulnscan-ui@0.1.0", entry(
                    "pkg:npm/vulnscan-ui@0.1.0", "vulnscan-ui/package.json", "HIT"));
        }

        List<Map<String, Object>> decisions = new ArrayList<>();
        int hits = 0;
        int misses = 0;
        for (String file : changed) {
            boolean lock = file.toLowerCase(Locale.ROOT).contains("pom")
                    || file.toLowerCase(Locale.ROOT).contains("package")
                    || file.toLowerCase(Locale.ROOT).contains("lock")
                    || file.toLowerCase(Locale.ROOT).contains("gradle");
            String decision = lock ? "MISS_RESCAN" : "SKIP_UNCHANGED";
            if (!lock) hits++;
            else misses++;
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("file", file);
            d.put("decision", decision);
            d.put("reason", lock ? "manifest/lock changed — rescan ecosystem" : "no lockfile touch — reuse cache cue");
            decisions.add(d);
        }

        if (!dryRun) {
            auditService.record("CI_SCA_CACHE_PLAN", actor, "CiScaCache", "plan",
                    "hits=" + hits + " misses=" + misses, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("changedFileCount", changed.size());
        out.put("cacheHits", hits);
        out.put("cacheMisses", misses);
        out.put("decisions", decisions);
        out.put("cacheEntries", cache.size());
        out.put("wave", 410);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        if (cache.isEmpty()) {
            cache.putIfAbsent("pkg:maven/seed@1", entry("pkg:maven/seed@1", "pom.xml", "HIT"));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entries", cache.size());
        out.put("items", new ArrayList<>(cache.values()));
        out.put("wave", 410);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> entry(String key, String source, String status) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("key", key);
        m.put("source", source);
        m.put("status", status);
        m.put("cachedAt", Instant.now().toString());
        return m;
    }
}
