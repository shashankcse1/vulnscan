package com.vulnscan.engine.cspm;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.cnapp.PathToxicComboService;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 385 — Editable toxic-combo YAML library lite.
 * In-memory rule catalog from classpath toxic-combos.yaml — not Wiz rule editor SaaS.
 */
@Service
public class ToxicComboLibraryService {

    public static final String CUE =
            "Toxic-combo library lite — editable in-memory rules from YAML; not Wiz rule editor SaaS";

    private final PathToxicComboService pathToxicComboService;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> rules = new ConcurrentHashMap<>();

    public ToxicComboLibraryService(PathToxicComboService pathToxicComboService, AuditService auditService) {
        this.pathToxicComboService = pathToxicComboService;
        this.auditService = auditService;
    }

    public Map<String, Object> list(UUID tenantId) {
        ensureLoaded();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", rules.size());
        out.put("rules", new ArrayList<>(rules.values()));
        out.put("wave", 385);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> upsert(Map<String, Object> body, UUID tenantId, String actor) {
        ensureLoaded();
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String id = body != null && body.get("id") != null
                ? String.valueOf(body.get("id")).trim()
                : "custom-" + Instant.now().toEpochMilli();
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("id", id);
        rule.put("title", body != null && body.get("title") != null
                ? body.get("title") : "Custom toxic combo");
        rule.put("description", body != null ? body.get("description") : null);
        rule.put("allOf", body != null && body.get("allOf") != null ? body.get("allOf") : List.of("publicExposure"));
        rule.put("anyOf", body != null ? body.get("anyOf") : List.of());
        rule.put("enabled", body == null || body.get("enabled") == null
                || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        rule.put("updatedAt", Instant.now().toString());
        if (!dryRun) {
            rules.put(id, rule);
            auditService.record("TOXIC_COMBO_UPSERT", actor, "ToxicComboLibrary", id, "upsert", tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("rule", rule);
        out.put("count", dryRun ? rules.size() : rules.size());
        out.put("wave", 385);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> reload(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        List<Map<String, Object>> loaded = loadFromClasspath();
        if (!dryRun) {
            rules.clear();
            for (Map<String, Object> r : loaded) rules.put(String.valueOf(r.get("id")), r);
            auditService.record("TOXIC_COMBO_RELOAD", actor, "ToxicComboLibrary", "reload",
                    "rules=" + loaded.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("reloaded", loaded.size());
        out.put("rules", dryRun ? loaded : new ArrayList<>(rules.values()));
        out.put("wave", 385);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        ensureLoaded();
        Map<String, Object> report = pathToxicComboService.evaluateReport(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("libraryCount", rules.size());
        out.put("evaluate", report);
        out.put("wave", 385);
        out.put("cue", CUE);
        return out;
    }

    private void ensureLoaded() {
        if (!rules.isEmpty()) return;
        for (Map<String, Object> r : loadFromClasspath()) {
            rules.putIfAbsent(String.valueOf(r.get("id")), r);
        }
        if (rules.isEmpty()) {
            Map<String, Object> seed = new LinkedHashMap<>();
            seed.put("id", "public|critical-cve|agent-missing");
            seed.put("title", "Public + critical CVE + missing agent");
            seed.put("allOf", List.of("publicExposure", "criticalCve", "agentMissing"));
            seed.put("enabled", true);
            rules.put(String.valueOf(seed.get("id")), seed);
        }
    }

    private static List<Map<String, Object>> loadFromClasspath() {
        List<Map<String, Object>> out = new ArrayList<>();
        try {
            ClassPathResource res = new ClassPathResource("correlate/toxic-combos.yaml");
            if (!res.exists()) return out;
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(res.getInputStream(), StandardCharsets.UTF_8))) {
                Map<String, Object> cur = null;
                String line;
                while ((line = br.readLine()) != null) {
                    String t = line.trim();
                    if (t.startsWith("- id:")) {
                        if (cur != null) out.add(cur);
                        cur = new LinkedHashMap<>();
                        cur.put("id", t.substring(5).trim());
                        cur.put("enabled", true);
                        cur.put("allOf", new ArrayList<String>());
                        cur.put("anyOf", new ArrayList<String>());
                    } else if (cur == null) {
                        continue;
                    } else if (t.startsWith("title:")) {
                        cur.put("title", unquote(t.substring(6).trim()));
                    } else if (t.startsWith("description:")) {
                        cur.put("description", unquote(t.substring(12).trim()));
                    } else if (t.startsWith("allOf:")) {
                        cur.put("allOf", parseList(t.substring(6).trim()));
                    } else if (t.startsWith("anyOf:")) {
                        cur.put("anyOf", parseList(t.substring(6).trim()));
                    }
                }
                if (cur != null) out.add(cur);
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private static String unquote(String s) {
        if (s == null) return null;
        String t = s.trim();
        if ((t.startsWith("\"") && t.endsWith("\"")) || (t.startsWith("'") && t.endsWith("'"))) {
            return t.substring(1, t.length() - 1);
        }
        return t;
    }

    private static List<String> parseList(String raw) {
        List<String> list = new ArrayList<>();
        if (raw == null) return list;
        String t = raw.trim();
        if (t.startsWith("[") && t.endsWith("]")) t = t.substring(1, t.length() - 1);
        for (String p : t.split(",")) {
            String v = p.trim().replace("[", "").replace("]", "");
            if ((v.startsWith("\"") && v.endsWith("\"")) || (v.startsWith("'") && v.endsWith("'"))) {
                v = v.substring(1, v.length() - 1);
            }
            if (!v.isBlank()) list.add(v);
        }
        return list;
    }
}
