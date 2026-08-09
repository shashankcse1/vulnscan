package com.vulnscan.engine.license;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 357 — License groups lite (SecObserve/FOSSA deepen).
 * Built-in + optional YAML groups (permissive/copyleft/weak-copyleft/proprietary) — not FOSSA SaaS.
 */
@Service
public class LicenseGroupsService {

    public static final String CUE =
            "License groups lite — permissive/copyleft classification cues; not FOSSA/Mend SaaS policy packs";

    private static final Map<String, Set<String>> BUILTIN = Map.of(
            "permissive", Set.of("MIT", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "ISC", "0BSD", "UNLICENSE"),
            "weak-copyleft", Set.of("LGPL-2.1", "LGPL-2.1-ONLY", "LGPL-2.1-OR-LATER", "LGPL-3.0",
                    "LGPL-3.0-ONLY", "MPL-2.0", "EPL-2.0", "CDDL-1.0"),
            "copyleft", Set.of("GPL-2.0", "GPL-2.0-ONLY", "GPL-2.0-OR-LATER", "GPL-3.0", "GPL-3.0-ONLY",
                    "GPL-3.0-OR-LATER", "AGPL-3.0", "AGPL-3.0-ONLY", "AGPL-3.0-OR-LATER"),
            "proprietary-risk", Set.of("SSPL-1.0", "BUSL-1.1", "COMMONS-CLAUSE")
    );

    private final LicenseComplianceOpsService licenseOps;
    private final AuditService auditService;

    public LicenseGroupsService(LicenseComplianceOpsService licenseOps, AuditService auditService) {
        this.licenseOps = licenseOps;
        this.auditService = auditService;
    }

    public Map<String, Object> listGroups(Map<String, Object> body, UUID tenantId) {
        Map<String, Set<String>> groups = loadGroups(body);
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map.Entry<String, Set<String>> e : groups.entrySet()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("group", e.getKey());
            row.put("licenseCount", e.getValue().size());
            row.put("licenses", e.getValue().stream().sorted().toList());
            items.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("groups", items);
        out.put("wave", 357);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> classify(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Set<String>> groups = loadGroups(body);
        Map<String, Object> summary = licenseOps.summary(tenantId, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> licenses = summary.get("licenses") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();

        Map<String, Long> byGroup = new LinkedHashMap<>();
        byGroup.put("permissive", 0L);
        byGroup.put("weak-copyleft", 0L);
        byGroup.put("copyleft", 0L);
        byGroup.put("proprietary-risk", 0L);
        byGroup.put("unknown", 0L);
        List<Map<String, Object>> items = new ArrayList<>();
        int limit = 50;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(200, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }

        for (Map<String, Object> lic : licenses) {
            String id = String.valueOf(lic.getOrDefault("licenseId", "")).trim().toUpperCase(Locale.ROOT);
            String group = groupOf(id, groups);
            byGroup.merge(group, 1L, Long::sum);
            if (items.size() < limit) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("licenseId", id);
                row.put("group", group);
                row.put("complianceStatus", lic.get("complianceStatus"));
                row.put("packageCount", lic.get("packageCount"));
                items.add(row);
            }
        }

        if (!dryRun) {
            auditService.record("LICENSE_GROUPS_CLASSIFY", actor, "LicenseGroups", "portfolio",
                    "copyleft=" + byGroup.get("copyleft"), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("byGroup", byGroup);
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 357);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art13"));
        return out;
    }

    private Map<String, Set<String>> loadGroups(Map<String, Object> body) {
        Map<String, Set<String>> out = new LinkedHashMap<>();
        BUILTIN.forEach((k, v) -> out.put(k, new LinkedHashSet<>(v)));
        if (body != null && body.get("groups") instanceof Map<?, ?> custom) {
            custom.forEach((k, v) -> {
                Set<String> set = out.computeIfAbsent(String.valueOf(k).toLowerCase(Locale.ROOT),
                        x -> new LinkedHashSet<>());
                if (v instanceof List<?> list) {
                    for (Object o : list) set.add(String.valueOf(o).trim().toUpperCase(Locale.ROOT));
                }
            });
        }
        // optional policies/licenses.yaml simple groups: section (indent list)
        try {
            Path p = Path.of("policies/licenses.yaml");
            if (Files.exists(p)) {
                String current = null;
                for (String line : Files.readAllLines(p)) {
                    String t = line.stripTrailing();
                    if (t.isBlank() || t.trim().startsWith("#")) continue;
                    if (!t.startsWith(" ") && !t.startsWith("\t") && t.endsWith(":")) {
                        String key = t.substring(0, t.length() - 1).trim().toLowerCase(Locale.ROOT);
                        if ("groups".equals(key)) {
                            current = "__groups__";
                        } else if ("__groups__".equals(current) || (current != null && current.startsWith("g:"))) {
                            current = "g:" + key;
                            out.computeIfAbsent(key, x -> new LinkedHashSet<>());
                        } else {
                            current = null;
                        }
                        continue;
                    }
                    if (current != null && current.startsWith("g:") && t.trim().startsWith("-")) {
                        String lic = t.trim().substring(1).trim().replace("\"", "")
                                .toUpperCase(Locale.ROOT);
                        if (!lic.isBlank()) {
                            out.computeIfAbsent(current.substring(2), x -> new LinkedHashSet<>()).add(lic);
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private static String groupOf(String licenseId, Map<String, Set<String>> groups) {
        if (licenseId == null || licenseId.isBlank()) return "unknown";
        for (Map.Entry<String, Set<String>> e : groups.entrySet()) {
            if (e.getValue().contains(licenseId)) return e.getKey();
            for (String g : e.getValue()) {
                if (licenseId.startsWith(g) || licenseId.contains(g)) return e.getKey();
            }
        }
        if (licenseId.contains("GPL") || licenseId.contains("AGPL")) return "copyleft";
        if (licenseId.contains("LGPL") || licenseId.contains("MPL")) return "weak-copyleft";
        if (licenseId.contains("MIT") || licenseId.contains("APACHE") || licenseId.contains("BSD")) {
            return "permissive";
        }
        return "unknown";
    }
}
