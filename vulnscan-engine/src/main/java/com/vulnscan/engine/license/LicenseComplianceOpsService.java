package com.vulnscan.engine.license;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SpdxLicenseCacheEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SpdxLicenseCacheRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.builtin.BuiltinLicenseEngine;
import com.vulnscan.engine.policy.AnalysisPolicyService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wave 51 — FOSSA/Mend-lite license compliance ops (inventory deepen, not FOSSA SaaS).
 */
@Service
public class LicenseComplianceOpsService {

    private final LicenseInventoryService inventoryService;
    private final FindingRepository findingRepository;
    private final AnalysisPolicyService analysisPolicyService;
    private final BuiltinLicenseEngine licenseEngine;
    private final SpdxLicenseCacheRepository spdxLicenseCacheRepository;
    private final AuditService auditService;

    public LicenseComplianceOpsService(LicenseInventoryService inventoryService,
                                       FindingRepository findingRepository,
                                       AnalysisPolicyService analysisPolicyService,
                                       BuiltinLicenseEngine licenseEngine,
                                       SpdxLicenseCacheRepository spdxLicenseCacheRepository,
                                       AuditService auditService) {
        this.inventoryService = inventoryService;
        this.findingRepository = findingRepository;
        this.analysisPolicyService = analysisPolicyService;
        this.licenseEngine = licenseEngine;
        this.spdxLicenseCacheRepository = spdxLicenseCacheRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId, Path root) {
        Map<String, Object> inv = inventoryService.inventory(tenantId, root);
        PolicySets policy = policySets(tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> licenses = (List<Map<String, Object>>) inv.getOrDefault("licenses", List.of());
        int denied = 0, allowed = 0, unknown = 0, review = 0;
        List<Map<String, Object>> enriched = new ArrayList<>();
        for (Map<String, Object> lic : licenses) {
            Map<String, Object> row = new LinkedHashMap<>(lic);
            String id = String.valueOf(lic.get("licenseId")).toUpperCase(Locale.ROOT);
            String status = classify(id, policy);
            row.put("complianceStatus", status);
            row.put("policyDenied", policy.forbidden.contains(id) || Boolean.TRUE.equals(lic.get("denied")));
            row.put("policyAllowed", policy.allowed.isEmpty() || policy.allowed.contains(id));
            // Wave 107 — enrich from SPDX license cache when present
            spdxLicenseCacheRepository.findByLicenseId(id)
                    .or(() -> spdxLicenseCacheRepository.findByLicenseId(
                            String.valueOf(lic.get("licenseId"))))
                    .ifPresent(cache -> enrichFromSpdx(row, cache));
            switch (status) {
                case "DENIED" -> denied++;
                case "ALLOWED" -> allowed++;
                case "REVIEW" -> review++;
                default -> unknown++;
            }
            enriched.add(row);
        }
        enriched.sort(Comparator.comparing((Map<String, Object> m) ->
                statusRank(String.valueOf(m.get("complianceStatus")))).reversed()
                .thenComparing(m -> -((Number) m.getOrDefault("findingCount", 0)).intValue()));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("licenseCount", enriched.size());
        out.put("denied", denied);
        out.put("allowed", allowed);
        out.put("review", review);
        out.put("unknown", unknown);
        out.put("risk", denied > 0 ? "elevated" : (review > 0 ? "watch" : "normal"));
        out.put("forbiddenLicenses", policy.forbidden);
        out.put("allowedLicenses", policy.allowed);
        out.put("builtinDeny", licenseEngine.denySet());
        out.put("builtinAllow", licenseEngine.allowSet());
        out.put("licenses", enriched);
        out.put("cue", "License compliance summary — analysis policy + builtin allow/deny");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> violations(UUID tenantId, int limit) {
        int cap = Math.max(1, Math.min(limit, 200));
        PolicySets policy = policySets(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findingRepository.findAll()) {
            if (tenantId != null && f.getTenantId() != null && !tenantId.equals(f.getTenantId())) continue;
            if (f.getCategory() != FindingCategory.LICENSE) continue;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String id = extractLicenseId(f);
            if (id == null) continue;
            String status = classify(id, policy);
            if (!"DENIED".equals(status) && !"REVIEW".equals(status)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("licenseId", id);
            row.put("complianceStatus", status);
            row.put("title", f.getTitle());
            row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
            row.put("location", f.getLocation());
            row.put("packageName", f.getPackageName());
            row.put("assignee", f.getAssignee());
            items.add(row);
            if (items.size() >= cap) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Open LICENSE findings violating deny-list or outside allow-list");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId) {
        PolicySets policy = policySets(tenantId);
        List<String> licenses = new ArrayList<>();
        if (body != null && body.get("licenses") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) {
                    licenses.add(String.valueOf(o).trim().toUpperCase(Locale.ROOT));
                }
            }
        } else if (body != null && body.get("license") != null) {
            licenses.add(String.valueOf(body.get("license")).trim().toUpperCase(Locale.ROOT));
        } else {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> inv = (List<Map<String, Object>>) inventoryService
                    .inventory(tenantId, null).getOrDefault("licenses", List.of());
            for (Map<String, Object> l : inv) {
                licenses.add(String.valueOf(l.get("licenseId")).toUpperCase(Locale.ROOT));
            }
        }
        List<Map<String, Object>> results = new ArrayList<>();
        int denied = 0, allowed = 0, review = 0;
        for (String id : licenses) {
            String status = classify(id, policy);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("licenseId", id);
            row.put("complianceStatus", status);
            row.put("passed", "ALLOWED".equals(status) || "UNKNOWN".equals(status));
            results.add(row);
            switch (status) {
                case "DENIED" -> denied++;
                case "ALLOWED" -> allowed++;
                case "REVIEW" -> review++;
                default -> {
                }
            }
        }
        boolean passed = denied == 0 && (policy.allowed.isEmpty() || review == 0);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("passed", passed);
        out.put("denied", denied);
        out.put("allowed", allowed);
        out.put("review", review);
        out.put("results", results);
        out.put("forbiddenLicenses", policy.forbidden);
        out.put("allowedLicenses", policy.allowed);
        out.put("cue", "License evaluate dry-run — not FOSSA license graph");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> packages(UUID tenantId, int limit) {
        int cap = Math.max(1, Math.min(limit, 200));
        PolicySets policy = policySets(tenantId);
        Map<String, Map<String, Object>> byPkg = new LinkedHashMap<>();
        for (FindingEntity f : findingRepository.findAll()) {
            if (tenantId != null && f.getTenantId() != null && !tenantId.equals(f.getTenantId())) continue;
            if (f.getCategory() != FindingCategory.LICENSE) continue;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String pkg = f.getPackageName();
            if (pkg == null || pkg.isBlank()) {
                pkg = f.getLocation() == null ? "(unknown)" : f.getLocation();
            }
            String lic = extractLicenseId(f);
            if (lic == null) lic = "UNKNOWN";
            Map<String, Object> row = byPkg.computeIfAbsent(pkg, k -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("package", k);
                m.put("licenses", new LinkedHashSet<String>());
                m.put("findingCount", 0);
                m.put("worstStatus", "ALLOWED");
                return m;
            });
            @SuppressWarnings("unchecked")
            Set<String> lics = (Set<String>) row.get("licenses");
            lics.add(lic);
            row.put("findingCount", ((Number) row.get("findingCount")).intValue() + 1);
            String status = classify(lic, policy);
            if (statusRank(status) > statusRank(String.valueOf(row.get("worstStatus")))) {
                row.put("worstStatus", status);
            }
            if (byPkg.size() >= cap && !byPkg.containsKey(pkg)) break;
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> row : byPkg.values()) {
            Map<String, Object> clean = new LinkedHashMap<>(row);
            clean.put("licenses", new ArrayList<>((Set<?>) row.get("licenses")));
            items.add(clean);
        }
        items.sort(Comparator.comparing((Map<String, Object> m) ->
                statusRank(String.valueOf(m.get("worstStatus")))).reversed());
        if (items.size() > cap) items = new ArrayList<>(items.subList(0, cap));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("packages", items);
        out.put("cue", "Packages with LICENSE findings + compliance status");
        return out;
    }

    @Transactional(readOnly = true)
    public String exportCsv(UUID tenantId, int limit) {
        int cap = Math.max(1, Math.min(limit, 2000));
        Map<String, Object> summary = summary(tenantId, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> licenses = (List<Map<String, Object>>) summary.getOrDefault("licenses", List.of());
        StringBuilder sb = new StringBuilder();
        sb.append("licenseId,findingCount,complianceStatus,policyDenied,policyAllowed,locations\n");
        int n = 0;
        for (Map<String, Object> lic : licenses) {
            @SuppressWarnings("unchecked")
            List<String> locs = (List<String>) lic.getOrDefault("locations", List.of());
            sb.append(csv(String.valueOf(lic.get("licenseId")))).append(',')
                    .append(lic.getOrDefault("findingCount", 0)).append(',')
                    .append(csv(String.valueOf(lic.get("complianceStatus")))).append(',')
                    .append(lic.get("policyDenied")).append(',')
                    .append(lic.get("policyAllowed")).append(',')
                    .append(csv(String.join("|", locs)))
                    .append('\n');
            if (++n >= cap) break;
        }
        auditService.record("LICENSE_EXPORT", "api", "License", "csv", "rows=" + n, tenantId);
        return sb.toString();
    }

    private PolicySets policySets(UUID tenantId) {
        Map<String, Object> policy = analysisPolicyService.get(tenantId);
        Set<String> forbidden = parseCsv(policy.get("forbiddenLicenses"));
        Set<String> allowed = parseCsv(policy.get("allowedLicenses"));
        // merge builtin deny into forbidden for compliance view
        forbidden.addAll(licenseEngine.denySet());
        return new PolicySets(forbidden, allowed);
    }

    private static void enrichFromSpdx(Map<String, Object> row, SpdxLicenseCacheEntity cache) {
        row.put("spdxName", cache.getName());
        row.put("osiApproved", cache.isOsiApproved());
        row.put("fsfLibre", cache.isFsfLibre());
        row.put("spdxDeprecated", cache.isDeprecated());
        row.put("spdxCategory", cache.getCategoryCue());
        row.put("spdxCached", true);
    }

    private static String classify(String id, PolicySets policy) {
        String lic = id == null ? "" : id.toUpperCase(Locale.ROOT);
        if (policy.forbidden.contains(lic)) return "DENIED";
        if (!policy.allowed.isEmpty() && !policy.allowed.contains(lic)) return "REVIEW";
        if (policy.allowed.contains(lic)) return "ALLOWED";
        return "UNKNOWN";
    }

    private static int statusRank(String s) {
        return switch (s == null ? "" : s.toUpperCase(Locale.ROOT)) {
            case "DENIED" -> 4;
            case "REVIEW" -> 3;
            case "UNKNOWN" -> 2;
            case "ALLOWED" -> 1;
            default -> 0;
        };
    }

    private static Set<String> parseCsv(Object raw) {
        Set<String> out = new LinkedHashSet<>();
        if (raw == null) return out;
        String s = String.valueOf(raw).trim();
        if (s.isBlank() || "null".equalsIgnoreCase(s)) return out;
        return Arrays.stream(s.split("[,\\s]+"))
                .map(String::trim)
                .filter(x -> !x.isEmpty())
                .map(x -> x.toUpperCase(Locale.ROOT))
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    private static String extractLicenseId(FindingEntity f) {
        String title = f.getTitle();
        String fingerprint = f.getFingerprint();
        if (title != null && title.toLowerCase(Locale.ROOT).contains("denied license detected:")) {
            return title.substring(title.indexOf(':') + 1).trim().toUpperCase(Locale.ROOT);
        }
        if (title != null && title.toUpperCase(Locale.ROOT).contains("LICENSE")) {
            // "GPL-3.0 LICENSE" style
            for (String tok : title.toUpperCase(Locale.ROOT).split("[\\s,:]+")) {
                if (tok.matches("[A-Z0-9.-]+") && (tok.contains("GPL") || tok.contains("MIT")
                        || tok.contains("APACHE") || tok.contains("BSD") || tok.contains("MPL")
                        || tok.contains("SSPL") || tok.contains("LGPL") || tok.contains("ISC"))) {
                    return tok;
                }
            }
        }
        if (fingerprint != null && fingerprint.startsWith("license|")) {
            String[] p = fingerprint.split("\\|");
            if (p.length >= 2) return p[1].toUpperCase(Locale.ROOT);
        }
        if (f.getSubCategory() != null && !f.getSubCategory().isBlank()) {
            return f.getSubCategory().trim().toUpperCase(Locale.ROOT);
        }
        return null;
    }

    private static String csv(String s) {
        if (s == null) return "";
        String v = s.replace("\"", "\"\"");
        if (v.contains(",") || v.contains("\"") || v.contains("\n")) return "\"" + v + "\"";
        return v;
    }

    private record PolicySets(Set<String> forbidden, Set<String> allowed) {
    }
}
