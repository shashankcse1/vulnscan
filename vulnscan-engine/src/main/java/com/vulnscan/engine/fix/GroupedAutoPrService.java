package com.vulnscan.engine.fix;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.AutoPrConfigEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 46 — Dependabot-style grouped Fix-PR candidates (single-repo / config scope).
 */
@Service
public class GroupedAutoPrService {

    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public GroupedAutoPrService(ScanJobRepository scanJobRepository,
                                FindingRepository findingRepository,
                                AuditService auditService) {
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> preview(AutoPrConfigEntity cfg, Map<String, Object> body, String actor) {
        List<Map<String, Object>> rules = resolveRules(cfg, body);
        String ownerRepo = body != null && body.get("ownerRepo") != null
                ? String.valueOf(body.get("ownerRepo")).trim()
                : (cfg == null ? null : cfg.getOwnerRepo());
        List<Map<String, Object>> packages = collectPackages(ownerRepo, 200);
        List<Map<String, Object>> groups = applyRules(rules, packages);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ownerRepo", ownerRepo);
        out.put("ruleCount", rules.size());
        out.put("packageCandidates", packages.size());
        out.put("groupCount", groups.size());
        out.put("groups", groups);
        out.put("cue", "Dependabot grouped-PR preview — single-repo scope; not multi-repo product");
        auditService.record("AUTO_PR_GROUP_PREVIEW", actor, "AutoPrConfig",
                cfg == null || cfg.getId() == null ? "anon" : cfg.getId().toString(),
                "groups=" + groups.size());
        return out;
    }

    public List<Map<String, Object>> groupsForRun(AutoPrConfigEntity cfg) {
        return applyRules(resolveRules(cfg, null), collectPackages(cfg == null ? null : cfg.getOwnerRepo(), 200));
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> resolveRules(AutoPrConfigEntity cfg, Map<String, Object> body) {
        Object raw = null;
        if (body != null && body.get("groupRules") != null) raw = body.get("groupRules");
        else if (cfg != null && cfg.getGroupRules() != null && !cfg.getGroupRules().isBlank()) {
            try {
                raw = mapper.readValue(cfg.getGroupRules(), new TypeReference<List<Map<String, Object>>>() {});
            } catch (Exception ignored) {
                raw = null;
            }
        }
        List<Map<String, Object>> rules = new ArrayList<>();
        if (raw instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) {
                    Map<String, Object> rule = new LinkedHashMap<>();
                    for (Map.Entry<?, ?> e : m.entrySet()) {
                        rule.put(String.valueOf(e.getKey()), e.getValue());
                    }
                    rules.add(rule);
                }
            }
        }
        if (rules.isEmpty()) {
            // Default: one group per configured ecosystem
            List<String> ecos = List.of("npm", "maven", "pip", "go");
            if (cfg != null && cfg.getEcosystems() != null && !cfg.getEcosystems().isBlank()) {
                ecos = List.of(cfg.getEcosystems().split(","));
            } else if (cfg != null && cfg.getEcosystem() != null && !cfg.getEcosystem().isBlank()) {
                ecos = List.of(cfg.getEcosystem());
            }
            for (String eco : ecos) {
                String e = eco.trim().toLowerCase(Locale.ROOT);
                if (e.isEmpty()) continue;
                Map<String, Object> r = new LinkedHashMap<>();
                r.put("name", e + "-all");
                r.put("ecosystem", e);
                r.put("dependencyType", "all");
                r.put("maxMembers", 10);
                rules.add(r);
            }
        }
        return rules;
    }

    private List<Map<String, Object>> collectPackages(String ownerRepoFilter, int limit) {
        List<ScanJobEntity> jobs = scanJobRepository.findByStatus(ScanStatus.COMPLETED).stream()
                .filter(j -> j.getTargetType() == ScanTargetType.CODE || j.getTargetType() == ScanTargetType.SBOM)
                .sorted((a, b) -> {
                    Instant aa = a.getFinishedAt() == null ? Instant.EPOCH : a.getFinishedAt();
                    Instant bb = b.getFinishedAt() == null ? Instant.EPOCH : b.getFinishedAt();
                    return bb.compareTo(aa);
                })
                .limit(40)
                .toList();
        Map<String, Map<String, Object>> byKey = new LinkedHashMap<>();
        for (ScanJobEntity job : jobs) {
            String target = job.getTarget() == null ? "" : job.getTarget();
            if (ownerRepoFilter != null && !ownerRepoFilter.isBlank()
                    && !target.contains(ownerRepoFilter)
                    && !ownerRepoFilter.equalsIgnoreCase("any")) {
                continue;
            }
            for (FindingEntity f : findingRepository.findByScanJobId(job.getId())) {
                if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
                if (f.getCategory() != null && f.getCategory() != FindingCategory.SCA) continue;
                String rawPkg = f.getPackageName();
                if (rawPkg == null || rawPkg.isBlank()) {
                    rawPkg = extractPkgFromTitle(f.getTitle());
                }
                if (rawPkg == null || rawPkg.isBlank()) continue;
                final String pkg = rawPkg;
                final String eco = inferEcosystem(f, job);
                final String depType = inferDepType(f);
                String key = eco + "|" + depType + "|" + pkg.toLowerCase(Locale.ROOT);
                Map<String, Object> row = byKey.computeIfAbsent(key, k -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("package", pkg);
                    m.put("ecosystem", eco);
                    m.put("dependencyType", depType);
                    m.put("cves", new LinkedHashSet<String>());
                    m.put("severities", new LinkedHashSet<String>());
                    m.put("scanIds", new LinkedHashSet<String>());
                    m.put("maxSeverity", "INFO");
                    m.put("kev", false);
                    m.put("epss", 0.0);
                    return m;
                });
                @SuppressWarnings("unchecked")
                Set<String> cves = (Set<String>) row.get("cves");
                if (f.getCveId() != null && !f.getCveId().isBlank()) cves.add(f.getCveId());
                @SuppressWarnings("unchecked")
                Set<String> sevs = (Set<String>) row.get("severities");
                if (f.getSeverity() != null) sevs.add(f.getSeverity().name());
                @SuppressWarnings("unchecked")
                Set<String> scans = (Set<String>) row.get("scanIds");
                scans.add(job.getId().toString());
                row.put("maxSeverity", worse((String) row.get("maxSeverity"),
                        f.getSeverity() == null ? "INFO" : f.getSeverity().name()));
                if (f.isKev()) row.put("kev", true);
                if (f.getEpss() != null && f.getEpss() > (Double) row.get("epss")) {
                    row.put("epss", f.getEpss());
                }
                if (byKey.size() >= limit) break;
            }
            if (byKey.size() >= limit) break;
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> row : byKey.values()) {
            Map<String, Object> clean = new LinkedHashMap<>(row);
            clean.put("cves", new ArrayList<>((Set<?>) row.get("cves")));
            clean.put("severities", new ArrayList<>((Set<?>) row.get("severities")));
            clean.put("scanIds", new ArrayList<>((Set<?>) row.get("scanIds")));
            out.add(clean);
        }
        out.sort(Comparator.comparing((Map<String, Object> m) -> sevRank((String) m.get("maxSeverity"))).reversed());
        return out;
    }

    private List<Map<String, Object>> applyRules(List<Map<String, Object>> rules,
                                                 List<Map<String, Object>> packages) {
        List<Map<String, Object>> groups = new ArrayList<>();
        Set<String> claimed = new LinkedHashSet<>();
        for (Map<String, Object> rule : rules) {
            String eco = String.valueOf(rule.getOrDefault("ecosystem", "any")).trim().toLowerCase(Locale.ROOT);
            String depType = String.valueOf(rule.getOrDefault("dependencyType", "all")).trim().toLowerCase(Locale.ROOT);
            int max = 10;
            if (rule.get("maxMembers") instanceof Number n) max = Math.max(1, Math.min(n.intValue(), 50));
            String name = rule.get("name") == null ? eco + "-" + depType : String.valueOf(rule.get("name"));

            List<Map<String, Object>> members = new ArrayList<>();
            Set<String> cves = new LinkedHashSet<>();
            boolean kev = false;
            String maxSev = "INFO";
            double maxEpss = 0;
            for (Map<String, Object> pkg : packages) {
                String pEco = String.valueOf(pkg.get("ecosystem"));
                String pDep = String.valueOf(pkg.get("dependencyType"));
                String claim = pEco + "|" + pkg.get("package");
                if (claimed.contains(claim)) continue;
                if (!"any".equals(eco) && !eco.equals(pEco)) continue;
                if (!"all".equals(depType) && !depType.equals(pDep)) continue;
                members.add(pkg);
                claimed.add(claim);
                @SuppressWarnings("unchecked")
                List<String> pc = (List<String>) pkg.get("cves");
                if (pc != null) cves.addAll(pc);
                if (Boolean.TRUE.equals(pkg.get("kev"))) kev = true;
                maxSev = worse(maxSev, String.valueOf(pkg.get("maxSeverity")));
                if (pkg.get("epss") instanceof Number n && n.doubleValue() > maxEpss) maxEpss = n.doubleValue();
                if (members.size() >= max) break;
            }
            if (members.isEmpty()) continue;
            Map<String, Object> g = new LinkedHashMap<>();
            g.put("name", name);
            g.put("ecosystem", eco);
            g.put("dependencyType", depType);
            g.put("maxMembers", max);
            g.put("memberCount", members.size());
            g.put("members", members);
            g.put("cves", new ArrayList<>(cves));
            g.put("maxSeverity", maxSev);
            g.put("kev", kev);
            g.put("maxEpss", maxEpss);
            g.put("gate", gateStatus(maxSev, kev, maxEpss));
            g.put("title", "chore(deps): bump " + eco + " " + depType + " group (" + members.size() + " packages)");
            groups.add(g);
        }
        return groups;
    }

    private static Map<String, Object> gateStatus(String maxSev, boolean kev, double epss) {
        Map<String, Object> g = new LinkedHashMap<>();
        boolean block = kev || "CRITICAL".equals(maxSev) || epss >= 0.5;
        g.put("passed", !block);
        g.put("risk", block ? "elevated" : "normal");
        g.put("reason", kev ? "KEV present" : (block ? "critical/high EPSS" : "within policy"));
        return g;
    }

    private static String inferEcosystem(FindingEntity f, ScanJobEntity job) {
        String blob = ((f.getLocation() == null ? "" : f.getLocation()) + " "
                + (f.getPackageName() == null ? "" : f.getPackageName()) + " "
                + (f.getTitle() == null ? "" : f.getTitle()) + " "
                + (job.getEnginesUsed() == null ? "" : job.getEnginesUsed()) + " "
                + (job.getTarget() == null ? "" : job.getTarget())).toLowerCase(Locale.ROOT);
        if (blob.contains("pkg:npm") || blob.contains("package-lock") || blob.contains("npm")
                || blob.contains("node_modules") || blob.contains("yarn.lock")) return "npm";
        if (blob.contains("pkg:maven") || blob.contains("pom.xml") || blob.contains("maven")
                || blob.contains(":jar")) return "maven";
        if (blob.contains("pkg:pypi") || blob.contains("requirements.txt") || blob.contains("pip")
                || blob.contains("poetry.lock")) return "pip";
        if (blob.contains("pkg:golang") || blob.contains("go.mod") || blob.contains(" go ")) return "go";
        if (blob.contains("pkg:cargo") || blob.contains("cargo.toml") || blob.contains("rust")) return "cargo";
        if (blob.contains("pkg:nuget") || blob.contains(".csproj") || blob.contains("nuget")) return "nuget";
        return "npm";
    }

    private static String inferDepType(FindingEntity f) {
        String blob = ((f.getLocation() == null ? "" : f.getLocation()) + " "
                + (f.getSubCategory() == null ? "" : f.getSubCategory()) + " "
                + (f.getTitle() == null ? "" : f.getTitle())).toLowerCase(Locale.ROOT);
        if (blob.contains("devdepend") || blob.contains("dev-") || blob.contains(":dev")
                || blob.contains("optionaldepend") || "dev".equals(blob.trim())) {
            return "development";
        }
        return "production";
    }

    private static String extractPkgFromTitle(String title) {
        if (title == null) return null;
        // "CVE-x in left-pad" / "left-pad@"
        int in = title.toLowerCase(Locale.ROOT).indexOf(" in ");
        if (in > 0 && in + 4 < title.length()) {
            String rest = title.substring(in + 4).trim();
            int sp = rest.indexOf(' ');
            return sp > 0 ? rest.substring(0, sp) : rest;
        }
        if (title.contains("@")) {
            String[] parts = title.split("[\\s:]");
            for (String p : parts) {
                if (p.contains("@") && p.length() > 2) return p.split("@")[0];
            }
        }
        return null;
    }

    private static String worse(String a, String b) {
        return sevRank(b) > sevRank(a) ? b : a;
    }

    private static int sevRank(String s) {
        if (s == null) return 0;
        return switch (s.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> 5;
            case "HIGH" -> 4;
            case "MEDIUM" -> 3;
            case "LOW" -> 2;
            default -> 1;
        };
    }

    public static String serializeRules(Object raw) {
        if (raw == null) return null;
        try {
            ObjectMapper m = new ObjectMapper();
            if (raw instanceof String s) {
                if (s.isBlank()) return null;
                // validate
                m.readValue(s, new TypeReference<List<Map<String, Object>>>() {});
                return s;
            }
            return m.writeValueAsString(raw);
        } catch (Exception e) {
            throw new IllegalArgumentException("groupRules must be a JSON array: " + e.getMessage());
        }
    }
}
