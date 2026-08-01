package com.vulnscan.engine.policy;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.AnalysisPolicyEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.AnalysisPolicyRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wave 37 — Dependency-Track-style analysis policy for BOM / portfolio gates.
 */
@Service
public class AnalysisPolicyService {

    private final AnalysisPolicyRepository repository;
    private final SbomRepository sbomRepository;
    private final AuditService auditService;

    public AnalysisPolicyService(AnalysisPolicyRepository repository,
                                 SbomRepository sbomRepository,
                                 AuditService auditService) {
        this.repository = repository;
        this.sbomRepository = sbomRepository;
        this.auditService = auditService;
    }

    public Map<String, Object> get(UUID tenantId) {
        AnalysisPolicyEntity e = resolve(tenantId);
        return toView(e);
    }

    @Transactional
    public Map<String, Object> put(Map<String, Object> body, UUID tenantId, String actor) {
        AnalysisPolicyEntity e = resolve(tenantId);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setTenantId(tenantId);
            e.setName("default");
        }
        if (body != null) {
            if (body.get("maxCritical") instanceof Number n) e.setMaxCritical(n.intValue());
            else if (body.get("maxCritical") != null) e.setMaxCritical(Integer.parseInt(String.valueOf(body.get("maxCritical"))));
            if (body.get("maxHigh") instanceof Number n) e.setMaxHigh(n.intValue());
            else if (body.get("maxHigh") != null) e.setMaxHigh(Integer.parseInt(String.valueOf(body.get("maxHigh"))));
            if (body.get("failAtOrAbove") != null) {
                e.setFailAtOrAbove(String.valueOf(body.get("failAtOrAbove")).trim().toUpperCase(Locale.ROOT));
            }
            if (body.get("forbiddenLicenses") != null) {
                e.setForbiddenLicenses(String.valueOf(body.get("forbiddenLicenses")).trim());
            }
            if (body.get("allowedLicenses") != null) {
                e.setAllowedLicenses(String.valueOf(body.get("allowedLicenses")).trim());
            }
            if (body.get("blockEpssAbove") != null && !String.valueOf(body.get("blockEpssAbove")).isBlank()) {
                e.setBlockEpssAbove(Double.parseDouble(String.valueOf(body.get("blockEpssAbove"))));
            }
            if (body.get("maxSbomAgeDays") != null && !String.valueOf(body.get("maxSbomAgeDays")).isBlank()) {
                e.setMaxSbomAgeDays(Integer.parseInt(String.valueOf(body.get("maxSbomAgeDays"))));
            }
        }
        e.setUpdatedAt(Instant.now());
        e.setUpdatedBy(actor);
        repository.save(e);
        auditService.record("ANALYSIS_POLICY_UPDATED", actor, "AnalysisPolicy", e.getId().toString(),
                "maxCritical=" + e.getMaxCritical(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Dependency-Track analysis policy lite");
        return out;
    }

    public Map<String, Object> evaluate(Collection<FindingEntity> findings, UUID tenantId) {
        return evaluate(findings, tenantId, null);
    }

    /** Wave 42 — evaluate with optional SBOM freshness context (target / applicationId / sbomId). */
    public Map<String, Object> evaluate(Collection<FindingEntity> findings, UUID tenantId, Map<String, Object> ctx) {
        AnalysisPolicyEntity policy = resolve(tenantId);
        long critical = 0;
        long high = 0;
        long blockedSev = 0;
        Severity floor = parseSev(policy.getFailAtOrAbove());
        List<String> violations = new ArrayList<>();
        Set<String> forbidden = parseLicenseSet(policy.getForbiddenLicenses());
        Set<String> allowed = parseLicenseSet(policy.getAllowedLicenses());
        long licenseHits = 0;
        long allowHits = 0;
        long epssHits = 0;
        if (findings != null) {
            for (FindingEntity f : findings) {
                Severity s = f.getSeverity() == null ? Severity.INFO : f.getSeverity();
                if (s == Severity.CRITICAL) critical++;
                if (s == Severity.HIGH) high++;
                if (s.ordinal() <= floor.ordinal()) blockedSev++;
                if (!forbidden.isEmpty() && isForbiddenLicense(f, forbidden)) licenseHits++;
                if (!allowed.isEmpty() && f.getCategory() == FindingCategory.LICENSE
                        && !isAllowedLicense(f, allowed)) {
                    allowHits++;
                }
                if (policy.getBlockEpssAbove() != null && f.getEpss() != null
                        && f.getEpss() > policy.getBlockEpssAbove()) {
                    epssHits++;
                }
            }
        }
        if (policy.getMaxCritical() >= 0 && critical > policy.getMaxCritical()) {
            violations.add("Critical findings " + critical + " exceed max " + policy.getMaxCritical());
        }
        if (policy.getMaxHigh() >= 0 && high > policy.getMaxHigh()) {
            violations.add("High findings " + high + " exceed max " + policy.getMaxHigh());
        }
        if (blockedSev > 0 && policy.getMaxCritical() == 0 && "CRITICAL".equals(policy.getFailAtOrAbove())
                && critical > 0) {
            // already covered by maxCritical
        } else if (blockedSev > 0 && policy.getMaxCritical() < 0) {
            violations.add("Findings at/above " + floor + " count=" + blockedSev);
        }
        if (licenseHits > 0) {
            violations.add("Forbidden license findings count=" + licenseHits
                    + " (deny=" + String.join(",", forbidden) + ")");
        }
        if (allowHits > 0) {
            violations.add("License findings outside allow-list count=" + allowHits
                    + " (allow=" + String.join(",", allowed) + ")");
        }
        if (epssHits > 0) {
            violations.add("EPSS above " + policy.getBlockEpssAbove() + " count=" + epssHits);
        }
        Long sbomAgeDays = resolveSbomAgeDays(ctx);
        boolean sbomStale = false;
        if (policy.getMaxSbomAgeDays() != null && policy.getMaxSbomAgeDays() >= 0) {
            if (sbomAgeDays == null) {
                violations.add("SBOM freshness required (maxSbomAgeDays=" + policy.getMaxSbomAgeDays()
                        + ") but no SBOM found");
                sbomStale = true;
            } else if (sbomAgeDays > policy.getMaxSbomAgeDays()) {
                violations.add("SBOM age " + sbomAgeDays + "d exceeds max " + policy.getMaxSbomAgeDays());
                sbomStale = true;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("passed", violations.isEmpty());
        out.put("policy", toView(policy));
        out.put("critical", critical);
        out.put("high", high);
        out.put("licenseHits", licenseHits);
        out.put("allowListHits", allowHits);
        out.put("epssHits", epssHits);
        out.put("sbomAgeDays", sbomAgeDays);
        out.put("sbomStale", sbomStale);
        out.put("violations", violations);
        out.put("cue", "Analysis policy evaluation (severity + license + EPSS + SBOM freshness)");
        return out;
    }

    private Long resolveSbomAgeDays(Map<String, Object> ctx) {
        if (ctx == null) return newestAge(sbomRepository.findAll());
        if (ctx.get("sbomId") != null) {
            try {
                return sbomRepository.findById(UUID.fromString(String.valueOf(ctx.get("sbomId"))))
                        .map(AnalysisPolicyService::ageDays)
                        .orElse(null);
            } catch (Exception ignored) {
            }
        }
        if (ctx.get("applicationId") != null) {
            try {
                return newestAge(sbomRepository.findByApplicationId(
                        UUID.fromString(String.valueOf(ctx.get("applicationId")))));
            } catch (Exception ignored) {
            }
        }
        if (ctx.get("target") != null && !String.valueOf(ctx.get("target")).isBlank()) {
            return newestAge(sbomRepository.findByTarget(String.valueOf(ctx.get("target"))));
        }
        return newestAge(sbomRepository.findAll());
    }

    private static Long newestAge(List<SbomEntity> sboms) {
        if (sboms == null || sboms.isEmpty()) return null;
        return sboms.stream()
                .map(SbomEntity::getCreatedAt)
                .filter(t -> t != null)
                .max(Comparator.naturalOrder())
                .map(AnalysisPolicyService::ageDays)
                .orElse(null);
    }

    private static long ageDays(SbomEntity s) {
        return ageDays(s.getCreatedAt());
    }

    private static long ageDays(Instant created) {
        if (created == null) return 999;
        return Math.max(0, ChronoUnit.DAYS.between(created, Instant.now()));
    }

    public Map<String, Object> evaluateDraftSeverities(Map<String, Long> bySeverity, UUID tenantId) {
        AnalysisPolicyEntity policy = resolve(tenantId);
        long critical = bySeverity.getOrDefault("CRITICAL", 0L);
        long high = bySeverity.getOrDefault("HIGH", 0L);
        List<String> violations = new ArrayList<>();
        if (policy.getMaxCritical() >= 0 && critical > policy.getMaxCritical()) {
            violations.add("Critical findings " + critical + " exceed max " + policy.getMaxCritical());
        }
        if (policy.getMaxHigh() >= 0 && high > policy.getMaxHigh()) {
            violations.add("High findings " + high + " exceed max " + policy.getMaxHigh());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("passed", violations.isEmpty());
        out.put("policy", toView(policy));
        out.put("critical", critical);
        out.put("high", high);
        out.put("violations", violations);
        return out;
    }

    private AnalysisPolicyEntity resolve(UUID tenantId) {
        if (tenantId != null) {
            var opt = repository.findFirstByTenantIdAndName(tenantId, "default");
            if (opt.isPresent()) return opt.get();
        }
        return repository.findFirstByTenantIdIsNullAndName("default").orElseGet(() -> {
            AnalysisPolicyEntity e = new AnalysisPolicyEntity();
            e.setMaxCritical(0);
            e.setMaxHigh(-1);
            e.setFailAtOrAbove("CRITICAL");
            e.setName("default");
            e.setUpdatedAt(Instant.now());
            return e;
        });
    }

    private Map<String, Object> toView(AnalysisPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (e.getId() != null) m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("maxCritical", e.getMaxCritical());
        m.put("maxHigh", e.getMaxHigh());
        m.put("failAtOrAbove", e.getFailAtOrAbove());
        m.put("forbiddenLicenses", e.getForbiddenLicenses());
        m.put("allowedLicenses", e.getAllowedLicenses());
        m.put("blockEpssAbove", e.getBlockEpssAbove());
        m.put("maxSbomAgeDays", e.getMaxSbomAgeDays());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        m.put("updatedBy", e.getUpdatedBy());
        return m;
    }

    private static Set<String> parseLicenseSet(String raw) {
        if (raw == null || raw.isBlank()) return Set.of();
        return Arrays.stream(raw.split("[,;\\s]+"))
                .map(x -> x.trim().toUpperCase(Locale.ROOT))
                .filter(x -> !x.isBlank())
                .collect(Collectors.toSet());
    }

    private static boolean isForbiddenLicense(FindingEntity f, Set<String> forbidden) {
        if (f.getCategory() != FindingCategory.LICENSE && !"LICENSE_DENIED".equalsIgnoreCase(f.getSubCategory())) {
            return false;
        }
        String blob = licenseBlob(f);
        for (String lic : forbidden) {
            if (blob.contains(lic)) return true;
        }
        return f.getCategory() == FindingCategory.LICENSE && !forbidden.isEmpty();
    }

    private static boolean isAllowedLicense(FindingEntity f, Set<String> allowed) {
        String blob = licenseBlob(f);
        for (String lic : allowed) {
            if (blob.contains(lic)) return true;
        }
        return false;
    }

    private static String licenseBlob(FindingEntity f) {
        return ((f.getTitle() == null ? "" : f.getTitle()) + "|"
                + (f.getFingerprint() == null ? "" : f.getFingerprint()) + "|"
                + (f.getSubCategory() == null ? "" : f.getSubCategory()) + "|"
                + (f.getComplianceTags() == null ? "" : f.getComplianceTags())).toUpperCase(Locale.ROOT);
    }

    private static Severity parseSev(String s) {
        try {
            return Severity.valueOf(s == null ? "CRITICAL" : s.trim().toUpperCase(Locale.ROOT));
        } catch (Exception e) {
            return Severity.CRITICAL;
        }
    }
}
