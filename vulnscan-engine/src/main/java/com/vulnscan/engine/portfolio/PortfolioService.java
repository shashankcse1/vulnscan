package com.vulnscan.engine.portfolio;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.sbom.CycloneDxGenerator;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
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
 * Wave 30 — Dependency-Track-style project portfolio over Applications + linked SBOMs.
 */
@Service
public class PortfolioService {

    private final ApplicationRepository applicationRepository;
    private final SbomRepository sbomRepository;
    private final FindingRepository findingRepository;
    private final CycloneDxGenerator cycloneDxGenerator;

    public PortfolioService(ApplicationRepository applicationRepository,
                            SbomRepository sbomRepository,
                            FindingRepository findingRepository,
                            CycloneDxGenerator cycloneDxGenerator) {
        this.applicationRepository = applicationRepository;
        this.sbomRepository = sbomRepository;
        this.findingRepository = findingRepository;
        this.cycloneDxGenerator = cycloneDxGenerator;
    }

    public Map<String, Object> summary(UUID tenantId) {
        List<ApplicationEntity> apps = applicationRepository.findAll().stream()
                .filter(a -> tenantId == null || tenantId.equals(a.getTenantId()) || a.getTenantId() == null)
                .sorted(Comparator.comparingInt(ApplicationEntity::getRiskScore).reversed())
                .toList();
        List<Map<String, Object>> projects = new ArrayList<>();
        int totalSboms = 0;
        int totalOpen = 0;
        for (ApplicationEntity app : apps) {
            List<SbomEntity> sboms = sbomRepository.findByApplicationId(app.getId());
            Set<UUID> repoIds = parseRepoIds(app.getRepositoryIds());
            long open = findingRepository.findAll().stream()
                    .filter(f -> f.getRepositoryId() != null && repoIds.contains(f.getRepositoryId()))
                    .filter(f -> f.getStatus() == null || f.getStatus() == FindingStatus.OPEN)
                    .count();
            totalSboms += sboms.size();
            totalOpen += (int) open;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", app.getId().toString());
            row.put("name", app.getName());
            row.put("owners", app.getOwners());
            row.put("criticality", app.getCriticality() == null ? 3 : app.getCriticality());
            row.put("tags", app.getTags());
            row.put("riskScore", app.getRiskScore());
            row.put("sbomCount", sboms.size());
            row.put("openFindings", open);
            row.put("repositoryCount", repoIds.size());
            projects.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectCount", projects.size());
        out.put("sbomCount", totalSboms);
        out.put("openFindings", totalOpen);
        out.put("projects", projects);
        out.put("cue", "Dependency-Track-style portfolio — Applications as projects with linked SBOMs");
        return out;
    }

    public Map<String, Object> components(String query, int limit) {
        int cap = Math.max(1, Math.min(limit, 500));
        String q = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        Map<String, Map<String, Object>> byKey = new LinkedHashMap<>();
        for (SbomEntity sbom : sbomRepository.findAll()) {
            try {
                Map<String, String> comps = cycloneDxGenerator.extractComponents(sbom.getContent());
                for (Map.Entry<String, String> e : comps.entrySet()) {
                    String name = e.getKey() == null ? "" : e.getKey();
                    String ver = e.getValue() == null ? "" : e.getValue();
                    if (!q.isBlank() && !name.toLowerCase(Locale.ROOT).contains(q)
                            && !ver.toLowerCase(Locale.ROOT).contains(q)) {
                        continue;
                    }
                    String key = name + "@" + ver;
                    Map<String, Object> row = byKey.computeIfAbsent(key, k -> {
                        Map<String, Object> m = new LinkedHashMap<>();
                        m.put("name", name);
                        m.put("version", ver);
                        m.put("sbomIds", new ArrayList<String>());
                        m.put("applicationIds", new ArrayList<String>());
                        m.put("occurrenceCount", 0);
                        return m;
                    });
                    @SuppressWarnings("unchecked")
                    List<String> sbomIds = (List<String>) row.get("sbomIds");
                    if (sbom.getId() != null && !sbomIds.contains(sbom.getId().toString())) {
                        sbomIds.add(sbom.getId().toString());
                    }
                    if (sbom.getApplicationId() != null) {
                        @SuppressWarnings("unchecked")
                        List<String> appIds = (List<String>) row.get("applicationIds");
                        String aid = sbom.getApplicationId().toString();
                        if (!appIds.contains(aid)) appIds.add(aid);
                    }
                    row.put("occurrenceCount", ((Number) row.get("occurrenceCount")).intValue() + 1);
                }
            } catch (Exception ignored) {
            }
        }
        // Also surface SCA finding packages not yet in SBOM inventory
        for (FindingEntity f : findingRepository.findAll()) {
            if (f.getPackageName() == null || f.getPackageName().isBlank()) continue;
            String name = f.getPackageName();
            String ver = f.getPackageVersion() == null ? "" : f.getPackageVersion();
            if (!q.isBlank() && !name.toLowerCase(Locale.ROOT).contains(q)
                    && !ver.toLowerCase(Locale.ROOT).contains(q)) {
                continue;
            }
            String key = name + "@" + ver;
            Map<String, Object> row = byKey.computeIfAbsent(key, k -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("name", name);
                m.put("version", ver);
                m.put("sbomIds", new ArrayList<String>());
                m.put("applicationIds", new ArrayList<String>());
                m.put("occurrenceCount", 0);
                m.put("fromFindings", true);
                return m;
            });
            row.put("occurrenceCount", ((Number) row.get("occurrenceCount")).intValue() + 1);
            if (f.getCveId() != null) row.put("sampleCve", f.getCveId());
        }
        List<Map<String, Object>> components = byKey.values().stream()
                .sorted(Comparator.comparingInt((Map<String, Object> m) ->
                        ((Number) m.get("occurrenceCount")).intValue()).reversed())
                .limit(cap)
                .toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", components.size());
        out.put("query", query);
        out.put("components", components);
        out.put("cue", "Aggregated component inventory from SBOMs (+ SCA packages)");
        return out;
    }

    @Transactional
    public Map<String, Object> linkSbom(UUID applicationId, UUID sbomId) {
        ApplicationEntity app = applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        SbomEntity sbom = sbomRepository.findById(sbomId)
                .orElseThrow(() -> new IllegalArgumentException("SBOM not found"));
        sbom.setApplicationId(app.getId());
        sbomRepository.save(sbom);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", app.getId().toString());
        out.put("applicationName", app.getName());
        out.put("sbomId", sbom.getId().toString());
        out.put("target", sbom.getTarget());
        out.put("linked", true);
        return out;
    }

    @Transactional
    public Map<String, Object> unlinkSbom(UUID applicationId, UUID sbomId) {
        SbomEntity sbom = sbomRepository.findById(sbomId)
                .orElseThrow(() -> new IllegalArgumentException("SBOM not found"));
        if (sbom.getApplicationId() != null && !sbom.getApplicationId().equals(applicationId)) {
            throw new IllegalArgumentException("SBOM not linked to this application");
        }
        sbom.setApplicationId(null);
        sbomRepository.save(sbom);
        return Map.of("applicationId", applicationId.toString(), "sbomId", sbomId.toString(), "linked", false);
    }

    /** Wave 40 — Dependency-Track-style portfolio health rollup. */
    @Transactional(readOnly = true)
    public Map<String, Object> healthRollup(UUID tenantId) {
        List<ApplicationEntity> apps = applicationRepository.findAll().stream()
                .filter(a -> tenantId == null || tenantId.equals(a.getTenantId()) || a.getTenantId() == null)
                .toList();
        List<Map<String, Object>> projects = new ArrayList<>();
        Map<String, Integer> gradeCounts = new LinkedHashMap<>();
        for (String g : List.of("A", "B", "C", "D", "F")) gradeCounts.put(g, 0);
        for (ApplicationEntity app : apps) {
            Map<String, Object> h = healthFor(app.getId());
            projects.add(h);
            String grade = String.valueOf(h.getOrDefault("grade", "F"));
            gradeCounts.merge(grade, 1, Integer::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectCount", projects.size());
        out.put("grades", gradeCounts);
        out.put("projects", projects);
        out.put("cue", "Dependency-Track project health rollup — severity + SLA + SBOM freshness");
        return out;
    }

    /** Wave 40 — per-application health grade. */
    @Transactional(readOnly = true)
    public Map<String, Object> healthFor(UUID applicationId) {
        ApplicationEntity app = applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        Map<String, Object> vulns = vulnerabilities(applicationId);
        @SuppressWarnings("unchecked")
        Map<String, Long> bySev = (Map<String, Long>) vulns.getOrDefault("bySeverity", Map.of());
        long critical = num(bySev.get("CRITICAL"));
        long high = num(bySev.get("HIGH"));
        long open = num(vulns.get("openFindings"));
        List<SbomEntity> sboms = sbomRepository.findByApplicationId(app.getId());
        Instant newestSbom = sboms.stream()
                .map(SbomEntity::getCreatedAt)
                .filter(t -> t != null)
                .max(Comparator.naturalOrder())
                .orElse(null);
        long sbomAgeDays = newestSbom == null ? 999
                : ChronoUnit.DAYS.between(newestSbom, Instant.now());
        long slaOverdue = 0;
        Set<UUID> repoIds = parseRepoIds(app.getRepositoryIds());
        Instant now = Instant.now();
        for (FindingEntity f : findingRepository.findAll()) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            if (f.getRepositoryId() == null || !repoIds.contains(f.getRepositoryId())) continue;
            if (f.isSlaBreached() || (f.getSlaDueAt() != null && now.isAfter(f.getSlaDueAt()))) {
                slaOverdue++;
            }
        }
        String grade;
        if (critical == 0 && high == 0 && slaOverdue == 0 && sbomAgeDays <= 30) grade = "A";
        else if (critical == 0 && high <= 2 && slaOverdue <= 2 && sbomAgeDays <= 60) grade = "B";
        else if (critical <= 1 && high <= 5 && slaOverdue <= 5) grade = "C";
        else if (critical <= 3) grade = "D";
        else grade = "F";

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", app.getId().toString());
        out.put("name", app.getName());
        out.put("grade", grade);
        out.put("riskScore", app.getRiskScore());
        out.put("openFindings", open);
        out.put("critical", critical);
        out.put("high", high);
        out.put("slaOverdue", slaOverdue);
        out.put("sbomCount", sboms.size());
        out.put("sbomAgeDays", newestSbom == null ? null : sbomAgeDays);
        out.put("sbomFresh", newestSbom != null && sbomAgeDays <= 30);
        out.put("bySeverity", bySev);
        out.put("cue", "DT-style health grade A–F from severity + SLA + SBOM freshness");
        return out;
    }

    private static long num(Object o) {
        if (o instanceof Number n) return n.longValue();
        return 0L;
    }

    /** Wave 37 — project vulnerability metrics (DT-style). */
    @Transactional(readOnly = true)
    public Map<String, Object> vulnerabilities(UUID applicationId) {
        ApplicationEntity app = applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        Set<UUID> repoIds = parseRepoIds(app.getRepositoryIds());
        Set<String> sbomTargets = sbomRepository.findByApplicationId(app.getId()).stream()
                .map(SbomEntity::getTarget)
                .filter(t -> t != null && !t.isBlank())
                .collect(Collectors.toCollection(LinkedHashSet::new));
        String appName = app.getName() == null ? "" : app.getName();
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        for (Severity s : Severity.values()) bySeverity.put(s.name(), 0L);
        List<Map<String, Object>> samples = new ArrayList<>();
        long open = 0;
        for (FindingEntity f : findingRepository.findAll()) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            boolean linked = f.getRepositoryId() != null && repoIds.contains(f.getRepositoryId());
            if (!linked) {
                try {
                    ScanJobEntity job = f.getScanJob();
                    String target = job == null ? null : job.getTarget();
                    if (target != null) {
                        if (!appName.isBlank() && target.contains(appName)) linked = true;
                        if (!linked && sbomTargets.contains(target)) linked = true;
                    }
                } catch (Exception ignored) {
                    // lazy relation unavailable — skip scan-target matching
                }
            }
            if (!linked) continue;
            open++;
            Severity sev = f.getSeverity() == null ? Severity.INFO : f.getSeverity();
            bySeverity.merge(sev.name(), 1L, Long::sum);
            if (samples.size() < 25) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", f.getId().toString());
                row.put("title", f.getTitle());
                row.put("severity", sev.name());
                row.put("cveId", f.getCveId());
                row.put("packageName", f.getPackageName());
                samples.add(row);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", app.getId().toString());
        out.put("name", app.getName());
        out.put("openFindings", open);
        out.put("bySeverity", bySeverity);
        out.put("findings", samples);
        out.put("cue", "Dependency-Track project vulnerability metrics lite");
        return out;
    }

    public List<Map<String, Object>> applicationSboms(UUID applicationId) {
        applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        return sbomRepository.findByApplicationId(applicationId).stream()
                .sorted(Comparator.comparing(SbomEntity::getCreatedAt,
                        Comparator.nullsLast(Comparator.reverseOrder())))
                .map(s -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", s.getId().toString());
                    m.put("target", s.getTarget());
                    m.put("format", s.getFormat());
                    m.put("imageDigest", s.getImageDigest());
                    m.put("scanJobId", s.getScanJobId() == null ? null : s.getScanJobId().toString());
                    m.put("createdAt", s.getCreatedAt() == null ? null : s.getCreatedAt().toString());
                    m.put("lastReevalAt", s.getLastReevalAt() == null ? null : s.getLastReevalAt().toString());
                    return m;
                })
                .collect(Collectors.toList());
    }

    private static Set<UUID> parseRepoIds(String raw) {
        Set<UUID> out = new LinkedHashSet<>();
        if (raw == null || raw.isBlank()) return out;
        for (String part : raw.split(",")) {
            String p = part.trim();
            if (p.isBlank()) continue;
            try {
                out.add(UUID.fromString(p));
            } catch (IllegalArgumentException ignored) {
            }
        }
        return out;
    }
}
