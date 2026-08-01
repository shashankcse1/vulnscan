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
import com.vulnscan.engine.policy.AnalysisPolicyService;
import com.vulnscan.engine.sbom.CycloneDxGenerator;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.stream.Collectors;

/**
 * Wave 55 — Dependency-Track analysis depth lite: portfolio summary, CVE/component
 * drilldown, app component inventory, metrics, trend, portfolio policy evaluate.
 */
@Service
public class PortfolioAnalysisService {

    private static final int SNAPSHOT_CAP = 60;

    private final ApplicationRepository applicationRepository;
    private final SbomRepository sbomRepository;
    private final FindingRepository findingRepository;
    private final CycloneDxGenerator cycloneDxGenerator;
    private final AnalysisPolicyService analysisPolicyService;
    private final ConcurrentHashMap<UUID, ConcurrentLinkedDeque<Map<String, Object>>> snapshots =
            new ConcurrentHashMap<>();

    public PortfolioAnalysisService(ApplicationRepository applicationRepository,
                                    SbomRepository sbomRepository,
                                    FindingRepository findingRepository,
                                    CycloneDxGenerator cycloneDxGenerator,
                                    AnalysisPolicyService analysisPolicyService) {
        this.applicationRepository = applicationRepository;
        this.sbomRepository = sbomRepository;
        this.findingRepository = findingRepository;
        this.cycloneDxGenerator = cycloneDxGenerator;
        this.analysisPolicyService = analysisPolicyService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> analysisSummary(UUID tenantId) {
        List<ApplicationEntity> apps = visibleApps(tenantId);
        long open = 0;
        long kev = 0;
        long epssHigh = 0;
        long suppressed = 0;
        Set<String> cves = new LinkedHashSet<>();
        Set<String> components = new LinkedHashSet<>();
        int affectedProjects = 0;
        int staleSboms = 0;
        List<Map<String, Object>> topCves = new ArrayList<>();
        Map<String, Long> cveCounts = new LinkedHashMap<>();
        Map<String, Long> bySev = emptySev();

        for (ApplicationEntity app : apps) {
            List<FindingEntity> linked = linkedFindings(app, null);
            boolean hit = false;
            for (FindingEntity f : linked) {
                if (f.getStatus() == FindingStatus.ACCEPTED || f.getStatus() == FindingStatus.FALSE_POSITIVE) {
                    suppressed++;
                    continue;
                }
                if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
                hit = true;
                open++;
                Severity s = f.getSeverity() == null ? Severity.INFO : f.getSeverity();
                bySev.merge(s.name(), 1L, Long::sum);
                if (f.isKev()) kev++;
                if (f.getEpss() != null && f.getEpss() >= 0.5) epssHigh++;
                if (f.getCveId() != null && !f.getCveId().isBlank()) {
                    cves.add(f.getCveId());
                    cveCounts.merge(f.getCveId(), 1L, Long::sum);
                }
                if (f.getPackageName() != null && !f.getPackageName().isBlank()) {
                    components.add(componentKey(f.getPackageName(), f.getPackageVersion()));
                }
            }
            if (hit) affectedProjects++;
            List<SbomEntity> sboms = sbomRepository.findByApplicationId(app.getId());
            Instant newest = sboms.stream().map(SbomEntity::getCreatedAt).filter(t -> t != null)
                    .max(Comparator.naturalOrder()).orElse(null);
            if (newest == null || ChronoUnit.DAYS.between(newest, Instant.now()) > 30) {
                staleSboms++;
            }
        }
        cveCounts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(10)
                .forEach(e -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("cveId", e.getKey());
                    row.put("openFindings", e.getValue());
                    topCves.add(row);
                });

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectCount", apps.size());
        out.put("affectedProjects", affectedProjects);
        out.put("openFindings", open);
        out.put("uniqueCves", cves.size());
        out.put("uniqueComponents", components.size());
        out.put("kev", kev);
        out.put("epssHigh", epssHigh);
        out.put("suppressed", suppressed);
        out.put("staleSbomProjects", staleSboms);
        out.put("bySeverity", bySev);
        out.put("topCves", topCves);
        out.put("cue", "DT analysis summary — portfolio open risk across projects");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> cveImpact(String cveId, UUID tenantId) {
        if (cveId == null || cveId.isBlank()) {
            throw new IllegalArgumentException("cveId required");
        }
        String key = cveId.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> findings = new ArrayList<>();
        Set<String> packages = new LinkedHashSet<>();
        Set<String> projects = new LinkedHashSet<>();
        Map<String, Long> byStatus = new LinkedHashMap<>();
        double maxEpss = 0;
        boolean kev = false;
        Severity worst = Severity.INFO;

        for (ApplicationEntity app : visibleApps(tenantId)) {
            for (FindingEntity f : linkedFindings(app, null)) {
                String cve = f.getCveId() == null ? "" : f.getCveId().trim().toUpperCase(Locale.ROOT);
                if (!key.equals(cve)) continue;
                projects.add(app.getName() == null ? app.getId().toString() : app.getName());
                if (f.getPackageName() != null) {
                    packages.add(componentKey(f.getPackageName(), f.getPackageVersion()));
                }
                String st = f.getStatus() == null ? FindingStatus.OPEN.name() : f.getStatus().name();
                byStatus.merge(st, 1L, Long::sum);
                if (f.isKev()) kev = true;
                if (f.getEpss() != null) maxEpss = Math.max(maxEpss, f.getEpss());
                Severity s = f.getSeverity() == null ? Severity.INFO : f.getSeverity();
                if (s.ordinal() < worst.ordinal()) worst = s;
                if (findings.size() < 50) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("findingId", f.getId().toString());
                    row.put("applicationId", app.getId().toString());
                    row.put("application", app.getName());
                    row.put("severity", s.name());
                    row.put("status", st);
                    row.put("package", componentKey(f.getPackageName(), f.getPackageVersion()));
                    row.put("remediation", f.getRemediation());
                    findings.add(row);
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cveId", key);
        out.put("worstSeverity", worst.name());
        out.put("kev", kev);
        out.put("maxEpss", maxEpss);
        out.put("projectCount", projects.size());
        out.put("projects", projects);
        out.put("components", packages);
        out.put("byStatus", byStatus);
        out.put("findings", findings);
        out.put("cue", "CVE impact across portfolio projects/components");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> componentVulnerabilities(String component, UUID tenantId, int limit) {
        if (component == null || component.isBlank()) {
            throw new IllegalArgumentException("component query required (name or name@version)");
        }
        int cap = Math.max(1, Math.min(limit, 200));
        String needle = component.trim().toLowerCase(Locale.ROOT);
        String nameOnly = needle.contains("@") ? needle.substring(0, needle.indexOf('@')) : needle;
        String verOnly = needle.contains("@") ? needle.substring(needle.indexOf('@') + 1) : null;

        List<Map<String, Object>> items = new ArrayList<>();
        Set<String> apps = new LinkedHashSet<>();
        Set<String> cves = new LinkedHashSet<>();
        Map<String, Long> bySev = emptySev();

        for (ApplicationEntity app : visibleApps(tenantId)) {
            for (FindingEntity f : linkedFindings(app, FindingStatus.OPEN)) {
                String pkg = f.getPackageName() == null ? "" : f.getPackageName().toLowerCase(Locale.ROOT);
                String ver = f.getPackageVersion() == null ? "" : f.getPackageVersion().toLowerCase(Locale.ROOT);
                if (pkg.isBlank()) continue;
                boolean match = pkg.equals(nameOnly) || pkg.contains(nameOnly)
                        || componentKey(pkg, ver).equals(needle);
                if (verOnly != null && !verOnly.isBlank() && !ver.equals(verOnly)) match = false;
                if (!match) continue;
                apps.add(app.getName() == null ? app.getId().toString() : app.getName());
                if (f.getCveId() != null) cves.add(f.getCveId());
                Severity s = f.getSeverity() == null ? Severity.INFO : f.getSeverity();
                bySev.merge(s.name(), 1L, Long::sum);
                if (items.size() < cap) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("findingId", f.getId().toString());
                    row.put("applicationId", app.getId().toString());
                    row.put("application", app.getName());
                    row.put("cveId", f.getCveId());
                    row.put("severity", s.name());
                    row.put("epss", f.getEpss());
                    row.put("kev", f.isKev());
                    row.put("package", componentKey(f.getPackageName(), f.getPackageVersion()));
                    items.add(row);
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("component", component.trim());
        out.put("count", items.size());
        out.put("uniqueCves", cves.size());
        out.put("affectedProjects", apps.size());
        out.put("projects", apps);
        out.put("bySeverity", bySev);
        out.put("findings", items);
        out.put("cue", "Component vulnerability drilldown across portfolio");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> applicationComponents(UUID applicationId, int limit) {
        ApplicationEntity app = applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        int cap = Math.max(1, Math.min(limit, 500));
        Map<String, Map<String, Object>> byKey = new LinkedHashMap<>();

        for (SbomEntity sbom : sbomRepository.findByApplicationId(app.getId())) {
            try {
                Map<String, String> comps = cycloneDxGenerator.extractComponents(sbom.getContent());
                for (Map.Entry<String, String> e : comps.entrySet()) {
                    String key = componentKey(e.getKey(), e.getValue());
                    Map<String, Object> row = byKey.computeIfAbsent(key, k -> {
                        Map<String, Object> m = new LinkedHashMap<>();
                        m.put("name", e.getKey());
                        m.put("version", e.getValue());
                        m.put("componentKey", key);
                        m.put("openVulns", 0L);
                        m.put("critical", 0L);
                        m.put("high", 0L);
                        m.put("cves", new LinkedHashSet<String>());
                        m.put("sbomIds", new ArrayList<String>());
                        return m;
                    });
                    @SuppressWarnings("unchecked")
                    List<String> sbomIds = (List<String>) row.get("sbomIds");
                    if (sbom.getId() != null && !sbomIds.contains(sbom.getId().toString())) {
                        sbomIds.add(sbom.getId().toString());
                    }
                }
            } catch (Exception ignored) {
            }
        }

        for (FindingEntity f : linkedFindings(app, FindingStatus.OPEN)) {
            if (f.getPackageName() == null || f.getPackageName().isBlank()) continue;
            String key = componentKey(f.getPackageName(), f.getPackageVersion());
            Map<String, Object> row = byKey.computeIfAbsent(key, k -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("name", f.getPackageName());
                m.put("version", f.getPackageVersion());
                m.put("componentKey", key);
                m.put("openVulns", 0L);
                m.put("critical", 0L);
                m.put("high", 0L);
                m.put("cves", new LinkedHashSet<String>());
                m.put("sbomIds", new ArrayList<String>());
                return m;
            });
            row.put("openVulns", ((Number) row.get("openVulns")).longValue() + 1);
            Severity s = f.getSeverity() == null ? Severity.INFO : f.getSeverity();
            if (s == Severity.CRITICAL) row.put("critical", ((Number) row.get("critical")).longValue() + 1);
            if (s == Severity.HIGH) row.put("high", ((Number) row.get("high")).longValue() + 1);
            if (f.getCveId() != null) {
                @SuppressWarnings("unchecked")
                Set<String> cves = (Set<String>) row.get("cves");
                cves.add(f.getCveId());
            }
        }

        List<Map<String, Object>> components = byKey.values().stream()
                .sorted(Comparator.comparingLong((Map<String, Object> m) ->
                        ((Number) m.get("openVulns")).longValue()).reversed())
                .limit(cap)
                .map(m -> {
                    Map<String, Object> copy = new LinkedHashMap<>(m);
                    @SuppressWarnings("unchecked")
                    Set<String> cves = (Set<String>) copy.get("cves");
                    copy.put("cves", new ArrayList<>(cves));
                    copy.put("cveCount", cves.size());
                    return copy;
                })
                .collect(Collectors.toList());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", app.getId().toString());
        out.put("name", app.getName());
        out.put("count", components.size());
        out.put("components", components);
        out.put("cue", "Application component inventory with open vuln counts");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> vulnerabilityMetrics(UUID applicationId) {
        ApplicationEntity app = applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        Map<String, Long> bySev = emptySev();
        Map<String, Long> byStatus = new LinkedHashMap<>();
        long open = 0;
        long kev = 0;
        long epssHigh = 0;
        long withCve = 0;
        Set<String> packages = new LinkedHashSet<>();
        Set<String> cves = new LinkedHashSet<>();
        for (FindingEntity f : linkedFindings(app, null)) {
            String st = f.getStatus() == null ? FindingStatus.OPEN.name() : f.getStatus().name();
            byStatus.merge(st, 1L, Long::sum);
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            open++;
            Severity s = f.getSeverity() == null ? Severity.INFO : f.getSeverity();
            bySev.merge(s.name(), 1L, Long::sum);
            if (f.isKev()) kev++;
            if (f.getEpss() != null && f.getEpss() >= 0.5) epssHigh++;
            if (f.getCveId() != null && !f.getCveId().isBlank()) {
                withCve++;
                cves.add(f.getCveId());
            }
            if (f.getPackageName() != null) {
                packages.add(componentKey(f.getPackageName(), f.getPackageVersion()));
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", app.getId().toString());
        out.put("name", app.getName());
        out.put("openFindings", open);
        out.put("uniqueCves", cves.size());
        out.put("uniqueComponents", packages.size());
        out.put("withCve", withCve);
        out.put("kev", kev);
        out.put("epssHigh", epssHigh);
        out.put("bySeverity", bySev);
        out.put("byStatus", byStatus);
        out.put("cue", "DT-style project vulnerability metrics (severity/status/KEV/EPSS)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> vulnerabilityTrend(UUID applicationId, int days) {
        ApplicationEntity app = applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        int window = Math.max(1, Math.min(days, 90));
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        Map<String, Map<String, Long>> series = new LinkedHashMap<>();
        for (int i = window - 1; i >= 0; i--) {
            String day = today.minusDays(i).toString();
            Map<String, Long> bucket = new LinkedHashMap<>();
            bucket.put("open", 0L);
            bucket.put("critical", 0L);
            bucket.put("high", 0L);
            bucket.put("fixed", 0L);
            series.put(day, bucket);
        }
        Instant cutoff = today.minusDays(window - 1L).atStartOfDay().toInstant(ZoneOffset.UTC);
        for (FindingEntity f : linkedFindings(app, null)) {
            Instant seen = f.getFirstSeen() == null ? f.getLastSeen() : f.getFirstSeen();
            if (seen == null || seen.isBefore(cutoff)) continue;
            String day = LocalDate.ofInstant(seen, ZoneOffset.UTC).toString();
            Map<String, Long> bucket = series.get(day);
            if (bucket == null) continue;
            if (f.getStatus() == FindingStatus.FIXED) {
                bucket.merge("fixed", 1L, Long::sum);
            } else if (f.getStatus() == null || f.getStatus() == FindingStatus.OPEN) {
                bucket.merge("open", 1L, Long::sum);
                Severity s = f.getSeverity() == null ? Severity.INFO : f.getSeverity();
                if (s == Severity.CRITICAL) bucket.merge("critical", 1L, Long::sum);
                if (s == Severity.HIGH) bucket.merge("high", 1L, Long::sum);
            }
        }
        List<Map<String, Object>> points = new ArrayList<>();
        for (Map.Entry<String, Map<String, Long>> e : series.entrySet()) {
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("date", e.getKey());
            p.putAll(e.getValue());
            points.add(p);
        }
        List<Map<String, Object>> snaps = new ArrayList<>();
        ConcurrentLinkedDeque<Map<String, Object>> ring = snapshots.get(applicationId);
        if (ring != null) {
            for (Map<String, Object> s : ring) {
                snaps.add(s);
                if (snaps.size() >= window) break;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", app.getId().toString());
        out.put("name", app.getName());
        out.put("days", window);
        out.put("points", points);
        out.put("snapshots", snaps);
        out.put("cue", "Vulnerability trend from finding firstSeen + optional snapshots");
        return out;
    }

    public Map<String, Object> captureSnapshot(UUID applicationId, String actor) {
        Map<String, Object> metrics = vulnerabilityMetrics(applicationId);
        Map<String, Object> snap = new LinkedHashMap<>();
        snap.put("at", Instant.now().toString());
        snap.put("actor", actor);
        snap.put("openFindings", metrics.get("openFindings"));
        snap.put("critical", ((Map<?, ?>) metrics.get("bySeverity")).get("CRITICAL"));
        snap.put("high", ((Map<?, ?>) metrics.get("bySeverity")).get("HIGH"));
        snap.put("kev", metrics.get("kev"));
        ConcurrentLinkedDeque<Map<String, Object>> ring =
                snapshots.computeIfAbsent(applicationId, id -> new ConcurrentLinkedDeque<>());
        ring.addFirst(snap);
        while (ring.size() > SNAPSHOT_CAP) ring.removeLast();
        Map<String, Object> out = new LinkedHashMap<>(snap);
        out.put("applicationId", applicationId.toString());
        out.put("snapshotCount", ring.size());
        out.put("cue", "Captured in-memory vuln snapshot for trend overlay");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evaluatePortfolio(UUID tenantId, Map<String, Object> body) {
        UUID applicationId = null;
        if (body != null && body.get("applicationId") != null) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
        }
        List<ApplicationEntity> apps = applicationId == null
                ? visibleApps(tenantId)
                : List.of(applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found")));
        List<Map<String, Object>> projects = new ArrayList<>();
        int passed = 0;
        int failed = 0;
        for (ApplicationEntity app : apps) {
            List<FindingEntity> open = linkedFindings(app, FindingStatus.OPEN);
            Map<String, Object> ctx = new LinkedHashMap<>();
            ctx.put("applicationId", app.getId().toString());
            Map<String, Object> ev = analysisPolicyService.evaluate(open, tenantId, ctx);
            boolean ok = Boolean.TRUE.equals(ev.get("passed"));
            if (ok) passed++;
            else failed++;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("applicationId", app.getId().toString());
            row.put("name", app.getName());
            row.put("passed", ok);
            row.put("openFindings", open.size());
            row.put("violations", ev.get("violations"));
            row.put("critical", ev.get("critical"));
            row.put("high", ev.get("high"));
            row.put("sbomStale", ev.get("sbomStale"));
            projects.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("passed", failed == 0);
        out.put("projectCount", projects.size());
        out.put("passedCount", passed);
        out.put("failedCount", failed);
        out.put("projects", projects);
        out.put("cue", "Analysis policy evaluated across portfolio projects (open findings)");
        return out;
    }

    private List<ApplicationEntity> visibleApps(UUID tenantId) {
        return applicationRepository.findAll().stream()
                .filter(a -> tenantId == null || tenantId.equals(a.getTenantId()) || a.getTenantId() == null)
                .toList();
    }

    private List<FindingEntity> linkedFindings(ApplicationEntity app, FindingStatus onlyStatus) {
        Set<UUID> repoIds = parseRepoIds(app.getRepositoryIds());
        Set<String> sbomTargets = sbomRepository.findByApplicationId(app.getId()).stream()
                .map(SbomEntity::getTarget)
                .filter(t -> t != null && !t.isBlank())
                .collect(Collectors.toCollection(LinkedHashSet::new));
        String appName = app.getName() == null ? "" : app.getName();
        List<FindingEntity> out = new ArrayList<>();
        for (FindingEntity f : findingRepository.findAll()) {
            if (onlyStatus != null && f.getStatus() != onlyStatus) continue;
            if (!isLinked(f, repoIds, sbomTargets, appName)) continue;
            out.add(f);
        }
        return out;
    }

    private static boolean isLinked(FindingEntity f, Set<UUID> repoIds, Set<String> sbomTargets, String appName) {
        if (f.getRepositoryId() != null && repoIds.contains(f.getRepositoryId())) return true;
        try {
            ScanJobEntity job = f.getScanJob();
            String target = job == null ? null : job.getTarget();
            if (target != null) {
                if (!appName.isBlank() && target.contains(appName)) return true;
                if (sbomTargets.contains(target)) return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private static Map<String, Long> emptySev() {
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        for (Severity s : Severity.values()) bySeverity.put(s.name(), 0L);
        return bySeverity;
    }

    private static String componentKey(String name, String version) {
        String n = name == null ? "" : name.trim();
        String v = version == null || version.isBlank() ? "?" : version.trim();
        return n + "@" + v;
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
