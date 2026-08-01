package com.vulnscan.engine.application;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.engine.cnapp.AttackPathRankerService;
import com.vulnscan.engine.cnapp.SecurityGraphService;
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
import java.util.stream.Collectors;

@Service
public class ApplicationService {
    private final ApplicationRepository applicationRepository;
    private final FindingRepository findingRepository;
    private final RepositoryRepository repositoryRepository;
    private final AttackPathRankerService attackPathRankerService;
    private final SecurityGraphService securityGraphService;

    public ApplicationService(ApplicationRepository applicationRepository,
                              FindingRepository findingRepository,
                              RepositoryRepository repositoryRepository,
                              AttackPathRankerService attackPathRankerService,
                              SecurityGraphService securityGraphService) {
        this.applicationRepository = applicationRepository;
        this.findingRepository = findingRepository;
        this.repositoryRepository = repositoryRepository;
        this.attackPathRankerService = attackPathRankerService;
        this.securityGraphService = securityGraphService;
    }

    @Transactional
    public ApplicationEntity create(String name, String owners, List<UUID> repositoryIds) {
        return create(name, owners, repositoryIds, null, null, null);
    }

    @Transactional
    public ApplicationEntity create(String name, String owners, List<UUID> repositoryIds,
                                    UUID tenantId, Integer criticality, String tags) {
        ApplicationEntity e = applicationRepository.findByName(name).orElseGet(ApplicationEntity::new);
        if (e.getId() == null) e.setId(UUID.randomUUID());
        e.setName(name);
        e.setOwners(owners);
        e.setRepositoryIds(repositoryIds.stream().map(UUID::toString).collect(Collectors.joining(",")));
        e.setCreatedAt(Instant.now());
        e.setRiskScore(0);
        if (tenantId != null) e.setTenantId(tenantId);
        if (criticality != null) e.setCriticality(Math.max(1, Math.min(criticality, 5)));
        if (tags != null) e.setTags(tags);
        return applicationRepository.save(e);
    }

    public List<ApplicationEntity> list() {
        return applicationRepository.findAll();
    }

    public Map<String, Object> detail(UUID appId) {
        ApplicationEntity app = applicationRepository.findById(appId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        Set<UUID> repoIds = parseRepoIds(app.getRepositoryIds());
        List<FindingEntity> findings = findingRepository.findAll().stream()
                .filter(f -> f.getRepositoryId() != null && repoIds.contains(f.getRepositoryId()))
                .sorted(Comparator.comparingInt(FindingEntity::getRiskScore).reversed())
                .toList();
        List<FindingEntity> open = findings.stream()
                .filter(f -> f.getStatus() == null || f.getStatus() == FindingStatus.OPEN)
                .toList();

        Map<String, Long> bySeverity = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            bySeverity.put(s.name(), open.stream().filter(f -> f.getSeverity() == s).count());
        }

        List<Map<String, Object>> repos = new ArrayList<>();
        for (UUID rid : repoIds) {
            RepositoryEntity r = repositoryRepository.findById(rid).orElse(null);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", rid.toString());
            row.put("name", r == null ? rid.toString() : r.getName());
            row.put("url", r == null ? null : (r.getHtmlUrl() != null ? r.getHtmlUrl() : r.getCloneUrl()));
            long repoOpen = open.stream().filter(f -> rid.equals(f.getRepositoryId())).count();
            row.put("openFindings", repoOpen);
            repos.add(row);
        }

        List<Map<String, Object>> top = open.stream().limit(25).map(this::findingRow).toList();

        String needle = app.getName() == null ? "" : app.getName().toLowerCase(Locale.ROOT);
        Set<String> ownerHints = new LinkedHashSet<>();
        if (app.getOwners() != null) {
            for (String part : app.getOwners().split("[,;\\s]+")) {
                if (!part.isBlank()) ownerHints.add(part.trim().toLowerCase(Locale.ROOT));
            }
        }
        List<Map<String, Object>> relatedPaths = new ArrayList<>();
        try {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> paths = (List<Map<String, Object>>) attackPathRankerService
                    .rankedPaths(40, null).getOrDefault("paths", List.of());
            for (Map<String, Object> p : paths) {
                if (matchesApp(p, needle, ownerHints)) relatedPaths.add(p);
                if (relatedPaths.size() >= 8) break;
            }
        } catch (Exception ignored) {
        }
        List<Map<String, Object>> relatedIssues = new ArrayList<>();
        try {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> issues = (List<Map<String, Object>>) securityGraphService
                    .issuesQueue(null).getOrDefault("issues", List.of());
            for (Map<String, Object> issue : issues) {
                if (matchesApp(issue, needle, ownerHints)) relatedIssues.add(issue);
                if (relatedIssues.size() >= 12) break;
            }
        } catch (Exception ignored) {
        }

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", app.getId().toString());
        m.put("name", app.getName());
        m.put("owners", app.getOwners());
        m.put("riskScore", app.getRiskScore());
        m.put("criticality", app.getCriticality() == null ? 3 : app.getCriticality());
        m.put("tags", app.getTags());
        m.put("tenantId", app.getTenantId() == null ? null : app.getTenantId().toString());
        m.put("repositoryCount", repoIds.size());
        m.put("openFindings", open.size());
        m.put("totalFindings", findings.size());
        m.put("openCritical", bySeverity.getOrDefault("CRITICAL", 0L));
        m.put("openHigh", bySeverity.getOrDefault("HIGH", 0L));
        m.put("openMedium", bySeverity.getOrDefault("MEDIUM", 0L));
        m.put("openLow", bySeverity.getOrDefault("LOW", 0L));
        m.put("bySeverity", bySeverity);
        m.put("repositories", repos);
        m.put("topFindings", top);
        m.put("cnappPaths", relatedPaths);
        m.put("cnappPathCount", relatedPaths.size());
        m.put("cnappIssues", relatedIssues);
        m.put("cnappIssueCount", relatedIssues.size());
        return m;
    }

    private static boolean matchesApp(Map<String, Object> row, String needle, Set<String> ownerHints) {
        if (needle != null && needle.length() > 1) {
            String blob = String.valueOf(row.getOrDefault("path", ""))
                    + " " + row.getOrDefault("title", "")
                    + " " + row.getOrDefault("rationale", "")
                    + " " + row.getOrDefault("assignee", "");
            if (blob.toLowerCase(Locale.ROOT).contains(needle)) return true;
        }
        Object owners = row.get("owners");
        if (owners instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && ownerHints.contains(o.toString().toLowerCase(Locale.ROOT))) return true;
            }
        }
        Object assignee = row.get("assignee");
        return assignee != null && ownerHints.contains(assignee.toString().toLowerCase(Locale.ROOT));
    }

    @Transactional
    public ApplicationEntity recomputeRisk(UUID appId) {
        ApplicationEntity app = applicationRepository.findById(appId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        Set<UUID> repoIds = parseRepoIds(app.getRepositoryIds());
        if (repoIds.isEmpty()) {
            app.setRiskScore(0);
            return applicationRepository.save(app);
        }
        int score = findingRepository.findAll().stream()
                .filter(f -> f.getRepositoryId() != null && repoIds.contains(f.getRepositoryId()))
                .filter(f -> f.getStatus() == null || f.getStatus() == FindingStatus.OPEN)
                .mapToInt(FindingEntity::getRiskScore)
                .max()
                .orElse(0);
        app.setRiskScore(score);
        return applicationRepository.save(app);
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

    private Map<String, Object> findingRow(FindingEntity f) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", f.getId().toString());
        m.put("title", f.getTitle());
        m.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
        m.put("category", f.getCategory() == null ? null : f.getCategory().name());
        m.put("riskScore", f.getRiskScore());
        m.put("repositoryId", f.getRepositoryId() == null ? null : f.getRepositoryId().toString());
        m.put("location", f.getLocation());
        m.put("cveId", f.getCveId());
        return m;
    }
}
