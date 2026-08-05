package com.vulnscan.engine.ci;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.SecurityHotspotEntity;
import com.vulnscan.core.entity.SonarIssueEntity;
import com.vulnscan.core.entity.SonarSdProjectEntity;
import com.vulnscan.core.entity.SonarSdRollupSnapshotEntity;
import com.vulnscan.core.entity.SonarSdSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.SecurityHotspotRepository;
import com.vulnscan.core.repository.SonarIssueRepository;
import com.vulnscan.core.repository.SonarSdProjectRepository;
import com.vulnscan.core.repository.SonarSdRollupSnapshotRepository;
import com.vulnscan.core.repository.SonarSdSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wave 102 — Sonar Hotspots + Issues Security Dashboard rollups lite.
 * Aggregates Wave 72/74 inboxes into project dashboards — not SonarQube Hotspots/Issues SaaS.
 */
@Service
public class SonarSecurityDashboardService {

    private final SonarSdProjectRepository projectRepository;
    private final SonarSdRollupSnapshotRepository snapshotRepository;
    private final SonarSdSyncRunRepository runRepository;
    private final SecurityHotspotRepository hotspotRepository;
    private final SonarIssueRepository issueRepository;
    private final ApplicationRepository applicationRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public SonarSecurityDashboardService(SonarSdProjectRepository projectRepository,
                                         SonarSdRollupSnapshotRepository snapshotRepository,
                                         SonarSdSyncRunRepository runRepository,
                                         SecurityHotspotRepository hotspotRepository,
                                         SonarIssueRepository issueRepository,
                                         ApplicationRepository applicationRepository,
                                         AuditService auditService) {
        this.projectRepository = projectRepository;
        this.snapshotRepository = snapshotRepository;
        this.runRepository = runRepository;
        this.hotspotRepository = hotspotRepository;
        this.issueRepository = issueRepository;
        this.applicationRepository = applicationRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<SonarSdProjectEntity> projects = projectsFor(tenantId);
        long hotspotToReview = 0;
        long hotspotReviewed = 0;
        long issueOpen = 0;
        long issueResolved = 0;
        long blocker = 0;
        long critical = 0;
        Map<String, Long> byHotspotStatus = new LinkedHashMap<>();
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        Map<String, Long> byIssueType = new LinkedHashMap<>();
        for (SonarSdProjectEntity p : projects) {
            hotspotToReview += p.getHotspotToReview();
            hotspotReviewed += p.getHotspotReviewed();
            issueOpen += p.getIssueOpen();
            issueResolved += p.getIssueResolved();
            blocker += p.getBlockerCount();
            critical += p.getCriticalCount();
            mergeCounts(byHotspotStatus, p.getByHotspotStatusJson());
            mergeCounts(bySeverity, p.getBySeverityJson());
            mergeCounts(byIssueType, p.getByIssueTypeJson());
        }
        if (projects.isEmpty()) {
            for (SecurityHotspotEntity h : hotspotRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
                String st = norm(h.getStatus(), "TO_REVIEW");
                byHotspotStatus.merge(st, 1L, Long::sum);
                if ("TO_REVIEW".equals(st)) hotspotToReview++;
                else hotspotReviewed++;
            }
            for (SonarIssueEntity i : issueRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
                String sev = norm(i.getSeverity(), "UNKNOWN");
                String type = norm(i.getIssueType(), "UNKNOWN");
                String st = norm(i.getStatus(), "OPEN");
                bySeverity.merge(sev, 1L, Long::sum);
                byIssueType.merge(type, 1L, Long::sum);
                if (isIssueOpen(st)) issueOpen++;
                else issueResolved++;
                if ("BLOCKER".equals(sev)) blocker++;
                if ("CRITICAL".equals(sev)) critical++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projects", projects.size());
        out.put("bound", projectRepository.countByApplicationIdIsNotNull());
        out.put("hotspotToReview", hotspotToReview);
        out.put("hotspotReviewed", hotspotReviewed);
        out.put("issueOpen", issueOpen);
        out.put("issueResolved", issueResolved);
        out.put("blocker", blocker);
        out.put("critical", critical);
        out.put("byHotspotStatus", byHotspotStatus);
        out.put("bySeverity", bySeverity);
        out.put("byIssueType", byIssueType);
        out.put("cue", "Sonar Security Dashboard summary lite (Wave 102) — not Hotspots/Issues SaaS");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listProjects(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.min(Math.max(limit, 1), 200);
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SonarSdProjectEntity p : projectsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = p.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null && !p.getProjectKey().toLowerCase(Locale.ROOT).contains(needle)) continue;
            items.add(projectView(p));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Sonar SD project rollups — derived from Wave 72/74 inboxes");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> rollups(UUID tenantId, String dimension, String projectKey) {
        String dim = dimension == null || dimension.isBlank() ? "severity" : dimension.trim().toLowerCase(Locale.ROOT);
        String pk = projectKey == null || projectKey.isBlank() ? null : projectKey.trim();
        Map<String, Long> buckets = new LinkedHashMap<>();

        if (dim.startsWith("hotspot") || "status".equals(dim) || "category".equals(dim) || "probability".equals(dim)) {
            for (SecurityHotspotEntity h : hotspotRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
                if (pk != null && !pk.equalsIgnoreCase(h.getProjectKey())) continue;
                String bucket = switch (dim) {
                    case "category", "hotspot_category" -> norm(h.getSecurityCategory(), "UNKNOWN");
                    case "probability", "hotspot_probability" -> norm(h.getVulnerabilityProbability(), "UNKNOWN");
                    case "project" -> h.getProjectKey() == null ? "UNKNOWN" : h.getProjectKey();
                    default -> norm(h.getStatus(), "TO_REVIEW");
                };
                buckets.merge(bucket, 1L, Long::sum);
            }
        } else {
            for (SonarIssueEntity i : issueRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
                if (pk != null && !pk.equalsIgnoreCase(i.getProjectKey())) continue;
                String bucket = switch (dim) {
                    case "type", "issuetype", "issue_type" -> norm(i.getIssueType(), "UNKNOWN");
                    case "issuestatus", "issue_status" -> norm(i.getStatus(), "OPEN");
                    case "project" -> i.getProjectKey() == null ? "UNKNOWN" : i.getProjectKey();
                    default -> norm(i.getSeverity(), "UNKNOWN");
                };
                buckets.merge(bucket, 1L, Long::sum);
            }
        }

        List<Map<String, Object>> items = buckets.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .map(e -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("bucket", e.getKey());
                    row.put("count", e.getValue());
                    return row;
                })
                .toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dimension", dim);
        out.put("projectKey", pk);
        out.put("count", items.size());
        out.put("items", items);
        out.put("total", items.stream().mapToLong(i -> ((Number) i.get("count")).longValue()).sum());
        out.put("cue", "Live rollup over Wave 72/74 inboxes — Sonar Hotspots/Issues SaaS still deferred");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, List<SecurityHotspotEntity>> hotspotsByProject = hotspotRepository
                .findAllByOrderByUpdatedAtDescCreatedAtDesc().stream()
                .filter(h -> h.getProjectKey() != null && !h.getProjectKey().isBlank())
                .collect(Collectors.groupingBy(SecurityHotspotEntity::getProjectKey));
        Map<String, List<SonarIssueEntity>> issuesByProject = issueRepository
                .findAllByOrderByUpdatedAtDescCreatedAtDesc().stream()
                .filter(i -> i.getProjectKey() != null && !i.getProjectKey().isBlank())
                .collect(Collectors.groupingBy(SonarIssueEntity::getProjectKey));

        java.util.LinkedHashSet<String> keys = new java.util.LinkedHashSet<>();
        keys.addAll(hotspotsByProject.keySet());
        keys.addAll(issuesByProject.keySet());
        if (forceSeed && keys.isEmpty()) {
            keys.addAll(List.of("acme/demo", "acme/payments-api", "widgets/ui"));
        }

        int upserted = 0;
        int snapshots = 0;
        Instant now = Instant.now();
        UUID runId = UUID.randomUUID();
        List<Map<String, Object>> planned = new ArrayList<>();

        for (String key : keys) {
            Counts c = computeCounts(
                    hotspotsByProject.getOrDefault(key, List.of()),
                    issuesByProject.getOrDefault(key, List.of()));
            if (c.isEmpty() && forceSeed) c = seedCounts(key);
            Map<String, Object> plan = new LinkedHashMap<>();
            plan.put("projectKey", key);
            plan.put("hotspotToReview", c.hotspotToReview);
            plan.put("issueOpen", c.issueOpen);
            planned.add(plan);
            if (dryRun) continue;

            SonarSdProjectEntity p = projectRepository.findByTenantIdAndProjectKey(tenantId, key)
                    .or(() -> projectRepository.findByProjectKey(key))
                    .orElseGet(SonarSdProjectEntity::new);
            if (p.getId() == null) {
                p.setId(UUID.randomUUID());
                p.setCreatedAt(now);
                p.setTenantId(tenantId);
                p.setProjectKey(key);
            }
            p.setHotspotToReview(c.hotspotToReview);
            p.setHotspotReviewed(c.hotspotReviewed);
            p.setIssueOpen(c.issueOpen);
            p.setIssueResolved(c.issueResolved);
            p.setBlockerCount(c.blocker);
            p.setCriticalCount(c.critical);
            p.setMajorCount(c.major);
            p.setByHotspotStatusJson(toJson(c.byHotspotStatus));
            p.setByCategoryJson(toJson(c.byCategory));
            p.setByProbabilityJson(toJson(c.byProbability));
            p.setByIssueTypeJson(toJson(c.byIssueType));
            p.setBySeverityJson(toJson(c.bySeverity));
            p.setByIssueStatusJson(toJson(c.byIssueStatus));
            p.setSource(forceSeed && hotspotsByProject.isEmpty() && issuesByProject.isEmpty() ? "SEED" : "DERIVED");
            p.setLastSyncedAt(now);
            p.setUpdatedAt(now);
            projectRepository.save(p);
            upserted++;
        }

        if (!dryRun) {
            snapshots = persistSnapshots(tenantId, runId, now);
        }

        String mode = forceSeed ? "dashboard-forceSeed" : "dashboard-derived";
        if (!dryRun) {
            SonarSdSyncRunEntity run = new SonarSdSyncRunEntity();
            run.setId(runId);
            run.setTenantId(tenantId);
            run.setMode(mode);
            run.setDryRun(false);
            run.setUpserted(upserted);
            run.setProjectsSeen(keys.size());
            run.setSnapshots(snapshots);
            run.setDetail("projects=" + keys.size());
            run.setActor(actor);
            run.setCreatedAt(now);
            runRepository.save(run);
            auditService.record("SONAR_SD_SYNC", actor, "SonarSdProject", runId.toString(),
                    "upserted=" + upserted + " projects=" + keys.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", mode);
        out.put("dryRun", dryRun);
        out.put("upserted", dryRun ? planned.size() : upserted);
        out.put("projectsSeen", keys.size());
        out.put("snapshots", dryRun ? 0 : snapshots);
        out.put("syncRunId", dryRun ? null : runId.toString());
        out.put("planned", planned.size() > 20 ? planned.subList(0, 20) : planned);
        out.put("cue", "Synced Sonar Security Dashboard rollups from Wave 72/74 inboxes (not Hotspots/Issues SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID projectId, Map<String, Object> body, String actor) {
        SonarSdProjectEntity p = projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("Dashboard project not found"));
        UUID applicationId = parseUuid(str(body, "applicationId"));
        boolean autoCreate = body != null && Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        if (applicationId == null && autoCreate) {
            ApplicationEntity app = new ApplicationEntity();
            app.setId(UUID.randomUUID());
            String name = p.getProjectKey().contains("/")
                    ? p.getProjectKey().substring(p.getProjectKey().lastIndexOf('/') + 1)
                    : p.getProjectKey();
            app.setName(name);
            app.setVersion("1.0.0");
            app.setCriticality(2);
            app.setCreatedAt(Instant.now());
            app.setOwners("sonar-sd");
            applicationRepository.save(app);
            applicationId = app.getId();
        }
        if (applicationId == null) throw new IllegalArgumentException("applicationId is required (or autoCreate=true)");
        if (applicationRepository.findById(applicationId).isEmpty()) {
            throw new IllegalArgumentException("Application not found");
        }
        p.setApplicationId(applicationId);
        p.setUpdatedAt(Instant.now());
        projectRepository.save(p);
        auditService.record("SONAR_SD_BIND", actor, "SonarSdProject", p.getId().toString(),
                "app=" + applicationId);
        Map<String, Object> out = projectView(p);
        out.put("bound", true);
        out.put("cue", "Sonar SD project bound to local application");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId, String format, int limit) {
        int lim = Math.min(Math.max(limit, 1), 500);
        List<SonarSdProjectEntity> rows = projectsFor(tenantId);
        if (rows.size() > lim) rows = rows.subList(0, lim);
        String fmt = format == null ? "json" : format.trim().toLowerCase(Locale.ROOT);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", fmt);
        out.put("count", rows.size());
        if ("csv".equals(fmt)) {
            StringBuilder sb = new StringBuilder(
                    "id,projectKey,hotspotToReview,hotspotReviewed,issueOpen,issueResolved,blocker,critical,major,applicationId,source\n");
            for (SonarSdProjectEntity p : rows) {
                sb.append(p.getId()).append(',')
                        .append(csv(p.getProjectKey())).append(',')
                        .append(p.getHotspotToReview()).append(',')
                        .append(p.getHotspotReviewed()).append(',')
                        .append(p.getIssueOpen()).append(',')
                        .append(p.getIssueResolved()).append(',')
                        .append(p.getBlockerCount()).append(',')
                        .append(p.getCriticalCount()).append(',')
                        .append(p.getMajorCount()).append(',')
                        .append(p.getApplicationId() == null ? "" : p.getApplicationId()).append(',')
                        .append(csv(p.getSource())).append('\n');
            }
            out.put("csv", sb.toString());
        } else {
            out.put("items", rows.stream().map(this::projectView).toList());
        }
        out.put("cue", "Sonar Security Dashboard export — not Sonar Hotspots/Issues SaaS dump");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> runs(int limit) {
        int lim = Math.min(Math.max(limit, 1), 50);
        List<SonarSdSyncRunEntity> rows = runRepository.findTop50ByOrderByCreatedAtDesc();
        if (rows.size() > lim) rows = rows.subList(0, lim);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SonarSdSyncRunEntity r : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("projectsSeen", r.getProjectsSeen());
            m.put("snapshots", r.getSnapshots());
            m.put("actor", r.getActor());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            items.add(m);
        }
        return Map.of("count", items.size(), "items", items, "cue", "Sonar Security Dashboard sync runs");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> snapshots(UUID syncRunId, int limit) {
        int lim = Math.min(Math.max(limit, 1), 200);
        List<SonarSdRollupSnapshotEntity> rows = syncRunId == null
                ? snapshotRepository.findTop200ByOrderByCapturedAtDesc()
                : snapshotRepository.findBySyncRunIdOrderByDimensionAscBucketAsc(syncRunId);
        if (rows.size() > lim) rows = rows.subList(0, lim);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SonarSdRollupSnapshotEntity s : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", s.getId().toString());
            m.put("scopeKey", s.getScopeKey());
            m.put("dimension", s.getDimension());
            m.put("bucket", s.getBucket());
            m.put("count", s.getCount());
            m.put("syncRunId", s.getSyncRunId() == null ? null : s.getSyncRunId().toString());
            m.put("capturedAt", s.getCapturedAt() == null ? null : s.getCapturedAt().toString());
            items.add(m);
        }
        return Map.of("count", items.size(), "items", items, "cue", "Sonar SD rollup snapshots");
    }

    private int persistSnapshots(UUID tenantId, UUID runId, Instant now) {
        int n = 0;
        n += saveDimSnapshots(tenantId, "all", "status", rollups(tenantId, "status", null), runId, now);
        n += saveDimSnapshots(tenantId, "all", "severity", rollups(tenantId, "severity", null), runId, now);
        n += saveDimSnapshots(tenantId, "all", "type", rollups(tenantId, "type", null), runId, now);
        n += saveDimSnapshots(tenantId, "all", "category", rollups(tenantId, "category", null), runId, now);
        return n;
    }

    private int saveDimSnapshots(UUID tenantId, String scope, String dim, Map<String, Object> rollup,
                                 UUID runId, Instant now) {
        Object itemsObj = rollup.get("items");
        if (!(itemsObj instanceof List<?> items)) return 0;
        int n = 0;
        for (Object o : items) {
            if (!(o instanceof Map<?, ?> m)) continue;
            SonarSdRollupSnapshotEntity s = new SonarSdRollupSnapshotEntity();
            s.setId(UUID.randomUUID());
            s.setTenantId(tenantId);
            s.setScopeKey(scope);
            s.setDimension(dim);
            s.setBucket(String.valueOf(m.get("bucket")));
            s.setCount(((Number) m.get("count")).intValue());
            s.setSyncRunId(runId);
            s.setCapturedAt(now);
            snapshotRepository.save(s);
            n++;
        }
        return n;
    }

    private List<SonarSdProjectEntity> projectsFor(UUID tenantId) {
        if (tenantId == null) {
            return projectRepository.findAllByOrderByHotspotToReviewDescIssueOpenDescProjectKeyAsc();
        }
        List<SonarSdProjectEntity> scoped =
                projectRepository.findByTenantIdOrderByHotspotToReviewDescIssueOpenDescProjectKeyAsc(tenantId);
        return scoped.isEmpty()
                ? projectRepository.findAllByOrderByHotspotToReviewDescIssueOpenDescProjectKeyAsc()
                : scoped;
    }

    private Map<String, Object> projectView(SonarSdProjectEntity p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId().toString());
        m.put("projectKey", p.getProjectKey());
        m.put("applicationId", p.getApplicationId() == null ? null : p.getApplicationId().toString());
        m.put("hotspotToReview", p.getHotspotToReview());
        m.put("hotspotReviewed", p.getHotspotReviewed());
        m.put("issueOpen", p.getIssueOpen());
        m.put("issueResolved", p.getIssueResolved());
        m.put("blockerCount", p.getBlockerCount());
        m.put("criticalCount", p.getCriticalCount());
        m.put("majorCount", p.getMajorCount());
        m.put("byHotspotStatus", parseJsonMap(p.getByHotspotStatusJson()));
        m.put("byCategory", parseJsonMap(p.getByCategoryJson()));
        m.put("byProbability", parseJsonMap(p.getByProbabilityJson()));
        m.put("byIssueType", parseJsonMap(p.getByIssueTypeJson()));
        m.put("bySeverity", parseJsonMap(p.getBySeverityJson()));
        m.put("byIssueStatus", parseJsonMap(p.getByIssueStatusJson()));
        m.put("source", p.getSource());
        m.put("lastSyncedAt", p.getLastSyncedAt() == null ? null : p.getLastSyncedAt().toString());
        return m;
    }

    private static Counts computeCounts(List<SecurityHotspotEntity> hotspots, List<SonarIssueEntity> issues) {
        Counts c = new Counts();
        for (SecurityHotspotEntity h : hotspots) {
            String st = norm(h.getStatus(), "TO_REVIEW");
            String cat = norm(h.getSecurityCategory(), "UNKNOWN");
            String prob = norm(h.getVulnerabilityProbability(), "UNKNOWN");
            c.byHotspotStatus.merge(st, 1, Integer::sum);
            c.byCategory.merge(cat, 1, Integer::sum);
            c.byProbability.merge(prob, 1, Integer::sum);
            if ("TO_REVIEW".equals(st)) c.hotspotToReview++;
            else c.hotspotReviewed++;
        }
        for (SonarIssueEntity i : issues) {
            String sev = norm(i.getSeverity(), "UNKNOWN");
            String type = norm(i.getIssueType(), "UNKNOWN");
            String st = norm(i.getStatus(), "OPEN");
            c.bySeverity.merge(sev, 1, Integer::sum);
            c.byIssueType.merge(type, 1, Integer::sum);
            c.byIssueStatus.merge(st, 1, Integer::sum);
            if (isIssueOpen(st)) c.issueOpen++;
            else c.issueResolved++;
            switch (sev) {
                case "BLOCKER" -> c.blocker++;
                case "CRITICAL" -> c.critical++;
                case "MAJOR" -> c.major++;
                default -> { }
            }
        }
        return c;
    }

    private static Counts seedCounts(String key) {
        Counts c = new Counts();
        int h = Math.abs(key.hashCode());
        c.hotspotToReview = 2 + (h % 4);
        c.hotspotReviewed = 1 + (h % 3);
        c.issueOpen = 3 + (h % 5);
        c.issueResolved = 1 + (h % 2);
        c.blocker = 1 + (h % 2);
        c.critical = 1 + (h % 3);
        c.major = 2 + (h % 4);
        c.byHotspotStatus.put("TO_REVIEW", c.hotspotToReview);
        c.byHotspotStatus.put("REVIEWED", c.hotspotReviewed);
        c.byCategory.put("sql-injection", c.hotspotToReview);
        c.byCategory.put("xss", c.hotspotReviewed);
        c.byProbability.put("HIGH", c.hotspotToReview);
        c.byProbability.put("MEDIUM", c.hotspotReviewed);
        c.bySeverity.put("BLOCKER", c.blocker);
        c.bySeverity.put("CRITICAL", c.critical);
        c.bySeverity.put("MAJOR", c.major);
        c.byIssueType.put("VULNERABILITY", c.blocker + c.critical);
        c.byIssueType.put("BUG", c.major);
        c.byIssueType.put("CODE_SMELL", c.issueResolved);
        c.byIssueStatus.put("OPEN", c.issueOpen);
        c.byIssueStatus.put("RESOLVED", c.issueResolved);
        return c;
    }

    private void mergeCounts(Map<String, Long> target, String json) {
        for (Map.Entry<String, Integer> e : parseJsonMap(json).entrySet()) {
            target.merge(e.getKey(), e.getValue().longValue(), Long::sum);
        }
    }

    private String toJson(Map<String, Integer> map) {
        try {
            return mapper.writeValueAsString(map == null ? Map.of() : map);
        } catch (Exception ex) {
            return "{}";
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Integer> parseJsonMap(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            Object parsed = mapper.readValue(json, Object.class);
            if (parsed instanceof Map<?, ?> m) {
                Map<String, Integer> out = new LinkedHashMap<>();
                for (Map.Entry<?, ?> e : m.entrySet()) {
                    out.put(String.valueOf(e.getKey()), ((Number) e.getValue()).intValue());
                }
                return out;
            }
        } catch (Exception ignored) {
        }
        return Map.of();
    }

    private static boolean isIssueOpen(String status) {
        return "OPEN".equals(status) || "CONFIRMED".equals(status) || "REOPENED".equals(status);
    }

    private static String norm(String v, String fallback) {
        if (v == null || v.isBlank()) return fallback;
        return v.trim().toUpperCase(Locale.ROOT).replace(' ', '_');
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String v = String.valueOf(body.get(key)).trim();
        return v.isEmpty() || "null".equals(v) ? null : v;
    }

    private static UUID parseUuid(String s) {
        if (s == null || s.isBlank()) return null;
        try {
            return UUID.fromString(s);
        } catch (Exception ex) {
            return null;
        }
    }

    private static String csv(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    private static final class Counts {
        int hotspotToReview;
        int hotspotReviewed;
        int issueOpen;
        int issueResolved;
        int blocker;
        int critical;
        int major;
        Map<String, Integer> byHotspotStatus = new LinkedHashMap<>();
        Map<String, Integer> byCategory = new LinkedHashMap<>();
        Map<String, Integer> byProbability = new LinkedHashMap<>();
        Map<String, Integer> byIssueType = new LinkedHashMap<>();
        Map<String, Integer> bySeverity = new LinkedHashMap<>();
        Map<String, Integer> byIssueStatus = new LinkedHashMap<>();

        boolean isEmpty() {
            return hotspotToReview == 0 && hotspotReviewed == 0 && issueOpen == 0 && issueResolved == 0;
        }
    }
}
