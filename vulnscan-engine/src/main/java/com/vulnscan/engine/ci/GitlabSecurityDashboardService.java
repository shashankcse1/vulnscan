package com.vulnscan.engine.ci;

import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.GitlabSdProjectEntity;
import com.vulnscan.core.entity.GitlabSdRollupSnapshotEntity;
import com.vulnscan.core.entity.GitlabSdSyncRunEntity;
import com.vulnscan.core.entity.GitlabVulnerabilityFindingEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.GitlabSdProjectRepository;
import com.vulnscan.core.repository.GitlabSdRollupSnapshotRepository;
import com.vulnscan.core.repository.GitlabSdSyncRunRepository;
import com.vulnscan.core.repository.GitlabVulnerabilityFindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wave 98 — GitLab Security Dashboard rollups lite.
 * Aggregates Wave 70 vulnerability findings into project/group dashboards.
 * Not GitLab Ultimate Security Dashboard / Security Center SaaS.
 */
@Service
public class GitlabSecurityDashboardService {

    private final GitlabSdProjectRepository projectRepository;
    private final GitlabSdRollupSnapshotRepository snapshotRepository;
    private final GitlabSdSyncRunRepository runRepository;
    private final GitlabVulnerabilityFindingRepository findingRepository;
    private final ApplicationRepository applicationRepository;
    private final AuditService auditService;

    public GitlabSecurityDashboardService(GitlabSdProjectRepository projectRepository,
                                          GitlabSdRollupSnapshotRepository snapshotRepository,
                                          GitlabSdSyncRunRepository runRepository,
                                          GitlabVulnerabilityFindingRepository findingRepository,
                                          ApplicationRepository applicationRepository,
                                          AuditService auditService) {
        this.projectRepository = projectRepository;
        this.snapshotRepository = snapshotRepository;
        this.runRepository = runRepository;
        this.findingRepository = findingRepository;
        this.applicationRepository = applicationRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<GitlabSdProjectEntity> projects = projectsFor(tenantId);
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        Map<String, Long> byReportType = new LinkedHashMap<>();
        Map<String, Long> byState = new LinkedHashMap<>();
        long open = 0;
        long critical = 0;
        long high = 0;
        for (GitlabSdProjectEntity p : projects) {
            open += p.getOpenCount();
            critical += p.getCriticalCount();
            high += p.getHighCount();
            mergeCounts(bySeverity, p.getBySeverityJson());
            mergeCounts(byReportType, p.getByReportTypeJson());
            mergeCounts(byState, p.getByStateJson());
        }
        // Live overlay from inbox when dashboard empty
        if (projects.isEmpty()) {
            for (GitlabVulnerabilityFindingEntity f : findingRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
                String sev = norm(f.getSeverity(), "UNKNOWN");
                String rt = norm(f.getReportType(), "UNKNOWN");
                String st = norm(f.getState(), "UNKNOWN");
                bySeverity.merge(sev, 1L, Long::sum);
                byReportType.merge(rt, 1L, Long::sum);
                byState.merge(st, 1L, Long::sum);
                if (isOpen(st)) open++;
                if ("CRITICAL".equals(sev)) critical++;
                if ("HIGH".equals(sev)) high++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projects", projects.size());
        out.put("bound", projectRepository.countByApplicationIdIsNotNull());
        out.put("open", open);
        out.put("critical", critical);
        out.put("high", high);
        out.put("bySeverity", bySeverity);
        out.put("byReportType", byReportType);
        out.put("byState", byState);
        out.put("cue", "GitLab Security Dashboard summary lite (Wave 98) — not Ultimate Security Center SaaS");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listProjects(UUID tenantId, String q, String groupPath, Boolean bound, int limit) {
        int lim = Math.min(Math.max(limit, 1), 200);
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String group = groupPath == null || groupPath.isBlank() ? null : groupPath.trim();
        List<Map<String, Object>> items = new ArrayList<>();
        for (GitlabSdProjectEntity p : projectsFor(tenantId)) {
            if (group != null && (p.getGroupPath() == null || !p.getGroupPath().equalsIgnoreCase(group))) continue;
            if (bound != null) {
                boolean isBound = p.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null && !p.getProjectPath().toLowerCase(Locale.ROOT).contains(needle)
                    && (p.getGroupPath() == null || !p.getGroupPath().toLowerCase(Locale.ROOT).contains(needle))) {
                continue;
            }
            items.add(projectView(p));
            if (items.size() >= lim) break;
        }
        return Map.of(
                "count", items.size(),
                "items", items,
                "cue", "Security Dashboard project rollups — derived from Wave 70 inbox");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> rollups(UUID tenantId, String dimension, String groupPath) {
        String dim = dimension == null || dimension.isBlank() ? "severity" : dimension.trim().toLowerCase(Locale.ROOT);
        Map<String, Long> buckets = new LinkedHashMap<>();
        List<GitlabVulnerabilityFindingEntity> findings = findingRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc();
        String group = groupPath == null || groupPath.isBlank() ? null : groupPath.trim();
        for (GitlabVulnerabilityFindingEntity f : findings) {
            if (group != null) {
                String gp = groupOf(f.getProjectPath());
                if (!group.equalsIgnoreCase(gp)) continue;
            }
            String bucket = switch (dim) {
                case "reporttype", "report_type" -> norm(f.getReportType(), "UNKNOWN");
                case "state" -> norm(f.getState(), "UNKNOWN");
                case "project" -> f.getProjectPath() == null ? "UNKNOWN" : f.getProjectPath();
                case "group" -> groupOf(f.getProjectPath());
                default -> norm(f.getSeverity(), "UNKNOWN");
            };
            buckets.merge(bucket, 1L, Long::sum);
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
        out.put("groupPath", group);
        out.put("count", items.size());
        out.put("items", items);
        out.put("total", items.stream().mapToLong(i -> ((Number) i.get("count")).longValue()).sum());
        out.put("cue", "Live rollup over Wave 70 findings — dashboard SaaS still deferred");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        String groupPath = str(body, "groupPath");
        if (groupPath == null) groupPath = "acme";
        final String groupFilter = groupPath;

        // Ensure inbox has seed data when empty
        if (forceSeed && findingRepository.count() == 0) {
            // rely on caller syncing Wave 70 first; seed dashboard projects anyway
        }

        Map<String, List<GitlabVulnerabilityFindingEntity>> byProject = findingRepository
                .findAllByOrderByUpdatedAtDescCreatedAtDesc().stream()
                .filter(f -> f.getProjectPath() != null && !f.getProjectPath().isBlank())
                .filter(f -> groupFilter == null || f.getProjectPath().startsWith(groupFilter + "/")
                        || groupOf(f.getProjectPath()).equalsIgnoreCase(groupFilter))
                .collect(Collectors.groupingBy(GitlabVulnerabilityFindingEntity::getProjectPath));

        // forceSeed lab projects when inbox empty or sparse
        if (forceSeed && byProject.isEmpty()) {
            for (String path : List.of(groupFilter + "/payments-api", groupFilter + "/storefront", groupFilter + "/edge-gw")) {
                byProject.put(path, List.of());
            }
        }

        int upserted = 0;
        int snapshots = 0;
        Instant now = Instant.now();
        UUID runId = UUID.randomUUID();
        List<Map<String, Object>> planned = new ArrayList<>();

        for (Map.Entry<String, List<GitlabVulnerabilityFindingEntity>> e : byProject.entrySet()) {
            String path = e.getKey();
            Counts c = computeCounts(e.getValue());
            // seed counts when no findings for lab path
            if (e.getValue().isEmpty() && forceSeed) {
                c = seedCounts(path);
            }
            Map<String, Object> plan = new LinkedHashMap<>();
            plan.put("projectPath", path);
            plan.put("openCount", c.open);
            plan.put("criticalCount", c.critical);
            planned.add(plan);
            if (dryRun) continue;

            GitlabSdProjectEntity p = projectRepository.findByTenantIdAndProjectPath(tenantId, path)
                    .or(() -> projectRepository.findByProjectPath(path))
                    .orElseGet(GitlabSdProjectEntity::new);
            if (p.getId() == null) {
                p.setId(UUID.randomUUID());
                p.setCreatedAt(now);
                p.setTenantId(tenantId);
                p.setProjectPath(path);
            }
            p.setGroupPath(groupOf(path));
            p.setOpenCount(c.open);
            p.setCriticalCount(c.critical);
            p.setHighCount(c.high);
            p.setMediumCount(c.medium);
            p.setLowCount(c.low);
            p.setBySeverityJson(toJson(c.bySeverity));
            p.setByReportTypeJson(toJson(c.byReportType));
            p.setByStateJson(toJson(c.byState));
            p.setSource(forceSeed ? "SEED" : "DERIVED");
            p.setLastSyncedAt(now);
            p.setUpdatedAt(now);
            projectRepository.save(p);
            upserted++;
        }

        if (!dryRun) {
            snapshots = persistSnapshots(tenantId, groupPath, runId, now);
        }

        String mode = forceSeed ? "dashboard-forceSeed" : "dashboard-derived";
        if (!dryRun) {
            GitlabSdSyncRunEntity run = new GitlabSdSyncRunEntity();
            run.setId(runId);
            run.setTenantId(tenantId);
            run.setMode(mode);
            run.setGroupPath(groupPath);
            run.setDryRun(false);
            run.setUpserted(upserted);
            run.setProjectsSeen(byProject.size());
            run.setSnapshots(snapshots);
            run.setDetail("group=" + groupPath);
            run.setActor(actor);
            run.setCreatedAt(now);
            runRepository.save(run);
            auditService.record("GITLAB_SD_SYNC", actor, "GitlabSdProject", runId.toString(),
                    "upserted=" + upserted + " projects=" + byProject.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", mode);
        out.put("dryRun", dryRun);
        out.put("groupPath", groupPath);
        out.put("upserted", dryRun ? planned.size() : upserted);
        out.put("projectsSeen", byProject.size());
        out.put("snapshots", dryRun ? 0 : snapshots);
        out.put("syncRunId", dryRun ? null : runId.toString());
        out.put("planned", planned.size() > 20 ? planned.subList(0, 20) : planned);
        out.put("cue", "Synced Security Dashboard project rollups from Wave 70 inbox (not Ultimate SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID projectId, Map<String, Object> body, String actor) {
        GitlabSdProjectEntity p = projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("Dashboard project not found"));
        UUID applicationId = parseUuid(str(body, "applicationId"));
        boolean autoCreate = body != null && Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        if (applicationId == null && autoCreate) {
            ApplicationEntity app = new ApplicationEntity();
            app.setId(UUID.randomUUID());
            String name = p.getProjectPath().contains("/")
                    ? p.getProjectPath().substring(p.getProjectPath().lastIndexOf('/') + 1)
                    : p.getProjectPath();
            app.setName(name);
            app.setVersion("1.0.0");
            app.setCriticality(2);
            app.setCreatedAt(Instant.now());
            app.setOwners("gitlab-sd");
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
        auditService.record("GITLAB_SD_BIND", actor, "GitlabSdProject", p.getId().toString(),
                "app=" + applicationId);
        Map<String, Object> out = projectView(p);
        out.put("bound", true);
        out.put("cue", "Dashboard project bound to local application");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId, String format, int limit) {
        int lim = Math.min(Math.max(limit, 1), 500);
        List<GitlabSdProjectEntity> rows = projectsFor(tenantId);
        if (rows.size() > lim) rows = rows.subList(0, lim);
        String fmt = format == null ? "json" : format.trim().toLowerCase(Locale.ROOT);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", fmt);
        out.put("count", rows.size());
        if ("csv".equals(fmt)) {
            StringBuilder sb = new StringBuilder(
                    "id,projectPath,groupPath,open,critical,high,medium,low,applicationId,source\n");
            for (GitlabSdProjectEntity p : rows) {
                sb.append(p.getId()).append(',')
                        .append(csv(p.getProjectPath())).append(',')
                        .append(csv(p.getGroupPath())).append(',')
                        .append(p.getOpenCount()).append(',')
                        .append(p.getCriticalCount()).append(',')
                        .append(p.getHighCount()).append(',')
                        .append(p.getMediumCount()).append(',')
                        .append(p.getLowCount()).append(',')
                        .append(p.getApplicationId() == null ? "" : p.getApplicationId()).append(',')
                        .append(csv(p.getSource())).append('\n');
            }
            out.put("csv", sb.toString());
        } else {
            out.put("items", rows.stream().map(this::projectView).toList());
        }
        out.put("cue", "Security Dashboard export — not Ultimate vulnerability-management dump");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> runs(int limit) {
        int lim = Math.min(Math.max(limit, 1), 50);
        List<GitlabSdSyncRunEntity> rows = runRepository.findTop50ByOrderByCreatedAtDesc();
        if (rows.size() > lim) rows = rows.subList(0, lim);
        List<Map<String, Object>> items = new ArrayList<>();
        for (GitlabSdSyncRunEntity r : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("groupPath", r.getGroupPath());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("projectsSeen", r.getProjectsSeen());
            m.put("snapshots", r.getSnapshots());
            m.put("actor", r.getActor());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            items.add(m);
        }
        return Map.of("count", items.size(), "items", items, "cue", "Security Dashboard sync runs");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> snapshots(UUID syncRunId, int limit) {
        int lim = Math.min(Math.max(limit, 1), 200);
        List<GitlabSdRollupSnapshotEntity> rows = syncRunId == null
                ? snapshotRepository.findTop200ByOrderByCapturedAtDesc()
                : snapshotRepository.findBySyncRunIdOrderByDimensionAscBucketAsc(syncRunId);
        if (rows.size() > lim) rows = rows.subList(0, lim);
        List<Map<String, Object>> items = new ArrayList<>();
        for (GitlabSdRollupSnapshotEntity s : rows) {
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
        return Map.of("count", items.size(), "items", items, "cue", "Rollup snapshots for trend cues");
    }

    private int persistSnapshots(UUID tenantId, String groupPath, UUID runId, Instant now) {
        Map<String, Object> sev = rollups(tenantId, "severity", groupPath);
        Map<String, Object> rt = rollups(tenantId, "reportType", groupPath);
        Map<String, Object> st = rollups(tenantId, "state", groupPath);
        int n = 0;
        n += saveDimSnapshots(tenantId, groupPath, "severity", sev, runId, now);
        n += saveDimSnapshots(tenantId, groupPath, "reportType", rt, runId, now);
        n += saveDimSnapshots(tenantId, groupPath, "state", st, runId, now);
        return n;
    }

    @SuppressWarnings("unchecked")
    private int saveDimSnapshots(UUID tenantId, String scope, String dim, Map<String, Object> rollup,
                                 UUID runId, Instant now) {
        Object itemsObj = rollup.get("items");
        if (!(itemsObj instanceof List<?> items)) return 0;
        int n = 0;
        for (Object o : items) {
            if (!(o instanceof Map<?, ?> m)) continue;
            GitlabSdRollupSnapshotEntity s = new GitlabSdRollupSnapshotEntity();
            s.setId(UUID.randomUUID());
            s.setTenantId(tenantId);
            s.setScopeKey(scope == null ? "all" : scope);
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

    private List<GitlabSdProjectEntity> projectsFor(UUID tenantId) {
        if (tenantId == null) return projectRepository.findAllByOrderByOpenCountDescProjectPathAsc();
        List<GitlabSdProjectEntity> scoped = projectRepository.findByTenantIdOrderByOpenCountDescProjectPathAsc(tenantId);
        return scoped.isEmpty() ? projectRepository.findAllByOrderByOpenCountDescProjectPathAsc() : scoped;
    }

    private Map<String, Object> projectView(GitlabSdProjectEntity p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId().toString());
        m.put("projectPath", p.getProjectPath());
        m.put("groupPath", p.getGroupPath());
        m.put("applicationId", p.getApplicationId() == null ? null : p.getApplicationId().toString());
        m.put("openCount", p.getOpenCount());
        m.put("criticalCount", p.getCriticalCount());
        m.put("highCount", p.getHighCount());
        m.put("mediumCount", p.getMediumCount());
        m.put("lowCount", p.getLowCount());
        m.put("bySeverity", parseJsonMap(p.getBySeverityJson()));
        m.put("byReportType", parseJsonMap(p.getByReportTypeJson()));
        m.put("byState", parseJsonMap(p.getByStateJson()));
        m.put("source", p.getSource());
        m.put("lastSyncedAt", p.getLastSyncedAt() == null ? null : p.getLastSyncedAt().toString());
        return m;
    }

    private static Counts computeCounts(List<GitlabVulnerabilityFindingEntity> findings) {
        Counts c = new Counts();
        for (GitlabVulnerabilityFindingEntity f : findings) {
            String sev = norm(f.getSeverity(), "UNKNOWN");
            String rt = norm(f.getReportType(), "UNKNOWN");
            String st = norm(f.getState(), "UNKNOWN");
            c.bySeverity.merge(sev, 1, Integer::sum);
            c.byReportType.merge(rt, 1, Integer::sum);
            c.byState.merge(st, 1, Integer::sum);
            if (isOpen(st)) c.open++;
            switch (sev) {
                case "CRITICAL" -> c.critical++;
                case "HIGH" -> c.high++;
                case "MEDIUM" -> c.medium++;
                case "LOW" -> c.low++;
                default -> { }
            }
        }
        return c;
    }

    private static Counts seedCounts(String path) {
        Counts c = new Counts();
        int h = Math.abs(path.hashCode());
        c.critical = 1 + (h % 3);
        c.high = 2 + (h % 4);
        c.medium = 3 + (h % 5);
        c.low = 1 + (h % 2);
        c.open = c.critical + c.high + c.medium;
        c.bySeverity.put("CRITICAL", c.critical);
        c.bySeverity.put("HIGH", c.high);
        c.bySeverity.put("MEDIUM", c.medium);
        c.bySeverity.put("LOW", c.low);
        c.byReportType.put("SAST", c.critical + c.high);
        c.byReportType.put("DEPENDENCY_SCANNING", c.medium);
        c.byReportType.put("SECRET_DETECTION", c.low);
        c.byState.put("DETECTED", c.open);
        c.byState.put("DISMISSED", c.low);
        return c;
    }

    private static boolean isOpen(String state) {
        return "DETECTED".equals(state) || "CONFIRMED".equals(state) || "OPEN".equals(state);
    }

    private static String groupOf(String projectPath) {
        if (projectPath == null || projectPath.isBlank()) return "unknown";
        int slash = projectPath.indexOf('/');
        return slash < 0 ? projectPath : projectPath.substring(0, slash);
    }

    private static String norm(String v, String dflt) {
        if (v == null || v.isBlank()) return dflt;
        return v.trim().toUpperCase(Locale.ROOT);
    }

    private static String toJson(Map<String, Integer> map) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        List<Map.Entry<String, Integer>> entries = new ArrayList<>(map.entrySet());
        entries.sort(Comparator.comparing(Map.Entry::getKey));
        for (Map.Entry<String, Integer> e : entries) {
            if (!first) sb.append(',');
            first = false;
            sb.append('"').append(e.getKey().replace("\"", "")).append("\":").append(e.getValue());
        }
        sb.append('}');
        return sb.toString();
    }

    private static Map<String, Long> parseJsonMap(String json) {
        Map<String, Long> out = new LinkedHashMap<>();
        if (json == null || json.isBlank() || "{}".equals(json.trim())) return out;
        String body = json.trim();
        if (body.startsWith("{")) body = body.substring(1);
        if (body.endsWith("}")) body = body.substring(0, body.length() - 1);
        if (body.isBlank()) return out;
        for (String part : body.split(",")) {
            String[] kv = part.split(":", 2);
            if (kv.length != 2) continue;
            String k = kv[0].trim().replace("\"", "");
            try {
                out.put(k, Long.parseLong(kv[1].trim()));
            } catch (NumberFormatException ignored) { }
        }
        return out;
    }

    private static void mergeCounts(Map<String, Long> target, String json) {
        for (Map.Entry<String, Long> e : parseJsonMap(json).entrySet()) {
            target.merge(e.getKey(), e.getValue(), Long::sum);
        }
    }

    private static UUID parseUuid(String s) {
        if (s == null || s.isBlank()) return null;
        try {
            return UUID.fromString(s.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid UUID: " + s);
        }
    }

    private static String csv(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        return s.isEmpty() || "null".equals(s) ? null : s;
    }

    private static final class Counts {
        int open;
        int critical;
        int high;
        int medium;
        int low;
        final Map<String, Integer> bySeverity = new LinkedHashMap<>();
        final Map<String, Integer> byReportType = new LinkedHashMap<>();
        final Map<String, Integer> byState = new LinkedHashMap<>();
    }
}
