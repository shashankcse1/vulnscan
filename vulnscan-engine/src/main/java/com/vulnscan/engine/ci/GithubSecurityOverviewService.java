package com.vulnscan.engine.ci;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.CodeScanningAlertEntity;
import com.vulnscan.core.entity.GhasSoRepoEntity;
import com.vulnscan.core.entity.GhasSoRollupSnapshotEntity;
import com.vulnscan.core.entity.GhasSoSyncRunEntity;
import com.vulnscan.core.entity.SecretScanningAlertEntity;
import com.vulnscan.core.entity.SecurityAlertEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.CodeScanningAlertRepository;
import com.vulnscan.core.repository.GhasSoRepoRepository;
import com.vulnscan.core.repository.GhasSoRollupSnapshotRepository;
import com.vulnscan.core.repository.GhasSoSyncRunRepository;
import com.vulnscan.core.repository.SecretScanningAlertRepository;
import com.vulnscan.core.repository.SecurityAlertRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wave 104 — GitHub Security Overview / GHAS trilogy dashboard rollups lite.
 * Aggregates Wave 63/65/69 inboxes — not full GitHub Advanced Security SaaS.
 */
@Service
public class GithubSecurityOverviewService {

    private final GhasSoRepoRepository repoRepository;
    private final GhasSoRollupSnapshotRepository snapshotRepository;
    private final GhasSoSyncRunRepository runRepository;
    private final SecurityAlertRepository dependabotRepository;
    private final CodeScanningAlertRepository codeScanningRepository;
    private final SecretScanningAlertRepository secretScanningRepository;
    private final ApplicationRepository applicationRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public GithubSecurityOverviewService(GhasSoRepoRepository repoRepository,
                                         GhasSoRollupSnapshotRepository snapshotRepository,
                                         GhasSoSyncRunRepository runRepository,
                                         SecurityAlertRepository dependabotRepository,
                                         CodeScanningAlertRepository codeScanningRepository,
                                         SecretScanningAlertRepository secretScanningRepository,
                                         ApplicationRepository applicationRepository,
                                         AuditService auditService) {
        this.repoRepository = repoRepository;
        this.snapshotRepository = snapshotRepository;
        this.runRepository = runRepository;
        this.dependabotRepository = dependabotRepository;
        this.codeScanningRepository = codeScanningRepository;
        this.secretScanningRepository = secretScanningRepository;
        this.applicationRepository = applicationRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<GhasSoRepoEntity> repos = reposFor(tenantId);
        long dependabotOpen = 0, codeOpen = 0, secretOpen = 0, critical = 0, high = 0, bound = 0;
        Map<String, Long> byAlertType = new LinkedHashMap<>();
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        if (repos.isEmpty()) {
            for (SecurityAlertEntity a : dependabotRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
                if (isOpen(a.getState())) dependabotOpen++;
                bumpSev(bySeverity, a.getSeverity());
            }
            for (CodeScanningAlertEntity a : codeScanningRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
                if (isOpen(a.getState())) codeOpen++;
                bumpSev(bySeverity, a.getRuleSeverity());
            }
            for (SecretScanningAlertEntity a : secretScanningRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
                if (isOpen(a.getState())) secretOpen++;
            }
            byAlertType.put("DEPENDABOT", dependabotOpen);
            byAlertType.put("CODE_SCANNING", codeOpen);
            byAlertType.put("SECRET_SCANNING", secretOpen);
        } else {
            for (GhasSoRepoEntity r : repos) {
                dependabotOpen += r.getDependabotOpen();
                codeOpen += r.getCodeScanningOpen();
                secretOpen += r.getSecretScanningOpen();
                critical += r.getCriticalCount();
                high += r.getHighCount();
                if (r.getApplicationId() != null) bound++;
                mergeCounts(byAlertType, r.getByAlertTypeJson());
                mergeCounts(bySeverity, r.getBySeverityJson());
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("repos", repos.isEmpty() ? 0 : repos.size());
        out.put("bound", bound);
        out.put("dependabotOpen", dependabotOpen);
        out.put("codeScanningOpen", codeOpen);
        out.put("secretScanningOpen", secretOpen);
        out.put("openTotal", dependabotOpen + codeOpen + secretOpen);
        out.put("critical", critical);
        out.put("high", high);
        out.put("byAlertType", byAlertType);
        out.put("bySeverity", bySeverity);
        out.put("cue", "GitHub Security Overview rollups over GHAS trilogy inboxes (Wave 104)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listRepos(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (GhasSoRepoEntity r : reposFor(tenantId)) {
            if (bound != null) {
                boolean isBound = r.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (r.getOwnerRepo() + " " + nullToEmpty(r.getOrgLogin())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(repoView(r));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "GitHub Security Overview repos — sync/bind/rollups (Wave 104)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> rollups(UUID tenantId, String dimension, String ownerRepo) {
        String dim = dimension == null || dimension.isBlank() ? "alertType" : dimension.trim().toLowerCase(Locale.ROOT);
        String repoFilter = ownerRepo == null || ownerRepo.isBlank() ? null : ownerRepo.trim();
        Map<String, Long> buckets = new LinkedHashMap<>();

        if ("repo".equals(dim) || "repos".equals(dim)) {
            for (GhasSoRepoEntity r : reposFor(tenantId)) {
                if (repoFilter != null && !repoFilter.equalsIgnoreCase(r.getOwnerRepo())) continue;
                long open = r.getDependabotOpen() + r.getCodeScanningOpen() + r.getSecretScanningOpen();
                buckets.merge(r.getOwnerRepo(), open, Long::sum);
            }
        } else if ("org".equals(dim) || "organization".equals(dim)) {
            for (GhasSoRepoEntity r : reposFor(tenantId)) {
                if (repoFilter != null && !repoFilter.equalsIgnoreCase(r.getOwnerRepo())) continue;
                String org = r.getOrgLogin() == null || r.getOrgLogin().isBlank()
                        ? orgFrom(r.getOwnerRepo()) : r.getOrgLogin();
                long open = r.getDependabotOpen() + r.getCodeScanningOpen() + r.getSecretScanningOpen();
                buckets.merge(org, open, Long::sum);
            }
        } else if (reposFor(tenantId).isEmpty()) {
            fillLiveRollups(buckets, dim, repoFilter);
        } else {
            for (GhasSoRepoEntity r : reposFor(tenantId)) {
                if (repoFilter != null && !repoFilter.equalsIgnoreCase(r.getOwnerRepo())) continue;
                switch (dim) {
                    case "severity" -> mergeCounts(buckets, r.getBySeverityJson());
                    case "state" -> mergeCounts(buckets, r.getByStateJson());
                    case "ecosystem" -> mergeCounts(buckets, r.getByEcosystemJson());
                    case "secrettype", "secret_type", "secret-type" -> mergeCounts(buckets, r.getBySecretTypeJson());
                    default -> mergeCounts(buckets, r.getByAlertTypeJson());
                }
            }
        }

        List<Map<String, Object>> items = new ArrayList<>();
        for (Map.Entry<String, Long> e : buckets.entrySet()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("bucket", e.getKey());
            row.put("count", e.getValue());
            items.add(row);
        }
        items.sort((a, b) -> Long.compare(
                ((Number) b.get("count")).longValue(), ((Number) a.get("count")).longValue()));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dimension", dim);
        out.put("ownerRepo", repoFilter);
        out.put("count", items.size());
        out.put("items", items);
        out.put("total", items.stream().mapToLong(i -> ((Number) i.get("count")).longValue()).sum());
        out.put("cue", "Live rollup over Wave 63/65/69 inboxes — GHAS Security Overview SaaS still deferred");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, List<SecurityAlertEntity>> depByRepo = dependabotRepository
                .findAllByOrderByUpdatedAtDescCreatedAtDesc().stream()
                .filter(a -> a.getOwnerRepo() != null && !a.getOwnerRepo().isBlank())
                .collect(Collectors.groupingBy(SecurityAlertEntity::getOwnerRepo));
        Map<String, List<CodeScanningAlertEntity>> codeByRepo = codeScanningRepository
                .findAllByOrderByUpdatedAtDescCreatedAtDesc().stream()
                .filter(a -> a.getOwnerRepo() != null && !a.getOwnerRepo().isBlank())
                .collect(Collectors.groupingBy(CodeScanningAlertEntity::getOwnerRepo));
        Map<String, List<SecretScanningAlertEntity>> secretByRepo = secretScanningRepository
                .findAllByOrderByUpdatedAtDescCreatedAtDesc().stream()
                .filter(a -> a.getOwnerRepo() != null && !a.getOwnerRepo().isBlank())
                .collect(Collectors.groupingBy(SecretScanningAlertEntity::getOwnerRepo));

        LinkedHashSet<String> keys = new LinkedHashSet<>();
        keys.addAll(depByRepo.keySet());
        keys.addAll(codeByRepo.keySet());
        keys.addAll(secretByRepo.keySet());
        if (forceSeed && keys.isEmpty()) {
            keys.addAll(List.of("acme/demo", "acme/payments-api", "widgets/ui"));
        }

        int upserted = 0;
        int snapshots = 0;
        Instant now = Instant.now();
        UUID runId = UUID.randomUUID();
        List<Map<String, Object>> planned = new ArrayList<>();

        boolean inboxesEmpty = depByRepo.isEmpty() && codeByRepo.isEmpty() && secretByRepo.isEmpty();
        for (String key : keys) {
            Counts c = computeCounts(
                    depByRepo.getOrDefault(key, List.of()),
                    codeByRepo.getOrDefault(key, List.of()),
                    secretByRepo.getOrDefault(key, List.of()));
            if (c.isEmpty() && forceSeed) c = seedCounts(key);
            Map<String, Object> plan = new LinkedHashMap<>();
            plan.put("ownerRepo", key);
            plan.put("dependabotOpen", c.dependabotOpen);
            plan.put("codeScanningOpen", c.codeScanningOpen);
            plan.put("secretScanningOpen", c.secretScanningOpen);
            planned.add(plan);
            if (dryRun) continue;

            GhasSoRepoEntity p = repoRepository.findByTenantIdAndOwnerRepo(tenantId, key)
                    .or(() -> repoRepository.findByOwnerRepo(key))
                    .orElseGet(GhasSoRepoEntity::new);
            if (p.getId() == null) {
                p.setId(UUID.randomUUID());
                p.setCreatedAt(now);
                p.setTenantId(tenantId);
                p.setOwnerRepo(key);
            }
            p.setOrgLogin(orgFrom(key));
            p.setDependabotOpen(c.dependabotOpen);
            p.setDependabotDismissed(c.dependabotDismissed);
            p.setCodeScanningOpen(c.codeScanningOpen);
            p.setCodeScanningDismissed(c.codeScanningDismissed);
            p.setSecretScanningOpen(c.secretScanningOpen);
            p.setSecretScanningResolved(c.secretScanningResolved);
            p.setCriticalCount(c.critical);
            p.setHighCount(c.high);
            p.setBySeverityJson(toJson(c.bySeverity));
            p.setByStateJson(toJson(c.byState));
            p.setByAlertTypeJson(toJson(c.byAlertType));
            p.setByEcosystemJson(toJson(c.byEcosystem));
            p.setBySecretTypeJson(toJson(c.bySecretType));
            p.setSource(forceSeed && inboxesEmpty ? "SEED" : "DERIVED");
            p.setLastSyncedAt(now);
            p.setUpdatedAt(now);
            repoRepository.save(p);
            upserted++;
        }

        if (!dryRun) {
            snapshots = persistSnapshots(tenantId, runId, now);
        }

        String mode = forceSeed ? "dashboard-forceSeed" : "dashboard-derived";
        if (!dryRun) {
            GhasSoSyncRunEntity run = new GhasSoSyncRunEntity();
            run.setId(runId);
            run.setTenantId(tenantId);
            run.setMode(mode);
            run.setDryRun(false);
            run.setUpserted(upserted);
            run.setReposSeen(keys.size());
            run.setSnapshots(snapshots);
            run.setDetail("repos=" + keys.size());
            run.setActor(actor);
            run.setCreatedAt(now);
            runRepository.save(run);
            auditService.record("GHAS_SO_SYNC", actor, "GhasSoRepo", runId.toString(),
                    "upserted=" + upserted + " repos=" + keys.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", mode);
        out.put("dryRun", dryRun);
        out.put("upserted", dryRun ? planned.size() : upserted);
        out.put("reposSeen", keys.size());
        out.put("snapshots", dryRun ? 0 : snapshots);
        out.put("syncRunId", dryRun ? null : runId.toString());
        out.put("planned", planned.size() > 20 ? planned.subList(0, 20) : planned);
        out.put("cue", "Synced GitHub Security Overview from Wave 63/65/69 inboxes (not GHAS SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID repoId, Map<String, Object> body, String actor) {
        GhasSoRepoEntity p = repoRepository.findById(repoId)
                .orElseThrow(() -> new IllegalArgumentException("Security Overview repo not found"));
        UUID applicationId = parseUuid(str(body, "applicationId"));
        boolean autoCreate = body != null && Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        if (applicationId == null && autoCreate) {
            ApplicationEntity app = new ApplicationEntity();
            app.setId(UUID.randomUUID());
            String name = p.getOwnerRepo().contains("/")
                    ? p.getOwnerRepo().substring(p.getOwnerRepo().lastIndexOf('/') + 1)
                    : p.getOwnerRepo();
            app.setName(name);
            app.setVersion("1.0.0");
            app.setCriticality(2);
            app.setCreatedAt(Instant.now());
            app.setOwners("ghas-so");
            applicationRepository.save(app);
            applicationId = app.getId();
        }
        if (applicationId == null) throw new IllegalArgumentException("applicationId is required (or autoCreate=true)");
        if (applicationRepository.findById(applicationId).isEmpty()) {
            throw new IllegalArgumentException("Application not found");
        }
        p.setApplicationId(applicationId);
        p.setUpdatedAt(Instant.now());
        repoRepository.save(p);
        auditService.record("GHAS_SO_BIND", actor, "GhasSoRepo", p.getId().toString(),
                "app=" + applicationId);
        Map<String, Object> out = repoView(p);
        out.put("bound", true);
        out.put("cue", "GHAS Security Overview repo bound to local application");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId, String format, int limit) {
        int lim = Math.min(Math.max(limit, 1), 500);
        List<GhasSoRepoEntity> rows = reposFor(tenantId);
        if (rows.size() > lim) rows = rows.subList(0, lim);
        String fmt = format == null ? "json" : format.trim().toLowerCase(Locale.ROOT);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", fmt);
        out.put("count", rows.size());
        if ("csv".equals(fmt)) {
            StringBuilder sb = new StringBuilder(
                    "id,ownerRepo,org,dependabotOpen,codeScanningOpen,secretScanningOpen,critical,high,applicationId,source\n");
            for (GhasSoRepoEntity p : rows) {
                sb.append(p.getId()).append(',')
                        .append(csv(p.getOwnerRepo())).append(',')
                        .append(csv(p.getOrgLogin())).append(',')
                        .append(p.getDependabotOpen()).append(',')
                        .append(p.getCodeScanningOpen()).append(',')
                        .append(p.getSecretScanningOpen()).append(',')
                        .append(p.getCriticalCount()).append(',')
                        .append(p.getHighCount()).append(',')
                        .append(p.getApplicationId() == null ? "" : p.getApplicationId()).append(',')
                        .append(csv(p.getSource())).append('\n');
            }
            out.put("csv", sb.toString());
        } else {
            out.put("items", rows.stream().map(this::repoView).toList());
        }
        out.put("cue", "GitHub Security Overview export — not GHAS SaaS dump");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> runs(int limit) {
        int lim = Math.min(Math.max(limit, 1), 50);
        List<GhasSoSyncRunEntity> rows = runRepository.findTop50ByOrderByCreatedAtDesc();
        if (rows.size() > lim) rows = rows.subList(0, lim);
        List<Map<String, Object>> items = new ArrayList<>();
        for (GhasSoSyncRunEntity r : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("reposSeen", r.getReposSeen());
            m.put("snapshots", r.getSnapshots());
            m.put("actor", r.getActor());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            items.add(m);
        }
        return Map.of("count", items.size(), "items", items, "cue", "GitHub Security Overview sync runs");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> snapshots(UUID syncRunId, int limit) {
        int lim = Math.min(Math.max(limit, 1), 200);
        List<GhasSoRollupSnapshotEntity> rows = syncRunId == null
                ? snapshotRepository.findTop200ByOrderByCapturedAtDesc()
                : snapshotRepository.findBySyncRunIdOrderByDimensionAscBucketAsc(syncRunId);
        if (rows.size() > lim) rows = rows.subList(0, lim);
        List<Map<String, Object>> items = new ArrayList<>();
        for (GhasSoRollupSnapshotEntity s : rows) {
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
        return Map.of("count", items.size(), "items", items, "cue", "GHAS Security Overview rollup snapshots");
    }

    private void fillLiveRollups(Map<String, Long> buckets, String dim, String repoFilter) {
        boolean secretTypeDim = "secrettype".equals(dim) || "secret_type".equals(dim) || "secret-type".equals(dim);
        for (SecurityAlertEntity a : dependabotRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
            if (repoFilter != null && !repoFilter.equalsIgnoreCase(a.getOwnerRepo())) continue;
            if (secretTypeDim) continue;
            String bucket = switch (dim) {
                case "severity" -> norm(a.getSeverity(), "UNKNOWN");
                case "state" -> norm(a.getState(), "OPEN");
                case "ecosystem" -> norm(a.getEcosystem(), "UNKNOWN");
                default -> "DEPENDABOT";
            };
            buckets.merge(bucket, 1L, Long::sum);
        }
        for (CodeScanningAlertEntity a : codeScanningRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
            if (repoFilter != null && !repoFilter.equalsIgnoreCase(a.getOwnerRepo())) continue;
            if (secretTypeDim || "ecosystem".equals(dim)) continue;
            String bucket = switch (dim) {
                case "severity" -> norm(a.getRuleSeverity(), "UNKNOWN");
                case "state" -> norm(a.getState(), "OPEN");
                default -> "CODE_SCANNING";
            };
            buckets.merge(bucket, 1L, Long::sum);
        }
        for (SecretScanningAlertEntity a : secretScanningRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc()) {
            if (repoFilter != null && !repoFilter.equalsIgnoreCase(a.getOwnerRepo())) continue;
            if ("severity".equals(dim) || "ecosystem".equals(dim)) continue;
            String bucket = switch (dim) {
                case "state" -> norm(a.getState(), "OPEN");
                case "secrettype", "secret_type", "secret-type" -> norm(a.getSecretType(), "UNKNOWN");
                default -> "SECRET_SCANNING";
            };
            buckets.merge(bucket, 1L, Long::sum);
        }
    }

    private int persistSnapshots(UUID tenantId, UUID runId, Instant now) {
        int n = 0;
        n += saveDimSnapshots(tenantId, "all", "alertType", rollups(tenantId, "alertType", null), runId, now);
        n += saveDimSnapshots(tenantId, "all", "severity", rollups(tenantId, "severity", null), runId, now);
        n += saveDimSnapshots(tenantId, "all", "state", rollups(tenantId, "state", null), runId, now);
        return n;
    }

    private int saveDimSnapshots(UUID tenantId, String scope, String dim, Map<String, Object> rollup,
                                 UUID runId, Instant now) {
        Object itemsObj = rollup.get("items");
        if (!(itemsObj instanceof List<?> items)) return 0;
        int n = 0;
        for (Object o : items) {
            if (!(o instanceof Map<?, ?> m)) continue;
            GhasSoRollupSnapshotEntity s = new GhasSoRollupSnapshotEntity();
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

    private List<GhasSoRepoEntity> reposFor(UUID tenantId) {
        if (tenantId == null) {
            return repoRepository.findAllByOrderByDependabotOpenDescOwnerRepoAsc();
        }
        List<GhasSoRepoEntity> scoped =
                repoRepository.findByTenantIdOrderByDependabotOpenDescOwnerRepoAsc(tenantId);
        return scoped.isEmpty()
                ? repoRepository.findAllByOrderByDependabotOpenDescOwnerRepoAsc()
                : scoped;
    }

    private Map<String, Object> repoView(GhasSoRepoEntity p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId().toString());
        m.put("ownerRepo", p.getOwnerRepo());
        m.put("orgLogin", p.getOrgLogin());
        m.put("applicationId", p.getApplicationId() == null ? null : p.getApplicationId().toString());
        m.put("dependabotOpen", p.getDependabotOpen());
        m.put("dependabotDismissed", p.getDependabotDismissed());
        m.put("codeScanningOpen", p.getCodeScanningOpen());
        m.put("codeScanningDismissed", p.getCodeScanningDismissed());
        m.put("secretScanningOpen", p.getSecretScanningOpen());
        m.put("secretScanningResolved", p.getSecretScanningResolved());
        m.put("criticalCount", p.getCriticalCount());
        m.put("highCount", p.getHighCount());
        m.put("openTotal", p.getDependabotOpen() + p.getCodeScanningOpen() + p.getSecretScanningOpen());
        m.put("bySeverity", parseJsonMap(p.getBySeverityJson()));
        m.put("byState", parseJsonMap(p.getByStateJson()));
        m.put("byAlertType", parseJsonMap(p.getByAlertTypeJson()));
        m.put("byEcosystem", parseJsonMap(p.getByEcosystemJson()));
        m.put("bySecretType", parseJsonMap(p.getBySecretTypeJson()));
        m.put("source", p.getSource());
        m.put("bound", p.getApplicationId() != null);
        m.put("lastSyncedAt", p.getLastSyncedAt() == null ? null : p.getLastSyncedAt().toString());
        return m;
    }

    private static Counts computeCounts(List<SecurityAlertEntity> deps,
                                        List<CodeScanningAlertEntity> codes,
                                        List<SecretScanningAlertEntity> secrets) {
        Counts c = new Counts();
        for (SecurityAlertEntity a : deps) {
            String st = norm(a.getState(), "OPEN");
            String sev = norm(a.getSeverity(), "UNKNOWN");
            String eco = norm(a.getEcosystem(), "UNKNOWN");
            c.byState.merge(st, 1, Integer::sum);
            c.bySeverity.merge(sev, 1, Integer::sum);
            c.byEcosystem.merge(eco, 1, Integer::sum);
            c.byAlertType.merge("DEPENDABOT", 1, Integer::sum);
            if (isOpen(st)) c.dependabotOpen++;
            else c.dependabotDismissed++;
            bumpCriticalHigh(c, sev);
        }
        for (CodeScanningAlertEntity a : codes) {
            String st = norm(a.getState(), "OPEN");
            String sev = norm(a.getRuleSeverity(), "UNKNOWN");
            c.byState.merge(st, 1, Integer::sum);
            c.bySeverity.merge(sev, 1, Integer::sum);
            c.byAlertType.merge("CODE_SCANNING", 1, Integer::sum);
            if (isOpen(st)) c.codeScanningOpen++;
            else c.codeScanningDismissed++;
            bumpCriticalHigh(c, sev);
        }
        for (SecretScanningAlertEntity a : secrets) {
            String st = norm(a.getState(), "OPEN");
            String typ = norm(a.getSecretType(), "UNKNOWN");
            c.byState.merge(st, 1, Integer::sum);
            c.bySecretType.merge(typ, 1, Integer::sum);
            c.byAlertType.merge("SECRET_SCANNING", 1, Integer::sum);
            if (isOpen(st)) c.secretScanningOpen++;
            else c.secretScanningResolved++;
        }
        return c;
    }

    private static Counts seedCounts(String key) {
        Counts c = new Counts();
        int h = Math.abs(key.hashCode());
        c.dependabotOpen = 2 + (h % 4);
        c.dependabotDismissed = 1 + (h % 2);
        c.codeScanningOpen = 2 + (h % 3);
        c.codeScanningDismissed = 1;
        c.secretScanningOpen = 1 + (h % 3);
        c.secretScanningResolved = h % 2;
        c.critical = 1 + (h % 2);
        c.high = 2 + (h % 3);
        c.byAlertType.put("DEPENDABOT", c.dependabotOpen + c.dependabotDismissed);
        c.byAlertType.put("CODE_SCANNING", c.codeScanningOpen + c.codeScanningDismissed);
        c.byAlertType.put("SECRET_SCANNING", c.secretScanningOpen + c.secretScanningResolved);
        c.bySeverity.put("CRITICAL", c.critical);
        c.bySeverity.put("HIGH", c.high);
        c.byState.put("OPEN", c.dependabotOpen + c.codeScanningOpen + c.secretScanningOpen);
        c.byEcosystem.put("npm", 1 + (h % 2));
        c.byEcosystem.put("maven", 1);
        c.bySecretType.put("github_personal_access_token", c.secretScanningOpen);
        return c;
    }

    private static void bumpCriticalHigh(Counts c, String sev) {
        if ("CRITICAL".equals(sev) || "ERROR".equals(sev)) c.critical++;
        else if ("HIGH".equals(sev) || "WARNING".equals(sev)) c.high++;
    }

    private static void bumpSev(Map<String, Long> bySeverity, String severity) {
        bySeverity.merge(norm(severity, "UNKNOWN"), 1L, Long::sum);
    }

    private void mergeCounts(Map<String, Long> target, String json) {
        Map<String, Object> parsed = parseJsonMap(json);
        for (Map.Entry<String, Object> e : parsed.entrySet()) {
            long v = e.getValue() instanceof Number n ? n.longValue() : 0L;
            target.merge(e.getKey(), v, Long::sum);
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> parseJsonMap(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return mapper.readValue(json, Map.class);
        } catch (Exception e) {
            return Map.of();
        }
    }

    private String toJson(Map<String, Integer> map) {
        try {
            return mapper.writeValueAsString(map);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static boolean isOpen(String state) {
        String st = norm(state, "OPEN");
        return !"DISMISSED".equals(st) && !"FIXED".equals(st)
                && !"RESOLVED".equals(st) && !"CLOSED".equals(st);
    }

    private static String norm(String v, String def) {
        if (v == null || v.isBlank()) return def;
        return v.trim().toUpperCase(Locale.ROOT).replace(' ', '_');
    }

    private static String orgFrom(String ownerRepo) {
        if (ownerRepo == null || !ownerRepo.contains("/")) return ownerRepo == null ? "unknown" : ownerRepo;
        return ownerRepo.substring(0, ownerRepo.indexOf('/'));
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String csv(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return '"' + s.replace("\"", "\"\"") + '"';
        }
        return s;
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String v = String.valueOf(body.get(key));
        return v.isBlank() ? null : v;
    }

    private static UUID parseUuid(String s) {
        if (s == null || s.isBlank()) return null;
        try {
            return UUID.fromString(s);
        } catch (Exception e) {
            return null;
        }
    }

    private static final class Counts {
        int dependabotOpen, dependabotDismissed;
        int codeScanningOpen, codeScanningDismissed;
        int secretScanningOpen, secretScanningResolved;
        int critical, high;
        Map<String, Integer> bySeverity = new LinkedHashMap<>();
        Map<String, Integer> byState = new LinkedHashMap<>();
        Map<String, Integer> byAlertType = new LinkedHashMap<>();
        Map<String, Integer> byEcosystem = new LinkedHashMap<>();
        Map<String, Integer> bySecretType = new LinkedHashMap<>();

        boolean isEmpty() {
            return dependabotOpen + dependabotDismissed + codeScanningOpen + codeScanningDismissed
                    + secretScanningOpen + secretScanningResolved == 0;
        }
    }
}
