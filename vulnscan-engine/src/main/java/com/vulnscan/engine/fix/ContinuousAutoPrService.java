package com.vulnscan.engine.fix;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.AutoPrConfigEntity;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.repository.AutoPrConfigRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.engine.audit.AuditService;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Lazy;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Wave 39 — scheduled Dependabot-style auto Fix-PR ticks.
 * Wave 46 — grouped-PR rules, preview, and run history.
 * Wave 54 — multi-repo targets (reposJson) + inventory discover.
 * Wave 60 — persisted tick/PR lifecycle via {@link FixPrLifecycleService}.
 * Armed by {@code VULNSCAN_CONTINUOUS_AUTO_PRS=true} and/or per-tenant config {@code enabled}.
 */
@Service
public class ContinuousAutoPrService {

    private static final Logger log = LoggerFactory.getLogger(ContinuousAutoPrService.class);
    private static final int HISTORY_CAP = 20;
    private static final int MAX_REPOS = 50;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final AutoPrConfigRepository configRepository;
    private final RepositoryRepository repositoryRepository;
    private final AutoRemediationService autoRemediationService;
    private final GroupedAutoPrService groupedAutoPrService;
    private final FixPrLifecycleService fixPrLifecycleService;
    private final AuditService auditService;
    private final AtomicBoolean envArmed = new AtomicBoolean(false);
    private final AtomicReference<Map<String, Object>> lastRun = new AtomicReference<>(Map.of());
    private final ConcurrentLinkedDeque<Map<String, Object>> history = new ConcurrentLinkedDeque<>();

    @Value("${vulnscan.continuous.auto-prs:}")
    private String continuousProperty = "";

    public ContinuousAutoPrService(AutoPrConfigRepository configRepository,
                                   RepositoryRepository repositoryRepository,
                                   AutoRemediationService autoRemediationService,
                                   GroupedAutoPrService groupedAutoPrService,
                                   @Lazy FixPrLifecycleService fixPrLifecycleService,
                                   AuditService auditService) {
        this.configRepository = configRepository;
        this.repositoryRepository = repositoryRepository;
        this.autoRemediationService = autoRemediationService;
        this.groupedAutoPrService = groupedAutoPrService;
        this.fixPrLifecycleService = fixPrLifecycleService;
        this.auditService = auditService;
    }

    @PostConstruct
    public void bootstrap() {
        String v = firstNonBlank(continuousProperty,
                System.getenv().getOrDefault("VULNSCAN_CONTINUOUS_AUTO_PRS", ""));
        if (!v.isBlank() && !"false".equalsIgnoreCase(v) && !"0".equals(v)) {
            envArmed.set(true);
            log.info("Continuous auto-PRs armed via env (interval=vulnscan.continuous.auto-prs-ms)");
        }
    }

    @Scheduled(fixedDelayString = "${vulnscan.continuous.auto-prs-ms:86400000}")
    public void tick() {
        if (!envArmed.get() && configRepository.findByEnabledTrue().isEmpty()) return;
        runOnce(null);
    }

    @Transactional
    public Map<String, Object> getConfig(UUID tenantId) {
        return toView(resolve(tenantId));
    }

    @Transactional
    public Map<String, Object> putConfig(Map<String, Object> body, UUID tenantId, String actor) {
        AutoPrConfigEntity e = resolve(tenantId);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setTenantId(tenantId);
        }
        if (body != null) {
            if (body.get("enabled") != null) e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
            if (body.get("dryRun") != null) e.setDryRun(Boolean.parseBoolean(String.valueOf(body.get("dryRun"))));
            if (body.get("ecosystem") != null) e.setEcosystem(blankToNull(String.valueOf(body.get("ecosystem"))));
            if (body.get("ecosystems") != null) {
                e.setEcosystems(normalizeEcosystems(body.get("ecosystems")));
            } else if (body.get("ecosystem") != null && e.getEcosystems() == null) {
                e.setEcosystems(blankToNull(String.valueOf(body.get("ecosystem"))));
            }
            if (body.get("groupRules") != null) {
                e.setGroupRules(GroupedAutoPrService.serializeRules(body.get("groupRules")));
            }
            if (body.get("repos") != null) {
                e.setReposJson(serializeRepos(normalizeRepos(body.get("repos"), List.of())));
            }
            if (body.get("orgs") != null) {
                e.setOrgsJson(serializeOrgs(normalizeOrgs(body.get("orgs"))));
            }
            if (body.get("ownerRepo") != null) e.setOwnerRepo(blankToNull(String.valueOf(body.get("ownerRepo"))));
            if (body.get("baseBranch") != null && !String.valueOf(body.get("baseBranch")).isBlank()) {
                e.setBaseBranch(String.valueOf(body.get("baseBranch")).trim());
            }
            if (body.get("maxPrsPerTick") instanceof Number n) {
                e.setMaxPrsPerTick(Math.max(1, Math.min(n.intValue(), 20)));
            }
        }
        e.setUpdatedAt(Instant.now());
        e.setUpdatedBy(actor);
        configRepository.save(e);
        auditService.record("AUTO_PR_CONFIG", actor, "AutoPrConfig", e.getId().toString(),
                "enabled=" + e.isEnabled() + " repos=" + resolveRepoTargets(e).size(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Dependabot multi-repo schedule — PUT repos or /auto-prs/repos; enable + env for ticks");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listRepos(UUID tenantId) {
        AutoPrConfigEntity cfg = resolve(tenantId);
        List<Map<String, Object>> repos = resolveRepoTargets(cfg);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", repos.size());
        out.put("repos", repos);
        out.put("fallbackOwnerRepo", cfg.getOwnerRepo());
        out.put("cue", "Multi-repo auto-PR targets — PUT /remediation/auto-prs/repos to replace");
        return out;
    }

    @Transactional
    public Map<String, Object> putRepos(Object raw, UUID tenantId, String actor) {
        AutoPrConfigEntity e = ensureSaved(resolve(tenantId), tenantId);
        List<Map<String, Object>> repos = normalizeRepos(raw, List.of());
        e.setReposJson(serializeRepos(repos));
        e.setUpdatedAt(Instant.now());
        e.setUpdatedBy(actor);
        configRepository.save(e);
        auditService.record("AUTO_PR_REPOS", actor, "AutoPrConfig", e.getId().toString(),
                "count=" + repos.size(), tenantId);
        Map<String, Object> out = listRepos(tenantId);
        out.put("saved", true);
        out.put("cue", "Multi-repo targets replaced");
        return out;
    }

    @Transactional
    public Map<String, Object> addRepo(Map<String, Object> body, UUID tenantId, String actor) {
        AutoPrConfigEntity e = ensureSaved(resolve(tenantId), tenantId);
        List<Map<String, Object>> repos = new ArrayList<>(resolveRepoTargets(e));
        Map<String, Object> next = normalizeOneRepo(body);
        if (next == null || next.get("ownerRepo") == null) {
            throw new IllegalArgumentException("ownerRepo required (org/name)");
        }
        String key = String.valueOf(next.get("ownerRepo")).toLowerCase(Locale.ROOT);
        repos.removeIf(r -> key.equals(String.valueOf(r.get("ownerRepo")).toLowerCase(Locale.ROOT)));
        repos.add(next);
        if (repos.size() > MAX_REPOS) {
            throw new IllegalArgumentException("At most " + MAX_REPOS + " repos");
        }
        e.setReposJson(serializeRepos(repos));
        e.setUpdatedAt(Instant.now());
        e.setUpdatedBy(actor);
        configRepository.save(e);
        Map<String, Object> out = listRepos(tenantId);
        out.put("added", next.get("ownerRepo"));
        out.put("cue", "Repo added to multi-repo auto-PR targets");
        return out;
    }

    @Transactional
    public Map<String, Object> removeRepo(String ownerRepo, UUID tenantId, String actor) {
        if (ownerRepo == null || ownerRepo.isBlank()) {
            throw new IllegalArgumentException("ownerRepo query param required");
        }
        AutoPrConfigEntity e = ensureSaved(resolve(tenantId), tenantId);
        String key = ownerRepo.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> repos = new ArrayList<>(resolveRepoTargets(e));
        boolean removed = repos.removeIf(r -> key.equals(String.valueOf(r.get("ownerRepo")).toLowerCase(Locale.ROOT)));
        e.setReposJson(serializeRepos(repos));
        e.setUpdatedAt(Instant.now());
        e.setUpdatedBy(actor);
        configRepository.save(e);
        Map<String, Object> out = listRepos(tenantId);
        out.put("removed", removed);
        out.put("ownerRepo", ownerRepo.trim());
        out.put("cue", removed ? "Repo removed from multi-repo targets" : "Repo not found in targets");
        return out;
    }

    @Transactional
    public Map<String, Object> discoverRepos(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean confirm = body != null && Boolean.parseBoolean(String.valueOf(body.get("confirmAction")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), MAX_REPOS));
        }
        List<Map<String, Object>> candidates = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (RepositoryEntity r : repositoryRepository.findAll()) {
            String ownerRepo = inferOwnerRepo(r);
            if (ownerRepo == null || !seen.add(ownerRepo.toLowerCase(Locale.ROOT))) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ownerRepo", ownerRepo);
            row.put("baseBranch", r.getDefaultBranch() == null || r.getDefaultBranch().isBlank()
                    ? "main" : r.getDefaultBranch());
            row.put("source", "inventory");
            row.put("repositoryId", r.getId() == null ? null : r.getId().toString());
            row.put("name", r.getName());
            candidates.add(row);
            if (candidates.size() >= limit) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", candidates.size());
        out.put("candidates", candidates);
        out.put("dryRun", dryRun || !confirm);
        if (!dryRun && confirm && !candidates.isEmpty()) {
            AutoPrConfigEntity e = ensureSaved(resolve(tenantId), tenantId);
            List<Map<String, Object>> merged = new ArrayList<>(resolveRepoTargets(e));
            Set<String> have = new LinkedHashSet<>();
            for (Map<String, Object> m : merged) {
                have.add(String.valueOf(m.get("ownerRepo")).toLowerCase(Locale.ROOT));
            }
            int added = 0;
            for (Map<String, Object> c : candidates) {
                String k = String.valueOf(c.get("ownerRepo")).toLowerCase(Locale.ROOT);
                if (have.contains(k)) continue;
                Map<String, Object> slim = new LinkedHashMap<>();
                slim.put("ownerRepo", c.get("ownerRepo"));
                slim.put("baseBranch", c.get("baseBranch"));
                slim.put("enabled", true);
                merged.add(slim);
                have.add(k);
                added++;
                if (merged.size() >= MAX_REPOS) break;
            }
            e.setReposJson(serializeRepos(merged));
            e.setUpdatedAt(Instant.now());
            e.setUpdatedBy(actor);
            configRepository.save(e);
            out.put("merged", true);
            out.put("added", added);
            out.put("repos", resolveRepoTargets(e));
            auditService.record("AUTO_PR_REPOS_DISCOVER", actor, "AutoPrConfig", e.getId().toString(),
                    "added=" + added, tenantId);
            out.put("cue", "Discovered inventory repos merged into auto-PR targets");
        } else {
            out.put("cue", "Discover dry-run — set dryRun=false + confirmAction=true to merge");
        }
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> preview(Map<String, Object> body, UUID tenantId, String actor) {
        AutoPrConfigEntity cfg = resolve(tenantId);
        return groupedAutoPrService.preview(cfg, body == null ? Map.of() : body, actor);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> previewMulti(Map<String, Object> body, UUID tenantId, String actor) {
        AutoPrConfigEntity cfg = resolve(tenantId);
        List<Map<String, Object>> targets = resolveRepoTargets(cfg);
        if (targets.isEmpty()) {
            Map<String, Object> single = groupedAutoPrService.preview(cfg, body == null ? Map.of() : body, actor);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("repoCount", 0);
            out.put("byRepo", List.of(Map.of("ownerRepo", cfg.getOwnerRepo(), "preview", single)));
            out.put("cue", "No multi-repo targets — fell back to single-config preview");
            return out;
        }
        List<Map<String, Object>> byRepo = new ArrayList<>();
        int totalGroups = 0;
        for (Map<String, Object> target : targets) {
            if (Boolean.FALSE.equals(target.get("enabled"))) continue;
            Map<String, Object> req = new LinkedHashMap<>(body == null ? Map.of() : body);
            req.put("ownerRepo", target.get("ownerRepo"));
            if (target.get("baseBranch") != null) req.put("baseBranch", target.get("baseBranch"));
            Map<String, Object> preview = groupedAutoPrService.preview(cfg, req, actor);
            int gc = ((Number) preview.getOrDefault("groupCount", 0)).intValue();
            totalGroups += gc;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ownerRepo", target.get("ownerRepo"));
            row.put("baseBranch", target.getOrDefault("baseBranch", cfg.getBaseBranch()));
            row.put("groupCount", gc);
            row.put("packageCandidates", preview.get("packageCandidates"));
            row.put("preview", preview);
            byRepo.add(row);
        }
        Map<String, Object> plannedByOrg = rollupByOrg(byRepo);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("repoCount", byRepo.size());
        out.put("totalGroups", totalGroups);
        out.put("byRepo", byRepo);
        out.put("byOrg", plannedByOrg.get("byOrg"));
        out.put("orgCount", plannedByOrg.get("orgCount"));
        out.put("cue", "Multi-repo grouped-PR preview across configured targets");
        return out;
    }

    public Map<String, Object> history(int limit) {
        Map<String, Object> persisted = fixPrLifecycleService.history(limit);
        if (persisted.get("count") instanceof Number n && n.intValue() > 0) {
            return persisted;
        }
        int cap = Math.max(1, Math.min(limit, HISTORY_CAP));
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> h : history) {
            items.add(h);
            if (items.size() >= cap) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("source", "memory");
        out.put("cue", "Recent auto-PR tick outcomes (in-memory fallback; DB empty)");
        return out;
    }

    @Transactional
    public Map<String, Object> runOnce(UUID tenantId) {
        List<AutoPrConfigEntity> configs = tenantId != null
                ? configRepository.findFirstByTenantId(tenantId).stream().toList()
                : configRepository.findByEnabledTrue();
        if (configs.isEmpty() && envArmed.get()) {
            AutoPrConfigEntity fallback = resolve(null);
            fallback.setEnabled(true);
            configs = List.of(fallback);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Object> plannedByEcosystem = new LinkedHashMap<>();
        Map<String, Object> plannedByRepo = new LinkedHashMap<>();
        Map<String, Object> plannedByOrg = new LinkedHashMap<>();
        List<Map<String, Object>> allGroups = new ArrayList<>();
        int total = 0;
        int repoTicks = 0;
        String status = "OK";
        String error = null;
        try {
            for (AutoPrConfigEntity cfg : configs) {
                if (!cfg.isEnabled() && !envArmed.get()) continue;
                List<Map<String, Object>> targets = resolveRepoTargets(cfg);
                if (targets.isEmpty()) {
                    targets = List.of(fallbackTarget(cfg));
                }
                List<String> ecosystems = resolveEcosystems(cfg);
                int slots = Math.max(1, targets.size() * Math.max(1, ecosystems.size()));
                int perSlot = Math.max(1, cfg.getMaxPrsPerTick() / slots);
                int cfgPlanned = 0;
                Map<String, Object> lastResult = Map.of();
                for (Map<String, Object> target : targets) {
                    if (Boolean.FALSE.equals(target.get("enabled"))) continue;
                    repoTicks++;
                    String ownerRepo = target.get("ownerRepo") == null ? null : String.valueOf(target.get("ownerRepo"));
                    String baseBranch = target.get("baseBranch") == null
                            ? (cfg.getBaseBranch() == null ? "main" : cfg.getBaseBranch())
                            : String.valueOf(target.get("baseBranch"));
                    List<String> ecos = ecosystemsForTarget(target, ecosystems);
                    int repoPlanned = 0;
                    Map<String, Object> ecoPlan = new LinkedHashMap<>();
                    for (String eco : ecos) {
                        Map<String, Object> body = new LinkedHashMap<>();
                        body.put("dryRun", cfg.isDryRun());
                        body.put("limit", perSlot);
                        if (eco != null && !eco.isBlank()) body.put("ecosystem", eco);
                        if (ownerRepo != null && !ownerRepo.isBlank()) body.put("ownerRepo", ownerRepo);
                        body.put("baseBranch", baseBranch);
                        Map<String, Object> result = autoRemediationService.planAutoPrs(body, "system-auto-prs");
                        int planned = ((Number) result.getOrDefault("planned", 0)).intValue();
                        cfgPlanned += planned;
                        total += planned;
                        repoPlanned += planned;
                        String key = eco == null || eco.isBlank() ? "any" : eco;
                        plannedByEcosystem.merge(key, planned, (a, b) -> ((Number) a).intValue() + ((Number) b).intValue());
                        ecoPlan.put(key, result.getOrDefault("items", List.of()));
                        lastResult = result;
                    }
                    String repoKey = ownerRepo == null || ownerRepo.isBlank() ? "(default)" : ownerRepo;
                    Map<String, Object> repoRow = new LinkedHashMap<>();
                    repoRow.put("planned", repoPlanned);
                    repoRow.put("baseBranch", baseBranch);
                    repoRow.put("byEcosystem", ecoPlan);
                    plannedByRepo.put(repoKey, repoRow);
                    String orgKey = MultiOrgAutoPrService.orgFromOwnerRepo(ownerRepo);
                    if (orgKey == null) orgKey = "(default)";
                    plannedByOrg.merge(orgKey, repoPlanned,
                            (a, b) -> ((Number) a).intValue() + ((Number) b).intValue());
                }
                List<Map<String, Object>> groups = groupedAutoPrService.groupsForRun(cfg);
                allGroups.addAll(groups);
                cfg.setLastRunAt(Instant.now());
                cfg.setLastPlanned(cfgPlanned);
                cfg.setLastStatus("OK");
                if (cfg.getId() != null) configRepository.save(cfg);
                out.put("result", lastResult);
            }
        } catch (Exception e) {
            status = "FAILED";
            error = e.getMessage();
            for (AutoPrConfigEntity cfg : configs) {
                if (cfg.getId() != null) {
                    cfg.setLastStatus("FAILED");
                    cfg.setLastRunAt(Instant.now());
                    configRepository.save(cfg);
                }
            }
        }
        out.put("planned", total);
        out.put("plannedByEcosystem", plannedByEcosystem);
        out.put("plannedByRepo", plannedByRepo);
        out.put("plannedByOrg", plannedByOrg);
        out.put("repoCount", repoTicks);
        out.put("orgCount", plannedByOrg.size());
        out.put("groups", allGroups);
        out.put("groupCount", allGroups.size());
        out.put("ok", "OK".equals(status));
        out.put("status", status);
        if (error != null) out.put("error", error);
        out.put("at", Instant.now().toString());
        out.put("cue", "Continuous multi-org × multi-repo × multi-ecosystem auto-PR tick");
        lastRun.set(out);
        pushHistory(out);
        try {
            Map<String, Object> persisted = fixPrLifecycleService.recordTick(out, tenantId, "system-auto-prs");
            out.put("lifecycleRunId", persisted.get("id"));
            out.put("lifecyclePrs", persisted.get("prsRecorded"));
        } catch (Exception e) {
            log.warn("Failed to persist auto-PR lifecycle: {}", e.getMessage());
        }
        return out;
    }

    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("envArmed", envArmed.get());
        m.put("env", System.getenv().getOrDefault("VULNSCAN_CONTINUOUS_AUTO_PRS", ""));
        m.put("enabledConfigs", configRepository.findByEnabledTrue().size());
        m.put("lastRun", lastRun.get());
        m.put("historyCount", history.size());
        m.put("cue", "Set VULNSCAN_CONTINUOUS_AUTO_PRS=true and/or PUT /remediation/auto-prs/config enabled=true");
        return m;
    }

    private void pushHistory(Map<String, Object> run) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("at", run.get("at"));
        row.put("planned", run.get("planned"));
        row.put("repoCount", run.get("repoCount"));
        row.put("groupCount", run.get("groupCount"));
        row.put("status", run.getOrDefault("status", "OK"));
        row.put("ok", run.get("ok"));
        if (run.get("error") != null) row.put("error", run.get("error"));
        history.addFirst(row);
        while (history.size() > HISTORY_CAP) history.removeLast();
    }

    private AutoPrConfigEntity resolve(UUID tenantId) {
        if (tenantId != null) {
            var opt = configRepository.findFirstByTenantId(tenantId);
            if (opt.isPresent()) return opt.get();
        }
        return configRepository.findFirstByTenantIdIsNull().orElseGet(() -> {
            AutoPrConfigEntity e = new AutoPrConfigEntity();
            e.setDryRun(true);
            e.setEnabled(false);
            e.setBaseBranch("main");
            e.setMaxPrsPerTick(5);
            e.setUpdatedAt(Instant.now());
            return e;
        });
    }

    private AutoPrConfigEntity ensureSaved(AutoPrConfigEntity e, UUID tenantId) {
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setTenantId(tenantId);
            e.setUpdatedAt(Instant.now());
            configRepository.save(e);
        }
        return e;
    }

    private Map<String, Object> toView(AutoPrConfigEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (e.getId() != null) m.put("id", e.getId().toString());
        m.put("enabled", e.isEnabled());
        m.put("dryRun", e.isDryRun());
        m.put("ecosystem", e.getEcosystem());
        m.put("ecosystems", resolveEcosystems(e));
        m.put("groupRules", parseGroupRulesView(e.getGroupRules()));
        m.put("repos", resolveRepoTargets(e));
        m.put("repoCount", resolveRepoTargets(e).size());
        m.put("orgs", parseOrgs(e.getOrgsJson()));
        m.put("orgCount", parseOrgs(e.getOrgsJson()).size());
        m.put("ownerRepo", e.getOwnerRepo());
        m.put("baseBranch", e.getBaseBranch());
        m.put("maxPrsPerTick", e.getMaxPrsPerTick());
        m.put("lastRunAt", e.getLastRunAt() == null ? null : e.getLastRunAt().toString());
        m.put("lastStatus", e.getLastStatus());
        m.put("lastPlanned", e.getLastPlanned());
        m.put("envArmed", envArmed.get());
        return m;
    }

    List<Map<String, Object>> resolveRepoTargets(AutoPrConfigEntity e) {
        List<Map<String, Object>> fromJson = parseRepos(e.getReposJson());
        if (fromJson.isEmpty() && e.getOwnerRepo() != null && !e.getOwnerRepo().isBlank()) {
            fromJson = List.of(fallbackTarget(e));
        }
        Set<String> allow = enabledOrgAllowlist(e);
        if (allow.isEmpty()) return fromJson;
        List<Map<String, Object>> filtered = new ArrayList<>();
        for (Map<String, Object> r : fromJson) {
            String org = MultiOrgAutoPrService.orgFromOwnerRepo(String.valueOf(r.get("ownerRepo")));
            if (org != null && allow.contains(org.toLowerCase(Locale.ROOT))) filtered.add(r);
        }
        return filtered;
    }

    private static Set<String> enabledOrgAllowlist(AutoPrConfigEntity e) {
        Set<String> out = new LinkedHashSet<>();
        for (Map<String, Object> o : parseOrgs(e.getOrgsJson())) {
            if (Boolean.FALSE.equals(o.get("enabled"))) continue;
            out.add(String.valueOf(o.get("orgLogin")).toLowerCase(Locale.ROOT));
        }
        return out;
    }

    private static Map<String, Object> rollupByOrg(List<Map<String, Object>> byRepo) {
        Map<String, Map<String, Object>> byOrg = new LinkedHashMap<>();
        for (Map<String, Object> row : byRepo) {
            String org = MultiOrgAutoPrService.orgFromOwnerRepo(String.valueOf(row.get("ownerRepo")));
            if (org == null) org = "(unknown)";
            Map<String, Object> agg = byOrg.computeIfAbsent(org, k -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("orgLogin", k);
                m.put("repoCount", 0);
                m.put("totalGroups", 0);
                return m;
            });
            agg.put("repoCount", ((Number) agg.get("repoCount")).intValue() + 1);
            int gc = row.get("groupCount") instanceof Number n ? n.intValue() : 0;
            agg.put("totalGroups", ((Number) agg.get("totalGroups")).intValue() + gc);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("orgCount", byOrg.size());
        out.put("byOrg", new ArrayList<>(byOrg.values()));
        return out;
    }

    private static List<Map<String, Object>> parseOrgs(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return normalizeOrgs(MAPPER.readValue(json, new TypeReference<List<Map<String, Object>>>() {}));
        } catch (Exception e) {
            return List.of();
        }
    }

    private static List<Map<String, Object>> normalizeOrgs(Object raw) {
        if (raw == null) return List.of();
        List<?> list = raw instanceof List<?> l ? l : List.of();
        List<Map<String, Object>> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Object o : list) {
            String login;
            boolean enabled = true;
            if (o instanceof Map<?, ?> m) {
                Object ol = m.get("orgLogin") != null ? m.get("orgLogin") : m.get("org");
                if (ol == null) continue;
                login = String.valueOf(ol).trim().toLowerCase(Locale.ROOT);
                if (m.get("enabled") != null) enabled = Boolean.parseBoolean(String.valueOf(m.get("enabled")));
            } else if (o != null) {
                login = String.valueOf(o).trim().toLowerCase(Locale.ROOT);
            } else continue;
            if (login.isBlank() || !seen.add(login)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("orgLogin", login);
            row.put("enabled", enabled);
            out.add(row);
        }
        return out;
    }

    private static String serializeOrgs(List<Map<String, Object>> orgs) {
        try {
            return MAPPER.writeValueAsString(orgs == null ? List.of() : orgs);
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot serialize orgs: " + e.getMessage());
        }
    }

    private static Map<String, Object> fallbackTarget(AutoPrConfigEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ownerRepo", e.getOwnerRepo());
        m.put("baseBranch", e.getBaseBranch() == null ? "main" : e.getBaseBranch());
        m.put("enabled", true);
        return m;
    }

    private static List<String> ecosystemsForTarget(Map<String, Object> target, List<String> defaults) {
        Object raw = target.get("ecosystems");
        if (raw == null) return defaults;
        String normalized = normalizeEcosystems(raw);
        if (normalized == null || normalized.isBlank()) return defaults;
        return Arrays.stream(normalized.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    }

    private static List<Map<String, Object>> parseRepos(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            List<Map<String, Object>> raw = MAPPER.readValue(json, new TypeReference<>() {});
            return normalizeRepos(raw, List.of());
        } catch (Exception e) {
            return List.of();
        }
    }

    private static List<Map<String, Object>> normalizeRepos(Object raw, List<Map<String, Object>> fallback) {
        if (raw == null) return fallback;
        List<?> list;
        if (raw instanceof List<?> l) list = l;
        else if (raw instanceof String s) {
            try {
                list = MAPPER.readValue(s, new TypeReference<List<Map<String, Object>>>() {});
            } catch (Exception e) {
                // comma-separated owner/repos
                list = Arrays.stream(s.split("[,\\s]+"))
                        .map(String::trim)
                        .filter(x -> !x.isEmpty())
                        .map(x -> Map.<String, Object>of("ownerRepo", x))
                        .toList();
            }
        } else {
            return fallback;
        }
        List<Map<String, Object>> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Object o : list) {
            if (!(o instanceof Map<?, ?>)) continue;
            @SuppressWarnings("unchecked")
            Map<String, Object> one = normalizeOneRepo((Map<String, Object>) o);
            if (one == null) continue;
            String key = String.valueOf(one.get("ownerRepo")).toLowerCase(Locale.ROOT);
            if (!seen.add(key)) continue;
            out.add(one);
            if (out.size() >= MAX_REPOS) break;
        }
        return out;
    }

    private static Map<String, Object> normalizeOneRepo(Map<String, Object> body) {
        if (body == null) return null;
        String ownerRepo = blankToNull(body.get("ownerRepo") == null ? null : String.valueOf(body.get("ownerRepo")));
        if (ownerRepo == null && body.get("repo") != null) {
            ownerRepo = blankToNull(String.valueOf(body.get("repo")));
        }
        if (ownerRepo == null || !ownerRepo.contains("/")) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ownerRepo", ownerRepo);
        if (body.get("baseBranch") != null && !String.valueOf(body.get("baseBranch")).isBlank()) {
            m.put("baseBranch", String.valueOf(body.get("baseBranch")).trim());
        }
        if (body.get("ecosystems") != null) {
            String eco = normalizeEcosystems(body.get("ecosystems"));
            if (eco != null) m.put("ecosystems", Arrays.asList(eco.split(",")));
        }
        boolean enabled = body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled")));
        m.put("enabled", enabled);
        return m;
    }

    private static String serializeRepos(List<Map<String, Object>> repos) {
        try {
            return MAPPER.writeValueAsString(repos == null ? List.of() : repos);
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot serialize repos: " + e.getMessage());
        }
    }

    private static String inferOwnerRepo(RepositoryEntity r) {
        String html = r.getHtmlUrl();
        if (html != null && !html.isBlank()) {
            String path = html.replaceFirst("^https?://[^/]+/", "").replaceAll("/+$", "");
            if (path.contains("/")) {
                String[] parts = path.split("/");
                if (parts.length >= 2) return parts[0] + "/" + parts[1];
            }
        }
        String name = r.getName();
        if (name != null && name.contains("/")) return name.trim();
        String clone = r.getCloneUrl();
        if (clone != null) {
            String cleaned = clone.replaceAll("\\.git$", "");
            int idx = cleaned.lastIndexOf(':');
            if (cleaned.contains("github.com") || cleaned.contains("gitlab.com")) {
                int slash = cleaned.indexOf('/', cleaned.indexOf("com") + 3);
                if (slash > 0) {
                    String rest = cleaned.substring(slash + 1);
                    if (rest.contains("/")) {
                        String[] p = rest.split("/");
                        return p[0] + "/" + p[1];
                    }
                }
            }
            if (idx > 0 && cleaned.contains("/")) {
                String rest = cleaned.substring(idx + 1);
                if (rest.contains("/")) {
                    String[] p = rest.split("/");
                    if (p.length >= 2) return p[0] + "/" + p[1];
                }
            }
        }
        return null;
    }

    private static Object parseGroupRulesView(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return MAPPER.readValue(json, new TypeReference<List<Map<String, Object>>>() {});
        } catch (Exception e) {
            return List.of();
        }
    }

    private static List<String> resolveEcosystems(AutoPrConfigEntity e) {
        if (e.getEcosystems() != null && !e.getEcosystems().isBlank()) {
            return Arrays.stream(e.getEcosystems().split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .map(s -> s.toLowerCase(Locale.ROOT))
                    .distinct()
                    .toList();
        }
        if (e.getEcosystem() != null && !e.getEcosystem().isBlank()) {
            return List.of(e.getEcosystem().trim().toLowerCase(Locale.ROOT));
        }
        return List.of(""); // any
    }

    private static String normalizeEcosystems(Object raw) {
        if (raw == null) return null;
        if (raw instanceof List<?> list) {
            List<String> parts = new ArrayList<>();
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) {
                    parts.add(String.valueOf(o).trim().toLowerCase(Locale.ROOT));
                }
            }
            return parts.isEmpty() ? null : String.join(",", parts);
        }
        String s = String.valueOf(raw).trim();
        if (s.isBlank() || "null".equalsIgnoreCase(s)) return null;
        return Arrays.stream(s.split("[,\\s]+"))
                .map(String::trim)
                .filter(x -> !x.isEmpty())
                .map(x -> x.toLowerCase(Locale.ROOT))
                .distinct()
                .reduce((a, b) -> a + "," + b)
                .orElse(null);
    }

    private static String blankToNull(String s) {
        if (s == null || s.isBlank() || "null".equalsIgnoreCase(s)) return null;
        return s.trim();
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) return a.trim();
        if (b != null && !b.isBlank()) return b.trim();
        return "";
    }
}
