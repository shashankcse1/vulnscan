package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.HadolintConfigEntity;
import com.vulnscan.core.entity.HadolintRuleCacheEntity;
import com.vulnscan.core.entity.HadolintRuleEntity;
import com.vulnscan.core.entity.HadolintSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.HadolintConfigRepository;
import com.vulnscan.core.repository.HadolintRuleCacheRepository;
import com.vulnscan.core.repository.HadolintRuleRepository;
import com.vulnscan.core.repository.HadolintSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Wave 122 — Hadolint Dockerfile rule config / rule catalog sync lite.
 * Catalog + bind + pull into local cache — not Hadolint Cloud / commercial Dockerfile SaaS.
 */
@Service
public class HadolintCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/hadolint/hadolint/releases/latest";
    private static final Pattern DL_RULE = Pattern.compile("DL\\d{4}", Pattern.CASE_INSENSITIVE);

    private final HadolintConfigRepository configRepository;
    private final HadolintRuleRepository ruleRepository;
    private final HadolintRuleCacheRepository cacheRepository;
    private final HadolintSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public HadolintCatalogSyncService(HadolintConfigRepository configRepository,
                                      HadolintRuleRepository ruleRepository,
                                      HadolintRuleCacheRepository cacheRepository,
                                      HadolintSyncRunRepository syncRunRepository,
                                      ApplicationRepository applicationRepository,
                                      VulnScanProperties properties,
                                      AuditService auditService) {
        this.configRepository = configRepository;
        this.ruleRepository = ruleRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listConfigs(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (HadolintConfigEntity e : configsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getConfigType() + " "
                        + nullToEmpty(e.getConfigUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(configView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Hadolint config catalog — sync/bind/pull-mapped (Wave 122)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listRules(UUID tenantId, String q, UUID configId,
                                         String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String tagFilter = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (HadolintRuleEntity e : rulesFor(tenantId)) {
            if (configId != null && (e.getConfigId() == null || !configId.equals(e.getConfigId()))) continue;
            if (tagFilter != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(tagFilter))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getRuleId() + " " + nullToEmpty(e.getTitle()) + " "
                        + nullToEmpty(e.getTags())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(ruleView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Hadolint rule catalog entries (Wave 122)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<HadolintConfigEntity> configs = configsFor(tenantId);
        List<HadolintRuleEntity> rules = rulesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (HadolintConfigEntity e : configs) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("configs", configs.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, configs.size() - bound));
        out.put("pulled", pulled);
        out.put("rules", rules.size());
        out.put("seedSource", configRepository.countBySource("SEED") + ruleRepository.countBySource("SEED"));
        out.put("liveSource", configRepository.countBySource("LIVE") + ruleRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Hadolint catalog summary (Wave 122)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncConfigs(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && !properties.isAirGap()) {
            mode = "configs-live";
            try {
                candidates.addAll(fetchLiveConfigs(limit));
            } catch (Exception ex) {
                mode = "configs-seed(live-failed)";
                candidates.addAll(seedConfigs(limit));
            }
            if (candidates.isEmpty()) {
                mode = "configs-seed(live-empty)";
                candidates.addAll(seedConfigs(limit));
            }
        } else {
            mode = forceSeed ? "configs-forceSeed" : "configs-seed(air-gap)";
            candidates.addAll(seedConfigs(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(configView(upsertConfig(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("HADOLINT_CONFIG_SYNC", actor, "HadolintConfig", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Hadolint config sync dry-run — set dryRun:false; forceSeed for lab"
                : "Hadolint configs synced (not Hadolint Cloud / commercial Dockerfile SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncRules(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        if (configsFor(tenantId).isEmpty() || forceSeed) {
            syncConfigs(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedRules(limit);
        String mode = forceSeed ? "rules-forceSeed"
                : (properties.isAirGap() ? "rules-seed(air-gap)" : "rules-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(ruleView(upsertRule(tenantId, c, "SEED")));
            }
            refreshConfigCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("HADOLINT_RULE_SYNC", actor, "HadolintRule", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Hadolint rule sync dry-run — set dryRun:false; forceSeed for lab"
                : "Hadolint rules synced (catalog subset; not full hadolint rule blob)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID configId, Map<String, Object> body, UUID tenantId, String actor) {
        HadolintConfigEntity e = configRepository.findById(configId)
                .orElseThrow(() -> new IllegalArgumentException("Hadolint config not found"));
        boolean autoCreate = body == null || body.get("autoCreate") == null
                || Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        UUID applicationId;
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(applicationId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
        } else if (autoCreate) {
            applicationId = findOrCreateApp("hadolint-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        configRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("HADOLINT_CONFIG_BOUND", actor, "HadolintConfig",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = configView(e);
        out.put("bound", true);
        out.put("cue", "Hadolint config bound to local application");
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean bindApps = body == null || body.get("bindApps") == null
                || Boolean.parseBoolean(String.valueOf(body.get("bindApps")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        if (configsFor(tenantId).isEmpty() || forceSeed) {
            syncConfigs(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (rulesFor(tenantId).isEmpty() || forceSeed) {
            syncRules(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = configsFor(tenantId).stream()
                .map(HadolintConfigEntity::getConfigVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (HadolintRuleEntity e : rulesFor(tenantId)) {
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", e.getRuleId());
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            HadolintRuleCacheEntity cache = cacheRepository.findByRuleId(e.getRuleId())
                    .orElseGet(HadolintRuleCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setRuleId(e.getRuleId());
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVersion(e.getVersion());
            cache.setTitle(e.getTitle());
            cache.setConfigVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getConfigId() != null) {
                configRepository.findById(e.getConfigId()).ifPresent(cfg -> {
                    cfg.setLastPulledAt(now);
                    cfg.setUpdatedAt(now);
                    configRepository.save(cfg);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (HadolintConfigEntity config : configsFor(tenantId)) {
                if (config.getApplicationId() == null) {
                    config.setApplicationId(findOrCreateApp("hadolint-" + config.getSlug(), tenantId).getId());
                    config.setUpdatedAt(now);
                    configRepository.save(config);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("HADOLINT_PULL_MAPPED", actor, "HadolintRule", null,
                "pulled=" + (dryRun ? 0 : pulled), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        if (dryRun) {
            out.put("wouldPull", results.size());
        } else {
            out.put("pulled", pulled);
            out.put("bound", bound);
        }
        out.put("items", results);
        out.put("cue", dryRun
                ? "Would pull Hadolint rules into hadolint_rule_cache"
                : "Pulled Hadolint rules into local cache (not Hadolint Cloud / commercial Dockerfile SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 122). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String ruleId, String severity) {
        if (ruleId == null || ruleId.isBlank()) {
            return Map.of("found", false, "cue", "ruleId required");
        }
        String normalized = ruleId.trim().toUpperCase(Locale.ROOT);
        List<HadolintRuleCacheEntity> rows = new ArrayList<>();
        if (severity != null && !severity.isBlank()) {
            rows.addAll(cacheRepository.findByRuleIdAndSeverity(normalized,
                    severity.trim().toUpperCase(Locale.ROOT)));
        }
        if (rows.isEmpty()) {
            cacheRepository.findByRuleId(normalized).ifPresent(rows::add);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (HadolintRuleCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ruleId", c.getRuleId());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("version", c.getVersion());
            m.put("title", c.getTitle());
            m.put("configVersion", c.getConfigVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "Hadolint rule cache lookup (Wave 122)");
        return out;
    }

    /**
     * Resolve a Dockerfile rule id from Checkov / IaC finding text (DL#### or CKV_DOCKER map).
     */
    public String resolveDockerRuleId(String checkId, String... extraText) {
        if (checkId != null) {
            Matcher m = DL_RULE.matcher(checkId);
            if (m.find()) return m.group().toUpperCase(Locale.ROOT);
            String mapped = mapCheckovDocker(checkId);
            if (mapped != null) return mapped;
        }
        if (extraText != null) {
            for (String t : extraText) {
                if (t == null) continue;
                Matcher m = DL_RULE.matcher(t);
                if (m.find()) return m.group().toUpperCase(Locale.ROOT);
            }
        }
        return null;
    }

    private static String mapCheckovDocker(String checkId) {
        if (checkId == null) return null;
        return switch (checkId.toUpperCase(Locale.ROOT)) {
            case "CKV_DOCKER_1" -> "DL3007";
            case "CKV_DOCKER_2" -> "DL3000";
            case "CKV_DOCKER_3" -> "DL3006";
            case "CKV_DOCKER_7" -> "DL3002";
            case "CKV_DOCKER_8" -> "DL3003";
            default -> null;
        };
    }

    private List<Map<String, Object>> fetchLiveConfigs(int limit) throws Exception {
        String url = env("HADOLINT_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_HADOLINT_URL");
        if (url == null) url = DEFAULT_RELEASES_URL;
        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(15))
                .header("Accept", "application/vnd.github+json")
                .GET();
        String token = env("GITHUB_TOKEN");
        if (token != null) b.header("Authorization", "Bearer " + token);
        HttpResponse<String> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("Hadolint releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"cfg-hadolint-default", "Hadolint default rules", "hadolint-default", "DEFAULT",
                        "https://github.com/hadolint/hadolint",
                        "Official hadolint/hadolint default Dockerfile rules"},
                {"cfg-hadolint-strict", "Hadolint strict pack", "hadolint-strict", "STRICT",
                        "https://github.com/hadolint/hadolint",
                        "Strict Dockerfile lint profile cue"},
                {"cfg-hadolint-cis", "Hadolint CIS Dockerfile pack", "hadolint-cis-dockerfile", "CIS",
                        "https://github.com/hadolint/hadolint",
                        "CIS-oriented Dockerfile rule pack cue"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("configType", r[3]);
            m.put("configUrl", r[4]);
            m.put("configVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private HadolintConfigEntity upsertConfig(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        HadolintConfigEntity e = (tenantId == null
                ? configRepository.findByRemoteId(remoteId)
                : configRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(HadolintConfigEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setConfigType(String.valueOf(c.getOrDefault("configType", "DEFAULT")));
        e.setConfigUrl(c.get("configUrl") == null ? null : String.valueOf(c.get("configUrl")));
        e.setConfigVersion(c.get("configVersion") == null ? null : String.valueOf(c.get("configVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return configRepository.save(e);
    }

    private HadolintRuleEntity upsertRule(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        HadolintRuleEntity e = (tenantId == null
                ? ruleRepository.findByRemoteId(remoteId)
                : ruleRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(HadolintRuleEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setRuleId(String.valueOf(c.get("ruleId")).toUpperCase(Locale.ROOT));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String configRemote = c.get("configRemoteId") == null
                ? "cfg-hadolint-default" : String.valueOf(c.get("configRemoteId"));
        UUID configUuid = (tenantId == null
                ? configRepository.findByRemoteId(configRemote)
                : configRepository.findByTenantIdAndRemoteId(tenantId, configRemote))
                .map(HadolintConfigEntity::getId).orElse(null);
        e.setConfigId(configUuid);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return ruleRepository.save(e);
    }

    private void refreshConfigCounts(UUID tenantId) {
        for (HadolintConfigEntity config : configsFor(tenantId)) {
            config.setRuleCount((int) ruleRepository.countByConfigId(config.getId()));
            config.setUpdatedAt(Instant.now());
            configRepository.save(config);
        }
    }

    private List<Map<String, Object>> seedConfigs(int limit) {
        Object[][] rows = {
                {"cfg-hadolint-default", "Hadolint default rules", "hadolint-default", "DEFAULT",
                        "https://github.com/hadolint/hadolint", "2.12-seed",
                        "Official Hadolint default Dockerfile rules (seed)"},
                {"cfg-hadolint-strict", "Hadolint strict pack", "hadolint-strict", "STRICT",
                        "https://github.com/hadolint/hadolint", "2.12-seed",
                        "Strict Dockerfile lint profile (seed)"},
                {"cfg-hadolint-cis", "Hadolint CIS Dockerfile pack", "hadolint-cis-dockerfile", "CIS",
                        "https://github.com/hadolint/hadolint", "2.12-seed",
                        "CIS-oriented Dockerfile rule pack (seed)"},
                {"cfg-hadolint-offline", "Hadolint offline air-gap pack", "hadolint-offline", "OFFLINE",
                        "file://hadolint.yaml", "airgap-seed",
                        "Air-gap Hadolint rule config for lab"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("configType", r[3]);
            m.put("configUrl", r[4]);
            m.put("configVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedRules(int limit) {
        Object[][] rows = {
                {"rule-dl3000", "DL3000", "dockerfile,base-image", "HIGH", "2.12",
                        "Pin base image version (avoid :latest)", "cfg-hadolint-default"},
                {"rule-dl3001", "DL3001", "dockerfile,apt", "INFO", "2.12",
                        "Use apt-get clean after install", "cfg-hadolint-default"},
                {"rule-dl3002", "DL3002", "dockerfile,security", "HIGH", "2.12",
                        "Do not run as root user", "cfg-hadolint-strict"},
                {"rule-dl3003", "DL3003", "dockerfile,workdir", "MEDIUM", "2.12",
                        "Use WORKDIR instead of cd in RUN", "cfg-hadolint-default"},
                {"rule-dl3006", "DL3006", "dockerfile,tag", "HIGH", "2.12",
                        "Always tag image version explicitly", "cfg-hadolint-strict"},
                {"rule-dl3007", "DL3007", "dockerfile,latest", "HIGH", "2.12",
                        "Avoid using latest tag", "cfg-hadolint-cis"},
                {"rule-dl3008", "DL3008", "dockerfile,apt", "MEDIUM", "2.12",
                        "Pin apt package versions", "cfg-hadolint-cis"},
                {"rule-dl3018", "DL3018", "dockerfile,apk", "MEDIUM", "2.12",
                        "Pin apk package versions", "cfg-hadolint-cis"},
                {"rule-dl3015", "DL3015", "dockerfile,cmd", "INFO", "2.12",
                        "Avoid additional apt/apk without cleanup", "cfg-hadolint-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("ruleId", r[1]);
            m.put("tags", r[2]);
            m.put("severity", r[3]);
            m.put("version", r[4]);
            m.put("title", r[5]);
            m.put("configRemoteId", r[6]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "hadolint" : name.trim();
        for (ApplicationEntity a : applicationRepository.findAll()) {
            if (appName.equalsIgnoreCase(a.getName())
                    && (tenantId == null || a.getTenantId() == null || tenantId.equals(a.getTenantId()))) {
                return a;
            }
        }
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName(appName);
        app.setVersion("latest");
        app.setTenantId(tenantId);
        app.setCriticality(3);
        app.setCreatedAt(Instant.now());
        app.setOwners("hadolint-sync");
        return applicationRepository.save(app);
    }

    private List<HadolintConfigEntity> configsFor(UUID tenantId) {
        if (tenantId == null) return configRepository.findAllByOrderByNameAsc();
        List<HadolintConfigEntity> t = configRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return configRepository.findAllByOrderByNameAsc();
    }

    private List<HadolintRuleEntity> rulesFor(UUID tenantId) {
        if (tenantId == null) return ruleRepository.findAllByOrderByRuleIdAsc();
        List<HadolintRuleEntity> t = ruleRepository.findByTenantIdOrderByRuleIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return ruleRepository.findAllByOrderByRuleIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<HadolintSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (HadolintSyncRunEntity r : runs) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("pulled", r.getPulled());
            m.put("bound", r.getBound());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun,
                           int upserted, int pulled, int bound, String detail, String actor) {
        HadolintSyncRunEntity r = new HadolintSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setPulled(pulled);
        r.setBound(bound);
        r.setDetail(detail);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private Map<String, Object> configView(HadolintConfigEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("configType", e.getConfigType());
        m.put("configUrl", e.getConfigUrl());
        m.put("configVersion", e.getConfigVersion());
        m.put("description", e.getDescription());
        m.put("ruleCount", e.getRuleCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> ruleView(HadolintRuleEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("ruleId", e.getRuleId());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("version", e.getVersion());
        m.put("title", e.getTitle());
        m.put("configId", e.getConfigId() == null ? null : e.getConfigId().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String env(String key) {
        String v = System.getenv(key);
        return v == null || v.isBlank() ? null : v.trim();
    }
}
