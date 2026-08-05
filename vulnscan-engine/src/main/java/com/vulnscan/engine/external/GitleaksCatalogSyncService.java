package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.GitleaksRuleEntity;
import com.vulnscan.core.entity.GitleaksRuleCacheEntity;
import com.vulnscan.core.entity.GitleaksConfigEntity;
import com.vulnscan.core.entity.GitleaksSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.GitleaksRuleRepository;
import com.vulnscan.core.repository.GitleaksRuleCacheRepository;
import com.vulnscan.core.repository.GitleaksConfigRepository;
import com.vulnscan.core.repository.GitleaksSyncRunRepository;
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

/**
 * Wave 110 — Gitleaks config / rules catalog sync lite.
 * Catalog + bind + pull into local cache — not GitGuardian SaaS.
 */
@Service
public class GitleaksCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/gitleaks/gitleaks/releases/latest";

    private final GitleaksConfigRepository configRepository;
    private final GitleaksRuleRepository ruleRepository;
    private final GitleaksRuleCacheRepository cacheRepository;
    private final GitleaksSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public GitleaksCatalogSyncService(GitleaksConfigRepository configRepository,
                                     GitleaksRuleRepository ruleRepository,
                                     GitleaksRuleCacheRepository cacheRepository,
                                     GitleaksSyncRunRepository syncRunRepository,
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
        for (GitleaksConfigEntity e : configsFor(tenantId)) {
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
        out.put("cue", "Gitleaks config catalog — sync/bind/pull-mapped (Wave 110)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listRules(UUID tenantId, String q, UUID configId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (GitleaksRuleEntity e : rulesFor(tenantId)) {
            if (configId != null && (e.getConfigId() == null || !configId.equals(e.getConfigId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getRuleId() + " " + nullToEmpty(e.getPathFilter()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(ruleView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Gitleaks rule catalog entries (Wave 110)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<GitleaksConfigEntity> mirrors = configsFor(tenantId);
        List<GitleaksRuleEntity> advisories = rulesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (GitleaksConfigEntity e : mirrors) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("configs", mirrors.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, mirrors.size() - bound));
        out.put("pulled", pulled);
        out.put("rules", advisories.size());
        out.put("seedSource", configRepository.countBySource("SEED") + ruleRepository.countBySource("SEED"));
        out.put("liveSource", configRepository.countBySource("LIVE") + ruleRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Gitleaks catalog summary (Wave 110)");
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
        auditService.record("GITLEAKS_MIRROR_SYNC", actor, "GitleaksConfig", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Gitleaks config sync dry-run — set dryRun:false; forceSeed for lab"
                : "Gitleaks configs synced (not GitGuardian SaaS)");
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
        auditService.record("GITLEAKS_ADVISORY_SYNC", actor, "GitleaksRule", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Gitleaks rule sync dry-run — set dryRun:false; forceSeed for lab"
                : "Gitleaks advisories synced (catalog subset; not full gitleaks blob)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        GitleaksConfigEntity e = configRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("Gitleaks config not found"));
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
            applicationId = findOrCreateApp("gitleaks-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        configRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("GITLEAKS_MIRROR_BOUND", actor, "GitleaksConfig",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = configView(e);
        out.put("bound", true);
        out.put("cue", "Gitleaks config bound to local application");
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
                .map(GitleaksConfigEntity::getConfigVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (GitleaksRuleEntity e : rulesFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getPathFilter() == null ? "" : e.getPathFilter();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", e.getRuleId());
            row.put("pathFilter", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            GitleaksRuleCacheEntity cache = cacheRepository.findByRuleIdAndPathFilter(e.getRuleId(), pkg)
                    .orElseGet(GitleaksRuleCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setRuleId(e.getRuleId());
                cache.setPathFilter(pkg);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setEntropy(e.getEntropy());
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
            for (GitleaksConfigEntity config : configsFor(tenantId)) {
                if (config.getApplicationId() == null) {
                    config.setApplicationId(findOrCreateApp("gitleaks-" + config.getSlug(), tenantId).getId());
                    config.setUpdatedAt(now);
                    configRepository.save(config);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("GITLEAKS_PULL_MAPPED", actor, "GitleaksRule", null,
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
                ? "Would pull Gitleaks rules into gitleaks_rule_cache"
                : "Pulled Gitleaks rules into local cache (not GitGuardian SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 110). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String ruleId, String pathFilter) {
        if (ruleId == null || ruleId.isBlank()) {
            return Map.of("found", false, "cue", "ruleId required");
        }
        String pkg = pathFilter == null ? "" : pathFilter;
        List<GitleaksRuleCacheEntity> rows = pkg.isBlank()
                ? cacheRepository.findByRuleId(ruleId)
                : cacheRepository.findByRuleIdAndPathFilter(ruleId, pkg)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByRuleId(ruleId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (GitleaksRuleCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ruleId", c.getRuleId());
            m.put("pathFilter", c.getPathFilter() == null || c.getPathFilter().isBlank()
                    ? null : c.getPathFilter());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("entropy", c.getEntropy());
            m.put("title", c.getTitle());
            m.put("configVersion", c.getConfigVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "Gitleaks cache lookup (Wave 110)");
        return out;
    }

    private List<Map<String, Object>> fetchLiveConfigs(int limit) throws Exception {
        String url = env("GITLEAKS_CONFIG_URL");
        if (url == null) url = env("VULNSCAN_GITLEAKS_URL");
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
            throw new IllegalStateException("Gitleaks releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"cfg-gitleaks-default", "Gitleaks default config", "gitleaks-default", "DEFAULT",
                        "https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml",
                        "Official Gitleaks default.toml rule pack"},
                {"cfg-gitleaks-generic", "Gitleaks generic secrets", "gitleaks-generic", "GENERIC",
                        "https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml",
                        "Generic API key / token detection rules"},
                {"cfg-gitleaks-cloud", "Gitleaks cloud providers", "gitleaks-cloud", "CLOUD",
                        "https://github.com/gitleaks/gitleaks",
                        "AWS/GCP/Azure credential rule pack cue"},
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

    private GitleaksConfigEntity upsertConfig(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        GitleaksConfigEntity e = (tenantId == null
                ? configRepository.findByRemoteId(remoteId)
                : configRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(GitleaksConfigEntity::new);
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

    private GitleaksRuleEntity upsertRule(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        GitleaksRuleEntity e = (tenantId == null
                ? ruleRepository.findByRemoteId(remoteId)
                : ruleRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(GitleaksRuleEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setRuleId(String.valueOf(c.get("ruleId")));
        e.setPathFilter(c.get("pathFilter") == null ? null : String.valueOf(c.get("pathFilter")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setEntropy(c.get("entropy") == null ? null : String.valueOf(c.get("entropy")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String configRemote = c.get("configRemoteId") == null
                ? "cfg-gitleaks-default" : String.valueOf(c.get("configRemoteId"));
        UUID configId = (tenantId == null
                ? configRepository.findByRemoteId(configRemote)
                : configRepository.findByTenantIdAndRemoteId(tenantId, configRemote))
                .map(GitleaksConfigEntity::getId).orElse(null);
        e.setConfigId(configId);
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
        for (GitleaksConfigEntity config : configsFor(tenantId)) {
            config.setRuleCount((int) ruleRepository.countByConfigId(config.getId()));
            config.setUpdatedAt(Instant.now());
            configRepository.save(config);
        }
    }

    private List<Map<String, Object>> seedConfigs(int limit) {
        Object[][] rows = {
                {"cfg-gitleaks-default", "Gitleaks default config", "gitleaks-default", "DEFAULT",
                        "https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml", "8.18-seed",
                        "Official Gitleaks default config (seed)"},
                {"cfg-gitleaks-generic", "Gitleaks generic secrets", "gitleaks-generic", "GENERIC",
                        "https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml", "8.18-seed",
                        "Generic API key / token detection rules (seed)"},
                {"cfg-gitleaks-cloud", "Gitleaks cloud providers", "gitleaks-cloud", "CLOUD",
                        "https://github.com/gitleaks/gitleaks", "8.18-seed",
                        "AWS/GCP/Azure credential rule pack (seed)"},
                {"cfg-gitleaks-ci", "Gitleaks CI-strict pack", "gitleaks-ci", "CI",
                        "file://.gitleaks.toml", "ci-seed",
                        "CI-strict allowlist + rules pack for pipelines"},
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
                {"rule-aws-access-key", "aws-access-token", "**/*", "aws,cloud", "HIGH",
                        "3.5", "AWS Access Key ID", "cfg-gitleaks-cloud"},
                {"rule-github-pat", "github-pat", "**/*", "github,scm", "CRITICAL",
                        "3.5", "GitHub Personal Access Token", "cfg-gitleaks-default"},
                {"rule-generic-api-key", "generic-api-key", "**/*.{env,yml,yaml,json}", "generic", "HIGH",
                        "3.7", "Generic API Key", "cfg-gitleaks-generic"},
                {"rule-private-key", "private-key", "**/*", "crypto", "CRITICAL",
                        null, "PKCS#8 / RSA private key", "cfg-gitleaks-default"},
                {"rule-slack-token", "slack-access-token", "**/*", "saas", "HIGH",
                        "3.5", "Slack token", "cfg-gitleaks-generic"},
                {"rule-stripe", "stripe-access-token", "**/*", "payments", "CRITICAL",
                        "3.5", "Stripe API key", "cfg-gitleaks-ci"},
                {"rule-jwt", "jwt", "**/*", "auth", "MEDIUM",
                        "3.2", "JSON Web Token", "cfg-gitleaks-generic"},
                {"rule-gcp-api", "gcp-api-key", "**/*", "gcp,cloud", "HIGH",
                        "3.5", "Google API Key", "cfg-gitleaks-cloud"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("ruleId", r[1]);
            m.put("pathFilter", r[2]);
            m.put("tags", r[3]);
            m.put("severity", r[4]);
            m.put("entropy", r[5]);
            m.put("title", r[6]);
            m.put("configRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "gitleaks" : name.trim();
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
        app.setOwners("gitleaks-sync");
        return applicationRepository.save(app);
    }

    private List<GitleaksConfigEntity> configsFor(UUID tenantId) {
        if (tenantId == null) return configRepository.findAllByOrderByNameAsc();
        List<GitleaksConfigEntity> t = configRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return configRepository.findAllByOrderByNameAsc();
    }

    private List<GitleaksRuleEntity> rulesFor(UUID tenantId) {
        if (tenantId == null) return ruleRepository.findAllByOrderByRuleIdAsc();
        List<GitleaksRuleEntity> t = ruleRepository.findByTenantIdOrderByRuleIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return ruleRepository.findAllByOrderByRuleIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<GitleaksSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (GitleaksSyncRunEntity r : runs) {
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
        GitleaksSyncRunEntity r = new GitleaksSyncRunEntity();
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

    private Map<String, Object> configView(GitleaksConfigEntity e) {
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

    private Map<String, Object> ruleView(GitleaksRuleEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("ruleId", e.getRuleId());
        m.put("pathFilter", e.getPathFilter());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("entropy", e.getEntropy());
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
