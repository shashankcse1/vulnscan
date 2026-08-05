package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.WazuhRuleEntity;
import com.vulnscan.core.entity.WazuhRuleCacheEntity;
import com.vulnscan.core.entity.WazuhRulePackEntity;
import com.vulnscan.core.entity.WazuhSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.WazuhRuleRepository;
import com.vulnscan.core.repository.WazuhRuleCacheRepository;
import com.vulnscan.core.repository.WazuhRulePackRepository;
import com.vulnscan.core.repository.WazuhSyncRunRepository;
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
 * Wave 119 — Wazuh rule-pack / rule catalog sync lite.
 * Benchmark + bind + pull into local cache — not Wazuh Cloud / SIEM SaaS.
 */
@Service
public class WazuhCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/wazuh/wazuh/releases/latest";

    private final WazuhRulePackRepository packRepository;
    private final WazuhRuleRepository ruleRepository;
    private final WazuhRuleCacheRepository cacheRepository;
    private final WazuhSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public WazuhCatalogSyncService(WazuhRulePackRepository packRepository,
                                     WazuhRuleRepository ruleRepository,
                                     WazuhRuleCacheRepository cacheRepository,
                                     WazuhSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.packRepository = packRepository;
        this.ruleRepository = ruleRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPacks(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (WazuhRulePackEntity e : packsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getPackType() + " "
                        + nullToEmpty(e.getPackUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(packView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Wazuh rule catalog — sync/bind/pull-mapped (Wave 119)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listRules(UUID tenantId, String q, UUID packId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (WazuhRuleEntity e : rulesFor(tenantId)) {
            if (packId != null && (e.getPackId() == null || !packId.equals(e.getPackId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getRuleId() + " " + nullToEmpty(e.getMitre()) + " "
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
        out.put("cue", "Wazuh rule catalog entries (Wave 119)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<WazuhRulePackEntity> packs = packsFor(tenantId);
        List<WazuhRuleEntity> rules = rulesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (WazuhRulePackEntity e : packs) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packs", packs.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, packs.size() - bound));
        out.put("pulled", pulled);
        out.put("rules", rules.size());
        out.put("seedSource", packRepository.countBySource("SEED") + ruleRepository.countBySource("SEED"));
        out.put("liveSource", packRepository.countBySource("LIVE") + ruleRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Wazuh rule pack summary (Wave 119)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncPacks(Map<String, Object> body, UUID tenantId, String actor) {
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
            mode = "packs-live";
            try {
                candidates.addAll(fetchLivePacks(limit));
            } catch (Exception ex) {
                mode = "packs-seed(live-failed)";
                candidates.addAll(seedPacks(limit));
            }
            if (candidates.isEmpty()) {
                mode = "packs-seed(live-empty)";
                candidates.addAll(seedPacks(limit));
            }
        } else {
            mode = forceSeed ? "packs-forceSeed" : "packs-seed(air-gap)";
            candidates.addAll(seedPacks(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(packView(upsertPack(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("WAZUH_PACK_SYNC", actor, "WazuhRulePack", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Wazuh rule pack sync dry-run — set dryRun:false; forceSeed for lab"
                : "Wazuh rule packs synced (not Wazuh Cloud / SIEM SaaS)");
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

        if (packsFor(tenantId).isEmpty() || forceSeed) {
            syncPacks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedRules(limit);
        String mode = forceSeed ? "rules-forceSeed"
                : (properties.isAirGap() ? "rules-seed(air-gap)" : "rules-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(ruleView(upsertRule(tenantId, c, "SEED")));
            }
            refreshPackCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("WAZUH_RULE_SYNC", actor, "WazuhRule", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Wazuh rule sync dry-run — set dryRun:false; forceSeed for lab"
                : "Wazuh rules synced (catalog subset; not Wazuh Cloud / SIEM SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        WazuhRulePackEntity e = packRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("Wazuh rule pack not found"));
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
            applicationId = findOrCreateApp("wazuh-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        packRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("WAZUH_PACK_BOUND", actor, "WazuhRulePack",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = packView(e);
        out.put("bound", true);
        out.put("cue", "Wazuh rule pack bound to local application");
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

        if (packsFor(tenantId).isEmpty() || forceSeed) {
            syncPacks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (rulesFor(tenantId).isEmpty() || forceSeed) {
            syncRules(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = packsFor(tenantId).stream()
                .map(WazuhRulePackEntity::getPackVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (WazuhRuleEntity e : rulesFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getMitre() == null ? "" : e.getMitre();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", e.getRuleId());
            row.put("mitre", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            WazuhRuleCacheEntity cache = cacheRepository.findByRuleIdAndMitre(e.getRuleId(), pkg)
                    .orElseGet(WazuhRuleCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setRuleId(e.getRuleId());
                cache.setMitre(pkg);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVersion(e.getVersion());
            cache.setTitle(e.getTitle());
            cache.setPackVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getPackId() != null) {
                packRepository.findById(e.getPackId()).ifPresent(cfg -> {
                    cfg.setLastPulledAt(now);
                    cfg.setUpdatedAt(now);
                    packRepository.save(cfg);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (WazuhRulePackEntity catalog : packsFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("wazuh-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    packRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("WAZUH_PULL_MAPPED", actor, "WazuhRule", null,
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
                ? "Would pull Wazuh rules into wazuh_rule_cache"
                : "Pulled Wazuh rules into local cache (not Wazuh Cloud / SIEM SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 119). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String ruleId, String mitre) {
        if (ruleId == null || ruleId.isBlank()) {
            return Map.of("found", false, "cue", "ruleId required");
        }
        String flt = mitre == null ? "" : mitre;
        List<WazuhRuleCacheEntity> rows = flt.isBlank()
                ? cacheRepository.findByRuleId(ruleId)
                : cacheRepository.findByRuleIdAndMitre(ruleId, flt)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByRuleId(ruleId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (WazuhRuleCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ruleId", c.getRuleId());
            m.put("mitre", c.getMitre() == null || c.getMitre().isBlank()
                    ? null : c.getMitre());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("version", c.getVersion());
            m.put("title", c.getTitle());
            m.put("packVersion", c.getPackVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "Wazuh rule cache lookup (Wave 119)");
        return out;
    }

    private List<Map<String, Object>> fetchLivePacks(int limit) throws Exception {
        String url = env("WAZUH_RULES_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_WAZUH_RULES_URL");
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
            throw new IllegalStateException("Wazuh rules releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"pack-wazuh-auth", "Wazuh authentication rules", "wazuh-auth", "AUTH",
                        "https://github.com/wazuh/wazuh",
                        "Official wazuh/wazuh authentication rules"},
                {"pack-wazuh-syscheck", "Wazuh syscheck / FIM rules", "wazuh-syscheck", "SYSCHECK",
                        "https://github.com/wazuh/wazuh",
                        "File integrity monitoring rules pack cue"},
                {"pack-wazuh-attack", "Wazuh attack / MITRE rules", "wazuh-attack", "ATTACK",
                        "https://github.com/wazuh/wazuh",
                        "Attack detection + MITRE mapping rules pack cue"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("packType", r[3]);
            m.put("packUrl", r[4]);
            m.put("packVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private WazuhRulePackEntity upsertPack(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        WazuhRulePackEntity e = (tenantId == null
                ? packRepository.findByRemoteId(remoteId)
                : packRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(WazuhRulePackEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setPackType(String.valueOf(c.getOrDefault("packType", "DEFAULT")));
        e.setPackUrl(c.get("packUrl") == null ? null : String.valueOf(c.get("packUrl")));
        e.setPackVersion(c.get("packVersion") == null ? null : String.valueOf(c.get("packVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return packRepository.save(e);
    }

    private WazuhRuleEntity upsertRule(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        WazuhRuleEntity e = (tenantId == null
                ? ruleRepository.findByRemoteId(remoteId)
                : ruleRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(WazuhRuleEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setRuleId(String.valueOf(c.get("ruleId")));
        e.setMitre(c.get("mitre") == null ? null : String.valueOf(c.get("mitre")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String catalogRemote = c.get("packRemoteId") == null
                ? "pack-wazuh-auth" : String.valueOf(c.get("packRemoteId"));
        UUID configId = (tenantId == null
                ? packRepository.findByRemoteId(catalogRemote)
                : packRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(WazuhRulePackEntity::getId).orElse(null);
        e.setPackId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return ruleRepository.save(e);
    }

    private void refreshPackCounts(UUID tenantId) {
        for (WazuhRulePackEntity catalog : packsFor(tenantId)) {
            catalog.setRuleCount((int) ruleRepository.countByPackId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            packRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedPacks(int limit) {
        Object[][] rows = {
                {"pack-wazuh-auth", "Wazuh authentication rules", "wazuh-auth", "AUTH",
                        "https://github.com/wazuh/wazuh", "4.x-seed",
                        "SSH / auth failure rules pack (seed)"},
                {"pack-wazuh-syscheck", "Wazuh syscheck / FIM rules", "wazuh-syscheck", "SYSCHECK",
                        "https://github.com/wazuh/wazuh", "4.x-seed",
                        "File integrity monitoring rules pack cue (seed)"},
                {"pack-wazuh-attack", "Wazuh attack / MITRE rules", "wazuh-attack", "ATTACK",
                        "https://github.com/wazuh/wazuh", "4.x-seed",
                        "Attack detection + MITRE mapping rules pack cue (seed)"},
                {"pack-wazuh-offline", "Wazuh offline air-gap rules pack", "wazuh-offline", "OFFLINE",
                        "file://wazuh-rules.xml", "airgap-seed",
                        "Air-gap Wazuh rules pack"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("packType", r[3]);
            m.put("packUrl", r[4]);
            m.put("packVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedRules(int limit) {
        Object[][] rows = {
                {"rule-5710", "5710", "TA0006",
                        "sshd,authentication", "CRITICAL", "4.x",
                        "sshd: authentication failed from same source IP", "pack-wazuh-auth"},
                {"rule-5503", "5503", "TA0003",
                        "syscheck,fim", "HIGH", "4.x",
                        "Integrity checksum changed", "pack-wazuh-syscheck"},
                {"rule-5712", "5712", "TA0006",
                        "sshd,bruteforce", "HIGH", "4.x",
                        "sshd: brute force trying to get access to the system", "pack-wazuh-auth"},
                {"rule-31103", "31103", "TA0001",
                        "web,attack", "HIGH", "4.x",
                        "SQL injection attempt", "pack-wazuh-attack"},
                {"rule-31104", "31104", "TA0001",
                        "web,attack", "CRITICAL", "4.x",
                        "XSS (Cross Site Scripting) attempt", "pack-wazuh-attack"},
                {"rule-5104", "5104", "TA0005",
                        "syscheck,persistence", "MEDIUM", "4.x",
                        "New file added to the system", "pack-wazuh-syscheck"},
                {"rule-100002", "100002", "TA0040",
                        "malware,crypto", "CRITICAL", "4.x",
                        "Possible crypto mining activity", "pack-wazuh-attack"},
                {"rule-99999", "99999", "TA0002",
                        "offline,lab", "INFO", "airgap",
                        "Air-gap Wazuh catalog marker rule", "pack-wazuh-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("ruleId", r[1]);
            m.put("mitre", r[2]);
            m.put("tags", r[3]);
            m.put("severity", r[4]);
            m.put("version", r[5]);
            m.put("title", r[6]);
            m.put("packRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "wazuh" : name.trim();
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
        app.setOwners("wazuh-sync");
        return applicationRepository.save(app);
    }

    private List<WazuhRulePackEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByNameAsc();
        List<WazuhRulePackEntity> t = packRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByNameAsc();
    }

    private List<WazuhRuleEntity> rulesFor(UUID tenantId) {
        if (tenantId == null) return ruleRepository.findAllByOrderByRuleIdAsc();
        List<WazuhRuleEntity> t = ruleRepository.findByTenantIdOrderByRuleIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return ruleRepository.findAllByOrderByRuleIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<WazuhSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (WazuhSyncRunEntity r : runs) {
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
        WazuhSyncRunEntity r = new WazuhSyncRunEntity();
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

    private Map<String, Object> packView(WazuhRulePackEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("packType", e.getPackType());
        m.put("packUrl", e.getPackUrl());
        m.put("packVersion", e.getPackVersion());
        m.put("description", e.getDescription());
        m.put("ruleCount", e.getRuleCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> ruleView(WazuhRuleEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("ruleId", e.getRuleId());
        m.put("mitre", e.getMitre());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("version", e.getVersion());
        m.put("title", e.getTitle());
        m.put("packId", e.getPackId() == null ? null : e.getPackId().toString());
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
