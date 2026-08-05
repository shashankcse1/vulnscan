package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FalcoRuleEntity;
import com.vulnscan.core.entity.FalcoRuleCacheEntity;
import com.vulnscan.core.entity.FalcoRulePackEntity;
import com.vulnscan.core.entity.FalcoSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FalcoRuleRepository;
import com.vulnscan.core.repository.FalcoRuleCacheRepository;
import com.vulnscan.core.repository.FalcoRulePackRepository;
import com.vulnscan.core.repository.FalcoSyncRunRepository;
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
 * Wave 116 — Falco rule-pack / rule catalog sync lite.
 * Benchmark + bind + pull into local cache — not Falco Cloud / Sysdig Secure SaaS.
 */
@Service
public class FalcoCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/falcosecurity/rules/releases/latest";

    private final FalcoRulePackRepository packRepository;
    private final FalcoRuleRepository ruleRepository;
    private final FalcoRuleCacheRepository cacheRepository;
    private final FalcoSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public FalcoCatalogSyncService(FalcoRulePackRepository packRepository,
                                     FalcoRuleRepository ruleRepository,
                                     FalcoRuleCacheRepository cacheRepository,
                                     FalcoSyncRunRepository syncRunRepository,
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
        for (FalcoRulePackEntity e : packsFor(tenantId)) {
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
        out.put("cue", "Falco rule catalog — sync/bind/pull-mapped (Wave 116)");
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
        for (FalcoRuleEntity e : rulesFor(tenantId)) {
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
        out.put("cue", "Falco rule catalog entries (Wave 116)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<FalcoRulePackEntity> packs = packsFor(tenantId);
        List<FalcoRuleEntity> rules = rulesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (FalcoRulePackEntity e : packs) {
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
        out.put("cue", "Falco rule pack summary (Wave 116)");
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
        auditService.record("FALCO_PACK_SYNC", actor, "FalcoRulePack", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Falco rule pack sync dry-run — set dryRun:false; forceSeed for lab"
                : "Falco rule packs synced (not Falco Cloud / Sysdig Secure SaaS)");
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
        auditService.record("FALCO_RULE_SYNC", actor, "FalcoRule", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Falco rule sync dry-run — set dryRun:false; forceSeed for lab"
                : "Falco rules synced (catalog subset; not Falco Cloud / Sysdig Secure SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        FalcoRulePackEntity e = packRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("Falco rule pack not found"));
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
            applicationId = findOrCreateApp("falco-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        packRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("FALCO_PACK_BOUND", actor, "FalcoRulePack",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = packView(e);
        out.put("bound", true);
        out.put("cue", "Falco rule pack bound to local application");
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
                .map(FalcoRulePackEntity::getPackVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (FalcoRuleEntity e : rulesFor(tenantId)) {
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
            FalcoRuleCacheEntity cache = cacheRepository.findByRuleIdAndMitre(e.getRuleId(), pkg)
                    .orElseGet(FalcoRuleCacheEntity::new);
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
            for (FalcoRulePackEntity catalog : packsFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("falco-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    packRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("FALCO_PULL_MAPPED", actor, "FalcoRule", null,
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
                ? "Would pull Falco rules into falco_rule_cache"
                : "Pulled Falco rules into local cache (not Falco Cloud / Sysdig Secure SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 116). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String ruleId, String mitre) {
        if (ruleId == null || ruleId.isBlank()) {
            return Map.of("found", false, "cue", "ruleId required");
        }
        String flt = mitre == null ? "" : mitre;
        List<FalcoRuleCacheEntity> rows = flt.isBlank()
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
        for (FalcoRuleCacheEntity c : rows) {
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
        out.put("cue", "Falco rule cache lookup (Wave 116)");
        return out;
    }

    private List<Map<String, Object>> fetchLivePacks(int limit) throws Exception {
        String url = env("FALCO_RULES_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_FALCO_RULES_URL");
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
            throw new IllegalStateException("Falco rules releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
                                Object[][] base = {
                {"pack-falco-default", "Falco default rules pack", "falco-default", "DEFAULT",
                        "https://github.com/falcosecurity/rules",
                        "Official falcosecurity/rules default pack"},
                {"pack-falco-privileged", "Falco privileged container pack", "falco-privileged", "PRIVILEGED",
                        "https://github.com/falcosecurity/rules",
                        "Falco privileged-container rules pack cue"},
                {"pack-falco-network", "Falco network rules pack", "falco-network", "NETWORK",
                        "https://github.com/falcosecurity/rules",
                        "Falco network/exfiltration rules pack cue"},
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

    private FalcoRulePackEntity upsertPack(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        FalcoRulePackEntity e = (tenantId == null
                ? packRepository.findByRemoteId(remoteId)
                : packRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(FalcoRulePackEntity::new);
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

    private FalcoRuleEntity upsertRule(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        FalcoRuleEntity e = (tenantId == null
                ? ruleRepository.findByRemoteId(remoteId)
                : ruleRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(FalcoRuleEntity::new);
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
                ? "pack-falco-default" : String.valueOf(c.get("packRemoteId"));
        UUID configId = (tenantId == null
                ? packRepository.findByRemoteId(catalogRemote)
                : packRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(FalcoRulePackEntity::getId).orElse(null);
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
        for (FalcoRulePackEntity catalog : packsFor(tenantId)) {
            catalog.setRuleCount((int) ruleRepository.countByPackId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            packRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedPacks(int limit) {
        Object[][] rows = {
                {"pack-falco-default", "Falco default rules pack", "falco-default", "DEFAULT",
                        "https://github.com/falcosecurity/rules", "3.x-seed",
                        "Official falcosecurity/rules default pack (seed)"},
                {"pack-falco-privileged", "Falco privileged container pack", "falco-privileged", "PRIVILEGED",
                        "https://github.com/falcosecurity/rules", "3.x-seed",
                        "Falco privileged-container rules pack cue (seed)"},
                {"pack-falco-network", "Falco network rules pack", "falco-network", "NETWORK",
                        "https://github.com/falcosecurity/rules", "3.x-seed",
                        "Falco network/exfiltration rules pack cue (seed)"},
                {"pack-falco-offline", "Falco offline air-gap rules pack", "falco-offline", "OFFLINE",
                        "file://falco-rules.yaml", "airgap-seed",
                        "Air-gap Falco rules pack"},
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
                {"rule-terminal-shell", "Terminal shell in container", "TA0002",
                        "container,shell,exec", "CRITICAL", "3.x",
                        "A shell was spawned in a container with an attached terminal", "pack-falco-default"},
                {"rule-write-below-binary", "Write below binary", "TA0005",
                        "filesystem,persistence", "CRITICAL", "3.x",
                        "File below a known binary directory opened for writing", "pack-falco-default"},
                {"rule-read-sensitive-file", "Read sensitive file untrusted", "TA0006",
                        "filesystem,credential", "HIGH", "3.x",
                        "Untrusted process read sensitive file", "pack-falco-default"},
                {"rule-privileged-container", "Launch Privileged Container", "TA0004",
                        "container,privileged", "HIGH", "3.x",
                        "Container started with privileged mode", "pack-falco-privileged"},
                {"rule-host-network", "Create HostNetwork Pod", "TA0004",
                        "k8s,network,host", "HIGH", "3.x",
                        "Pod created with hostNetwork", "pack-falco-privileged"},
                {"rule-outbound-dns", "Unexpected outbound DNS traffic", "TA0011",
                        "network,dns,exfil", "MEDIUM", "3.x",
                        "Unexpected DNS query from container", "pack-falco-network"},
                {"rule-crypto-mining", "Detect crypto mining pool contact", "TA0040",
                        "network,crypto,mining", "CRITICAL", "3.x",
                        "Contact with known crypto mining pool", "pack-falco-network"},
                {"rule-offline-ptrace", "Ptrace attach attempt", "TA0002",
                        "process,ptrace,offline", "INFO", "airgap",
                        "Air-gap ptrace attach rule cue", "pack-falco-offline"},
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
        String appName = name == null || name.isBlank() ? "falco" : name.trim();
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
        app.setOwners("falco-sync");
        return applicationRepository.save(app);
    }

    private List<FalcoRulePackEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByNameAsc();
        List<FalcoRulePackEntity> t = packRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByNameAsc();
    }

    private List<FalcoRuleEntity> rulesFor(UUID tenantId) {
        if (tenantId == null) return ruleRepository.findAllByOrderByRuleIdAsc();
        List<FalcoRuleEntity> t = ruleRepository.findByTenantIdOrderByRuleIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return ruleRepository.findAllByOrderByRuleIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<FalcoSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (FalcoSyncRunEntity r : runs) {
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
        FalcoSyncRunEntity r = new FalcoSyncRunEntity();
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

    private Map<String, Object> packView(FalcoRulePackEntity e) {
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

    private Map<String, Object> ruleView(FalcoRuleEntity e) {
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
