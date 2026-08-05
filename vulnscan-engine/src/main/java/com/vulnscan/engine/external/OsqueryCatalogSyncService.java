package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.OsqueryQueryEntity;
import com.vulnscan.core.entity.OsqueryQueryCacheEntity;
import com.vulnscan.core.entity.OsqueryPackEntity;
import com.vulnscan.core.entity.OsquerySyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.OsqueryQueryRepository;
import com.vulnscan.core.repository.OsqueryQueryCacheRepository;
import com.vulnscan.core.repository.OsqueryPackRepository;
import com.vulnscan.core.repository.OsquerySyncRunRepository;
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
 * Wave 117 — osquery pack / query catalog sync lite.
 * Pack + bind + pull into local cache — not Fleet / Kolide / osquery SaaS.
 */
@Service
public class OsqueryCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/osquery/osquery/releases/latest";

    private final OsqueryPackRepository packRepository;
    private final OsqueryQueryRepository queryRepository;
    private final OsqueryQueryCacheRepository cacheRepository;
    private final OsquerySyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public OsqueryCatalogSyncService(OsqueryPackRepository packRepository,
                                     OsqueryQueryRepository queryRepository,
                                     OsqueryQueryCacheRepository cacheRepository,
                                     OsquerySyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.packRepository = packRepository;
        this.queryRepository = queryRepository;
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
        for (OsqueryPackEntity e : packsFor(tenantId)) {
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
        out.put("cue", "osquery query catalog — sync/bind/pull-mapped (Wave 117)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listQueries(UUID tenantId, String q, UUID packId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (OsqueryQueryEntity e : queriesFor(tenantId)) {
            if (packId != null && (e.getPackId() == null || !packId.equals(e.getPackId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getQueryName() + " " + nullToEmpty(e.getPlatform()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(queryView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "osquery query catalog entries (Wave 117)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<OsqueryPackEntity> packs = packsFor(tenantId);
        List<OsqueryQueryEntity> queries = queriesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (OsqueryPackEntity e : packs) {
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
        out.put("queries", queries.size());
        out.put("seedSource", packRepository.countBySource("SEED") + queryRepository.countBySource("SEED"));
        out.put("liveSource", packRepository.countBySource("LIVE") + queryRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "osquery pack summary (Wave 117)");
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
        auditService.record("OSQUERY_PACK_SYNC", actor, "OsqueryPack", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "osquery pack sync dry-run — set dryRun:false; forceSeed for lab"
                : "osquery packs synced (not Fleet / Kolide / osquery SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncQueries(Map<String, Object> body, UUID tenantId, String actor) {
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

        List<Map<String, Object>> candidates = seedQueries(limit);
        String mode = forceSeed ? "queries-forceSeed"
                : (properties.isAirGap() ? "queries-seed(air-gap)" : "queries-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(queryView(upsertQuery(tenantId, c, "SEED")));
            }
            refreshPackCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("OSQUERY_QUERY_SYNC", actor, "OsqueryQuery", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "osquery query sync dry-run — set dryRun:false; forceSeed for lab"
                : "osquery queries synced (catalog subset; not Fleet / Kolide / osquery SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        OsqueryPackEntity e = packRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("osquery pack not found"));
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
            applicationId = findOrCreateApp("osquery-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        packRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("OSQUERY_PACK_BOUND", actor, "OsqueryPack",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = packView(e);
        out.put("bound", true);
        out.put("cue", "osquery pack bound to local application");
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
        if (queriesFor(tenantId).isEmpty() || forceSeed) {
            syncQueries(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = packsFor(tenantId).stream()
                .map(OsqueryPackEntity::getPackVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (OsqueryQueryEntity e : queriesFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getPlatform() == null ? "" : e.getPlatform();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("queryName", e.getQueryName());
            row.put("platform", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            OsqueryQueryCacheEntity cache = cacheRepository.findByQueryNameAndPlatform(e.getQueryName(), pkg)
                    .orElseGet(OsqueryQueryCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setQueryName(e.getQueryName());
                cache.setPlatform(pkg);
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
            for (OsqueryPackEntity catalog : packsFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("osquery-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    packRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("OSQUERY_PULL_MAPPED", actor, "OsqueryQuery", null,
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
                ? "Would pull osquery queries into osquery_query_cache"
                : "Pulled osquery queries into local cache (not Fleet / Kolide / osquery SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 117). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String queryName, String platform) {
        if (queryName == null || queryName.isBlank()) {
            return Map.of("found", false, "cue", "queryName required");
        }
        String flt = platform == null ? "" : platform;
        List<OsqueryQueryCacheEntity> rows = flt.isBlank()
                ? cacheRepository.findByQueryName(queryName)
                : cacheRepository.findByQueryNameAndPlatform(queryName, flt)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByQueryName(queryName);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (OsqueryQueryCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("queryName", c.getQueryName());
            m.put("platform", c.getPlatform() == null || c.getPlatform().isBlank()
                    ? null : c.getPlatform());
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
        out.put("cue", "osquery query cache lookup (Wave 117)");
        return out;
    }

    private List<Map<String, Object>> fetchLivePacks(int limit) throws Exception {
        String url = env("OSQUERY_PACKS_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_OSQUERY_URL");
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
            throw new IllegalStateException("osquery releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
                                Object[][] base = {
                {"pack-osquery-ir", "osquery incident-response pack", "osquery-ir", "IR",
                        "https://github.com/osquery/osquery",
                        "Official osquery incident-response pack cue"},
                {"pack-osquery-vuln", "osquery vulnerability-management pack", "osquery-vuln", "VULN",
                        "https://github.com/osquery/osquery",
                        "osquery vulnerability-management pack cue"},
                {"pack-osquery-hw", "osquery hardware-monitoring pack", "osquery-hw", "HARDWARE",
                        "https://github.com/osquery/osquery",
                        "osquery hardware-monitoring pack cue"},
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

    private OsqueryPackEntity upsertPack(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        OsqueryPackEntity e = (tenantId == null
                ? packRepository.findByRemoteId(remoteId)
                : packRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(OsqueryPackEntity::new);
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

    private OsqueryQueryEntity upsertQuery(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        OsqueryQueryEntity e = (tenantId == null
                ? queryRepository.findByRemoteId(remoteId)
                : queryRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(OsqueryQueryEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setQueryName(String.valueOf(c.get("queryName")));
        e.setPlatform(c.get("platform") == null ? null : String.valueOf(c.get("platform")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String catalogRemote = c.get("packRemoteId") == null
                ? "pack-osquery-ir" : String.valueOf(c.get("packRemoteId"));
        UUID configId = (tenantId == null
                ? packRepository.findByRemoteId(catalogRemote)
                : packRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(OsqueryPackEntity::getId).orElse(null);
        e.setPackId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return queryRepository.save(e);
    }

    private void refreshPackCounts(UUID tenantId) {
        for (OsqueryPackEntity catalog : packsFor(tenantId)) {
            catalog.setQueryCount((int) queryRepository.countByPackId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            packRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedPacks(int limit) {
        Object[][] rows = {
                {"pack-osquery-ir", "osquery incident-response pack", "osquery-ir", "IR",
                        "https://github.com/osquery/osquery", "5.x-seed",
                        "Official osquery incident-response pack cue (seed)"},
                {"pack-osquery-vuln", "osquery vulnerability-management pack", "osquery-vuln", "VULN",
                        "https://github.com/osquery/osquery", "5.x-seed",
                        "osquery vulnerability-management pack cue (seed)"},
                {"pack-osquery-hw", "osquery hardware-monitoring pack", "osquery-hw", "HARDWARE",
                        "https://github.com/osquery/osquery", "5.x-seed",
                        "osquery hardware-monitoring pack cue (seed)"},
                {"pack-osquery-offline", "osquery offline air-gap pack", "osquery-offline", "OFFLINE",
                        "file://osquery-packs.conf", "airgap-seed",
                        "Air-gap osquery query pack"},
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

    private List<Map<String, Object>> seedQueries(int limit) {
        Object[][] rows = {
                {"q-listening-ports", "listening_ports", "linux,darwin,windows",
                        "network,listen,ir", "CRITICAL", "5.x",
                        "Enumerate listening TCP/UDP ports", "pack-osquery-ir"},
                {"q-process-open-sockets", "process_open_sockets", "linux,darwin",
                        "network,process,ir", "HIGH", "5.x",
                        "Map processes to open sockets", "pack-osquery-ir"},
                {"q-logged-in-users", "logged_in_users", "linux,darwin,windows",
                        "identity,session,ir", "HIGH", "5.x",
                        "Currently logged-in users", "pack-osquery-ir"},
                {"q-deb-packages", "deb_packages", "linux",
                        "vuln,packages,apt", "HIGH", "5.x",
                        "Installed Debian/Ubuntu packages", "pack-osquery-vuln"},
                {"q-rpm-packages", "rpm_packages", "linux",
                        "vuln,packages,rpm", "HIGH", "5.x",
                        "Installed RPM packages", "pack-osquery-vuln"},
                {"q-chrome-extensions", "chrome_extensions", "linux,darwin,windows",
                        "vuln,browser,extensions", "MEDIUM", "5.x",
                        "Installed Chrome extensions", "pack-osquery-vuln"},
                {"q-disk-encryption", "disk_encryption", "linux,darwin,windows",
                        "hardware,encryption,hw", "MEDIUM", "5.x",
                        "Disk encryption status", "pack-osquery-hw"},
                {"q-offline-kernel", "kernel_info", "linux",
                        "hardware,kernel,offline", "INFO", "airgap",
                        "Air-gap kernel info query cue", "pack-osquery-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("queryName", r[1]);
            m.put("platform", r[2]);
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
        String appName = name == null || name.isBlank() ? "osquery" : name.trim();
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
        app.setOwners("osquery-sync");
        return applicationRepository.save(app);
    }

    private List<OsqueryPackEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByNameAsc();
        List<OsqueryPackEntity> t = packRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByNameAsc();
    }

    private List<OsqueryQueryEntity> queriesFor(UUID tenantId) {
        if (tenantId == null) return queryRepository.findAllByOrderByQueryNameAsc();
        List<OsqueryQueryEntity> t = queryRepository.findByTenantIdOrderByQueryNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return queryRepository.findAllByOrderByQueryNameAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<OsquerySyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (OsquerySyncRunEntity r : runs) {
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
        OsquerySyncRunEntity r = new OsquerySyncRunEntity();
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

    private Map<String, Object> packView(OsqueryPackEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("packType", e.getPackType());
        m.put("packUrl", e.getPackUrl());
        m.put("packVersion", e.getPackVersion());
        m.put("description", e.getDescription());
        m.put("queryCount", e.getQueryCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> queryView(OsqueryQueryEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("queryName", e.getQueryName());
        m.put("platform", e.getPlatform());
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
