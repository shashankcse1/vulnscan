package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.GrypeDbAdvisoryEntity;
import com.vulnscan.core.entity.GrypeDbCacheEntity;
import com.vulnscan.core.entity.GrypeDbMirrorEntity;
import com.vulnscan.core.entity.GrypeDbSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.GrypeDbAdvisoryRepository;
import com.vulnscan.core.repository.GrypeDbCacheRepository;
import com.vulnscan.core.repository.GrypeDbMirrorRepository;
import com.vulnscan.core.repository.GrypeDbSyncRunRepository;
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
 * Wave 109 — Grype vulnerability DB catalog sync lite.
 * Catalog + bind + pull into local cache — not Anchore Enterprise SaaS.
 */
@Service
public class GrypeDbCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/anchore/grype/releases/latest";

    private final GrypeDbMirrorRepository mirrorRepository;
    private final GrypeDbAdvisoryRepository advisoryRepository;
    private final GrypeDbCacheRepository cacheRepository;
    private final GrypeDbSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public GrypeDbCatalogSyncService(GrypeDbMirrorRepository mirrorRepository,
                                     GrypeDbAdvisoryRepository advisoryRepository,
                                     GrypeDbCacheRepository cacheRepository,
                                     GrypeDbSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.mirrorRepository = mirrorRepository;
        this.advisoryRepository = advisoryRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listMirrors(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (GrypeDbMirrorEntity e : mirrorsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getMirrorType() + " "
                        + nullToEmpty(e.getRepository())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(mirrorView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Grype DB mirror catalog — sync/bind/pull-mapped (Wave 109)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listAdvisories(UUID tenantId, String q, UUID mirrorId,
                                              String ecosystem, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = ecosystem == null || ecosystem.isBlank() ? null : ecosystem.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (GrypeDbAdvisoryEntity e : advisoriesFor(tenantId)) {
            if (mirrorId != null && (e.getMirrorId() == null || !mirrorId.equals(e.getMirrorId()))) continue;
            if (eco != null && (e.getEcosystem() == null
                    || !e.getEcosystem().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getVulnId() + " " + nullToEmpty(e.getPackageName()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getEcosystem()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(advisoryView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Grype DB advisory catalog entries (Wave 109)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<GrypeDbMirrorEntity> mirrors = mirrorsFor(tenantId);
        List<GrypeDbAdvisoryEntity> advisories = advisoriesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (GrypeDbMirrorEntity e : mirrors) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mirrors", mirrors.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, mirrors.size() - bound));
        out.put("pulled", pulled);
        out.put("advisories", advisories.size());
        out.put("seedSource", mirrorRepository.countBySource("SEED") + advisoryRepository.countBySource("SEED"));
        out.put("liveSource", mirrorRepository.countBySource("LIVE") + advisoryRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Grype DB catalog summary (Wave 109)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncMirrors(Map<String, Object> body, UUID tenantId, String actor) {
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
            mode = "mirrors-live";
            try {
                candidates.addAll(fetchLiveMirrors(limit));
            } catch (Exception ex) {
                mode = "mirrors-seed(live-failed)";
                candidates.addAll(seedMirrors(limit));
            }
            if (candidates.isEmpty()) {
                mode = "mirrors-seed(live-empty)";
                candidates.addAll(seedMirrors(limit));
            }
        } else {
            mode = forceSeed ? "mirrors-forceSeed" : "mirrors-seed(air-gap)";
            candidates.addAll(seedMirrors(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(mirrorView(upsertMirror(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("GRYPE_DB_MIRROR_SYNC", actor, "GrypeDbMirror", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Grype DB mirror sync dry-run — set dryRun:false; forceSeed for lab"
                : "Grype DB mirrors synced (not Anchore Enterprise SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncAdvisories(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        if (mirrorsFor(tenantId).isEmpty() || forceSeed) {
            syncMirrors(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedAdvisories(limit);
        String mode = forceSeed ? "advisories-forceSeed"
                : (properties.isAirGap() ? "advisories-seed(air-gap)" : "advisories-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(advisoryView(upsertAdvisory(tenantId, c, "SEED")));
            }
            refreshMirrorCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("GRYPE_DB_ADVISORY_SYNC", actor, "GrypeDbAdvisory", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Grype DB advisory sync dry-run — set dryRun:false; forceSeed for lab"
                : "Grype DB advisories synced (catalog subset; not full grype-db blob)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        GrypeDbMirrorEntity e = mirrorRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("Grype DB mirror not found"));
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
            applicationId = findOrCreateApp("grype-db-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        mirrorRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("GRYPE_DB_MIRROR_BOUND", actor, "GrypeDbMirror",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = mirrorView(e);
        out.put("bound", true);
        out.put("cue", "Grype DB mirror bound to local application");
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

        if (mirrorsFor(tenantId).isEmpty() || forceSeed) {
            syncMirrors(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (advisoriesFor(tenantId).isEmpty() || forceSeed) {
            syncAdvisories(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = mirrorsFor(tenantId).stream()
                .map(GrypeDbMirrorEntity::getDbVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (GrypeDbAdvisoryEntity e : advisoriesFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getPackageName() == null ? "" : e.getPackageName();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("vulnId", e.getVulnId());
            row.put("packageName", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            GrypeDbCacheEntity cache = cacheRepository.findByVulnIdAndPackageName(e.getVulnId(), pkg)
                    .orElseGet(GrypeDbCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setVulnId(e.getVulnId());
                cache.setPackageName(pkg);
            }
            cache.setEcosystem(e.getEcosystem());
            cache.setSeverity(e.getSeverity());
            cache.setFixedVersion(e.getFixedVersion());
            cache.setTitle(e.getTitle());
            cache.setDbVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getMirrorId() != null) {
                mirrorRepository.findById(e.getMirrorId()).ifPresent(mirror -> {
                    mirror.setLastPulledAt(now);
                    mirror.setUpdatedAt(now);
                    mirrorRepository.save(mirror);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (GrypeDbMirrorEntity mirror : mirrorsFor(tenantId)) {
                if (mirror.getApplicationId() == null) {
                    mirror.setApplicationId(findOrCreateApp("grype-db-" + mirror.getSlug(), tenantId).getId());
                    mirror.setUpdatedAt(now);
                    mirrorRepository.save(mirror);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("GRYPE_DB_PULL_MAPPED", actor, "GrypeDbAdvisory", null,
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
                ? "Would pull Grype DB advisories into grype_db_cache"
                : "Pulled Grype DB advisories into local cache (not Anchore Enterprise SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 109). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String vulnId, String packageName) {
        if (vulnId == null || vulnId.isBlank()) {
            return Map.of("found", false, "cue", "vulnId required");
        }
        String pkg = packageName == null ? "" : packageName;
        List<GrypeDbCacheEntity> rows = pkg.isBlank()
                ? cacheRepository.findByVulnId(vulnId.toUpperCase(Locale.ROOT))
                : cacheRepository.findByVulnIdAndPackageName(vulnId.toUpperCase(Locale.ROOT), pkg)
                        .map(List::of).orElseGet(() -> cacheRepository.findByVulnId(vulnId));
        if (rows.isEmpty() && !vulnId.equals(vulnId.toUpperCase(Locale.ROOT))) {
            rows = cacheRepository.findByVulnId(vulnId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (GrypeDbCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("vulnId", c.getVulnId());
            m.put("packageName", c.getPackageName() == null || c.getPackageName().isBlank()
                    ? null : c.getPackageName());
            m.put("ecosystem", c.getEcosystem());
            m.put("severity", c.getSeverity());
            m.put("fixedVersion", c.getFixedVersion());
            m.put("title", c.getTitle());
            m.put("dbVersion", c.getDbVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "Grype DB cache lookup (Wave 109)");
        return out;
    }

    private List<Map<String, Object>> fetchLiveMirrors(int limit) throws Exception {
        String url = env("GRYPE_DB_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_GRYPE_DB_URL");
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
            throw new IllegalStateException("Grype DB releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"mirror-grype-db", "Grype vulnerability DB", "grype-db", "VULN_DB",
                        "https://toolbox-data.anchore.io/grype/databases",
                        "Primary Anchore Grype vulnerability database"},
                {"mirror-grype-listing", "Grype listing DB", "grype-listing", "LISTING",
                        "https://toolbox-data.anchore.io/grype/databases/listing.json",
                        "Grype vulnerability DB listing"},
                {"mirror-grype-db-builder", "Grype DB builder", "grype-db-builder", "BUILDER",
                        "https://github.com/anchore/grype-db",
                        "Grype DB builder / schema cue"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("mirrorType", r[3]);
            m.put("repository", r[4]);
            m.put("dbVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private GrypeDbMirrorEntity upsertMirror(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        GrypeDbMirrorEntity e = (tenantId == null
                ? mirrorRepository.findByRemoteId(remoteId)
                : mirrorRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(GrypeDbMirrorEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setMirrorType(String.valueOf(c.getOrDefault("mirrorType", "VULN_DB")));
        e.setRepository(c.get("repository") == null ? null : String.valueOf(c.get("repository")));
        e.setDbVersion(c.get("dbVersion") == null ? null : String.valueOf(c.get("dbVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return mirrorRepository.save(e);
    }

    private GrypeDbAdvisoryEntity upsertAdvisory(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        GrypeDbAdvisoryEntity e = (tenantId == null
                ? advisoryRepository.findByRemoteId(remoteId)
                : advisoryRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(GrypeDbAdvisoryEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setVulnId(String.valueOf(c.get("vulnId")).toUpperCase(Locale.ROOT));
        e.setPackageName(c.get("packageName") == null ? null : String.valueOf(c.get("packageName")));
        e.setEcosystem(c.get("ecosystem") == null ? null : String.valueOf(c.get("ecosystem")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setFixedVersion(c.get("fixedVersion") == null ? null : String.valueOf(c.get("fixedVersion")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String mirrorRemote = c.get("mirrorRemoteId") == null ? "mirror-grype-db" : String.valueOf(c.get("mirrorRemoteId"));
        UUID mirrorId = (tenantId == null
                ? mirrorRepository.findByRemoteId(mirrorRemote)
                : mirrorRepository.findByTenantIdAndRemoteId(tenantId, mirrorRemote))
                .map(GrypeDbMirrorEntity::getId).orElse(null);
        e.setMirrorId(mirrorId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return advisoryRepository.save(e);
    }

    private void refreshMirrorCounts(UUID tenantId) {
        for (GrypeDbMirrorEntity mirror : mirrorsFor(tenantId)) {
            mirror.setAdvisoryCount((int) advisoryRepository.countByMirrorId(mirror.getId()));
            mirror.setUpdatedAt(Instant.now());
            mirrorRepository.save(mirror);
        }
    }

    private List<Map<String, Object>> seedMirrors(int limit) {
        Object[][] rows = {
                {"mirror-grype-db", "Grype vulnerability DB", "grype-db", "VULN_DB",
                        "https://toolbox-data.anchore.io/grype/databases", "2.0-seed",
                        "Primary Anchore Grype vulnerability database (seed)"},
                {"mirror-grype-listing", "Grype listing DB", "grype-listing", "LISTING",
                        "https://toolbox-data.anchore.io/grype/databases/listing.json", "1.0-seed",
                        "Grype vulnerability DB listing (seed)"},
                {"mirror-grype-db-builder", "Grype DB builder", "grype-db-builder", "BUILDER",
                        "https://github.com/anchore/grype-db", "1.0-seed",
                        "Grype DB builder / schema cue (seed)"},
                {"mirror-grype-offline", "Grype offline air-gap pack", "grype-offline", "OFFLINE",
                        "file://grype-db-offline", "airgap-seed",
                        "Air-gap locality pack for Grype DB advisories"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("mirrorType", r[3]);
            m.put("repository", r[4]);
            m.put("dbVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedAdvisories(int limit) {
        Object[][] rows = {
                {"adv-CVE-2021-44228-log4j", "CVE-2021-44228", "log4j-core", "maven", "CRITICAL",
                        "2.17.0", "Log4Shell RCE", "mirror-grype-db"},
                {"adv-CVE-2022-22965-spring", "CVE-2022-22965", "spring-beans", "maven", "CRITICAL",
                        "5.3.18", "Spring4Shell", "mirror-grype-listing"},
                {"adv-CVE-2023-38545-curl", "CVE-2023-38545", "curl", "os", "HIGH",
                        "8.4.0", "curl SOCKS5 heap overflow", "mirror-grype-db"},
                {"adv-CVE-2024-21626-runc", "CVE-2024-21626", "runc", "os", "HIGH",
                        "1.1.12", "runc container breakout", "mirror-grype-db"},
                {"adv-CVE-2019-10744-lodash", "CVE-2019-10744", "lodash", "npm", "HIGH",
                        "4.17.12", "lodash prototype pollution", "mirror-grype-db"},
                {"adv-CVE-2022-24765-git", "CVE-2022-24765", "git", "os", "HIGH",
                        "2.35.2", "Git privilege escalation", "mirror-grype-offline"},
                {"adv-GHSA-jfh8-c2jp-5v3q", "GHSA-JFH8-C2JP-5V3Q", "log4j-core", "maven", "CRITICAL",
                        "2.17.0", "Log4j GHSA twin", "mirror-grype-listing"},
                {"adv-GHSA-GRYPE-SEED-0001", "GHSA-GRYPE-SEED-0001", "dockerfile", "dockerfile", "HIGH",
                        null, "dockerfile runs as root (grype cue)", "mirror-grype-db-builder"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("vulnId", r[1]);
            m.put("packageName", r[2]);
            m.put("ecosystem", r[3]);
            m.put("severity", r[4]);
            m.put("fixedVersion", r[5]);
            m.put("title", r[6]);
            m.put("mirrorRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "grype-db" : name.trim();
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
        app.setOwners("grype-db-sync");
        return applicationRepository.save(app);
    }

    private List<GrypeDbMirrorEntity> mirrorsFor(UUID tenantId) {
        if (tenantId == null) return mirrorRepository.findAllByOrderByNameAsc();
        List<GrypeDbMirrorEntity> t = mirrorRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return mirrorRepository.findAllByOrderByNameAsc();
    }

    private List<GrypeDbAdvisoryEntity> advisoriesFor(UUID tenantId) {
        if (tenantId == null) return advisoryRepository.findAllByOrderByVulnIdAsc();
        List<GrypeDbAdvisoryEntity> t = advisoryRepository.findByTenantIdOrderByVulnIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return advisoryRepository.findAllByOrderByVulnIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<GrypeDbSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (GrypeDbSyncRunEntity r : runs) {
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
        GrypeDbSyncRunEntity r = new GrypeDbSyncRunEntity();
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

    private Map<String, Object> mirrorView(GrypeDbMirrorEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("mirrorType", e.getMirrorType());
        m.put("repository", e.getRepository());
        m.put("dbVersion", e.getDbVersion());
        m.put("description", e.getDescription());
        m.put("advisoryCount", e.getAdvisoryCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> advisoryView(GrypeDbAdvisoryEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("vulnId", e.getVulnId());
        m.put("packageName", e.getPackageName());
        m.put("ecosystem", e.getEcosystem());
        m.put("severity", e.getSeverity());
        m.put("fixedVersion", e.getFixedVersion());
        m.put("title", e.getTitle());
        m.put("mirrorId", e.getMirrorId() == null ? null : e.getMirrorId().toString());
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
