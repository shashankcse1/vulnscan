package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.SyftPackageEntity;
import com.vulnscan.core.entity.SyftPackageCacheEntity;
import com.vulnscan.core.entity.SyftCatalogEntity;
import com.vulnscan.core.entity.SyftSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.SyftPackageRepository;
import com.vulnscan.core.repository.SyftPackageCacheRepository;
import com.vulnscan.core.repository.SyftCatalogRepository;
import com.vulnscan.core.repository.SyftSyncRunRepository;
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
 * Wave 112 — Syft SBOM catalog / package catalog sync lite.
 * Catalog + bind + pull into local cache — not Anchore Enterprise SaaS.
 */
@Service
public class SyftCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/anchore/syft/releases/latest";

    private final SyftCatalogRepository catalogRepository;
    private final SyftPackageRepository packageRepository;
    private final SyftPackageCacheRepository cacheRepository;
    private final SyftSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SyftCatalogSyncService(SyftCatalogRepository catalogRepository,
                                     SyftPackageRepository packageRepository,
                                     SyftPackageCacheRepository cacheRepository,
                                     SyftSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.catalogRepository = catalogRepository;
        this.packageRepository = packageRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listCatalogs(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SyftCatalogEntity e : catalogsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getCatalogType() + " "
                        + nullToEmpty(e.getCatalogUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(catalogView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Syft SBOM package catalog — sync/bind/pull-mapped (Wave 112)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPackages(UUID tenantId, String q, UUID catalogId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SyftPackageEntity e : packagesFor(tenantId)) {
            if (catalogId != null && (e.getCatalogId() == null || !catalogId.equals(e.getCatalogId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getPackageId() + " " + nullToEmpty(e.getPurl()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(packageView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Syft package catalog entries (Wave 112)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<SyftCatalogEntity> catalogs = catalogsFor(tenantId);
        List<SyftPackageEntity> packages = packagesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (SyftCatalogEntity e : catalogs) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("catalogs", catalogs.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, catalogs.size() - bound));
        out.put("pulled", pulled);
        out.put("packages", packages.size());
        out.put("seedSource", catalogRepository.countBySource("SEED") + packageRepository.countBySource("SEED"));
        out.put("liveSource", catalogRepository.countBySource("LIVE") + packageRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Syft catalog summary (Wave 112)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncCatalogs(Map<String, Object> body, UUID tenantId, String actor) {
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
            mode = "catalogs-live";
            try {
                candidates.addAll(fetchLiveCatalogs(limit));
            } catch (Exception ex) {
                mode = "catalogs-seed(live-failed)";
                candidates.addAll(seedCatalogs(limit));
            }
            if (candidates.isEmpty()) {
                mode = "catalogs-seed(live-empty)";
                candidates.addAll(seedCatalogs(limit));
            }
        } else {
            mode = forceSeed ? "catalogs-forceSeed" : "catalogs-seed(air-gap)";
            candidates.addAll(seedCatalogs(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(catalogView(upsertCatalog(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("SYFT_MIRROR_SYNC", actor, "SyftConfig", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Syft catalog sync dry-run — set dryRun:false; forceSeed for lab"
                : "Syft catalogs synced (not Anchore Enterprise SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncPackages(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        if (catalogsFor(tenantId).isEmpty() || forceSeed) {
            syncCatalogs(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedPackages(limit);
        String mode = forceSeed ? "packages-forceSeed"
                : (properties.isAirGap() ? "packages-seed(air-gap)" : "packages-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(packageView(upsertPackage(tenantId, c, "SEED")));
            }
            refreshCatalogCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("SYFT_ADVISORY_SYNC", actor, "SyftRule", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Syft package sync dry-run — set dryRun:false; forceSeed for lab"
                : "Syft packages synced (catalog subset; not Anchore Enterprise SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        SyftCatalogEntity e = catalogRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("Syft catalog not found"));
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
            applicationId = findOrCreateApp("syft-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        catalogRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("SYFT_MIRROR_BOUND", actor, "SyftConfig",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = catalogView(e);
        out.put("bound", true);
        out.put("cue", "Syft catalog bound to local application");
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

        if (catalogsFor(tenantId).isEmpty() || forceSeed) {
            syncCatalogs(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (packagesFor(tenantId).isEmpty() || forceSeed) {
            syncPackages(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = catalogsFor(tenantId).stream()
                .map(SyftCatalogEntity::getCatalogVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (SyftPackageEntity e : packagesFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getPurl() == null ? "" : e.getPurl();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("packageId", e.getPackageId());
            row.put("purl", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            SyftPackageCacheEntity cache = cacheRepository.findByPackageIdAndPurl(e.getPackageId(), pkg)
                    .orElseGet(SyftPackageCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setPackageId(e.getPackageId());
                cache.setPurl(pkg);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVersion(e.getVersion());
            cache.setTitle(e.getTitle());
            cache.setCatalogVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getCatalogId() != null) {
                catalogRepository.findById(e.getCatalogId()).ifPresent(cfg -> {
                    cfg.setLastPulledAt(now);
                    cfg.setUpdatedAt(now);
                    catalogRepository.save(cfg);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (SyftCatalogEntity catalog : catalogsFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("syft-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    catalogRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("SYFT_PULL_MAPPED", actor, "SyftRule", null,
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
                ? "Would pull Syft packages into syft_package_cache"
                : "Pulled Syft packages into local cache (not Anchore Enterprise SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 112). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String packageId, String purl) {
        if (packageId == null || packageId.isBlank()) {
            return Map.of("found", false, "cue", "packageId required");
        }
        String flt = purl == null ? "" : purl;
        List<SyftPackageCacheEntity> rows = flt.isBlank()
                ? cacheRepository.findByPackageId(packageId)
                : cacheRepository.findByPackageIdAndPurl(packageId, flt)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByPackageId(packageId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (SyftPackageCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("packageId", c.getPackageId());
            m.put("purl", c.getPurl() == null || c.getPurl().isBlank()
                    ? null : c.getPurl());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("version", c.getVersion());
            m.put("title", c.getTitle());
            m.put("catalogVersion", c.getCatalogVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "Syft cache lookup (Wave 112)");
        return out;
    }

    private List<Map<String, Object>> fetchLiveCatalogs(int limit) throws Exception {
        String url = env("SYFT_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_SYFT_URL");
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
            throw new IllegalStateException("Syft releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"cat-syft-default", "Syft default catalog", "syft-default", "DEFAULT",
                        "https://github.com/anchore/syft",
                        "Official Anchore Syft SBOM catalog"},
                {"cat-syft-java", "Syft Java/Maven catalog", "syft-java", "JAVA",
                        "https://github.com/anchore/syft",
                        "Java / Maven package catalog cue"},
                {"cat-syft-os", "Syft OS package catalog", "syft-os", "OS",
                        "https://github.com/anchore/syft",
                        "OS package (apk/deb/rpm) catalog cue"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("catalogType", r[3]);
            m.put("catalogUrl", r[4]);
            m.put("catalogVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private SyftCatalogEntity upsertCatalog(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        SyftCatalogEntity e = (tenantId == null
                ? catalogRepository.findByRemoteId(remoteId)
                : catalogRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(SyftCatalogEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setCatalogType(String.valueOf(c.getOrDefault("catalogType", "DEFAULT")));
        e.setCatalogUrl(c.get("catalogUrl") == null ? null : String.valueOf(c.get("catalogUrl")));
        e.setCatalogVersion(c.get("catalogVersion") == null ? null : String.valueOf(c.get("catalogVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return catalogRepository.save(e);
    }

    private SyftPackageEntity upsertPackage(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        SyftPackageEntity e = (tenantId == null
                ? packageRepository.findByRemoteId(remoteId)
                : packageRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(SyftPackageEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setPackageId(String.valueOf(c.get("packageId")));
        e.setPurl(c.get("purl") == null ? null : String.valueOf(c.get("purl")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String catalogRemote = c.get("catalogRemoteId") == null
                ? "cat-syft-default" : String.valueOf(c.get("catalogRemoteId"));
        UUID configId = (tenantId == null
                ? catalogRepository.findByRemoteId(catalogRemote)
                : catalogRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(SyftCatalogEntity::getId).orElse(null);
        e.setCatalogId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return packageRepository.save(e);
    }

    private void refreshCatalogCounts(UUID tenantId) {
        for (SyftCatalogEntity catalog : catalogsFor(tenantId)) {
            catalog.setPackageCount((int) packageRepository.countByCatalogId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            catalogRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedCatalogs(int limit) {
        Object[][] rows = {
                {"cat-syft-default", "Syft default catalog", "syft-default", "DEFAULT",
                        "https://github.com/anchore/syft", "1.0-seed",
                        "Official Anchore Syft SBOM catalog (seed)"},
                {"cat-syft-java", "Syft Java/Maven catalog", "syft-java", "JAVA",
                        "https://github.com/anchore/syft", "1.0-seed",
                        "Java / Maven package catalog cue (seed)"},
                {"cat-syft-os", "Syft OS package catalog", "syft-os", "OS",
                        "https://github.com/anchore/syft", "1.0-seed",
                        "OS package (apk/deb/rpm) catalog cue (seed)"},
                {"cat-syft-offline", "Syft offline air-gap pack", "syft-offline", "OFFLINE",
                        "file://syft-catalog.json", "airgap-seed",
                        "Air-gap SBOM package catalog pack"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("catalogType", r[3]);
            m.put("catalogUrl", r[4]);
            m.put("catalogVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedPackages(int limit) {
        Object[][] rows = {
                {"pkg-log4j", "log4j-core", "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0", "maven,java", "CRITICAL",
                        "2.17.0", "Apache Log4j Core", "cat-syft-java"},
                {"pkg-spring", "spring-beans", "pkg:maven/org.springframework/spring-beans@5.3.18", "maven,java", "HIGH",
                        "5.3.18", "Spring Beans", "cat-syft-java"},
                {"pkg-lodash", "lodash", "pkg:npm/lodash@4.17.21", "npm", "MEDIUM",
                        "4.17.21", "lodash", "cat-syft-default"},
                {"pkg-curl", "curl", "pkg:deb/debian/curl@7.88.1", "deb,os", "MEDIUM",
                        "7.88.1", "curl", "cat-syft-os"},
                {"pkg-openssl", "openssl", "pkg:apk/alpine/openssl@3.1.0", "apk,os", "HIGH",
                        "3.1.0", "OpenSSL", "cat-syft-os"},
                {"pkg-requests", "requests", "pkg:pypi/requests@2.31.0", "pypi", "LOW",
                        "2.31.0", "requests", "cat-syft-default"},
                {"pkg-guava", "guava", "pkg:maven/com.google.guava/guava@32.0.0", "maven,java", "MEDIUM",
                        "32.0.0", "Guava", "cat-syft-java"},
                {"pkg-busybox", "busybox", "pkg:apk/alpine/busybox@1.36.0", "apk,os", "INFO",
                        "1.36.0", "BusyBox", "cat-syft-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("packageId", r[1]);
            m.put("purl", r[2]);
            m.put("tags", r[3]);
            m.put("severity", r[4]);
            m.put("version", r[5]);
            m.put("title", r[6]);
            m.put("catalogRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "syft" : name.trim();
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
        app.setOwners("syft-sync");
        return applicationRepository.save(app);
    }

    private List<SyftCatalogEntity> catalogsFor(UUID tenantId) {
        if (tenantId == null) return catalogRepository.findAllByOrderByNameAsc();
        List<SyftCatalogEntity> t = catalogRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return catalogRepository.findAllByOrderByNameAsc();
    }

    private List<SyftPackageEntity> packagesFor(UUID tenantId) {
        if (tenantId == null) return packageRepository.findAllByOrderByPackageIdAsc();
        List<SyftPackageEntity> t = packageRepository.findByTenantIdOrderByPackageIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return packageRepository.findAllByOrderByPackageIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<SyftSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (SyftSyncRunEntity r : runs) {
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
        SyftSyncRunEntity r = new SyftSyncRunEntity();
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

    private Map<String, Object> catalogView(SyftCatalogEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("catalogType", e.getCatalogType());
        m.put("catalogUrl", e.getCatalogUrl());
        m.put("catalogVersion", e.getCatalogVersion());
        m.put("description", e.getDescription());
        m.put("packageCount", e.getPackageCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> packageView(SyftPackageEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("packageId", e.getPackageId());
        m.put("purl", e.getPurl());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("version", e.getVersion());
        m.put("title", e.getTitle());
        m.put("catalogId", e.getCatalogId() == null ? null : e.getCatalogId().toString());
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
