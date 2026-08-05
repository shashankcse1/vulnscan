package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.ChainguardImageEntity;
import com.vulnscan.core.entity.ChainguardImageCacheEntity;
import com.vulnscan.core.entity.ChainguardCatalogEntity;
import com.vulnscan.core.entity.ChainguardSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.ChainguardImageRepository;
import com.vulnscan.core.repository.ChainguardImageCacheRepository;
import com.vulnscan.core.repository.ChainguardCatalogRepository;
import com.vulnscan.core.repository.ChainguardSyncRunRepository;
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
 * Wave 120 — Chainguard SBOM catalog / base-image catalog sync lite.
 * Catalog + bind + pull into local cache — not Chainguard Images / Enforce SaaS.
 */
@Service
public class ChainguardCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/chainguard-images/images/releases/latest";

    private final ChainguardCatalogRepository catalogRepository;
    private final ChainguardImageRepository imageRepository;
    private final ChainguardImageCacheRepository cacheRepository;
    private final ChainguardSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public ChainguardCatalogSyncService(ChainguardCatalogRepository catalogRepository,
                                     ChainguardImageRepository imageRepository,
                                     ChainguardImageCacheRepository cacheRepository,
                                     ChainguardSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.catalogRepository = catalogRepository;
        this.imageRepository = imageRepository;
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
        for (ChainguardCatalogEntity e : catalogsFor(tenantId)) {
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
        out.put("cue", "Chainguard base-image catalog — sync/bind/pull-mapped (Wave 120)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listImages(UUID tenantId, String q, UUID catalogId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (ChainguardImageEntity e : imagesFor(tenantId)) {
            if (catalogId != null && (e.getCatalogId() == null || !catalogId.equals(e.getCatalogId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getImageRef() + " " + nullToEmpty(e.getReplaces()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(imageView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Chainguard base-image catalog entries (Wave 120)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<ChainguardCatalogEntity> catalogs = catalogsFor(tenantId);
        List<ChainguardImageEntity> packages = imagesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (ChainguardCatalogEntity e : catalogs) {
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
        out.put("images", packages.size());
        out.put("seedSource", catalogRepository.countBySource("SEED") + imageRepository.countBySource("SEED"));
        out.put("liveSource", catalogRepository.countBySource("LIVE") + imageRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Chainguard catalog summary (Wave 120)");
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
        auditService.record("CHAINGUARD_MIRROR_SYNC", actor, "ChainguardConfig", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Chainguard catalog sync dry-run — set dryRun:false; forceSeed for lab"
                : "Chainguard catalogs synced (not Chainguard Images / Enforce SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncImages(Map<String, Object> body, UUID tenantId, String actor) {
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

        List<Map<String, Object>> candidates = seedImages(limit);
        String mode = forceSeed ? "images-forceSeed"
                : (properties.isAirGap() ? "images-seed(air-gap)" : "images-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(imageView(upsertImage(tenantId, c, "SEED")));
            }
            refreshCatalogCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("CHAINGUARD_ADVISORY_SYNC", actor, "ChainguardRule", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Chainguard package sync dry-run — set dryRun:false; forceSeed for lab"
                : "Chainguard packages synced (catalog subset; not Chainguard Images / Enforce SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        ChainguardCatalogEntity e = catalogRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("Chainguard catalog not found"));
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
            applicationId = findOrCreateApp("chainguard-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        catalogRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("CHAINGUARD_MIRROR_BOUND", actor, "ChainguardConfig",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = catalogView(e);
        out.put("bound", true);
        out.put("cue", "Chainguard catalog bound to local application");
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
        if (imagesFor(tenantId).isEmpty() || forceSeed) {
            syncImages(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = catalogsFor(tenantId).stream()
                .map(ChainguardCatalogEntity::getCatalogVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (ChainguardImageEntity e : imagesFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getReplaces() == null ? "" : e.getReplaces();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("imageRef", e.getImageRef());
            row.put("replaces", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            ChainguardImageCacheEntity cache = cacheRepository.findByImageRefAndReplaces(e.getImageRef(), pkg)
                    .orElseGet(ChainguardImageCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setImageRef(e.getImageRef());
                cache.setReplaces(pkg);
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
            for (ChainguardCatalogEntity catalog : catalogsFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("chainguard-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    catalogRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("CHAINGUARD_PULL_MAPPED", actor, "ChainguardRule", null,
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
                ? "Would pull Chainguard packages into chainguard_image_cache"
                : "Pulled Chainguard packages into local cache (not Chainguard Images / Enforce SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 120). Matches imageRef or replaces tokens. */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String imageRef, String replaces) {
        if (imageRef == null || imageRef.isBlank()) {
            return Map.of("found", false, "cue", "imageRef required");
        }
        String needle = normalizeImageToken(imageRef);
        String flt = replaces == null ? "" : replaces;
        List<ChainguardImageCacheEntity> rows = new ArrayList<>();
        if (!flt.isBlank()) {
            cacheRepository.findByImageRefAndReplaces(imageRef, flt).ifPresent(rows::add);
        }
        if (rows.isEmpty()) {
            rows.addAll(cacheRepository.findByImageRef(imageRef));
        }
        if (rows.isEmpty()) {
            for (ChainguardImageCacheEntity c : cacheRepository.findAll()) {
                if (c.getImageRef() != null
                        && normalizeImageToken(c.getImageRef()).contains(needle)) {
                    rows.add(c);
                    continue;
                }
                if (replacesTokenMatch(c.getReplaces(), needle)
                        || replacesTokenMatch(c.getReplaces(), normalizeImageToken(flt))) {
                    rows.add(c);
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (ChainguardImageCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("imageRef", c.getImageRef());
            m.put("replaces", c.getReplaces() == null || c.getReplaces().isBlank()
                    ? null : c.getReplaces());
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
        out.put("cue", "Chainguard / minimal base-image cache lookup (Wave 120)");
        return out;
    }

    /** Advisory remediation hint when a catalog entry replaces the given base/image name. */
    @Transactional(readOnly = true)
    public String suggestRemediationHint(String imageOrBaseName) {
        if (imageOrBaseName == null || imageOrBaseName.isBlank()) return null;
        Map<String, Object> lookup = lookup(imageOrBaseName.trim(), null);
        if (!Boolean.TRUE.equals(lookup.get("found"))) return null;
        Object items = lookup.get("items");
        if (!(items instanceof List<?> list) || list.isEmpty() || !(list.get(0) instanceof Map<?, ?> row)) {
            return null;
        }
        String ref = row.get("imageRef") == null ? null : String.valueOf(row.get("imageRef"));
        if (ref == null || ref.isBlank()) return null;
        String title = row.get("title") == null ? ref : String.valueOf(row.get("title"));
        return "Consider minimal base image: " + ref + " (" + title
                + ") — advisory only; not Chainguard Images / Enforce SaaS";
    }

    private static String normalizeImageToken(String s) {
        if (s == null) return "";
        String t = s.trim().toLowerCase(Locale.ROOT);
        int slash = t.lastIndexOf('/');
        if (slash >= 0 && slash + 1 < t.length()) t = t.substring(slash + 1);
        int colon = t.indexOf(':');
        if (colon > 0) t = t.substring(0, colon);
        int at = t.indexOf('@');
        if (at > 0) t = t.substring(0, at);
        return t;
    }

    private static boolean replacesTokenMatch(String replaces, String needle) {
        if (replaces == null || replaces.isBlank() || needle == null || needle.isBlank()) return false;
        for (String tok : replaces.toLowerCase(Locale.ROOT).split("[|,]")) {
            String t = tok.trim();
            if (t.isEmpty()) continue;
            if (t.equals(needle) || needle.contains(t) || t.contains(needle)) return true;
        }
        return false;
    }

    private List<Map<String, Object>> fetchLiveCatalogs(int limit) throws Exception {
        String url = env("CHAINGUARD_IMAGES_RELEASES_URL");
        if (url == null) url = env("CHAINGUARD_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_CHAINGUARD_URL");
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
            throw new IllegalStateException("Chainguard releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"cat-chainguard", "Chainguard minimal images", "chainguard", "CHAINGUARD",
                        "https://github.com/chainguard-images/images",
                        "Official Chainguard minimal base images"},
                {"cat-distroless", "Google Distroless bases", "distroless", "DISTROLESS",
                        "https://github.com/GoogleContainerTools/distroless",
                        "Distroless runtime base-image catalog cue"},
                {"cat-wolfi", "Wolfi / apk minimal OS", "wolfi", "WOLFI",
                        "https://github.com/wolfi-dev/os",
                        "Wolfi-based minimal OS image catalog cue"},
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

    private ChainguardCatalogEntity upsertCatalog(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        ChainguardCatalogEntity e = (tenantId == null
                ? catalogRepository.findByRemoteId(remoteId)
                : catalogRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(ChainguardCatalogEntity::new);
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

    private ChainguardImageEntity upsertImage(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        ChainguardImageEntity e = (tenantId == null
                ? imageRepository.findByRemoteId(remoteId)
                : imageRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(ChainguardImageEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setImageRef(String.valueOf(c.get("imageRef")));
        e.setReplaces(c.get("replaces") == null ? null : String.valueOf(c.get("replaces")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String catalogRemote = c.get("catalogRemoteId") == null
                ? "cat-chainguard" : String.valueOf(c.get("catalogRemoteId"));
        UUID configId = (tenantId == null
                ? catalogRepository.findByRemoteId(catalogRemote)
                : catalogRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(ChainguardCatalogEntity::getId).orElse(null);
        e.setCatalogId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return imageRepository.save(e);
    }

    private void refreshCatalogCounts(UUID tenantId) {
        for (ChainguardCatalogEntity catalog : catalogsFor(tenantId)) {
            catalog.setImageCount((int) imageRepository.countByCatalogId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            catalogRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedCatalogs(int limit) {
        Object[][] rows = {
                {"cat-chainguard", "Chainguard minimal images", "chainguard", "CHAINGUARD",
                        "https://github.com/chainguard-images/images", "cgr-seed",
                        "Chainguard minimal base images (seed)"},
                {"cat-distroless", "Google Distroless bases", "distroless", "DISTROLESS",
                        "https://github.com/GoogleContainerTools/distroless", "distroless-seed",
                        "Distroless runtime bases (seed)"},
                {"cat-wolfi", "Wolfi / apk minimal OS", "wolfi", "WOLFI",
                        "https://github.com/wolfi-dev/os", "wolfi-seed",
                        "Wolfi-based minimal OS cue (seed)"},
                {"cat-offline", "Offline air-gap base-image pack", "base-offline", "OFFLINE",
                        "file://base-images.json", "airgap-seed",
                        "Air-gap minimal base-image catalog"},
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

    private List<Map<String, Object>> seedImages(int limit) {
        Object[][] rows = {
                {"img-cgr-jre", "cgr.dev/chainguard/jre", "eclipse-temurin|openjdk|temurin|java",
                        "java,jre,chainguard", "INFO", "latest",
                        "Chainguard JRE minimal base", "cat-chainguard"},
                {"img-cgr-jdk", "cgr.dev/chainguard/jdk", "eclipse-temurin|openjdk|jdk|temurin",
                        "java,jdk,chainguard", "INFO", "latest",
                        "Chainguard JDK minimal base", "cat-chainguard"},
                {"img-cgr-node", "cgr.dev/chainguard/node", "node|nodejs|node:lts",
                        "node,javascript,chainguard", "INFO", "latest",
                        "Chainguard Node minimal base", "cat-chainguard"},
                {"img-cgr-python", "cgr.dev/chainguard/python", "python|python:3|python:slim",
                        "python,chainguard", "INFO", "latest",
                        "Chainguard Python minimal base", "cat-chainguard"},
                {"img-distroless-java", "gcr.io/distroless/java17", "openjdk|eclipse-temurin|java",
                        "java,distroless", "INFO", "nonroot",
                        "Distroless Java 17 runtime", "cat-distroless"},
                {"img-distroless-nodejs", "gcr.io/distroless/nodejs20-debian12", "node|nodejs",
                        "node,distroless", "INFO", "nonroot",
                        "Distroless Node.js 20 runtime", "cat-distroless"},
                {"img-wolfi-base", "cgr.dev/chainguard/wolfi-base", "alpine|debian|ubuntu|busybox",
                        "os,wolfi,apk", "LOW", "latest",
                        "Wolfi minimal OS base", "cat-wolfi"},
                {"img-offline", "file://minimal-base:airgap", "offline|airgap",
                        "offline,lab", "INFO", "airgap",
                        "Air-gap minimal base marker", "cat-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("imageRef", r[1]);
            m.put("replaces", r[2]);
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
        String appName = name == null || name.isBlank() ? "chainguard" : name.trim();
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
        app.setOwners("chainguard-sync");
        return applicationRepository.save(app);
    }

    private List<ChainguardCatalogEntity> catalogsFor(UUID tenantId) {
        if (tenantId == null) return catalogRepository.findAllByOrderByNameAsc();
        List<ChainguardCatalogEntity> t = catalogRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return catalogRepository.findAllByOrderByNameAsc();
    }

    private List<ChainguardImageEntity> imagesFor(UUID tenantId) {
        if (tenantId == null) return imageRepository.findAllByOrderByImageRefAsc();
        List<ChainguardImageEntity> t = imageRepository.findByTenantIdOrderByImageRefAsc(tenantId);
        if (!t.isEmpty()) return t;
        return imageRepository.findAllByOrderByImageRefAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<ChainguardSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (ChainguardSyncRunEntity r : runs) {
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
        ChainguardSyncRunEntity r = new ChainguardSyncRunEntity();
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

    private Map<String, Object> catalogView(ChainguardCatalogEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("catalogType", e.getCatalogType());
        m.put("catalogUrl", e.getCatalogUrl());
        m.put("catalogVersion", e.getCatalogVersion());
        m.put("description", e.getDescription());
        m.put("imageCount", e.getImageCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> imageView(ChainguardImageEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("imageRef", e.getImageRef());
        m.put("replaces", e.getReplaces());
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
