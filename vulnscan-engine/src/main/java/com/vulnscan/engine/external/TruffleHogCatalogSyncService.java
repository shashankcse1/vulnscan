package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.TruffleHogDetectorEntity;
import com.vulnscan.core.entity.TruffleHogDetectorCacheEntity;
import com.vulnscan.core.entity.TruffleHogSourceEntity;
import com.vulnscan.core.entity.TruffleHogSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.TruffleHogDetectorRepository;
import com.vulnscan.core.repository.TruffleHogDetectorCacheRepository;
import com.vulnscan.core.repository.TruffleHogSourceRepository;
import com.vulnscan.core.repository.TruffleHogSyncRunRepository;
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
 * Wave 111 — TruffleHog detector / source catalog sync lite.
 * Catalog + bind + pull into local cache — not TruffleHog Enterprise SaaS.
 */
@Service
public class TruffleHogCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/trufflesecurity/trufflehog/releases/latest";

    private final TruffleHogSourceRepository sourceRepository;
    private final TruffleHogDetectorRepository detectorRepository;
    private final TruffleHogDetectorCacheRepository cacheRepository;
    private final TruffleHogSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public TruffleHogCatalogSyncService(TruffleHogSourceRepository sourceRepository,
                                     TruffleHogDetectorRepository detectorRepository,
                                     TruffleHogDetectorCacheRepository cacheRepository,
                                     TruffleHogSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.sourceRepository = sourceRepository;
        this.detectorRepository = detectorRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listSources(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (TruffleHogSourceEntity e : sourcesFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getSourceType() + " "
                        + nullToEmpty(e.getSourceUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(sourceView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "TruffleHog source catalog — sync/bind/pull-mapped (Wave 111)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listDetectors(UUID tenantId, String q, UUID configId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (TruffleHogDetectorEntity e : detectorsFor(tenantId)) {
            if (configId != null && (e.getSourceId() == null || !configId.equals(e.getSourceId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getDetectorId() + " " + nullToEmpty(e.getIncludeFilter()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(detectorView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "TruffleHog detector catalog entries (Wave 111)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<TruffleHogSourceEntity> mirrors = sourcesFor(tenantId);
        List<TruffleHogDetectorEntity> advisories = detectorsFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (TruffleHogSourceEntity e : mirrors) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sources", mirrors.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, mirrors.size() - bound));
        out.put("pulled", pulled);
        out.put("detectors", advisories.size());
        out.put("seedSource", sourceRepository.countBySource("SEED") + detectorRepository.countBySource("SEED"));
        out.put("liveSource", sourceRepository.countBySource("LIVE") + detectorRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "TruffleHog catalog summary (Wave 111)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncSources(Map<String, Object> body, UUID tenantId, String actor) {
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
            mode = "sources-live";
            try {
                candidates.addAll(fetchLiveSources(limit));
            } catch (Exception ex) {
                mode = "sources-seed(live-failed)";
                candidates.addAll(seedSources(limit));
            }
            if (candidates.isEmpty()) {
                mode = "sources-seed(live-empty)";
                candidates.addAll(seedSources(limit));
            }
        } else {
            mode = forceSeed ? "sources-forceSeed" : "sources-seed(air-gap)";
            candidates.addAll(seedSources(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(sourceView(upsertSource(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("TRUFFLEHOG_MIRROR_SYNC", actor, "TruffleHogConfig", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "TruffleHog source sync dry-run — set dryRun:false; forceSeed for lab"
                : "TruffleHog sources synced (not TruffleHog Enterprise SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncDetectors(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        if (sourcesFor(tenantId).isEmpty() || forceSeed) {
            syncSources(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedDetectors(limit);
        String mode = forceSeed ? "detectors-forceSeed"
                : (properties.isAirGap() ? "detectors-seed(air-gap)" : "detectors-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(detectorView(upsertDetector(tenantId, c, "SEED")));
            }
            refreshSourceCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("TRUFFLEHOG_ADVISORY_SYNC", actor, "TruffleHogRule", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "TruffleHog detector sync dry-run — set dryRun:false; forceSeed for lab"
                : "TruffleHog advisories synced (catalog subset; not full trufflehog blob)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        TruffleHogSourceEntity e = sourceRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("TruffleHog source not found"));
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
            applicationId = findOrCreateApp("trufflehog-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        sourceRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("TRUFFLEHOG_MIRROR_BOUND", actor, "TruffleHogConfig",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = sourceView(e);
        out.put("bound", true);
        out.put("cue", "TruffleHog source bound to local application");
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

        if (sourcesFor(tenantId).isEmpty() || forceSeed) {
            syncSources(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (detectorsFor(tenantId).isEmpty() || forceSeed) {
            syncDetectors(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = sourcesFor(tenantId).stream()
                .map(TruffleHogSourceEntity::getSourceVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (TruffleHogDetectorEntity e : detectorsFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getIncludeFilter() == null ? "" : e.getIncludeFilter();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("detectorId", e.getDetectorId());
            row.put("includeFilter", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            TruffleHogDetectorCacheEntity cache = cacheRepository.findByDetectorIdAndIncludeFilter(e.getDetectorId(), pkg)
                    .orElseGet(TruffleHogDetectorCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setDetectorId(e.getDetectorId());
                cache.setIncludeFilter(pkg);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVerifiedCue(e.getVerifiedCue());
            cache.setTitle(e.getTitle());
            cache.setSourceVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getSourceId() != null) {
                sourceRepository.findById(e.getSourceId()).ifPresent(cfg -> {
                    cfg.setLastPulledAt(now);
                    cfg.setUpdatedAt(now);
                    sourceRepository.save(cfg);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (TruffleHogSourceEntity config : sourcesFor(tenantId)) {
                if (config.getApplicationId() == null) {
                    config.setApplicationId(findOrCreateApp("trufflehog-" + config.getSlug(), tenantId).getId());
                    config.setUpdatedAt(now);
                    sourceRepository.save(config);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("TRUFFLEHOG_PULL_MAPPED", actor, "TruffleHogRule", null,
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
                ? "Would pull TruffleHog detectors into trufflehog_detector_cache"
                : "Pulled TruffleHog detectors into local cache (not TruffleHog Enterprise SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 111). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String detectorId, String includeFilter) {
        if (detectorId == null || detectorId.isBlank()) {
            return Map.of("found", false, "cue", "detectorId required");
        }
        String flt = includeFilter == null ? "" : includeFilter;
        List<TruffleHogDetectorCacheEntity> rows = flt.isBlank()
                ? cacheRepository.findByDetectorId(detectorId)
                : cacheRepository.findByDetectorIdAndIncludeFilter(detectorId, flt)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByDetectorId(detectorId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (TruffleHogDetectorCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("detectorId", c.getDetectorId());
            m.put("includeFilter", c.getIncludeFilter() == null || c.getIncludeFilter().isBlank()
                    ? null : c.getIncludeFilter());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("verifiedCue", c.getVerifiedCue());
            m.put("title", c.getTitle());
            m.put("sourceVersion", c.getSourceVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "TruffleHog cache lookup (Wave 111)");
        return out;
    }

    private List<Map<String, Object>> fetchLiveSources(int limit) throws Exception {
        String url = env("TRUFFLEHOG_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_TRUFFLEHOG_URL");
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
            throw new IllegalStateException("TruffleHog releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"src-trufflehog-default", "TruffleHog default detectors", "trufflehog-default", "DEFAULT",
                        "https://github.com/trufflesecurity/trufflehog",
                        "Official TruffleHog detector pack"},
                {"src-trufflehog-cloud", "TruffleHog cloud providers", "trufflehog-cloud", "CLOUD",
                        "https://github.com/trufflesecurity/trufflehog",
                        "AWS/GCP/Azure verified detector pack"},
                {"src-trufflehog-saas", "TruffleHog SaaS detectors", "trufflehog-saas", "SAAS",
                        "https://github.com/trufflesecurity/trufflehog",
                        "GitHub/Slack/Stripe SaaS detector pack"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("sourceType", r[3]);
            m.put("sourceUrl", r[4]);
            m.put("sourceVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private TruffleHogSourceEntity upsertSource(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        TruffleHogSourceEntity e = (tenantId == null
                ? sourceRepository.findByRemoteId(remoteId)
                : sourceRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(TruffleHogSourceEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setSourceType(String.valueOf(c.getOrDefault("sourceType", "DEFAULT")));
        e.setSourceUrl(c.get("sourceUrl") == null ? null : String.valueOf(c.get("sourceUrl")));
        e.setSourceVersion(c.get("sourceVersion") == null ? null : String.valueOf(c.get("sourceVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return sourceRepository.save(e);
    }

    private TruffleHogDetectorEntity upsertDetector(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        TruffleHogDetectorEntity e = (tenantId == null
                ? detectorRepository.findByRemoteId(remoteId)
                : detectorRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(TruffleHogDetectorEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setDetectorId(String.valueOf(c.get("detectorId")));
        e.setIncludeFilter(c.get("includeFilter") == null ? null : String.valueOf(c.get("includeFilter")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVerifiedCue(c.get("verifiedCue") == null ? null : String.valueOf(c.get("verifiedCue")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String configRemote = c.get("sourceRemoteId") == null
                ? "src-trufflehog-default" : String.valueOf(c.get("sourceRemoteId"));
        UUID configId = (tenantId == null
                ? sourceRepository.findByRemoteId(configRemote)
                : sourceRepository.findByTenantIdAndRemoteId(tenantId, configRemote))
                .map(TruffleHogSourceEntity::getId).orElse(null);
        e.setSourceId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return detectorRepository.save(e);
    }

    private void refreshSourceCounts(UUID tenantId) {
        for (TruffleHogSourceEntity config : sourcesFor(tenantId)) {
            config.setDetectorCount((int) detectorRepository.countBySourceId(config.getId()));
            config.setUpdatedAt(Instant.now());
            sourceRepository.save(config);
        }
    }

    private List<Map<String, Object>> seedSources(int limit) {
        Object[][] rows = {
                {"src-trufflehog-default", "TruffleHog default detectors", "trufflehog-default", "DEFAULT",
                        "https://github.com/trufflesecurity/trufflehog", "3.88-seed",
                        "Official TruffleHog detector pack (seed)"},
                {"src-trufflehog-cloud", "TruffleHog cloud providers", "trufflehog-cloud", "CLOUD",
                        "https://github.com/trufflesecurity/trufflehog", "3.88-seed",
                        "AWS/GCP/Azure verified detector pack (seed)"},
                {"src-trufflehog-saas", "TruffleHog SaaS detectors", "trufflehog-saas", "SAAS",
                        "https://github.com/trufflesecurity/trufflehog", "3.88-seed",
                        "GitHub/Slack/Stripe SaaS detector pack (seed)"},
                {"src-trufflehog-ci", "TruffleHog CI verify pack", "trufflehog-ci", "CI",
                        "file://.trufflehog.yml", "ci-seed",
                        "CI-strict verified-only detector pack"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("sourceType", r[3]);
            m.put("sourceUrl", r[4]);
            m.put("sourceVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedDetectors(int limit) {
        Object[][] rows = {
                {"det-aws", "AWS", "**/*", "aws,cloud", "CRITICAL",
                        "verified", "AWS credentials", "src-trufflehog-cloud"},
                {"det-github", "Github", "**/*", "github,scm", "CRITICAL",
                        "verified", "GitHub token", "src-trufflehog-saas"},
                {"det-slack", "Slack", "**/*", "slack,saas", "HIGH",
                        "verified", "Slack token", "src-trufflehog-saas"},
                {"det-stripe", "Stripe", "**/*", "payments", "CRITICAL",
                        "verified", "Stripe API key", "src-trufflehog-saas"},
                {"det-gcp", "GCP", "**/*", "gcp,cloud", "HIGH",
                        "verified", "GCP service account", "src-trufflehog-cloud"},
                {"det-privatekey", "PrivateKey", "**/*", "crypto", "CRITICAL",
                        "unverified", "Private key material", "src-trufflehog-default"},
                {"det-uri", "URI", "**/*", "generic", "MEDIUM",
                        "unverified", "Credentialed URI", "src-trufflehog-default"},
                {"det-jwt", "JWT", "**/*", "auth", "MEDIUM",
                        "unverified", "JSON Web Token", "src-trufflehog-ci"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("detectorId", r[1]);
            m.put("includeFilter", r[2]);
            m.put("tags", r[3]);
            m.put("severity", r[4]);
            m.put("verifiedCue", r[5]);
            m.put("title", r[6]);
            m.put("sourceRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "trufflehog" : name.trim();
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
        app.setOwners("trufflehog-sync");
        return applicationRepository.save(app);
    }

    private List<TruffleHogSourceEntity> sourcesFor(UUID tenantId) {
        if (tenantId == null) return sourceRepository.findAllByOrderByNameAsc();
        List<TruffleHogSourceEntity> t = sourceRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return sourceRepository.findAllByOrderByNameAsc();
    }

    private List<TruffleHogDetectorEntity> detectorsFor(UUID tenantId) {
        if (tenantId == null) return detectorRepository.findAllByOrderByDetectorIdAsc();
        List<TruffleHogDetectorEntity> t = detectorRepository.findByTenantIdOrderByDetectorIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return detectorRepository.findAllByOrderByDetectorIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<TruffleHogSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (TruffleHogSyncRunEntity r : runs) {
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
        TruffleHogSyncRunEntity r = new TruffleHogSyncRunEntity();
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

    private Map<String, Object> sourceView(TruffleHogSourceEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("sourceType", e.getSourceType());
        m.put("sourceUrl", e.getSourceUrl());
        m.put("sourceVersion", e.getSourceVersion());
        m.put("description", e.getDescription());
        m.put("detectorCount", e.getDetectorCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> detectorView(TruffleHogDetectorEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("detectorId", e.getDetectorId());
        m.put("includeFilter", e.getIncludeFilter());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("verifiedCue", e.getVerifiedCue());
        m.put("title", e.getTitle());
        m.put("sourceId", e.getSourceId() == null ? null : e.getSourceId().toString());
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
