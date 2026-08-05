package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.EuvdAdvisoryCacheEntity;
import com.vulnscan.core.entity.EuvdAdvisoryEntity;
import com.vulnscan.core.entity.EuvdFeedEntity;
import com.vulnscan.core.entity.EuvdSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.EuvdAdvisoryCacheRepository;
import com.vulnscan.core.repository.EuvdAdvisoryRepository;
import com.vulnscan.core.repository.EuvdFeedRepository;
import com.vulnscan.core.repository.EuvdSyncRunRepository;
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
 * Wave 136 — EUVD / EU-sovereign vulnerability feed catalog sync lite.
 * Catalog + bind + pull into local cache — not ENISA EUVD SaaS / not full NVD replacement.
 */
@Service
public class EuvdCatalogSyncService {

    private static final String DEFAULT_EUVD_URL = "https://euvd.enisa.europa.eu";

    private final EuvdFeedRepository feedRepository;
    private final EuvdAdvisoryRepository advisoryRepository;
    private final EuvdAdvisoryCacheRepository cacheRepository;
    private final EuvdSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public EuvdCatalogSyncService(EuvdFeedRepository feedRepository,
                                  EuvdAdvisoryRepository advisoryRepository,
                                  EuvdAdvisoryCacheRepository cacheRepository,
                                  EuvdSyncRunRepository syncRunRepository,
                                  ApplicationRepository applicationRepository,
                                  VulnScanProperties properties,
                                  AuditService auditService) {
        this.feedRepository = feedRepository;
        this.advisoryRepository = advisoryRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listFeeds(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuvdFeedEntity e : feedsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getFeedType() + " "
                        + nullToEmpty(e.getFeedUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(feedView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("catalogSync", "lite");
        out.put("cue", "EUVD feed catalog — sync/bind/pull-mapped (Wave 136)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listAdvisories(UUID tenantId, String q, UUID feedId,
                                              String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuvdAdvisoryEntity e : advisoriesFor(tenantId)) {
            if (feedId != null && (e.getFeedId() == null || !feedId.equals(e.getFeedId()))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getVulnId() + " " + nullToEmpty(e.getAliasCve()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(advisoryView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("catalogSync", "lite");
        out.put("cue", "EUVD advisory catalog entries (Wave 136)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuvdFeedEntity> feeds = feedsFor(tenantId);
        List<EuvdAdvisoryEntity> advisories = advisoriesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (EuvdFeedEntity e : feeds) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("feeds", feeds.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, feeds.size() - bound));
        out.put("pulled", pulled);
        out.put("advisories", advisories.size());
        out.put("seedSource", feedRepository.countBySource("SEED") + advisoryRepository.countBySource("SEED"));
        out.put("liveSource", feedRepository.countBySource("LIVE") + advisoryRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("catalogSync", "lite");
        out.put("cue", "EUVD catalog summary (Wave 136 — not ENISA EUVD SaaS / not full NVD)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncFeeds(Map<String, Object> body, UUID tenantId, String actor) {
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
            mode = "feeds-live";
            try {
                candidates.addAll(fetchLiveFeeds(limit));
            } catch (Exception ex) {
                mode = "feeds-seed(live-failed)";
                candidates.addAll(seedFeeds(limit));
            }
            if (candidates.isEmpty()) {
                mode = "feeds-seed(live-empty)";
                candidates.addAll(seedFeeds(limit));
            }
        } else {
            mode = forceSeed ? "feeds-forceSeed" : "feeds-seed(air-gap)";
            candidates.addAll(seedFeeds(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(feedView(upsertFeed(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("EUVD_FEED_SYNC", actor, "EuvdFeed", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("catalogSync", "lite");
        out.put("cue", dryRun
                ? "EUVD feed sync dry-run — set dryRun:false; forceSeed for lab"
                : "EUVD feeds synced (not ENISA EUVD SaaS product)");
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

        if (feedsFor(tenantId).isEmpty() || forceSeed) {
            syncFeeds(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedAdvisories(limit);
        String mode = forceSeed ? "advisories-forceSeed"
                : (properties.isAirGap() ? "advisories-seed(air-gap)" : "advisories-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(advisoryView(upsertAdvisory(tenantId, c, "SEED")));
            }
            refreshFeedCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("EUVD_ADVISORY_SYNC", actor, "EuvdAdvisory", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("catalogSync", "lite");
        out.put("cue", dryRun
                ? "EUVD advisory sync dry-run — set dryRun:false; forceSeed for lab"
                : "EUVD advisories synced (catalog subset; not full NVD mirror)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID feedId, Map<String, Object> body, UUID tenantId, String actor) {
        EuvdFeedEntity e = feedRepository.findById(feedId)
                .orElseThrow(() -> new IllegalArgumentException("EUVD feed not found"));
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
            applicationId = findOrCreateApp("euvd-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        feedRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("EUVD_FEED_BOUND", actor, "EuvdFeed",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = feedView(e);
        out.put("bound", true);
        out.put("catalogSync", "lite");
        out.put("cue", "EUVD feed bound to local application");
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

        if (feedsFor(tenantId).isEmpty() || forceSeed) {
            syncFeeds(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (advisoriesFor(tenantId).isEmpty() || forceSeed) {
            syncAdvisories(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String feedVersion = feedsFor(tenantId).stream()
                .map(EuvdFeedEntity::getFeedVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (EuvdAdvisoryEntity e : advisoriesFor(tenantId)) {
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("vulnId", e.getVulnId());
            row.put("aliasCve", e.getAliasCve());
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            EuvdAdvisoryCacheEntity cache = cacheRepository.findByVulnId(e.getVulnId())
                    .orElseGet(EuvdAdvisoryCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setVulnId(e.getVulnId());
            }
            cache.setAliasCve(e.getAliasCve());
            cache.setSeverity(e.getSeverity());
            cache.setTitle(e.getTitle());
            cache.setTags(e.getTags());
            cache.setFeedVersion(feedVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getFeedId() != null) {
                feedRepository.findById(e.getFeedId()).ifPresent(feed -> {
                    feed.setLastPulledAt(now);
                    feed.setUpdatedAt(now);
                    feedRepository.save(feed);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (EuvdFeedEntity feed : feedsFor(tenantId)) {
                if (feed.getApplicationId() == null) {
                    feed.setApplicationId(findOrCreateApp("euvd-" + feed.getSlug(), tenantId).getId());
                    feed.setUpdatedAt(now);
                    feedRepository.save(feed);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("EUVD_PULL_MAPPED", actor, "EuvdAdvisory", null,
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
        out.put("catalogSync", "lite");
        out.put("cue", dryRun
                ? "Would pull EUVD advisories into euvd_advisory_cache"
                : "Pulled EUVD advisories into local cache (not commercial TIP)");
        return out;
    }

    /** Lookup for scanners / enrichment (Wave 136). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String vulnId, String cve) {
        List<EuvdAdvisoryCacheEntity> rows = new ArrayList<>();
        if (vulnId != null && !vulnId.isBlank()) {
            cacheRepository.findByVulnId(vulnId.toUpperCase(Locale.ROOT))
                    .ifPresent(rows::add);
            if (rows.isEmpty() && !vulnId.equals(vulnId.toUpperCase(Locale.ROOT))) {
                cacheRepository.findByVulnId(vulnId).ifPresent(rows::add);
            }
        }
        if (rows.isEmpty() && cve != null && !cve.isBlank()) {
            String c = cve.toUpperCase(Locale.ROOT);
            cacheRepository.findByAliasCveIgnoreCase(c).ifPresent(rows::add);
            if (rows.isEmpty()) {
                rows.addAll(cacheRepository.findByAliasCve(c));
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuvdAdvisoryCacheEntity c : rows) {
            items.add(cacheView(c));
        }
        out.put("items", items);
        out.put("catalogSync", "lite");
        out.put("cue", "EUVD cache lookup (Wave 136)");
        return out;
    }

    /** Null-safe EUVD alias cue for CVE enrichment (Wave 136). */
    @Transactional(readOnly = true)
    public String aliasCueForCve(String cveId) {
        if (cveId == null || cveId.isBlank() || !cveId.toUpperCase(Locale.ROOT).startsWith("CVE-")) {
            return null;
        }
        return cacheRepository.findByAliasCveIgnoreCase(cveId.toUpperCase(Locale.ROOT))
                .map(c -> "EUVD alias: " + c.getVulnId()
                        + (c.getTitle() == null || c.getTitle().isBlank() ? "" : " — " + c.getTitle()))
                .orElse(null);
    }

    private List<Map<String, Object>> fetchLiveFeeds(int limit) throws Exception {
        String base = env("EUVD_API_URL");
        if (base == null) base = env("VULNSCAN_EUVD_URL");
        if (base == null) base = DEFAULT_EUVD_URL;
        String probeUrl = base.endsWith("/") ? base : base + "/";
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(probeUrl))
                .timeout(Duration.ofSeconds(15))
                .header("Accept", "application/json, text/html")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 400) {
            throw new IllegalStateException("EUVD probe HTTP " + resp.statusCode());
        }
        String version = "live-" + Instant.now().toString().substring(0, 10);
        try {
            JsonNode root = mapper.readTree(resp.body());
            if (root.has("version")) version = root.path("version").asText(version);
        } catch (Exception ignored) {
        }

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] baseFeeds = {
                {"feed-euvd-main", "EUVD main vulnerability feed", "euvd-main", "EUVD",
                        base + "/api/vulnerabilities", version,
                        "Primary ENISA EUVD vulnerability feed (live probe)"},
                {"feed-euvd-critical", "EUVD critical advisories", "euvd-critical", "EUVD",
                        base + "/api/vulnerabilities?severity=critical", version,
                        "EUVD critical-severity subset (live probe)"},
                {"feed-euvd-csirt", "EU CSIRT coordination feed", "euvd-csirt", "CSIRT",
                        base + "/api/csirt", version,
                        "EU CSIRT coordination advisories cue (live probe)"},
        };
        for (Object[] r : baseFeeds) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("feedType", r[3]);
            m.put("feedUrl", r[4]);
            m.put("feedVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private EuvdFeedEntity upsertFeed(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        EuvdFeedEntity e = (tenantId == null
                ? feedRepository.findByRemoteId(remoteId)
                : feedRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(EuvdFeedEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setFeedType(String.valueOf(c.getOrDefault("feedType", "EUVD")));
        e.setFeedUrl(c.get("feedUrl") == null ? null : String.valueOf(c.get("feedUrl")));
        e.setFeedVersion(c.get("feedVersion") == null ? null : String.valueOf(c.get("feedVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return feedRepository.save(e);
    }

    private EuvdAdvisoryEntity upsertAdvisory(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        EuvdAdvisoryEntity e = (tenantId == null
                ? advisoryRepository.findByRemoteId(remoteId)
                : advisoryRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(EuvdAdvisoryEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setVulnId(String.valueOf(c.get("vulnId")));
        e.setAliasCve(c.get("aliasCve") == null ? null : String.valueOf(c.get("aliasCve")).toUpperCase(Locale.ROOT));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        String feedRemote = c.get("feedRemoteId") == null ? "feed-euvd-main" : String.valueOf(c.get("feedRemoteId"));
        UUID feedId = (tenantId == null
                ? feedRepository.findByRemoteId(feedRemote)
                : feedRepository.findByTenantIdAndRemoteId(tenantId, feedRemote))
                .map(EuvdFeedEntity::getId).orElse(null);
        e.setFeedId(feedId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return advisoryRepository.save(e);
    }

    private void refreshFeedCounts(UUID tenantId) {
        for (EuvdFeedEntity feed : feedsFor(tenantId)) {
            feed.setAdvisoryCount((int) advisoryRepository.countByFeedId(feed.getId()));
            feed.setUpdatedAt(Instant.now());
            feedRepository.save(feed);
        }
    }

    private List<Map<String, Object>> seedFeeds(int limit) {
        String base = env("VULNSCAN_EUVD_URL");
        if (base == null) base = DEFAULT_EUVD_URL;
        Object[][] rows = {
                {"feed-euvd-main", "EUVD main vulnerability feed", "euvd-main", "EUVD",
                        base + "/api/vulnerabilities", "2025-seed",
                        "Primary ENISA EUVD vulnerability feed (seed)"},
                {"feed-euvd-critical", "EUVD critical advisories", "euvd-critical", "EUVD",
                        base + "/api/vulnerabilities?severity=critical", "2025-seed",
                        "EUVD critical-severity subset (seed)"},
                {"feed-euvd-offline", "EUVD offline air-gap pack", "euvd-offline", "SEED",
                        "file://euvd-offline-pack", "airgap-seed",
                        "Air-gap locality pack for EUVD advisories (NIS2/CRA)"},
                {"feed-euvd-csirt", "EU CSIRT coordination feed", "euvd-csirt", "CSIRT",
                        base + "/api/csirt", "2025-seed",
                        "EU CSIRT coordination advisories (seed)"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("feedType", r[3]);
            m.put("feedUrl", r[4]);
            m.put("feedVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedAdvisories(int limit) {
        Object[][] rows = {
                {"adv-EUVD-2024-0001", "EUVD-2024-0001", "CVE-2024-1234", "CRITICAL",
                        "OpenSSL buffer overflow in EU critical infra", "nis2,critical-infra", "1.0",
                        "feed-euvd-main"},
                {"adv-EUVD-2024-0002", "EUVD-2024-0002", "CVE-2023-38545", "HIGH",
                        "curl SOCKS5 heap overflow — EUVD mapped", "sca,network", "1.0",
                        "feed-euvd-main"},
                {"adv-EUVD-2024-0003", "EUVD-2024-0003", "CVE-2021-44228", "CRITICAL",
                        "Log4Shell — EUVD cross-reference", "log4j,rce", "1.1",
                        "feed-euvd-critical"},
                {"adv-EUVD-2024-0004", "EUVD-2024-0004", "CVE-2022-22965", "CRITICAL",
                        "Spring4Shell — EUVD advisory", "spring,rce", "1.0",
                        "feed-euvd-critical"},
                {"adv-EUVD-2025-0001", "EUVD-2025-0001", "CVE-2024-21626", "HIGH",
                        "runc container breakout — EUVD", "container,escape", "1.0",
                        "feed-euvd-main"},
                {"adv-EUVD-2025-0002", "EUVD-2025-0002", "CVE-2019-10744", "HIGH",
                        "lodash prototype pollution", "npm,prototype", "1.0",
                        "feed-euvd-main"},
                {"adv-EUVD-2025-0003", "EUVD-2025-0003", null, "MEDIUM",
                        "NIS2 sector ICS advisory — EU-only identifier", "ics,nis2,eu-only", "1.0",
                        "feed-euvd-csirt"},
                {"adv-EUVD-2025-0004", "EUVD-2025-0004", "CVE-2022-24765", "HIGH",
                        "Git privilege escalation", "git,privilege", "1.0",
                        "feed-euvd-offline"},
                {"adv-EUVD-2025-0005", "EUVD-2025-0005", "CVE-2023-46805", "HIGH",
                        "Ivanti Connect Secure auth bypass — EU CSIRT", "vpn,auth-bypass", "1.0",
                        "feed-euvd-csirt"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("vulnId", r[1]);
            m.put("aliasCve", r[2]);
            m.put("severity", r[3]);
            m.put("title", r[4]);
            m.put("tags", r[5]);
            m.put("version", r[6]);
            m.put("feedRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "euvd" : name.trim();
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
        app.setOwners("euvd-sync");
        return applicationRepository.save(app);
    }

    private List<EuvdFeedEntity> feedsFor(UUID tenantId) {
        if (tenantId == null) return feedRepository.findAllByOrderByNameAsc();
        List<EuvdFeedEntity> t = feedRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return feedRepository.findAllByOrderByNameAsc();
    }

    private List<EuvdAdvisoryEntity> advisoriesFor(UUID tenantId) {
        if (tenantId == null) return advisoryRepository.findAllByOrderByVulnIdAsc();
        List<EuvdAdvisoryEntity> t = advisoryRepository.findByTenantIdOrderByVulnIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return advisoryRepository.findAllByOrderByVulnIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<EuvdSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuvdSyncRunEntity r : runs) {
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
        EuvdSyncRunEntity r = new EuvdSyncRunEntity();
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

    private Map<String, Object> feedView(EuvdFeedEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("feedType", e.getFeedType());
        m.put("feedUrl", e.getFeedUrl());
        m.put("feedVersion", e.getFeedVersion());
        m.put("description", e.getDescription());
        m.put("advisoryCount", e.getAdvisoryCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> advisoryView(EuvdAdvisoryEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("vulnId", e.getVulnId());
        m.put("aliasCve", e.getAliasCve());
        m.put("severity", e.getSeverity());
        m.put("title", e.getTitle());
        m.put("tags", e.getTags());
        m.put("version", e.getVersion());
        m.put("feedId", e.getFeedId() == null ? null : e.getFeedId().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private Map<String, Object> cacheView(EuvdAdvisoryCacheEntity c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("vulnId", c.getVulnId());
        m.put("aliasCve", c.getAliasCve());
        m.put("severity", c.getSeverity());
        m.put("title", c.getTitle());
        m.put("tags", c.getTags());
        m.put("feedVersion", c.getFeedVersion());
        m.put("source", c.getSource());
        m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
        m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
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
