package com.vulnscan.engine.correlate;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.ThreatIntelCacheEntity;
import com.vulnscan.core.entity.ThreatIntelEntryEntity;
import com.vulnscan.core.entity.ThreatIntelFeedEntity;
import com.vulnscan.core.entity.ThreatIntelSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.ThreatIntelCacheRepository;
import com.vulnscan.core.repository.ThreatIntelEntryRepository;
import com.vulnscan.core.repository.ThreatIntelFeedRepository;
import com.vulnscan.core.repository.ThreatIntelSyncRunRepository;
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
 * Wave 105 — EPSS / CISA KEV threat-intel feed catalog sync lite.
 * Catalog + bind + pull into local cache — not commercial VPR SaaS.
 */
@Service
public class ThreatIntelFeedSyncService {

    private static final String DEFAULT_KEV_URL =
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    private static final String DEFAULT_EPSS_URL = "https://api.first.org/data/v1/epss";

    private final ThreatIntelFeedRepository feedRepository;
    private final ThreatIntelEntryRepository entryRepository;
    private final ThreatIntelCacheRepository cacheRepository;
    private final ThreatIntelSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public ThreatIntelFeedSyncService(ThreatIntelFeedRepository feedRepository,
                                      ThreatIntelEntryRepository entryRepository,
                                      ThreatIntelCacheRepository cacheRepository,
                                      ThreatIntelSyncRunRepository syncRunRepository,
                                      ApplicationRepository applicationRepository,
                                      VulnScanProperties properties,
                                      AuditService auditService) {
        this.feedRepository = feedRepository;
        this.entryRepository = entryRepository;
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
        for (ThreatIntelFeedEntity e : feedsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getFeedType()).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(feedView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "EPSS / CISA KEV feed catalog — sync/bind/pull-mapped (Wave 105)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listEntries(UUID tenantId, String q, UUID feedId, Boolean kev, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (ThreatIntelEntryEntity e : entriesFor(tenantId)) {
            if (feedId != null && (e.getFeedId() == null || !feedId.equals(e.getFeedId()))) continue;
            if (kev != null && e.isKev() != kev) continue;
            if (needle != null) {
                String hay = (e.getCveId() + " " + nullToEmpty(e.getVendorProject()) + " "
                        + nullToEmpty(e.getProduct())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(entryView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "EPSS / KEV feed entries (Wave 105)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<ThreatIntelFeedEntity> feeds = feedsFor(tenantId);
        List<ThreatIntelEntryEntity> entries = entriesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (ThreatIntelFeedEntity e : feeds) {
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
        out.put("entries", entries.size());
        out.put("kevEntries", entryRepository.countByKevTrue());
        out.put("seedSource", feedRepository.countBySource("SEED") + entryRepository.countBySource("SEED"));
        out.put("liveSource", feedRepository.countBySource("LIVE") + entryRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("localCacheKev", cacheRepository.countByKevTrue());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "EPSS / CISA KEV feed catalog summary (Wave 105)");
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

        boolean liveCue = !forceSeed && !properties.isAirGap();

        List<Map<String, Object>> candidates = seedFeeds(limit);
        String mode = forceSeed ? "feeds-forceSeed"
                : (liveCue ? "feeds-live" : "feeds-seed(air-gap)");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(feedView(upsertFeed(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("THREAT_INTEL_FEED_SYNC", actor, "ThreatIntelFeed", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Threat-intel feed sync dry-run — set dryRun:false; forceSeed for lab"
                : "EPSS / CISA KEV feeds synced (not commercial VPR SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncEntries(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        if (feedsFor(tenantId).isEmpty() || forceSeed) {
            syncFeeds(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && !properties.isAirGap()) {
            mode = "entries-live";
            try {
                candidates.addAll(fetchKevEntries(limit));
                candidates.addAll(fetchEpssEntries(Math.max(1, limit / 2)));
            } catch (Exception ex) {
                mode = "entries-seed(live-failed)";
                candidates.addAll(seedEntries(limit));
            }
            if (candidates.isEmpty()) {
                mode = "entries-seed(live-empty)";
                candidates.addAll(seedEntries(limit));
            }
        } else {
            mode = forceSeed ? "entries-forceSeed" : "entries-seed(air-gap)";
            candidates.addAll(seedEntries(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(entryView(upsertEntry(tenantId, c, source)));
            }
            refreshFeedCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("THREAT_INTEL_ENTRY_SYNC", actor, "ThreatIntelEntry", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Threat-intel entry sync dry-run — set dryRun:false; forceSeed for lab"
                : "EPSS / KEV entries synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID feedId, Map<String, Object> body, UUID tenantId, String actor) {
        ThreatIntelFeedEntity e = feedRepository.findById(feedId)
                .orElseThrow(() -> new IllegalArgumentException("Threat-intel feed not found"));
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
            applicationId = findOrCreateApp("threat-intel-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        feedRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("THREAT_INTEL_FEED_BOUND", actor, "ThreatIntelFeed",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = feedView(e);
        out.put("bound", true);
        out.put("cue", "Threat-intel feed bound to local application");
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
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        if (feedsFor(tenantId).isEmpty() || forceSeed) {
            syncFeeds(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (entriesFor(tenantId).isEmpty() || forceSeed) {
            syncEntries(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        Map<String, ThreatIntelEntryEntity> byCve = new LinkedHashMap<>();
        for (ThreatIntelEntryEntity e : entriesFor(tenantId)) {
            byCve.merge(e.getCveId().toUpperCase(Locale.ROOT), e, (a, b) -> {
                // Prefer KEV + higher EPSS
                if (b.isKev() && !a.isKev()) return b;
                if (a.isKev() && !b.isKev()) return a;
                double ae = a.getEpss() == null ? -1 : a.getEpss();
                double be = b.getEpss() == null ? -1 : b.getEpss();
                return be > ae ? b : a;
            });
        }

        for (ThreatIntelEntryEntity e : byCve.values()) {
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("cveId", e.getCveId());
            row.put("kev", e.isKev());
            row.put("epss", e.getEpss());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            ThreatIntelCacheEntity cache = cacheRepository.findByCveId(e.getCveId())
                    .orElseGet(ThreatIntelCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setCveId(e.getCveId());
            }
            cache.setKev(e.isKev() || cache.isKev());
            if (e.getEpss() != null) cache.setEpss(e.getEpss());
            if (e.getPercentile() != null) cache.setPercentile(e.getPercentile());
            cache.setVendorProject(e.getVendorProject());
            cache.setProduct(e.getProduct());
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
            for (ThreatIntelFeedEntity feed : feedsFor(tenantId)) {
                if (feed.getApplicationId() == null) {
                    feed.setApplicationId(findOrCreateApp("threat-intel-" + feed.getSlug(), tenantId).getId());
                    feed.setUpdatedAt(now);
                    feedRepository.save(feed);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("THREAT_INTEL_PULL_MAPPED", actor, "ThreatIntelEntry", null,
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
                ? "Would pull EPSS/KEV entries into threat_intel_cache for ThreatIntelService"
                : "Pulled EPSS/KEV into local threat-intel cache (not commercial VPR SaaS)");
        return out;
    }

    private List<Map<String, Object>> fetchKevEntries(int limit) throws Exception {
        String url = env("CISA_KEV_URL");
        if (url == null) url = env("VULNSCAN_KEV_URL");
        if (url == null) url = DEFAULT_KEV_URL;
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(20))
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("KEV HTTP " + resp.statusCode());
        }
        JsonNode vulns = mapper.readTree(resp.body()).path("vulnerabilities");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!vulns.isArray()) return out;
        for (JsonNode v : vulns) {
            if (out.size() >= limit) break;
            String cve = v.path("cveID").asText(null);
            if (cve == null || cve.isBlank()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", "kev-" + cve.toUpperCase(Locale.ROOT));
            m.put("cveId", cve.toUpperCase(Locale.ROOT));
            m.put("kev", true);
            m.put("vendorProject", v.path("vendorProject").asText(null));
            m.put("product", v.path("product").asText(null));
            m.put("dueDate", v.path("dueDate").asText(null));
            m.put("feedRemoteId", "feed-cisa-kev");
            m.put("severityCue", "CRITICAL");
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchEpssEntries(int limit) throws Exception {
        String base = env("EPSS_API_URL");
        if (base == null) base = env("FIRST_EPSS_URL");
        if (base == null) base = DEFAULT_EPSS_URL;
        // Query a small known set — full EPSS dump SaaS still deferred
        String[] cves = {
                "CVE-2021-44228", "CVE-2022-22965", "CVE-2023-34362",
                "CVE-2024-3400", "CVE-2023-4966", "CVE-2021-34527"
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (String cve : cves) {
            if (out.size() >= limit) break;
            String sep = base.contains("?") ? "&" : "?";
            URI uri = URI.create(base.replaceAll("/$", "") + sep + "cve=" + cve);
            HttpRequest req = HttpRequest.newBuilder().uri(uri).timeout(Duration.ofSeconds(8)).GET().build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) continue;
            JsonNode data = mapper.readTree(resp.body()).path("data");
            if (!data.isArray() || data.isEmpty()) continue;
            JsonNode row = data.get(0);
            double epss = row.path("epss").asDouble(Double.NaN);
            if (Double.isNaN(epss)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", "epss-" + cve);
            m.put("cveId", cve);
            m.put("kev", KevCatalog.isKev(cve));
            m.put("epss", epss);
            double pct = row.path("percentile").asDouble(Double.NaN);
            m.put("percentile", Double.isNaN(pct) ? null : pct);
            m.put("feedRemoteId", "feed-first-epss");
            m.put("severityCue", epss >= 0.5 ? "HIGH" : "MEDIUM");
            out.add(m);
        }
        return out;
    }

    private ThreatIntelFeedEntity upsertFeed(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        ThreatIntelFeedEntity e = (tenantId == null
                ? feedRepository.findByRemoteId(remoteId)
                : feedRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(ThreatIntelFeedEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setFeedType(String.valueOf(c.getOrDefault("feedType", "KEV")));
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

    private ThreatIntelEntryEntity upsertEntry(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        ThreatIntelEntryEntity e = (tenantId == null
                ? entryRepository.findByRemoteId(remoteId)
                : entryRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(ThreatIntelEntryEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setCveId(String.valueOf(c.get("cveId")).toUpperCase(Locale.ROOT));
        e.setKev(c.get("kev") != null && Boolean.parseBoolean(String.valueOf(c.get("kev"))));
        if (c.get("epss") instanceof Number n) e.setEpss(n.doubleValue());
        else if (c.get("epss") != null) {
            try { e.setEpss(Double.parseDouble(String.valueOf(c.get("epss")))); } catch (Exception ignored) {}
        }
        if (c.get("percentile") instanceof Number n) e.setPercentile(n.doubleValue());
        e.setVendorProject(c.get("vendorProject") == null ? null : String.valueOf(c.get("vendorProject")));
        e.setProduct(c.get("product") == null ? null : String.valueOf(c.get("product")));
        e.setDueDate(c.get("dueDate") == null ? null : String.valueOf(c.get("dueDate")));
        e.setSeverityCue(c.get("severityCue") == null ? null : String.valueOf(c.get("severityCue")));
        String feedRemote = c.get("feedRemoteId") == null ? "feed-cisa-kev" : String.valueOf(c.get("feedRemoteId"));
        UUID feedId = (tenantId == null
                ? feedRepository.findByRemoteId(feedRemote)
                : feedRepository.findByTenantIdAndRemoteId(tenantId, feedRemote))
                .map(ThreatIntelFeedEntity::getId).orElse(null);
        e.setFeedId(feedId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return entryRepository.save(e);
    }

    private void refreshFeedCounts(UUID tenantId) {
        for (ThreatIntelFeedEntity feed : feedsFor(tenantId)) {
            feed.setEntryCount((int) entryRepository.countByFeedId(feed.getId()));
            feed.setUpdatedAt(Instant.now());
            feedRepository.save(feed);
        }
    }

    private List<Map<String, Object>> seedFeeds(int limit) {
        Object[][] rows = {
                {"feed-cisa-kev", "CISA KEV", "cisa-kev", "KEV",
                        "CISA Known Exploited Vulnerabilities catalog"},
                {"feed-first-epss", "FIRST EPSS", "first-epss", "EPSS",
                        "FIRST.org Exploit Prediction Scoring System scores"},
                {"feed-combined", "EPSS+KEV combined", "epss-kev-combined", "COMBINED",
                        "Merged exploitability feed for air-gap prioritization"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("feedType", r[3]);
            m.put("description", r[4]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedEntries(int limit) {
        Object[][] rows = {
                {"kev-CVE-2021-44228", "CVE-2021-44228", true, 0.97, 0.99, "Apache", "Log4j", "feed-cisa-kev", "CRITICAL"},
                {"kev-CVE-2022-22965", "CVE-2022-22965", true, 0.94, 0.98, "VMware", "Spring Framework", "feed-cisa-kev", "CRITICAL"},
                {"kev-CVE-2023-34362", "CVE-2023-34362", true, 0.91, 0.97, "Progress", "MOVEit", "feed-cisa-kev", "CRITICAL"},
                {"epss-CVE-2024-3400", "CVE-2024-3400", true, 0.88, 0.96, "Palo Alto", "PAN-OS", "feed-first-epss", "CRITICAL"},
                {"epss-CVE-2023-4966", "CVE-2023-4966", true, 0.85, 0.95, "Citrix", "NetScaler", "feed-first-epss", "HIGH"},
                {"epss-CVE-2019-10744", "CVE-2019-10744", false, 0.42, 0.80, "lodash", "lodash", "feed-first-epss", "HIGH"},
                {"epss-CVE-2022-34265", "CVE-2022-34265", false, 0.31, 0.75, "Django", "Django", "feed-combined", "MEDIUM"},
                {"kev-CVE-2021-34527", "CVE-2021-34527", true, 0.90, 0.97, "Microsoft", "Windows Print Spooler", "feed-cisa-kev", "CRITICAL"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("cveId", r[1]);
            m.put("kev", r[2]);
            m.put("epss", r[3]);
            m.put("percentile", r[4]);
            m.put("vendorProject", r[5]);
            m.put("product", r[6]);
            m.put("feedRemoteId", r[7]);
            m.put("severityCue", r[8]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "threat-intel" : name.trim();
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
        app.setOwners("threat-intel-sync");
        return applicationRepository.save(app);
    }

    private List<ThreatIntelFeedEntity> feedsFor(UUID tenantId) {
        if (tenantId == null) return feedRepository.findAllByOrderByNameAsc();
        List<ThreatIntelFeedEntity> t = feedRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return feedRepository.findAllByOrderByNameAsc();
    }

    private List<ThreatIntelEntryEntity> entriesFor(UUID tenantId) {
        if (tenantId == null) return entryRepository.findAllByOrderBySyncedAtDescCreatedAtDesc();
        List<ThreatIntelEntryEntity> t = entryRepository.findByTenantIdOrderBySyncedAtDescCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return entryRepository.findAllByOrderBySyncedAtDescCreatedAtDesc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<ThreatIntelSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (ThreatIntelSyncRunEntity r : runs) {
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
        ThreatIntelSyncRunEntity r = new ThreatIntelSyncRunEntity();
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

    private Map<String, Object> feedView(ThreatIntelFeedEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("feedType", e.getFeedType());
        m.put("description", e.getDescription());
        m.put("entryCount", e.getEntryCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> entryView(ThreatIntelEntryEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("cveId", e.getCveId());
        m.put("kev", e.isKev());
        m.put("epss", e.getEpss());
        m.put("percentile", e.getPercentile());
        m.put("vendorProject", e.getVendorProject());
        m.put("product", e.getProduct());
        m.put("dueDate", e.getDueDate());
        m.put("severityCue", e.getSeverityCue());
        m.put("feedId", e.getFeedId() == null ? null : e.getFeedId().toString());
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
