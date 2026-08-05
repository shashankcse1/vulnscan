package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.KubeHunterVulnEntity;
import com.vulnscan.core.entity.KubeHunterVulnCacheEntity;
import com.vulnscan.core.entity.KubeHunterSuiteEntity;
import com.vulnscan.core.entity.KubeHunterSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.KubeHunterVulnRepository;
import com.vulnscan.core.repository.KubeHunterVulnCacheRepository;
import com.vulnscan.core.repository.KubeHunterSuiteRepository;
import com.vulnscan.core.repository.KubeHunterSyncRunRepository;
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
 * Wave 118 — kube-hunter attack-surface suite / vuln catalog sync lite.
 * Suite + bind + pull into local cache — not Aqua kube-hunter / commercial K8s attack-surface SaaS.
 */
@Service
public class KubeHunterCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/aquasecurity/kube-hunter/releases/latest";

    private final KubeHunterSuiteRepository suiteRepository;
    private final KubeHunterVulnRepository vulnRepository;
    private final KubeHunterVulnCacheRepository cacheRepository;
    private final KubeHunterSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public KubeHunterCatalogSyncService(KubeHunterSuiteRepository suiteRepository,
                                     KubeHunterVulnRepository vulnRepository,
                                     KubeHunterVulnCacheRepository cacheRepository,
                                     KubeHunterSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.suiteRepository = suiteRepository;
        this.vulnRepository = vulnRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listSuites(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (KubeHunterSuiteEntity e : suitesFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getSuiteType() + " "
                        + nullToEmpty(e.getSuiteUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(suiteView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "kube-hunter attack-surface vuln catalog — sync/bind/pull-mapped (Wave 118)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listVulns(UUID tenantId, String q, UUID suiteId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (KubeHunterVulnEntity e : vulnsFor(tenantId)) {
            if (suiteId != null && (e.getSuiteId() == null || !suiteId.equals(e.getSuiteId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getVid() + " " + nullToEmpty(e.getCategory()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(vulnView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "kube-hunter attack-surface vuln catalog entries (Wave 118)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<KubeHunterSuiteEntity> benches = suitesFor(tenantId);
        List<KubeHunterVulnEntity> ctrls = vulnsFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (KubeHunterSuiteEntity e : benches) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("suites", benches.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, benches.size() - bound));
        out.put("pulled", pulled);
        out.put("vulns", ctrls.size());
        out.put("seedSource", suiteRepository.countBySource("SEED") + vulnRepository.countBySource("SEED"));
        out.put("liveSource", suiteRepository.countBySource("LIVE") + vulnRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "kube-hunter suite summary (Wave 118)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncSuites(Map<String, Object> body, UUID tenantId, String actor) {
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
            mode = "suites-live";
            try {
                candidates.addAll(fetchLiveSuites(limit));
            } catch (Exception ex) {
                mode = "suites-seed(live-failed)";
                candidates.addAll(seedSuites(limit));
            }
            if (candidates.isEmpty()) {
                mode = "suites-seed(live-empty)";
                candidates.addAll(seedSuites(limit));
            }
        } else {
            mode = forceSeed ? "suites-forceSeed" : "suites-seed(air-gap)";
            candidates.addAll(seedSuites(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(suiteView(upsertSuite(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("KUBE_HUNTER_SUITE_SYNC", actor, "KubeHunterSuite", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "kube-hunter suite sync dry-run — set dryRun:false; forceSeed for lab"
                : "kube-hunter suites synced (not Aqua kube-hunter / commercial K8s attack-surface SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncVulns(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        if (suitesFor(tenantId).isEmpty() || forceSeed) {
            syncSuites(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedVulns(limit);
        String mode = forceSeed ? "vulns-forceSeed"
                : (properties.isAirGap() ? "vulns-seed(air-gap)" : "vulns-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(vulnView(upsertVuln(tenantId, c, "SEED")));
            }
            refreshSuiteCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("KUBE_HUNTER_VULN_SYNC", actor, "KubeHunterVuln", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "kube-hunter vuln sync dry-run — set dryRun:false; forceSeed for lab"
                : "kube-hunter vulns synced (catalog subset; not Aqua kube-hunter / commercial K8s attack-surface SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        KubeHunterSuiteEntity e = suiteRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("kube-hunter suite not found"));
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
            applicationId = findOrCreateApp("kube-hunter-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        suiteRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("KUBE_HUNTER_SUITE_BOUND", actor, "KubeHunterSuite",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = suiteView(e);
        out.put("bound", true);
        out.put("cue", "kube-hunter suite bound to local application");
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

        if (suitesFor(tenantId).isEmpty() || forceSeed) {
            syncSuites(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (vulnsFor(tenantId).isEmpty() || forceSeed) {
            syncVulns(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = suitesFor(tenantId).stream()
                .map(KubeHunterSuiteEntity::getSuiteVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (KubeHunterVulnEntity e : vulnsFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getCategory() == null ? "" : e.getCategory();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("vid", e.getVid());
            row.put("category", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            KubeHunterVulnCacheEntity cache = cacheRepository.findByVidAndCategory(e.getVid(), pkg)
                    .orElseGet(KubeHunterVulnCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setVid(e.getVid());
                cache.setCategory(pkg);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVersion(e.getVersion());
            cache.setTitle(e.getTitle());
            cache.setSuiteVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getSuiteId() != null) {
                suiteRepository.findById(e.getSuiteId()).ifPresent(cfg -> {
                    cfg.setLastPulledAt(now);
                    cfg.setUpdatedAt(now);
                    suiteRepository.save(cfg);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (KubeHunterSuiteEntity catalog : suitesFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("kube-hunter-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    suiteRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("KUBE_HUNTER_PULL_MAPPED", actor, "KubeHunterVuln", null,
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
                ? "Would pull kube-hunter vulns into kube_hunter_vuln_cache"
                : "Pulled kube-hunter vulns into local cache (not Aqua kube-hunter / commercial K8s attack-surface SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 118). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String vid, String category) {
        if (vid == null || vid.isBlank()) {
            return Map.of("found", false, "cue", "vid required");
        }
        String flt = category == null ? "" : category;
        List<KubeHunterVulnCacheEntity> rows = flt.isBlank()
                ? cacheRepository.findByVid(vid)
                : cacheRepository.findByVidAndCategory(vid, flt)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByVid(vid);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (KubeHunterVulnCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("vid", c.getVid());
            m.put("category", c.getCategory() == null || c.getCategory().isBlank()
                    ? null : c.getCategory());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("version", c.getVersion());
            m.put("title", c.getTitle());
            m.put("suiteVersion", c.getSuiteVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "kube-hunter vuln cache lookup (Wave 118)");
        return out;
    }

    private List<Map<String, Object>> fetchLiveSuites(int limit) throws Exception {
        String url = env("KUBE_HUNTER_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_KUBE_HUNTER_URL");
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
            throw new IllegalStateException("kube-hunter releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"suite-passive", "kube-hunter passive", "kh-passive", "PASSIVE",
                        "https://github.com/aquasecurity/kube-hunter",
                        "Official aquasecurity/kube-hunter passive hunters"},
                {"suite-active", "kube-hunter active", "kh-active", "ACTIVE",
                        "https://github.com/aquasecurity/kube-hunter",
                        "Active hunters suite cue (noisy)"},
                {"suite-remote", "kube-hunter remote", "kh-remote", "REMOTE",
                        "https://github.com/aquasecurity/kube-hunter",
                        "Remote cluster probe suite cue"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("suiteType", r[3]);
            m.put("suiteUrl", r[4]);
            m.put("suiteVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private KubeHunterSuiteEntity upsertSuite(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        KubeHunterSuiteEntity e = (tenantId == null
                ? suiteRepository.findByRemoteId(remoteId)
                : suiteRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(KubeHunterSuiteEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setSuiteType(String.valueOf(c.getOrDefault("suiteType", "DEFAULT")));
        e.setSuiteUrl(c.get("suiteUrl") == null ? null : String.valueOf(c.get("suiteUrl")));
        e.setSuiteVersion(c.get("suiteVersion") == null ? null : String.valueOf(c.get("suiteVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return suiteRepository.save(e);
    }

    private KubeHunterVulnEntity upsertVuln(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        KubeHunterVulnEntity e = (tenantId == null
                ? vulnRepository.findByRemoteId(remoteId)
                : vulnRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(KubeHunterVulnEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setVid(String.valueOf(c.get("vid")));
        e.setCategory(c.get("category") == null ? null : String.valueOf(c.get("category")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String catalogRemote = c.get("suiteRemoteId") == null
                ? "suite-passive" : String.valueOf(c.get("suiteRemoteId"));
        UUID configId = (tenantId == null
                ? suiteRepository.findByRemoteId(catalogRemote)
                : suiteRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(KubeHunterSuiteEntity::getId).orElse(null);
        e.setSuiteId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return vulnRepository.save(e);
    }

    private void refreshSuiteCounts(UUID tenantId) {
        for (KubeHunterSuiteEntity catalog : suitesFor(tenantId)) {
            catalog.setVulnCount((int) vulnRepository.countBySuiteId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            suiteRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedSuites(int limit) {
        Object[][] rows = {
                {"suite-passive", "kube-hunter passive", "kh-passive", "PASSIVE",
                        "https://github.com/aquasecurity/kube-hunter", "kh-seed",
                        "Passive hunter suite (seed)"},
                {"suite-active", "kube-hunter active", "kh-active", "ACTIVE",
                        "https://github.com/aquasecurity/kube-hunter", "kh-seed",
                        "Active hunter suite cue (seed)"},
                {"suite-remote", "kube-hunter remote", "kh-remote", "REMOTE",
                        "https://github.com/aquasecurity/kube-hunter", "kh-seed",
                        "Remote probe suite cue (seed)"},
                {"suite-offline", "kube-hunter offline pack", "kh-offline", "OFFLINE",
                        "file://kube-hunter-vulns.json", "airgap-seed",
                        "Air-gap kube-hunter vulnerability catalog"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("suiteType", r[3]);
            m.put("suiteUrl", r[4]);
            m.put("suiteVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedVulns(int limit) {
        Object[][] rows = {
                {"vuln-KHV005", "KHV005", "Information Disclosure", "passive,auth", "CRITICAL",
                        "kh-seed", "Anonymous Authentication is allowed", "suite-passive"},
                {"vuln-KHV002", "KHV002", "Information Disclosure", "passive,info", "LOW",
                        "kh-seed", "K8s Version Disclosure", "suite-passive"},
                {"vuln-KHV004", "KHV004", "Information Disclosure", "passive,api", "HIGH",
                        "kh-seed", "Exposed Kubernetes API server", "suite-remote"},
                {"vuln-KHV006", "KHV006", "Privilege Escalation", "active,rbac", "HIGH",
                        "kh-seed", "Exposed kubelet with anonymous access", "suite-active"},
                {"vuln-KHV007", "KHV007", "Remote Code Execution", "active,exec", "CRITICAL",
                        "kh-seed", "Exposed kubelet with RCE", "suite-active"},
                {"vuln-KHV050", "KHV050", "Information Disclosure", "passive,etcd", "HIGH",
                        "kh-seed", "Exposed etcd server", "suite-remote"},
                {"vuln-KHV052", "KHV052", "Privilege Escalation", "active,mount", "MEDIUM",
                        "kh-seed", "Exposed Kubernetes dashboard", "suite-active"},
                {"vuln-KHV999", "KHV999", "Information Disclosure", "offline,lab", "INFO",
                        "kh-seed", "Air-gap catalog marker finding", "suite-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("vid", r[1]);
            m.put("category", r[2]);
            m.put("tags", r[3]);
            m.put("severity", r[4]);
            m.put("version", r[5]);
            m.put("title", r[6]);
            m.put("suiteRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "kube-hunter" : name.trim();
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
        app.setOwners("kube-hunter-sync");
        return applicationRepository.save(app);
    }

    private List<KubeHunterSuiteEntity> suitesFor(UUID tenantId) {
        if (tenantId == null) return suiteRepository.findAllByOrderByNameAsc();
        List<KubeHunterSuiteEntity> t = suiteRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return suiteRepository.findAllByOrderByNameAsc();
    }

    private List<KubeHunterVulnEntity> vulnsFor(UUID tenantId) {
        if (tenantId == null) return vulnRepository.findAllByOrderByVidAsc();
        List<KubeHunterVulnEntity> t = vulnRepository.findByTenantIdOrderByVidAsc(tenantId);
        if (!t.isEmpty()) return t;
        return vulnRepository.findAllByOrderByVidAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<KubeHunterSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (KubeHunterSyncRunEntity r : runs) {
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
        KubeHunterSyncRunEntity r = new KubeHunterSyncRunEntity();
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

    private Map<String, Object> suiteView(KubeHunterSuiteEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("suiteType", e.getSuiteType());
        m.put("suiteUrl", e.getSuiteUrl());
        m.put("suiteVersion", e.getSuiteVersion());
        m.put("description", e.getDescription());
        m.put("vulnCount", e.getVulnCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> vulnView(KubeHunterVulnEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("vid", e.getVid());
        m.put("category", e.getCategory());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("version", e.getVersion());
        m.put("title", e.getTitle());
        m.put("suiteId", e.getSuiteId() == null ? null : e.getSuiteId().toString());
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
