package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.KubeBenchControlEntity;
import com.vulnscan.core.entity.KubeBenchControlCacheEntity;
import com.vulnscan.core.entity.KubeBenchBenchmarkEntity;
import com.vulnscan.core.entity.KubeBenchSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.KubeBenchControlRepository;
import com.vulnscan.core.repository.KubeBenchControlCacheRepository;
import com.vulnscan.core.repository.KubeBenchBenchmarkRepository;
import com.vulnscan.core.repository.KubeBenchSyncRunRepository;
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
 * Wave 113 — kube-bench CIS benchmark / control catalog sync lite.
 * Benchmark + bind + pull into local cache — not Aqua Enterprise / kube-bench SaaS.
 */
@Service
public class KubeBenchCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/aquasecurity/kube-bench/releases/latest";

    private final KubeBenchBenchmarkRepository benchmarkRepository;
    private final KubeBenchControlRepository controlRepository;
    private final KubeBenchControlCacheRepository cacheRepository;
    private final KubeBenchSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public KubeBenchCatalogSyncService(KubeBenchBenchmarkRepository benchmarkRepository,
                                     KubeBenchControlRepository controlRepository,
                                     KubeBenchControlCacheRepository cacheRepository,
                                     KubeBenchSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.benchmarkRepository = benchmarkRepository;
        this.controlRepository = controlRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listBenchmarks(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (KubeBenchBenchmarkEntity e : benchmarksFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getBenchmarkType() + " "
                        + nullToEmpty(e.getBenchmarkUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(benchmarkView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "kube-bench CIS control catalog — sync/bind/pull-mapped (Wave 113)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listControls(UUID tenantId, String q, UUID benchmarkId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (KubeBenchControlEntity e : controlsFor(tenantId)) {
            if (benchmarkId != null && (e.getBenchmarkId() == null || !benchmarkId.equals(e.getBenchmarkId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getControlId() + " " + nullToEmpty(e.getSection()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(controlView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "kube-bench CIS control catalog entries (Wave 113)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<KubeBenchBenchmarkEntity> benches = benchmarksFor(tenantId);
        List<KubeBenchControlEntity> ctrls = controlsFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (KubeBenchBenchmarkEntity e : benches) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("benchmarks", benches.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, benches.size() - bound));
        out.put("pulled", pulled);
        out.put("controls", ctrls.size());
        out.put("seedSource", benchmarkRepository.countBySource("SEED") + controlRepository.countBySource("SEED"));
        out.put("liveSource", benchmarkRepository.countBySource("LIVE") + controlRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "kube-bench benchmark summary (Wave 113)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncBenchmarks(Map<String, Object> body, UUID tenantId, String actor) {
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
            mode = "benchmarks-live";
            try {
                candidates.addAll(fetchLiveBenchmarks(limit));
            } catch (Exception ex) {
                mode = "benchmarks-seed(live-failed)";
                candidates.addAll(seedBenchmarks(limit));
            }
            if (candidates.isEmpty()) {
                mode = "benchmarks-seed(live-empty)";
                candidates.addAll(seedBenchmarks(limit));
            }
        } else {
            mode = forceSeed ? "benchmarks-forceSeed" : "benchmarks-seed(air-gap)";
            candidates.addAll(seedBenchmarks(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(benchmarkView(upsertBenchmark(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("KUBE_BENCH_BENCHMARK_SYNC", actor, "KubeBenchBenchmark", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "kube-bench benchmark sync dry-run — set dryRun:false; forceSeed for lab"
                : "kube-bench benchmarks synced (not Aqua Enterprise / kube-bench SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncControls(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        if (benchmarksFor(tenantId).isEmpty() || forceSeed) {
            syncBenchmarks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedControls(limit);
        String mode = forceSeed ? "controls-forceSeed"
                : (properties.isAirGap() ? "controls-seed(air-gap)" : "controls-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(controlView(upsertControl(tenantId, c, "SEED")));
            }
            refreshBenchmarkCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("KUBE_BENCH_CONTROL_SYNC", actor, "KubeBenchControl", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "kube-bench control sync dry-run — set dryRun:false; forceSeed for lab"
                : "kube-bench controls synced (catalog subset; not Aqua Enterprise / kube-bench SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        KubeBenchBenchmarkEntity e = benchmarkRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("kube-bench benchmark not found"));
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
            applicationId = findOrCreateApp("kube-bench-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        benchmarkRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("KUBE_BENCH_BENCHMARK_BOUND", actor, "KubeBenchBenchmark",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = benchmarkView(e);
        out.put("bound", true);
        out.put("cue", "kube-bench benchmark bound to local application");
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

        if (benchmarksFor(tenantId).isEmpty() || forceSeed) {
            syncBenchmarks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (controlsFor(tenantId).isEmpty() || forceSeed) {
            syncControls(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = benchmarksFor(tenantId).stream()
                .map(KubeBenchBenchmarkEntity::getBenchmarkVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (KubeBenchControlEntity e : controlsFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getSection() == null ? "" : e.getSection();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("controlId", e.getControlId());
            row.put("section", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            KubeBenchControlCacheEntity cache = cacheRepository.findByControlIdAndSection(e.getControlId(), pkg)
                    .orElseGet(KubeBenchControlCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setControlId(e.getControlId());
                cache.setSection(pkg);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVersion(e.getVersion());
            cache.setTitle(e.getTitle());
            cache.setBenchmarkVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getBenchmarkId() != null) {
                benchmarkRepository.findById(e.getBenchmarkId()).ifPresent(cfg -> {
                    cfg.setLastPulledAt(now);
                    cfg.setUpdatedAt(now);
                    benchmarkRepository.save(cfg);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (KubeBenchBenchmarkEntity catalog : benchmarksFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("kube-bench-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    benchmarkRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("KUBE_BENCH_PULL_MAPPED", actor, "KubeBenchControl", null,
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
                ? "Would pull kube-bench controls into kube_bench_control_cache"
                : "Pulled kube-bench controls into local cache (not Aqua Enterprise / kube-bench SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 113). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String controlId, String section) {
        if (controlId == null || controlId.isBlank()) {
            return Map.of("found", false, "cue", "controlId required");
        }
        String flt = section == null ? "" : section;
        List<KubeBenchControlCacheEntity> rows = flt.isBlank()
                ? cacheRepository.findByControlId(controlId)
                : cacheRepository.findByControlIdAndSection(controlId, flt)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByControlId(controlId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (KubeBenchControlCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("controlId", c.getControlId());
            m.put("section", c.getSection() == null || c.getSection().isBlank()
                    ? null : c.getSection());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("version", c.getVersion());
            m.put("title", c.getTitle());
            m.put("benchmarkVersion", c.getBenchmarkVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "kube-bench control cache lookup (Wave 113)");
        return out;
    }

    private List<Map<String, Object>> fetchLiveBenchmarks(int limit) throws Exception {
        String url = env("KUBE_BENCH_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_KUBE_BENCH_URL");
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
            throw new IllegalStateException("kube-bench releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
                Object[][] base = {
                {"bench-cis-default", "CIS Kubernetes default", "cis-k8s-default", "CIS",
                        "https://github.com/aquasecurity/kube-bench",
                        "Official aquasecurity/kube-bench CIS benchmarks"},
                {"bench-cis-master", "CIS Kubernetes master", "cis-k8s-master", "MASTER",
                        "https://github.com/aquasecurity/kube-bench",
                        "CIS Kubernetes master node benchmark cue"},
                {"bench-cis-worker", "CIS Kubernetes worker", "cis-k8s-worker", "WORKER",
                        "https://github.com/aquasecurity/kube-bench",
                        "CIS Kubernetes worker node benchmark cue"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("benchmarkType", r[3]);
            m.put("benchmarkUrl", r[4]);
            m.put("benchmarkVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private KubeBenchBenchmarkEntity upsertBenchmark(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        KubeBenchBenchmarkEntity e = (tenantId == null
                ? benchmarkRepository.findByRemoteId(remoteId)
                : benchmarkRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(KubeBenchBenchmarkEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setBenchmarkType(String.valueOf(c.getOrDefault("benchmarkType", "DEFAULT")));
        e.setBenchmarkUrl(c.get("benchmarkUrl") == null ? null : String.valueOf(c.get("benchmarkUrl")));
        e.setBenchmarkVersion(c.get("benchmarkVersion") == null ? null : String.valueOf(c.get("benchmarkVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return benchmarkRepository.save(e);
    }

    private KubeBenchControlEntity upsertControl(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        KubeBenchControlEntity e = (tenantId == null
                ? controlRepository.findByRemoteId(remoteId)
                : controlRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(KubeBenchControlEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setControlId(String.valueOf(c.get("controlId")));
        e.setSection(c.get("section") == null ? null : String.valueOf(c.get("section")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String catalogRemote = c.get("benchmarkRemoteId") == null
                ? "bench-cis-default" : String.valueOf(c.get("benchmarkRemoteId"));
        UUID configId = (tenantId == null
                ? benchmarkRepository.findByRemoteId(catalogRemote)
                : benchmarkRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(KubeBenchBenchmarkEntity::getId).orElse(null);
        e.setBenchmarkId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return controlRepository.save(e);
    }

    private void refreshBenchmarkCounts(UUID tenantId) {
        for (KubeBenchBenchmarkEntity catalog : benchmarksFor(tenantId)) {
            catalog.setControlCount((int) controlRepository.countByBenchmarkId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            benchmarkRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedBenchmarks(int limit) {
        Object[][] rows = {
                {"bench-cis-default", "CIS Kubernetes default", "cis-k8s-default", "CIS",
                        "https://github.com/aquasecurity/kube-bench", "cis-1.8-seed",
                        "Official aquasecurity/kube-bench CIS benchmarks (seed)"},
                {"bench-cis-master", "CIS Kubernetes master", "cis-k8s-master", "MASTER",
                        "https://github.com/aquasecurity/kube-bench", "cis-1.8-seed",
                        "CIS Kubernetes master node benchmark cue (seed)"},
                {"bench-cis-worker", "CIS Kubernetes worker", "cis-k8s-worker", "WORKER",
                        "https://github.com/aquasecurity/kube-bench", "cis-1.8-seed",
                        "CIS Kubernetes worker node benchmark cue (seed)"},
                {"bench-cis-offline", "CIS kube-bench offline pack", "cis-k8s-offline", "OFFLINE",
                        "file://kube-bench-cis.json", "airgap-seed",
                        "Air-gap CIS kube-bench control pack"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("benchmarkType", r[3]);
            m.put("benchmarkUrl", r[4]);
            m.put("benchmarkVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedControls(int limit) {
        Object[][] rows = {
                {"ctrl-1.1.1", "1.1.1", "master", "cis,master", "CRITICAL",
                        "cis-1.8", "Ensure that the API server pod specification file permissions are set to 600 or more restrictive", "bench-cis-master"},
                {"ctrl-1.2.1", "1.2.1", "master", "cis,master", "HIGH",
                        "cis-1.8", "Ensure that the --anonymous-auth argument is set to false", "bench-cis-master"},
                {"ctrl-1.2.7", "1.2.7", "master", "cis,master", "HIGH",
                        "cis-1.8", "Ensure that the --authorization-mode argument includes Node", "bench-cis-master"},
                {"ctrl-3.2.1", "3.2.1", "controlplane", "cis,controlplane", "MEDIUM",
                        "cis-1.8", "Ensure that a minimal audit policy is created", "bench-cis-default"},
                {"ctrl-4.1.1", "4.1.1", "worker", "cis,worker", "HIGH",
                        "cis-1.8", "Ensure that the kubelet service file permissions are set to 600 or more restrictive", "bench-cis-worker"},
                {"ctrl-4.2.1", "4.2.1", "worker", "cis,worker", "CRITICAL",
                        "cis-1.8", "Ensure that the --anonymous-auth argument is set to false (kubelet)", "bench-cis-worker"},
                {"ctrl-5.1.1", "5.1.1", "policies", "cis,policies", "MEDIUM",
                        "cis-1.8", "Ensure that the cluster-admin role is only used where required", "bench-cis-default"},
                {"ctrl-5.2.1", "5.2.1", "policies", "cis,policies", "INFO",
                        "cis-1.8", "Minimize the admission of privileged containers", "bench-cis-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("controlId", r[1]);
            m.put("section", r[2]);
            m.put("tags", r[3]);
            m.put("severity", r[4]);
            m.put("version", r[5]);
            m.put("title", r[6]);
            m.put("benchmarkRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "kube-bench" : name.trim();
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
        app.setOwners("kube-bench-sync");
        return applicationRepository.save(app);
    }

    private List<KubeBenchBenchmarkEntity> benchmarksFor(UUID tenantId) {
        if (tenantId == null) return benchmarkRepository.findAllByOrderByNameAsc();
        List<KubeBenchBenchmarkEntity> t = benchmarkRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return benchmarkRepository.findAllByOrderByNameAsc();
    }

    private List<KubeBenchControlEntity> controlsFor(UUID tenantId) {
        if (tenantId == null) return controlRepository.findAllByOrderByControlIdAsc();
        List<KubeBenchControlEntity> t = controlRepository.findByTenantIdOrderByControlIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return controlRepository.findAllByOrderByControlIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<KubeBenchSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (KubeBenchSyncRunEntity r : runs) {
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
        KubeBenchSyncRunEntity r = new KubeBenchSyncRunEntity();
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

    private Map<String, Object> benchmarkView(KubeBenchBenchmarkEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("benchmarkType", e.getBenchmarkType());
        m.put("benchmarkUrl", e.getBenchmarkUrl());
        m.put("benchmarkVersion", e.getBenchmarkVersion());
        m.put("description", e.getDescription());
        m.put("controlCount", e.getControlCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> controlView(KubeBenchControlEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("controlId", e.getControlId());
        m.put("section", e.getSection());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("version", e.getVersion());
        m.put("title", e.getTitle());
        m.put("benchmarkId", e.getBenchmarkId() == null ? null : e.getBenchmarkId().toString());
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
