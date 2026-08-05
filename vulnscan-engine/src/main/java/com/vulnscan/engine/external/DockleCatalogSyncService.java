package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.DockleBenchmarkEntity;
import com.vulnscan.core.entity.DockleCheckCacheEntity;
import com.vulnscan.core.entity.DockleCheckEntity;
import com.vulnscan.core.entity.DockleSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.DockleBenchmarkRepository;
import com.vulnscan.core.repository.DockleCheckCacheRepository;
import com.vulnscan.core.repository.DockleCheckRepository;
import com.vulnscan.core.repository.DockleSyncRunRepository;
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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Wave 123 — Dockle CIS Docker image best-practice catalog sync lite.
 * Benchmark + bind + pull into local cache — not Dockle Cloud / Aqua commercial CIS Docker SaaS.
 */
@Service
public class DockleCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/goodwithtech/dockle/releases/latest";
    private static final Pattern CIS_DI = Pattern.compile("CIS-DI-\\d{4}", Pattern.CASE_INSENSITIVE);
    private static final Pattern DKL = Pattern.compile("DKL-[A-Z]{2}-\\d{4}", Pattern.CASE_INSENSITIVE);

    private final DockleBenchmarkRepository benchmarkRepository;
    private final DockleCheckRepository checkRepository;
    private final DockleCheckCacheRepository cacheRepository;
    private final DockleSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public DockleCatalogSyncService(DockleBenchmarkRepository benchmarkRepository,
                                    DockleCheckRepository checkRepository,
                                    DockleCheckCacheRepository cacheRepository,
                                    DockleSyncRunRepository syncRunRepository,
                                    ApplicationRepository applicationRepository,
                                    VulnScanProperties properties,
                                    AuditService auditService) {
        this.benchmarkRepository = benchmarkRepository;
        this.checkRepository = checkRepository;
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
        for (DockleBenchmarkEntity e : benchmarksFor(tenantId)) {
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
        out.put("cue", "Dockle benchmark catalog — sync/bind/pull-mapped (Wave 123)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listChecks(UUID tenantId, String q, UUID benchmarkId,
                                          String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String tagFilter = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (DockleCheckEntity e : checksFor(tenantId)) {
            if (benchmarkId != null && (e.getBenchmarkId() == null || !benchmarkId.equals(e.getBenchmarkId()))) continue;
            if (tagFilter != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(tagFilter))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getCheckId() + " " + nullToEmpty(e.getTitle()) + " "
                        + nullToEmpty(e.getTags())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(checkView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Dockle check catalog entries (Wave 123)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<DockleBenchmarkEntity> benchmarks = benchmarksFor(tenantId);
        List<DockleCheckEntity> checks = checksFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (DockleBenchmarkEntity e : benchmarks) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("benchmarks", benchmarks.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, benchmarks.size() - bound));
        out.put("pulled", pulled);
        out.put("checks", checks.size());
        out.put("seedSource", benchmarkRepository.countBySource("SEED") + checkRepository.countBySource("SEED"));
        out.put("liveSource", benchmarkRepository.countBySource("LIVE") + checkRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Dockle catalog summary (Wave 123)");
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
        auditService.record("DOCKLE_BENCHMARK_SYNC", actor, "DockleBenchmark", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Dockle benchmark sync dry-run — set dryRun:false; forceSeed for lab"
                : "Dockle benchmarks synced (not Dockle Cloud / Aqua commercial CIS Docker SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncChecks(Map<String, Object> body, UUID tenantId, String actor) {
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

        List<Map<String, Object>> candidates = seedChecks(limit);
        String mode = forceSeed ? "checks-forceSeed"
                : (properties.isAirGap() ? "checks-seed(air-gap)" : "checks-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(checkView(upsertCheck(tenantId, c, "SEED")));
            }
            refreshBenchmarkCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("DOCKLE_CHECK_SYNC", actor, "DockleCheck", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Dockle check sync dry-run — set dryRun:false; forceSeed for lab"
                : "Dockle checks synced (catalog subset; not full dockle check blob)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID benchmarkId, Map<String, Object> body, UUID tenantId, String actor) {
        DockleBenchmarkEntity e = benchmarkRepository.findById(benchmarkId)
                .orElseThrow(() -> new IllegalArgumentException("Dockle benchmark not found"));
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
            applicationId = findOrCreateApp("dockle-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        benchmarkRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("DOCKLE_BENCHMARK_BOUND", actor, "DockleBenchmark",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = benchmarkView(e);
        out.put("bound", true);
        out.put("cue", "Dockle benchmark bound to local application");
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
        if (checksFor(tenantId).isEmpty() || forceSeed) {
            syncChecks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = benchmarksFor(tenantId).stream()
                .map(DockleBenchmarkEntity::getBenchmarkVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (DockleCheckEntity e : checksFor(tenantId)) {
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("checkId", e.getCheckId());
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            DockleCheckCacheEntity cache = cacheRepository.findByCheckId(e.getCheckId())
                    .orElseGet(DockleCheckCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setCheckId(e.getCheckId());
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
                benchmarkRepository.findById(e.getBenchmarkId()).ifPresent(bench -> {
                    bench.setLastPulledAt(now);
                    bench.setUpdatedAt(now);
                    benchmarkRepository.save(bench);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (DockleBenchmarkEntity benchmark : benchmarksFor(tenantId)) {
                if (benchmark.getApplicationId() == null) {
                    benchmark.setApplicationId(findOrCreateApp("dockle-" + benchmark.getSlug(), tenantId).getId());
                    benchmark.setUpdatedAt(now);
                    benchmarkRepository.save(benchmark);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("DOCKLE_PULL_MAPPED", actor, "DockleCheck", null,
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
                ? "Would pull Dockle checks into dockle_check_cache"
                : "Pulled Dockle checks into local cache (not Dockle Cloud / Aqua commercial CIS Docker SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 123). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String checkId, String severity) {
        if (checkId == null || checkId.isBlank()) {
            return Map.of("found", false, "cue", "checkId required");
        }
        String normalized = checkId.trim().toUpperCase(Locale.ROOT);
        List<DockleCheckCacheEntity> rows = new ArrayList<>();
        if (severity != null && !severity.isBlank()) {
            rows.addAll(cacheRepository.findByCheckIdAndSeverity(normalized,
                    severity.trim().toUpperCase(Locale.ROOT)));
        }
        if (rows.isEmpty()) {
            cacheRepository.findByCheckId(normalized).ifPresent(rows::add);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (DockleCheckCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("checkId", c.getCheckId());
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
        out.put("cue", "Dockle check cache lookup (Wave 123)");
        return out;
    }

    /**
     * Resolve a Dockle check id from container/image finding text (CIS-DI-* / DKL-* or heuristics).
     */
    public String resolveCheckId(String checkId, String... extraText) {
        if (checkId != null) {
            Matcher cis = CIS_DI.matcher(checkId);
            if (cis.find()) return cis.group().toUpperCase(Locale.ROOT);
            Matcher dkl = DKL.matcher(checkId);
            if (dkl.find()) return dkl.group().toUpperCase(Locale.ROOT);
            String mapped = mapHeuristicCheck(checkId);
            if (mapped != null) return mapped;
        }
        if (extraText != null) {
            for (String t : extraText) {
                if (t == null) continue;
                Matcher cis = CIS_DI.matcher(t);
                if (cis.find()) return cis.group().toUpperCase(Locale.ROOT);
                Matcher dkl = DKL.matcher(t);
                if (dkl.find()) return dkl.group().toUpperCase(Locale.ROOT);
                String mapped = mapHeuristicCheck(t);
                if (mapped != null) return mapped;
            }
        }
        return null;
    }

    private static String mapHeuristicCheck(String text) {
        if (text == null) return null;
        String lower = text.toLowerCase(Locale.ROOT);
        if (lower.contains("healthcheck")) return "CIS-DI-0006";
        if (lower.contains("setuid") || lower.contains("setgid")) return "CIS-DI-0008";
        if (lower.contains("content trust") || lower.contains("content-trust")) return "CIS-DI-0005";
        if (lower.contains("root user") || lower.contains("runs as root") || lower.contains("non-root")) {
            return "CIS-DI-0001";
        }
        if (lower.contains("cis-di")) {
            Matcher m = CIS_DI.matcher(text);
            if (m.find()) return m.group().toUpperCase(Locale.ROOT);
        }
        return null;
    }

    private List<Map<String, Object>> fetchLiveBenchmarks(int limit) throws Exception {
        String url = env("DOCKLE_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_DOCKLE_URL");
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
            throw new IllegalStateException("Dockle releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"bench-dockle-cis-docker", "Dockle CIS Docker benchmark", "dockle-cis-docker", "CIS",
                        "https://github.com/goodwithtech/dockle",
                        "CIS Docker Benchmark checks via Dockle"},
                {"bench-dockle-fatal", "Dockle FATAL severity pack", "dockle-fatal", "FATAL",
                        "https://github.com/goodwithtech/dockle",
                        "FATAL-level Dockle image checks"},
                {"bench-dockle-warn", "Dockle WARN severity pack", "dockle-warn", "WARN",
                        "https://github.com/goodwithtech/dockle",
                        "WARN-level Dockle image checks"},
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

    private DockleBenchmarkEntity upsertBenchmark(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        DockleBenchmarkEntity e = (tenantId == null
                ? benchmarkRepository.findByRemoteId(remoteId)
                : benchmarkRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(DockleBenchmarkEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setBenchmarkType(String.valueOf(c.getOrDefault("benchmarkType", "CIS")));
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

    private DockleCheckEntity upsertCheck(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        DockleCheckEntity e = (tenantId == null
                ? checkRepository.findByRemoteId(remoteId)
                : checkRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(DockleCheckEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setCheckId(String.valueOf(c.get("checkId")).toUpperCase(Locale.ROOT));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String benchmarkRemote = c.get("benchmarkRemoteId") == null
                ? "bench-dockle-cis-docker" : String.valueOf(c.get("benchmarkRemoteId"));
        UUID benchmarkUuid = (tenantId == null
                ? benchmarkRepository.findByRemoteId(benchmarkRemote)
                : benchmarkRepository.findByTenantIdAndRemoteId(tenantId, benchmarkRemote))
                .map(DockleBenchmarkEntity::getId).orElse(null);
        e.setBenchmarkId(benchmarkUuid);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return checkRepository.save(e);
    }

    private void refreshBenchmarkCounts(UUID tenantId) {
        for (DockleBenchmarkEntity benchmark : benchmarksFor(tenantId)) {
            benchmark.setCheckCount((int) checkRepository.countByBenchmarkId(benchmark.getId()));
            benchmark.setUpdatedAt(Instant.now());
            benchmarkRepository.save(benchmark);
        }
    }

    private List<Map<String, Object>> seedBenchmarks(int limit) {
        Object[][] rows = {
                {"bench-dockle-cis-docker", "Dockle CIS Docker benchmark", "dockle-cis-docker", "CIS",
                        "https://github.com/goodwithtech/dockle", "0.4-seed",
                        "CIS Docker Benchmark checks via Dockle (seed)"},
                {"bench-dockle-fatal", "Dockle FATAL severity pack", "dockle-fatal", "FATAL",
                        "https://github.com/goodwithtech/dockle", "0.4-seed",
                        "FATAL-level Dockle image checks (seed)"},
                {"bench-dockle-warn", "Dockle WARN severity pack", "dockle-warn", "WARN",
                        "https://github.com/goodwithtech/dockle", "0.4-seed",
                        "WARN-level Dockle image checks (seed)"},
                {"bench-dockle-offline", "Dockle offline air-gap pack", "dockle-offline", "OFFLINE",
                        "file://dockle-benchmark.json", "airgap-seed",
                        "Air-gap Dockle benchmark config for lab"},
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

    private List<Map<String, Object>> seedChecks(int limit) {
        Object[][] rows = {
                {"check-cis-di-0001", "CIS-DI-0001", "cis,user,root", "CRITICAL", "0.4",
                        "Create a user for the container (avoid root)", "bench-dockle-cis-docker"},
                {"check-cis-di-0005", "CIS-DI-0005", "cis,content-trust", "HIGH", "0.4",
                        "Enable content trust for Docker", "bench-dockle-cis-docker"},
                {"check-cis-di-0006", "CIS-DI-0006", "cis,healthcheck", "MEDIUM", "0.4",
                        "HEALTHCHECK instruction missing", "bench-dockle-cis-docker"},
                {"check-cis-di-0008", "CIS-DI-0008", "cis,setuid", "CRITICAL", "0.4",
                        "Remove setuid/setgid files", "bench-dockle-fatal"},
                {"check-dkl-di-0002", "DKL-DI-0002", "dockle,apt", "MEDIUM", "0.4",
                        "apt-get clean && rm -rf /var/lib/apt/lists/*", "bench-dockle-warn"},
                {"check-dkl-di-0003", "DKL-DI-0003", "dockle,sensitive", "HIGH", "0.4",
                        "Sensitive directory in image", "bench-dockle-fatal"},
                {"check-cis-di-0009", "CIS-DI-0009", "cis,copy", "LOW", "0.4",
                        "Use COPY instead of ADD", "bench-dockle-warn"},
                {"check-dkl-di-0005", "DKL-DI-0005", "dockle,upgrade", "MEDIUM", "0.4",
                        "Avoid apt-get upgrade in Dockerfile", "bench-dockle-warn"},
                {"check-cis-di-0013", "CIS-DI-0013", "cis,process", "LOW", "0.4",
                        "Only one process per container", "bench-dockle-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("checkId", r[1]);
            m.put("tags", r[2]);
            m.put("severity", r[3]);
            m.put("version", r[4]);
            m.put("title", r[5]);
            m.put("benchmarkRemoteId", r[6]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "dockle" : name.trim();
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
        app.setOwners("dockle-sync");
        return applicationRepository.save(app);
    }

    private List<DockleBenchmarkEntity> benchmarksFor(UUID tenantId) {
        if (tenantId == null) return benchmarkRepository.findAllByOrderByNameAsc();
        List<DockleBenchmarkEntity> t = benchmarkRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return benchmarkRepository.findAllByOrderByNameAsc();
    }

    private List<DockleCheckEntity> checksFor(UUID tenantId) {
        if (tenantId == null) return checkRepository.findAllByOrderByCheckIdAsc();
        List<DockleCheckEntity> t = checkRepository.findByTenantIdOrderByCheckIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return checkRepository.findAllByOrderByCheckIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<DockleSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (DockleSyncRunEntity r : runs) {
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
        DockleSyncRunEntity r = new DockleSyncRunEntity();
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

    private Map<String, Object> benchmarkView(DockleBenchmarkEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("benchmarkType", e.getBenchmarkType());
        m.put("benchmarkUrl", e.getBenchmarkUrl());
        m.put("benchmarkVersion", e.getBenchmarkVersion());
        m.put("description", e.getDescription());
        m.put("checkCount", e.getCheckCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> checkView(DockleCheckEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("checkId", e.getCheckId());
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
