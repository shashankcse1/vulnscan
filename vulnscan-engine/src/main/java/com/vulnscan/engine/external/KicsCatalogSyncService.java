package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.KicsQueryCacheEntity;
import com.vulnscan.core.entity.KicsQueryEntity;
import com.vulnscan.core.entity.KicsQueryPackEntity;
import com.vulnscan.core.entity.KicsSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.KicsQueryCacheRepository;
import com.vulnscan.core.repository.KicsQueryPackRepository;
import com.vulnscan.core.repository.KicsQueryRepository;
import com.vulnscan.core.repository.KicsSyncRunRepository;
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
 * Wave 125 — KICS (Keeping Infrastructure as Code Secure) query catalog sync lite.
 * Pack + bind + pull into local cache — not Checkmarx One / KICS Cloud SaaS.
 */
@Service
public class KicsCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/Checkmarx/kics/releases/latest";
    private static final Pattern KICS_QUERY_ID = Pattern.compile(
            "[a-z][a-z0-9_]{4,}", Pattern.CASE_INSENSITIVE);

    private final KicsQueryPackRepository packRepository;
    private final KicsQueryRepository queryRepository;
    private final KicsQueryCacheRepository cacheRepository;
    private final KicsSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public KicsCatalogSyncService(KicsQueryPackRepository packRepository,
                                  KicsQueryRepository queryRepository,
                                  KicsQueryCacheRepository cacheRepository,
                                  KicsSyncRunRepository syncRunRepository,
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
        for (KicsQueryPackEntity e : packsFor(tenantId)) {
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
        out.put("cue", "KICS query pack catalog — sync/bind/pull-mapped (Wave 125)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listQueries(UUID tenantId, String q, UUID packId,
                                           String platform, String category, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String plat = platform == null || platform.isBlank() ? null : platform.trim().toLowerCase(Locale.ROOT);
        String cat = category == null || category.isBlank() ? null : category.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (KicsQueryEntity e : queriesFor(tenantId)) {
            if (packId != null && (e.getPackId() == null || !packId.equals(e.getPackId()))) continue;
            if (plat != null && (e.getPlatform() == null
                    || !e.getPlatform().toLowerCase(Locale.ROOT).contains(plat))) continue;
            if (cat != null && (e.getCategory() == null
                    || !e.getCategory().toLowerCase(Locale.ROOT).contains(cat))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getQueryId() + " " + nullToEmpty(e.getPlatform()) + " "
                        + nullToEmpty(e.getCategory()) + " " + nullToEmpty(e.getTitle()) + " "
                        + nullToEmpty(e.getTags())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(queryView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "KICS query catalog entries (Wave 125)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<KicsQueryPackEntity> packs = packsFor(tenantId);
        List<KicsQueryEntity> queries = queriesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (KicsQueryPackEntity e : packs) {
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
        out.put("cue", "KICS catalog summary (Wave 125)");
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
        auditService.record("KICS_PACK_SYNC", actor, "KicsQueryPack", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "KICS pack sync dry-run — set dryRun:false; forceSeed for lab"
                : "KICS query packs synced (not Checkmarx One / KICS Cloud SaaS)");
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
        auditService.record("KICS_QUERY_SYNC", actor, "KicsQuery", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "KICS query sync dry-run — set dryRun:false; forceSeed for lab"
                : "KICS queries synced (catalog subset; not full KICS query blob)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID packId, Map<String, Object> body, UUID tenantId, String actor) {
        KicsQueryPackEntity e = packRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("KICS query pack not found"));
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
            applicationId = findOrCreateApp("kics-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        packRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("KICS_PACK_BOUND", actor, "KicsQueryPack",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = packView(e);
        out.put("bound", true);
        out.put("cue", "KICS query pack bound to local application");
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
                .map(KicsQueryPackEntity::getPackVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (KicsQueryEntity e : queriesFor(tenantId)) {
            if (results.size() >= limit) break;
            String plat = e.getPlatform() == null ? "" : e.getPlatform();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("queryId", e.getQueryId());
            row.put("platform", plat.isEmpty() ? null : plat);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            KicsQueryCacheEntity cache = cacheRepository.findByQueryIdAndPlatform(e.getQueryId(), plat)
                    .orElseGet(KicsQueryCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setQueryId(e.getQueryId());
                cache.setPlatform(plat);
            }
            cache.setCategory(e.getCategory());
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
                packRepository.findById(e.getPackId()).ifPresent(pack -> {
                    pack.setLastPulledAt(now);
                    pack.setUpdatedAt(now);
                    packRepository.save(pack);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (KicsQueryPackEntity pack : packsFor(tenantId)) {
                if (pack.getApplicationId() == null) {
                    pack.setApplicationId(findOrCreateApp("kics-" + pack.getSlug(), tenantId).getId());
                    pack.setUpdatedAt(now);
                    packRepository.save(pack);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("KICS_PULL_MAPPED", actor, "KicsQuery", null,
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
                ? "Would pull KICS queries into kics_query_cache"
                : "Pulled KICS queries into local cache (not Checkmarx One / KICS Cloud SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 125). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String queryId, String platform) {
        if (queryId == null || queryId.isBlank()) {
            return Map.of("found", false, "cue", "queryId required");
        }
        String normalized = queryId.trim().toLowerCase(Locale.ROOT);
        String plat = platform == null ? "" : platform.trim().toLowerCase(Locale.ROOT);
        List<KicsQueryCacheEntity> rows = plat.isBlank()
                ? cacheRepository.findByQueryId(normalized)
                : cacheRepository.findByQueryIdAndPlatform(normalized, plat)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByQueryId(normalized);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (KicsQueryCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("queryId", c.getQueryId());
            m.put("platform", c.getPlatform() == null || c.getPlatform().isBlank()
                    ? null : c.getPlatform());
            m.put("category", c.getCategory());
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
        out.put("cue", "KICS query cache lookup (Wave 125)");
        return out;
    }

    /**
     * Resolve a KICS query id from Checkov / IaC finding text (CKV_* map or heuristics).
     */
    public String resolveQueryId(String checkId, String... extraText) {
        if (checkId != null) {
            String mapped = mapCheckovToKics(checkId);
            if (mapped != null) return mapped;
            String heuristic = mapHeuristicQuery(checkId);
            if (heuristic != null) return heuristic;
            Matcher m = KICS_QUERY_ID.matcher(checkId);
            if (m.find() && checkId.contains("_")) return m.group().toLowerCase(Locale.ROOT);
        }
        if (extraText != null) {
            for (String t : extraText) {
                if (t == null) continue;
                String mapped = mapCheckovToKics(t);
                if (mapped != null) return mapped;
                String heuristic = mapHeuristicQuery(t);
                if (heuristic != null) return heuristic;
            }
        }
        return null;
    }

    /** Infer KICS platform from Checkov check id or file path. */
    public String resolvePlatform(String checkId, String filePath) {
        if (checkId != null) {
            String upper = checkId.toUpperCase(Locale.ROOT);
            if (upper.startsWith("CKV_K8S") || upper.contains("KUBERNETES")) return "kubernetes";
            if (upper.startsWith("CKV_DOCKER") || upper.contains("DOCKERFILE")) return "dockerfile";
            if (upper.startsWith("CKV_AWS") || upper.startsWith("CKV_AZURE") || upper.startsWith("CKV_GCP")
                    || upper.startsWith("CKV_TF")) return "terraform";
        }
        if (filePath != null) {
            String lower = filePath.toLowerCase(Locale.ROOT);
            if (lower.endsWith(".yaml") || lower.endsWith(".yml") || lower.contains("kubernetes")) {
                return "kubernetes";
            }
            if (lower.contains("dockerfile")) return "dockerfile";
            if (lower.endsWith(".tf") || lower.endsWith(".tfvars")) return "terraform";
        }
        return "terraform";
    }

    private static String mapCheckovToKics(String checkId) {
        if (checkId == null) return null;
        return switch (checkId.toUpperCase(Locale.ROOT)) {
            case "CKV_AWS_18" -> "s3_bucket_public_access";
            case "CKV_AWS_19" -> "s3_bucket_without_versioning";
            case "CKV_AWS_21" -> "security_group_rule_open_to_world";
            case "CKV_AWS_20" -> "s3_bucket_public_access";
            case "CKV_AWS_145" -> "s3_bucket_logging_disabled";
            case "CKV_AWS_2" -> "alb_not_using_https";
            case "CKV_K8S_16" -> "privileged_container";
            case "CKV_K8S_23" -> "container_runs_as_root";
            case "CKV_DOCKER_3" -> "dockerfile_user_root";
            default -> null;
        };
    }

    private static String mapHeuristicQuery(String text) {
        if (text == null) return null;
        String lower = text.toLowerCase(Locale.ROOT);
        if (lower.contains("versioning") && lower.contains("s3")) return "s3_bucket_without_versioning";
        if (lower.contains("public") && (lower.contains("s3") || lower.contains("bucket"))) {
            return "s3_bucket_public_access";
        }
        if (lower.contains("0.0.0.0") || lower.contains("open to world")
                || (lower.contains("security group") && lower.contains("0.0.0.0"))) {
            return "security_group_rule_open_to_world";
        }
        if (lower.contains("privileged")) return "privileged_container";
        if (lower.contains("root user") || lower.contains("runs as root") || lower.contains("non-root")) {
            return "container_runs_as_root";
        }
        if (lower.contains("dockerfile") && lower.contains("root")) return "dockerfile_user_root";
        if (lower.contains("https") && lower.contains("alb")) return "alb_not_using_https";
        if (lower.contains("logging") && lower.contains("eks")) return "eks_cluster_logging_disabled";
        return null;
    }

    private List<Map<String, Object>> fetchLivePacks(int limit) throws Exception {
        String url = env("KICS_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_KICS_URL");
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
            throw new IllegalStateException("KICS releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"pack-kics-terraform", "KICS Terraform query pack", "kics-terraform", "TERRAFORM",
                        "https://github.com/Checkmarx/kics",
                        "KICS Terraform IaC security queries"},
                {"pack-kics-kubernetes", "KICS Kubernetes query pack", "kics-kubernetes", "KUBERNETES",
                        "https://github.com/Checkmarx/kics",
                        "KICS Kubernetes manifest security queries"},
                {"pack-kics-dockerfile", "KICS Dockerfile query pack", "kics-dockerfile", "DOCKERFILE",
                        "https://github.com/Checkmarx/kics",
                        "KICS Dockerfile security queries"},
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

    private KicsQueryPackEntity upsertPack(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        KicsQueryPackEntity e = (tenantId == null
                ? packRepository.findByRemoteId(remoteId)
                : packRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(KicsQueryPackEntity::new);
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

    private KicsQueryEntity upsertQuery(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        KicsQueryEntity e = (tenantId == null
                ? queryRepository.findByRemoteId(remoteId)
                : queryRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(KicsQueryEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setQueryId(String.valueOf(c.get("queryId")).toLowerCase(Locale.ROOT));
        e.setPlatform(c.get("platform") == null ? null : String.valueOf(c.get("platform")));
        e.setCategory(c.get("category") == null ? null : String.valueOf(c.get("category")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String packRemote = c.get("packRemoteId") == null
                ? "pack-kics-terraform" : String.valueOf(c.get("packRemoteId"));
        UUID packUuid = (tenantId == null
                ? packRepository.findByRemoteId(packRemote)
                : packRepository.findByTenantIdAndRemoteId(tenantId, packRemote))
                .map(KicsQueryPackEntity::getId).orElse(null);
        e.setPackId(packUuid);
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
        for (KicsQueryPackEntity pack : packsFor(tenantId)) {
            pack.setQueryCount((int) queryRepository.countByPackId(pack.getId()));
            pack.setUpdatedAt(Instant.now());
            packRepository.save(pack);
        }
    }

    private List<Map<String, Object>> seedPacks(int limit) {
        Object[][] rows = {
                {"pack-kics-terraform", "KICS Terraform query pack", "kics-terraform", "TERRAFORM",
                        "https://github.com/Checkmarx/kics", "2.x-seed",
                        "KICS Terraform IaC security queries (seed)"},
                {"pack-kics-kubernetes", "KICS Kubernetes query pack", "kics-kubernetes", "KUBERNETES",
                        "https://github.com/Checkmarx/kics", "2.x-seed",
                        "KICS Kubernetes manifest security queries (seed)"},
                {"pack-kics-dockerfile", "KICS Dockerfile query pack", "kics-dockerfile", "DOCKERFILE",
                        "https://github.com/Checkmarx/kics", "2.x-seed",
                        "KICS Dockerfile security queries (seed)"},
                {"pack-kics-offline", "KICS offline air-gap pack", "kics-offline", "OFFLINE",
                        "file://kics-queries.json", "airgap-seed",
                        "Air-gap KICS query pack for lab"},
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
                {"q-s3-versioning", "s3_bucket_without_versioning", "terraform", "Storage",
                        "s3,aws,versioning", "HIGH", "2.x",
                        "S3 Bucket Without Versioning", "pack-kics-terraform"},
                {"q-s3-public", "s3_bucket_public_access", "terraform", "Access Control",
                        "s3,aws,public", "HIGH", "2.x",
                        "S3 Bucket Public Access", "pack-kics-terraform"},
                {"q-sg-open", "security_group_rule_open_to_world", "terraform", "Networking",
                        "aws,sg,network", "HIGH", "2.x",
                        "Security Group Rule Open To World", "pack-kics-terraform"},
                {"q-alb-https", "alb_not_using_https", "terraform", "Networking",
                        "aws,alb,https", "MEDIUM", "2.x",
                        "ALB Not Using HTTPS", "pack-kics-terraform"},
                {"q-eks-logging", "eks_cluster_logging_disabled", "terraform", "Logging",
                        "aws,eks,logging", "MEDIUM", "2.x",
                        "EKS Cluster Logging Disabled", "pack-kics-terraform"},
                {"q-s3-logging", "s3_bucket_logging_disabled", "terraform", "Logging",
                        "s3,aws,logging", "MEDIUM", "2.x",
                        "S3 Bucket Logging Disabled", "pack-kics-terraform"},
                {"q-k8s-priv", "privileged_container", "kubernetes", "Best Practices",
                        "k8s,privileged,pod", "HIGH", "2.x",
                        "Privileged Container", "pack-kics-kubernetes"},
                {"q-k8s-root", "container_runs_as_root", "kubernetes", "Best Practices",
                        "k8s,root,pod", "HIGH", "2.x",
                        "Container Runs As Root", "pack-kics-kubernetes"},
                {"q-docker-root", "dockerfile_user_root", "dockerfile", "Best Practices",
                        "docker,root,user", "HIGH", "2.x",
                        "Dockerfile User Root", "pack-kics-dockerfile"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("queryId", r[1]);
            m.put("platform", r[2]);
            m.put("category", r[3]);
            m.put("tags", r[4]);
            m.put("severity", r[5]);
            m.put("version", r[6]);
            m.put("title", r[7]);
            m.put("packRemoteId", r[8]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "kics" : name.trim();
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
        app.setOwners("kics-sync");
        return applicationRepository.save(app);
    }

    private List<KicsQueryPackEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByNameAsc();
        List<KicsQueryPackEntity> t = packRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByNameAsc();
    }

    private List<KicsQueryEntity> queriesFor(UUID tenantId) {
        if (tenantId == null) return queryRepository.findAllByOrderByQueryIdAsc();
        List<KicsQueryEntity> t = queryRepository.findByTenantIdOrderByQueryIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return queryRepository.findAllByOrderByQueryIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<KicsSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (KicsSyncRunEntity r : runs) {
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
        KicsSyncRunEntity r = new KicsSyncRunEntity();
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

    private Map<String, Object> packView(KicsQueryPackEntity e) {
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

    private Map<String, Object> queryView(KicsQueryEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("queryId", e.getQueryId());
        m.put("platform", e.getPlatform());
        m.put("category", e.getCategory());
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
