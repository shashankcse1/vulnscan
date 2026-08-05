package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.ProwlerCheckEntity;
import com.vulnscan.core.entity.ProwlerCheckCacheEntity;
import com.vulnscan.core.entity.ProwlerProviderEntity;
import com.vulnscan.core.entity.ProwlerSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.ProwlerCheckRepository;
import com.vulnscan.core.repository.ProwlerCheckCacheRepository;
import com.vulnscan.core.repository.ProwlerProviderRepository;
import com.vulnscan.core.repository.ProwlerSyncRunRepository;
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
 * Wave 114 — Prowler CSPM provider / check catalog sync lite.
 * Benchmark + bind + pull into local cache — not Prowler Cloud / Prisma CSPM SaaS.
 */
@Service
public class ProwlerCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/prowler-cloud/prowler/releases/latest";

    private final ProwlerProviderRepository providerRepository;
    private final ProwlerCheckRepository checkRepository;
    private final ProwlerCheckCacheRepository cacheRepository;
    private final ProwlerSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public ProwlerCatalogSyncService(ProwlerProviderRepository providerRepository,
                                     ProwlerCheckRepository checkRepository,
                                     ProwlerCheckCacheRepository cacheRepository,
                                     ProwlerSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.providerRepository = providerRepository;
        this.checkRepository = checkRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listProviders(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (ProwlerProviderEntity e : providersFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getProviderType() + " "
                        + nullToEmpty(e.getProviderUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(providerView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Prowler CSPM check catalog — sync/bind/pull-mapped (Wave 114)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listChecks(UUID tenantId, String q, UUID providerId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (ProwlerCheckEntity e : checksFor(tenantId)) {
            if (providerId != null && (e.getProviderId() == null || !providerId.equals(e.getProviderId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getCheckId() + " " + nullToEmpty(e.getService()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(checkView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Prowler CSPM check catalog entries (Wave 114)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<ProwlerProviderEntity> providers = providersFor(tenantId);
        List<ProwlerCheckEntity> checks = checksFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (ProwlerProviderEntity e : providers) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("providers", providers.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, providers.size() - bound));
        out.put("pulled", pulled);
        out.put("checks", checks.size());
        out.put("seedSource", providerRepository.countBySource("SEED") + checkRepository.countBySource("SEED"));
        out.put("liveSource", providerRepository.countBySource("LIVE") + checkRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Prowler provider summary (Wave 114)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncProviders(Map<String, Object> body, UUID tenantId, String actor) {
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
            mode = "providers-live";
            try {
                candidates.addAll(fetchLiveProviders(limit));
            } catch (Exception ex) {
                mode = "providers-seed(live-failed)";
                candidates.addAll(seedProviders(limit));
            }
            if (candidates.isEmpty()) {
                mode = "providers-seed(live-empty)";
                candidates.addAll(seedProviders(limit));
            }
        } else {
            mode = forceSeed ? "providers-forceSeed" : "providers-seed(air-gap)";
            candidates.addAll(seedProviders(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(providerView(upsertProvider(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("PROWLER_PROVIDER_SYNC", actor, "ProwlerProvider", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Prowler provider sync dry-run — set dryRun:false; forceSeed for lab"
                : "Prowler providers synced (not Prowler Cloud / Prisma CSPM SaaS)");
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

        if (providersFor(tenantId).isEmpty() || forceSeed) {
            syncProviders(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedChecks(limit);
        String mode = forceSeed ? "checks-forceSeed"
                : (properties.isAirGap() ? "checks-seed(air-gap)" : "checks-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(checkView(upsertCheck(tenantId, c, "SEED")));
            }
            refreshProviderCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("PROWLER_CHECK_SYNC", actor, "ProwlerCheck", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Prowler check sync dry-run — set dryRun:false; forceSeed for lab"
                : "Prowler checks synced (catalog subset; not Prowler Cloud / Prisma CSPM SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        ProwlerProviderEntity e = providerRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("Prowler provider not found"));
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
            applicationId = findOrCreateApp("prowler-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        providerRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("PROWLER_PROVIDER_BOUND", actor, "ProwlerProvider",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = providerView(e);
        out.put("bound", true);
        out.put("cue", "Prowler provider bound to local application");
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

        if (providersFor(tenantId).isEmpty() || forceSeed) {
            syncProviders(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (checksFor(tenantId).isEmpty() || forceSeed) {
            syncChecks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = providersFor(tenantId).stream()
                .map(ProwlerProviderEntity::getProviderVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (ProwlerCheckEntity e : checksFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getService() == null ? "" : e.getService();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("checkId", e.getCheckId());
            row.put("service", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            ProwlerCheckCacheEntity cache = cacheRepository.findByCheckIdAndService(e.getCheckId(), pkg)
                    .orElseGet(ProwlerCheckCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setCheckId(e.getCheckId());
                cache.setService(pkg);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVersion(e.getVersion());
            cache.setTitle(e.getTitle());
            cache.setProviderVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getProviderId() != null) {
                providerRepository.findById(e.getProviderId()).ifPresent(cfg -> {
                    cfg.setLastPulledAt(now);
                    cfg.setUpdatedAt(now);
                    providerRepository.save(cfg);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (ProwlerProviderEntity catalog : providersFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("prowler-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    providerRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("PROWLER_PULL_MAPPED", actor, "ProwlerCheck", null,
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
                ? "Would pull Prowler checks into prowler_check_cache"
                : "Pulled Prowler checks into local cache (not Prowler Cloud / Prisma CSPM SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 114). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String checkId, String service) {
        if (checkId == null || checkId.isBlank()) {
            return Map.of("found", false, "cue", "checkId required");
        }
        String flt = service == null ? "" : service;
        List<ProwlerCheckCacheEntity> rows = flt.isBlank()
                ? cacheRepository.findByCheckId(checkId)
                : cacheRepository.findByCheckIdAndService(checkId, flt)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByCheckId(checkId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (ProwlerCheckCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("checkId", c.getCheckId());
            m.put("service", c.getService() == null || c.getService().isBlank()
                    ? null : c.getService());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("version", c.getVersion());
            m.put("title", c.getTitle());
            m.put("providerVersion", c.getProviderVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "Prowler check cache lookup (Wave 114)");
        return out;
    }

    private List<Map<String, Object>> fetchLiveProviders(int limit) throws Exception {
        String url = env("PROWLER_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_PROWLER_URL");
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
            throw new IllegalStateException("Prowler releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
                        Object[][] base = {
                {"prov-aws", "Prowler AWS provider", "prowler-aws", "AWS",
                        "https://github.com/prowler-cloud/prowler",
                        "Official prowler-cloud/prowler AWS CSPM checks"},
                {"prov-azure", "Prowler Azure provider", "prowler-azure", "AZURE",
                        "https://github.com/prowler-cloud/prowler",
                        "Azure CSPM check catalog cue"},
                {"prov-gcp", "Prowler GCP provider", "prowler-gcp", "GCP",
                        "https://github.com/prowler-cloud/prowler",
                        "GCP CSPM check catalog cue"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("providerType", r[3]);
            m.put("providerUrl", r[4]);
            m.put("providerVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private ProwlerProviderEntity upsertProvider(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        ProwlerProviderEntity e = (tenantId == null
                ? providerRepository.findByRemoteId(remoteId)
                : providerRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(ProwlerProviderEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setProviderType(String.valueOf(c.getOrDefault("providerType", "DEFAULT")));
        e.setProviderUrl(c.get("providerUrl") == null ? null : String.valueOf(c.get("providerUrl")));
        e.setProviderVersion(c.get("providerVersion") == null ? null : String.valueOf(c.get("providerVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return providerRepository.save(e);
    }

    private ProwlerCheckEntity upsertCheck(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        ProwlerCheckEntity e = (tenantId == null
                ? checkRepository.findByRemoteId(remoteId)
                : checkRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(ProwlerCheckEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setCheckId(String.valueOf(c.get("checkId")));
        e.setService(c.get("service") == null ? null : String.valueOf(c.get("service")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String catalogRemote = c.get("providerRemoteId") == null
                ? "prov-aws" : String.valueOf(c.get("providerRemoteId"));
        UUID configId = (tenantId == null
                ? providerRepository.findByRemoteId(catalogRemote)
                : providerRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(ProwlerProviderEntity::getId).orElse(null);
        e.setProviderId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return checkRepository.save(e);
    }

    private void refreshProviderCounts(UUID tenantId) {
        for (ProwlerProviderEntity catalog : providersFor(tenantId)) {
            catalog.setCheckCount((int) checkRepository.countByProviderId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            providerRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedProviders(int limit) {
        Object[][] rows = {
                {"prov-aws", "Prowler AWS provider", "prowler-aws", "AWS",
                        "https://github.com/prowler-cloud/prowler", "4.x-seed",
                        "Official prowler-cloud/prowler AWS CSPM checks (seed)"},
                {"prov-azure", "Prowler Azure provider", "prowler-azure", "AZURE",
                        "https://github.com/prowler-cloud/prowler", "4.x-seed",
                        "Azure CSPM check catalog cue (seed)"},
                {"prov-gcp", "Prowler GCP provider", "prowler-gcp", "GCP",
                        "https://github.com/prowler-cloud/prowler", "4.x-seed",
                        "GCP CSPM check catalog cue (seed)"},
                {"prov-offline", "Prowler offline air-gap pack", "prowler-offline", "OFFLINE",
                        "file://prowler-checks.json", "airgap-seed",
                        "Air-gap Prowler CSPM check pack"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("providerType", r[3]);
            m.put("providerUrl", r[4]);
            m.put("providerVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedChecks(int limit) {
        Object[][] rows = {
                {"chk-iam-mfa", "iam_user_mfa_enabled", "iam", "aws,iam,cis", "CRITICAL",
                        "4.x", "Ensure MFA is enabled for all IAM users with console password", "prov-aws"},
                {"chk-s3-public", "s3_bucket_public_access", "s3", "aws,s3", "CRITICAL",
                        "4.x", "Ensure S3 buckets are not publicly accessible", "prov-aws"},
                {"chk-ec2-imdsv2", "ec2_instance_imdsv2_enabled", "ec2", "aws,ec2", "HIGH",
                        "4.x", "Ensure IMDSv2 is required on EC2 instances", "prov-aws"},
                {"chk-rds-encrypt", "rds_instance_storage_encrypted", "rds", "aws,rds", "HIGH",
                        "4.x", "Ensure RDS instances have storage encryption enabled", "prov-aws"},
                {"chk-az-nsg", "network_nsg_ssh_internet", "network", "azure,network", "HIGH",
                        "4.x", "Ensure NSGs do not allow unrestricted SSH from Internet", "prov-azure"},
                {"chk-az-storage", "storage_secure_transfer_required", "storage", "azure,storage", "MEDIUM",
                        "4.x", "Ensure secure transfer is required for storage accounts", "prov-azure"},
                {"chk-gcp-sa", "iam_sa_no_user_managed_keys", "iam", "gcp,iam", "HIGH",
                        "4.x", "Ensure service accounts do not have user-managed keys", "prov-gcp"},
                {"chk-gcp-bucket", "storage_bucket_public_access", "storage", "gcp,storage", "MEDIUM",
                        "4.x", "Ensure Cloud Storage buckets are not publicly accessible", "prov-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("checkId", r[1]);
            m.put("service", r[2]);
            m.put("tags", r[3]);
            m.put("severity", r[4]);
            m.put("version", r[5]);
            m.put("title", r[6]);
            m.put("providerRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "prowler" : name.trim();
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
        app.setOwners("prowler-sync");
        return applicationRepository.save(app);
    }

    private List<ProwlerProviderEntity> providersFor(UUID tenantId) {
        if (tenantId == null) return providerRepository.findAllByOrderByNameAsc();
        List<ProwlerProviderEntity> t = providerRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return providerRepository.findAllByOrderByNameAsc();
    }

    private List<ProwlerCheckEntity> checksFor(UUID tenantId) {
        if (tenantId == null) return checkRepository.findAllByOrderByCheckIdAsc();
        List<ProwlerCheckEntity> t = checkRepository.findByTenantIdOrderByCheckIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return checkRepository.findAllByOrderByCheckIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<ProwlerSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (ProwlerSyncRunEntity r : runs) {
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
        ProwlerSyncRunEntity r = new ProwlerSyncRunEntity();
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

    private Map<String, Object> providerView(ProwlerProviderEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("providerType", e.getProviderType());
        m.put("providerUrl", e.getProviderUrl());
        m.put("providerVersion", e.getProviderVersion());
        m.put("description", e.getDescription());
        m.put("checkCount", e.getCheckCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> checkView(ProwlerCheckEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("checkId", e.getCheckId());
        m.put("service", e.getService());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("version", e.getVersion());
        m.put("title", e.getTitle());
        m.put("providerId", e.getProviderId() == null ? null : e.getProviderId().toString());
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
