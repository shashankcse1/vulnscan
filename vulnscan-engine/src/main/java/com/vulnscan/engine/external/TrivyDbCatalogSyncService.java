package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.TrivyDbAdvisoryEntity;
import com.vulnscan.core.entity.TrivyDbCacheEntity;
import com.vulnscan.core.entity.TrivyDbMirrorEntity;
import com.vulnscan.core.entity.TrivyDbSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.TrivyDbAdvisoryRepository;
import com.vulnscan.core.repository.TrivyDbCacheRepository;
import com.vulnscan.core.repository.TrivyDbMirrorRepository;
import com.vulnscan.core.repository.TrivyDbSyncRunRepository;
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
 * Wave 108 — Trivy vulnerability DB catalog sync lite.
 * Catalog + bind + pull into local cache — not Aqua/Trivy Enterprise SaaS.
 */
@Service
public class TrivyDbCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/aquasecurity/trivy-db/releases/latest";

    private final TrivyDbMirrorRepository mirrorRepository;
    private final TrivyDbAdvisoryRepository advisoryRepository;
    private final TrivyDbCacheRepository cacheRepository;
    private final TrivyDbSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public TrivyDbCatalogSyncService(TrivyDbMirrorRepository mirrorRepository,
                                     TrivyDbAdvisoryRepository advisoryRepository,
                                     TrivyDbCacheRepository cacheRepository,
                                     TrivyDbSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.mirrorRepository = mirrorRepository;
        this.advisoryRepository = advisoryRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listMirrors(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (TrivyDbMirrorEntity e : mirrorsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getMirrorType() + " "
                        + nullToEmpty(e.getRepository())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(mirrorView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Trivy DB mirror catalog — sync/bind/pull-mapped (Wave 108)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listAdvisories(UUID tenantId, String q, UUID mirrorId,
                                              String ecosystem, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = ecosystem == null || ecosystem.isBlank() ? null : ecosystem.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (TrivyDbAdvisoryEntity e : advisoriesFor(tenantId)) {
            if (mirrorId != null && (e.getMirrorId() == null || !mirrorId.equals(e.getMirrorId()))) continue;
            if (eco != null && (e.getEcosystem() == null
                    || !e.getEcosystem().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getVulnId() + " " + nullToEmpty(e.getPackageName()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getEcosystem()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(advisoryView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Trivy DB advisory catalog entries (Wave 108)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<TrivyDbMirrorEntity> mirrors = mirrorsFor(tenantId);
        List<TrivyDbAdvisoryEntity> advisories = advisoriesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (TrivyDbMirrorEntity e : mirrors) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mirrors", mirrors.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, mirrors.size() - bound));
        out.put("pulled", pulled);
        out.put("advisories", advisories.size());
        out.put("seedSource", mirrorRepository.countBySource("SEED") + advisoryRepository.countBySource("SEED"));
        out.put("liveSource", mirrorRepository.countBySource("LIVE") + advisoryRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Trivy DB catalog summary (Wave 108)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncMirrors(Map<String, Object> body, UUID tenantId, String actor) {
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
            mode = "mirrors-live";
            try {
                candidates.addAll(fetchLiveMirrors(limit));
            } catch (Exception ex) {
                mode = "mirrors-seed(live-failed)";
                candidates.addAll(seedMirrors(limit));
            }
            if (candidates.isEmpty()) {
                mode = "mirrors-seed(live-empty)";
                candidates.addAll(seedMirrors(limit));
            }
        } else {
            mode = forceSeed ? "mirrors-forceSeed" : "mirrors-seed(air-gap)";
            candidates.addAll(seedMirrors(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(mirrorView(upsertMirror(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("TRIVY_DB_MIRROR_SYNC", actor, "TrivyDbMirror", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Trivy DB mirror sync dry-run — set dryRun:false; forceSeed for lab"
                : "Trivy DB mirrors synced (not Aqua/Trivy Enterprise SaaS)");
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

        if (mirrorsFor(tenantId).isEmpty() || forceSeed) {
            syncMirrors(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedAdvisories(limit);
        String mode = forceSeed ? "advisories-forceSeed"
                : (properties.isAirGap() ? "advisories-seed(air-gap)" : "advisories-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(advisoryView(upsertAdvisory(tenantId, c, "SEED")));
            }
            refreshMirrorCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("TRIVY_DB_ADVISORY_SYNC", actor, "TrivyDbAdvisory", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Trivy DB advisory sync dry-run — set dryRun:false; forceSeed for lab"
                : "Trivy DB advisories synced (catalog subset; not full trivy-db blob)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        TrivyDbMirrorEntity e = mirrorRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("Trivy DB mirror not found"));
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
            applicationId = findOrCreateApp("trivy-db-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        mirrorRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("TRIVY_DB_MIRROR_BOUND", actor, "TrivyDbMirror",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = mirrorView(e);
        out.put("bound", true);
        out.put("cue", "Trivy DB mirror bound to local application");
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

        if (mirrorsFor(tenantId).isEmpty() || forceSeed) {
            syncMirrors(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (advisoriesFor(tenantId).isEmpty() || forceSeed) {
            syncAdvisories(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = mirrorsFor(tenantId).stream()
                .map(TrivyDbMirrorEntity::getDbVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (TrivyDbAdvisoryEntity e : advisoriesFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getPackageName() == null ? "" : e.getPackageName();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("vulnId", e.getVulnId());
            row.put("packageName", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            TrivyDbCacheEntity cache = cacheRepository.findByVulnIdAndPackageName(e.getVulnId(), pkg)
                    .orElseGet(TrivyDbCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setVulnId(e.getVulnId());
                cache.setPackageName(pkg);
            }
            cache.setEcosystem(e.getEcosystem());
            cache.setSeverity(e.getSeverity());
            cache.setFixedVersion(e.getFixedVersion());
            cache.setTitle(e.getTitle());
            cache.setDbVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getMirrorId() != null) {
                mirrorRepository.findById(e.getMirrorId()).ifPresent(mirror -> {
                    mirror.setLastPulledAt(now);
                    mirror.setUpdatedAt(now);
                    mirrorRepository.save(mirror);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (TrivyDbMirrorEntity mirror : mirrorsFor(tenantId)) {
                if (mirror.getApplicationId() == null) {
                    mirror.setApplicationId(findOrCreateApp("trivy-db-" + mirror.getSlug(), tenantId).getId());
                    mirror.setUpdatedAt(now);
                    mirrorRepository.save(mirror);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("TRIVY_DB_PULL_MAPPED", actor, "TrivyDbAdvisory", null,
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
                ? "Would pull Trivy DB advisories into trivy_db_cache"
                : "Pulled Trivy DB advisories into local cache (not Aqua Enterprise SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 108). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String vulnId, String packageName) {
        if (vulnId == null || vulnId.isBlank()) {
            return Map.of("found", false, "cue", "vulnId required");
        }
        String pkg = packageName == null ? "" : packageName;
        List<TrivyDbCacheEntity> rows = pkg.isBlank()
                ? cacheRepository.findByVulnId(vulnId.toUpperCase(Locale.ROOT))
                : cacheRepository.findByVulnIdAndPackageName(vulnId.toUpperCase(Locale.ROOT), pkg)
                        .map(List::of).orElseGet(() -> cacheRepository.findByVulnId(vulnId));
        if (rows.isEmpty() && !vulnId.equals(vulnId.toUpperCase(Locale.ROOT))) {
            rows = cacheRepository.findByVulnId(vulnId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (TrivyDbCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("vulnId", c.getVulnId());
            m.put("packageName", c.getPackageName() == null || c.getPackageName().isBlank()
                    ? null : c.getPackageName());
            m.put("ecosystem", c.getEcosystem());
            m.put("severity", c.getSeverity());
            m.put("fixedVersion", c.getFixedVersion());
            m.put("title", c.getTitle());
            m.put("dbVersion", c.getDbVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "Trivy DB cache lookup (Wave 108)");
        return out;
    }

    private List<Map<String, Object>> fetchLiveMirrors(int limit) throws Exception {
        String url = env("TRIVY_DB_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_TRIVY_DB_URL");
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
            throw new IllegalStateException("Trivy DB releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"mirror-trivy-db", "Trivy vulnerability DB", "trivy-db", "VULN_DB",
                        "ghcr.io/aquasecurity/trivy-db",
                        "Primary Aqua Trivy vulnerability database"},
                {"mirror-trivy-java-db", "Trivy Java DB", "trivy-java-db", "JAVA_DB",
                        "ghcr.io/aquasecurity/trivy-java-db",
                        "Trivy Java index database"},
                {"mirror-trivy-checks", "Trivy checks DB", "trivy-checks", "CHECKS",
                        "ghcr.io/aquasecurity/trivy-checks",
                        "Misconfiguration / IaC checks database"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("mirrorType", r[3]);
            m.put("repository", r[4]);
            m.put("dbVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private TrivyDbMirrorEntity upsertMirror(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        TrivyDbMirrorEntity e = (tenantId == null
                ? mirrorRepository.findByRemoteId(remoteId)
                : mirrorRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(TrivyDbMirrorEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setMirrorType(String.valueOf(c.getOrDefault("mirrorType", "VULN_DB")));
        e.setRepository(c.get("repository") == null ? null : String.valueOf(c.get("repository")));
        e.setDbVersion(c.get("dbVersion") == null ? null : String.valueOf(c.get("dbVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return mirrorRepository.save(e);
    }

    private TrivyDbAdvisoryEntity upsertAdvisory(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        TrivyDbAdvisoryEntity e = (tenantId == null
                ? advisoryRepository.findByRemoteId(remoteId)
                : advisoryRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(TrivyDbAdvisoryEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setVulnId(String.valueOf(c.get("vulnId")).toUpperCase(Locale.ROOT));
        e.setPackageName(c.get("packageName") == null ? null : String.valueOf(c.get("packageName")));
        e.setEcosystem(c.get("ecosystem") == null ? null : String.valueOf(c.get("ecosystem")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setFixedVersion(c.get("fixedVersion") == null ? null : String.valueOf(c.get("fixedVersion")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String mirrorRemote = c.get("mirrorRemoteId") == null ? "mirror-trivy-db" : String.valueOf(c.get("mirrorRemoteId"));
        UUID mirrorId = (tenantId == null
                ? mirrorRepository.findByRemoteId(mirrorRemote)
                : mirrorRepository.findByTenantIdAndRemoteId(tenantId, mirrorRemote))
                .map(TrivyDbMirrorEntity::getId).orElse(null);
        e.setMirrorId(mirrorId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return advisoryRepository.save(e);
    }

    private void refreshMirrorCounts(UUID tenantId) {
        for (TrivyDbMirrorEntity mirror : mirrorsFor(tenantId)) {
            mirror.setAdvisoryCount((int) advisoryRepository.countByMirrorId(mirror.getId()));
            mirror.setUpdatedAt(Instant.now());
            mirrorRepository.save(mirror);
        }
    }

    private List<Map<String, Object>> seedMirrors(int limit) {
        Object[][] rows = {
                {"mirror-trivy-db", "Trivy vulnerability DB", "trivy-db", "VULN_DB",
                        "ghcr.io/aquasecurity/trivy-db", "2.0-seed",
                        "Primary Aqua Trivy vulnerability database (seed)"},
                {"mirror-trivy-java-db", "Trivy Java DB", "trivy-java-db", "JAVA_DB",
                        "ghcr.io/aquasecurity/trivy-java-db", "1.0-seed",
                        "Trivy Java index database (seed)"},
                {"mirror-trivy-checks", "Trivy checks DB", "trivy-checks", "CHECKS",
                        "ghcr.io/aquasecurity/trivy-checks", "1.0-seed",
                        "Misconfiguration / IaC checks database (seed)"},
                {"mirror-trivy-offline", "Trivy offline air-gap pack", "trivy-offline", "OFFLINE",
                        "file://trivy-db-offline", "airgap-seed",
                        "Air-gap locality pack for Trivy DB advisories"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("mirrorType", r[3]);
            m.put("repository", r[4]);
            m.put("dbVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedAdvisories(int limit) {
        Object[][] rows = {
                {"adv-CVE-2021-44228-log4j", "CVE-2021-44228", "log4j-core", "maven", "CRITICAL",
                        "2.17.0", "Log4Shell RCE", "mirror-trivy-db"},
                {"adv-CVE-2022-22965-spring", "CVE-2022-22965", "spring-beans", "maven", "CRITICAL",
                        "5.3.18", "Spring4Shell", "mirror-trivy-java-db"},
                {"adv-CVE-2023-38545-curl", "CVE-2023-38545", "curl", "os", "HIGH",
                        "8.4.0", "curl SOCKS5 heap overflow", "mirror-trivy-db"},
                {"adv-CVE-2024-21626-runc", "CVE-2024-21626", "runc", "os", "HIGH",
                        "1.1.12", "runc container breakout", "mirror-trivy-db"},
                {"adv-CVE-2019-10744-lodash", "CVE-2019-10744", "lodash", "npm", "HIGH",
                        "4.17.12", "lodash prototype pollution", "mirror-trivy-db"},
                {"adv-CVE-2022-24765-git", "CVE-2022-24765", "git", "os", "HIGH",
                        "2.35.2", "Git privilege escalation", "mirror-trivy-offline"},
                {"adv-GHSA-jfh8-c2jp-5v3q", "GHSA-JFH8-C2JP-5V3Q", "log4j-core", "maven", "CRITICAL",
                        "2.17.0", "Log4j GHSA twin", "mirror-trivy-java-db"},
                {"adv-AVD-DS-0002", "AVD-DS-0002", "Dockerfile", "dockerfile", "HIGH",
                        null, "Image runs as root", "mirror-trivy-checks"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("vulnId", r[1]);
            m.put("packageName", r[2]);
            m.put("ecosystem", r[3]);
            m.put("severity", r[4]);
            m.put("fixedVersion", r[5]);
            m.put("title", r[6]);
            m.put("mirrorRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "trivy-db" : name.trim();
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
        app.setOwners("trivy-db-sync");
        return applicationRepository.save(app);
    }

    private List<TrivyDbMirrorEntity> mirrorsFor(UUID tenantId) {
        if (tenantId == null) return mirrorRepository.findAllByOrderByNameAsc();
        List<TrivyDbMirrorEntity> t = mirrorRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return mirrorRepository.findAllByOrderByNameAsc();
    }

    private List<TrivyDbAdvisoryEntity> advisoriesFor(UUID tenantId) {
        if (tenantId == null) return advisoryRepository.findAllByOrderByVulnIdAsc();
        List<TrivyDbAdvisoryEntity> t = advisoryRepository.findByTenantIdOrderByVulnIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return advisoryRepository.findAllByOrderByVulnIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<TrivyDbSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (TrivyDbSyncRunEntity r : runs) {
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
        TrivyDbSyncRunEntity r = new TrivyDbSyncRunEntity();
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

    private Map<String, Object> mirrorView(TrivyDbMirrorEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("mirrorType", e.getMirrorType());
        m.put("repository", e.getRepository());
        m.put("dbVersion", e.getDbVersion());
        m.put("description", e.getDescription());
        m.put("advisoryCount", e.getAdvisoryCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> advisoryView(TrivyDbAdvisoryEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("vulnId", e.getVulnId());
        m.put("packageName", e.getPackageName());
        m.put("ecosystem", e.getEcosystem());
        m.put("severity", e.getSeverity());
        m.put("fixedVersion", e.getFixedVersion());
        m.put("title", e.getTitle());
        m.put("mirrorId", e.getMirrorId() == null ? null : e.getMirrorId().toString());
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
