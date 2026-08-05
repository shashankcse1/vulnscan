package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.KubescapeControlEntity;
import com.vulnscan.core.entity.KubescapeControlCacheEntity;
import com.vulnscan.core.entity.KubescapeFrameworkEntity;
import com.vulnscan.core.entity.KubescapeSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.KubescapeControlRepository;
import com.vulnscan.core.repository.KubescapeControlCacheRepository;
import com.vulnscan.core.repository.KubescapeFrameworkRepository;
import com.vulnscan.core.repository.KubescapeSyncRunRepository;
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
 * Wave 126 — Kubescape (ARMO) framework / control catalog sync lite.
 * Framework + bind + pull into local cache — not ARMO Platform / Kubescape Cloud SaaS.
 */
@Service
public class KubescapeCatalogSyncService {

    private static final Pattern CONTROL_ID = Pattern.compile("C-\\d{4}", Pattern.CASE_INSENSITIVE);
    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/kubescape/kubescape/releases/latest";

    private final KubescapeFrameworkRepository frameworkRepository;
    private final KubescapeControlRepository controlRepository;
    private final KubescapeControlCacheRepository cacheRepository;
    private final KubescapeSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public KubescapeCatalogSyncService(KubescapeFrameworkRepository frameworkRepository,
                                       KubescapeControlRepository controlRepository,
                                       KubescapeControlCacheRepository cacheRepository,
                                       KubescapeSyncRunRepository syncRunRepository,
                                       ApplicationRepository applicationRepository,
                                       VulnScanProperties properties,
                                       AuditService auditService) {
        this.frameworkRepository = frameworkRepository;
        this.controlRepository = controlRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    /** Map free-text (title/desc/tags) to Kubescape control id when possible. */
    public static String resolveControlId(String text) {
        if (text == null || text.isBlank()) return null;
        Matcher m = CONTROL_ID.matcher(text);
        if (m.find()) return m.group().toUpperCase(Locale.ROOT);
        String lower = text.toLowerCase(Locale.ROOT);
        if (lower.contains("privileged")) return "C-0001";
        if (lower.contains("hostpid") || lower.contains("host pid")) return "C-0012";
        if (lower.contains("immutable") || lower.contains("readonlyrootfilesystem")
                || lower.contains("read-only root")) return "C-0017";
        if (lower.contains("cluster-admin") || lower.contains("cluster admin")) return "C-0034";
        if (lower.contains("hostnetwork") || lower.contains("host network")) return "C-0041";
        if (lower.contains("resource limit") || lower.contains("resources limits")
                || lower.contains("cpu limit") || lower.contains("memory limit")) return "C-0050";
        if (lower.contains("hostpath") || lower.contains("host path")) return "C-0046";
        return null;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listFrameworks(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (KubescapeFrameworkEntity e : frameworksFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getFrameworkType() + " "
                        + nullToEmpty(e.getFrameworkUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(frameworkView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Kubescape framework catalog — sync/bind/pull-mapped (Wave 126)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listControls(UUID tenantId, String q, UUID frameworkId,
                                            String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String tag = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (KubescapeControlEntity e : controlsFor(tenantId)) {
            if (frameworkId != null && (e.getFrameworkId() == null || !frameworkId.equals(e.getFrameworkId()))) continue;
            if (tag != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(tag))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getControlId() + " " + nullToEmpty(e.getCategory()) + " "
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
        out.put("cue", "Kubescape control catalog entries (Wave 126)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<KubescapeFrameworkEntity> fws = frameworksFor(tenantId);
        List<KubescapeControlEntity> ctrls = controlsFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (KubescapeFrameworkEntity e : fws) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("frameworks", fws.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, fws.size() - bound));
        out.put("pulled", pulled);
        out.put("controls", ctrls.size());
        out.put("seedSource", frameworkRepository.countBySource("SEED") + controlRepository.countBySource("SEED"));
        out.put("liveSource", frameworkRepository.countBySource("LIVE") + controlRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Kubescape framework summary (Wave 126)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncFrameworks(Map<String, Object> body, UUID tenantId, String actor) {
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
            mode = "frameworks-live";
            try {
                candidates.addAll(fetchLiveFrameworks(limit));
            } catch (Exception ex) {
                mode = "frameworks-seed(live-failed)";
                candidates.addAll(seedFrameworks(limit));
            }
            if (candidates.isEmpty()) {
                mode = "frameworks-seed(live-empty)";
                candidates.addAll(seedFrameworks(limit));
            }
        } else {
            mode = forceSeed ? "frameworks-forceSeed" : "frameworks-seed(air-gap)";
            candidates.addAll(seedFrameworks(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(frameworkView(upsertFramework(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("KUBESCAPE_FRAMEWORK_SYNC", actor, "KubescapeFramework", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Kubescape framework sync dry-run — set dryRun:false; forceSeed for lab"
                : "Kubescape frameworks synced (not ARMO Platform / Kubescape Cloud SaaS)");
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

        if (frameworksFor(tenantId).isEmpty() || forceSeed) {
            syncFrameworks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedControls(limit);
        String mode = forceSeed ? "controls-forceSeed"
                : (properties.isAirGap() ? "controls-seed(air-gap)" : "controls-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(controlView(upsertControl(tenantId, c, "SEED")));
            }
            refreshFrameworkCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("KUBESCAPE_CONTROL_SYNC", actor, "KubescapeControl", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Kubescape control sync dry-run — set dryRun:false; forceSeed for lab"
                : "Kubescape controls synced (catalog subset; not ARMO Platform / Kubescape Cloud SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID frameworkId, Map<String, Object> body, UUID tenantId, String actor) {
        KubescapeFrameworkEntity e = frameworkRepository.findById(frameworkId)
                .orElseThrow(() -> new IllegalArgumentException("Kubescape framework not found"));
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
            applicationId = findOrCreateApp("kubescape-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        frameworkRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("KUBESCAPE_FRAMEWORK_BOUND", actor, "KubescapeFramework",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = frameworkView(e);
        out.put("bound", true);
        out.put("cue", "Kubescape framework bound to local application");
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

        if (frameworksFor(tenantId).isEmpty() || forceSeed) {
            syncFrameworks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (controlsFor(tenantId).isEmpty() || forceSeed) {
            syncControls(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String fwVersion = frameworksFor(tenantId).stream()
                .map(KubescapeFrameworkEntity::getFrameworkVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (KubescapeControlEntity e : controlsFor(tenantId)) {
            if (results.size() >= limit) break;
            String cat = e.getCategory() == null ? "" : e.getCategory();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("controlId", e.getControlId());
            row.put("category", cat.isEmpty() ? null : cat);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            KubescapeControlCacheEntity cache = cacheRepository.findByControlIdAndCategory(e.getControlId(), cat)
                    .orElseGet(KubescapeControlCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setControlId(e.getControlId());
                cache.setCategory(cat);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVersion(e.getVersion());
            cache.setTitle(e.getTitle());
            cache.setFrameworkVersion(fwVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getFrameworkId() != null) {
                frameworkRepository.findById(e.getFrameworkId()).ifPresent(fw -> {
                    fw.setLastPulledAt(now);
                    fw.setUpdatedAt(now);
                    frameworkRepository.save(fw);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (KubescapeFrameworkEntity catalog : frameworksFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("kubescape-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    frameworkRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("KUBESCAPE_PULL_MAPPED", actor, "KubescapeControl", null,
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
                ? "Would pull Kubescape controls into kubescape_control_cache"
                : "Pulled Kubescape controls into local cache (not ARMO Platform / Kubescape Cloud SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 126). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String controlId, String category) {
        if (controlId == null || controlId.isBlank()) {
            return Map.of("found", false, "cue", "controlId required");
        }
        String flt = category == null ? "" : category;
        List<KubescapeControlCacheEntity> rows = flt.isBlank()
                ? cacheRepository.findByControlId(controlId)
                : cacheRepository.findByControlIdAndCategory(controlId, flt)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByControlId(controlId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (KubescapeControlCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("controlId", c.getControlId());
            m.put("category", c.getCategory() == null || c.getCategory().isBlank()
                    ? null : c.getCategory());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("version", c.getVersion());
            m.put("title", c.getTitle());
            m.put("frameworkVersion", c.getFrameworkVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "Kubescape control cache lookup (Wave 126)");
        return out;
    }

    private List<Map<String, Object>> fetchLiveFrameworks(int limit) throws Exception {
        String url = env("KUBESCAPE_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_KUBESCAPE_URL");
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
            throw new IllegalStateException("Kubescape releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"fw-nsa", "NSA-CISA Kubernetes Hardening", "kubescape-nsa", "NSA",
                        "https://github.com/kubescape/kubescape",
                        "ARMO Kubescape NSA-CISA framework"},
                {"fw-mitre", "MITRE ATT&CK for Kubernetes", "kubescape-mitre", "MITRE",
                        "https://github.com/kubescape/kubescape",
                        "Kubescape MITRE framework"},
                {"fw-cis", "CIS Kubernetes Benchmark", "kubescape-cis", "CIS",
                        "https://github.com/kubescape/kubescape",
                        "Kubescape CIS framework"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("frameworkType", r[3]);
            m.put("frameworkUrl", r[4]);
            m.put("frameworkVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private KubescapeFrameworkEntity upsertFramework(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        KubescapeFrameworkEntity e = (tenantId == null
                ? frameworkRepository.findByRemoteId(remoteId)
                : frameworkRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(KubescapeFrameworkEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setFrameworkType(String.valueOf(c.getOrDefault("frameworkType", "DEFAULT")));
        e.setFrameworkUrl(c.get("frameworkUrl") == null ? null : String.valueOf(c.get("frameworkUrl")));
        e.setFrameworkVersion(c.get("frameworkVersion") == null ? null : String.valueOf(c.get("frameworkVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return frameworkRepository.save(e);
    }

    private KubescapeControlEntity upsertControl(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        KubescapeControlEntity e = (tenantId == null
                ? controlRepository.findByRemoteId(remoteId)
                : controlRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(KubescapeControlEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setControlId(String.valueOf(c.get("controlId")));
        e.setCategory(c.get("category") == null ? null : String.valueOf(c.get("category")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String catalogRemote = c.get("frameworkRemoteId") == null
                ? "fw-nsa" : String.valueOf(c.get("frameworkRemoteId"));
        UUID configId = (tenantId == null
                ? frameworkRepository.findByRemoteId(catalogRemote)
                : frameworkRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(KubescapeFrameworkEntity::getId).orElse(null);
        e.setFrameworkId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return controlRepository.save(e);
    }

    private void refreshFrameworkCounts(UUID tenantId) {
        for (KubescapeFrameworkEntity catalog : frameworksFor(tenantId)) {
            catalog.setControlCount((int) controlRepository.countByFrameworkId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            frameworkRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedFrameworks(int limit) {
        Object[][] rows = {
                {"fw-nsa", "NSA-CISA Kubernetes Hardening", "kubescape-nsa", "NSA",
                        "https://github.com/kubescape/kubescape", "v3-seed",
                        "ARMO Kubescape NSA-CISA framework (seed)"},
                {"fw-mitre", "MITRE ATT&CK for Kubernetes", "kubescape-mitre", "MITRE",
                        "https://github.com/kubescape/kubescape", "v3-seed",
                        "Kubescape MITRE framework (seed)"},
                {"fw-cis", "CIS Kubernetes Benchmark", "kubescape-cis", "CIS",
                        "https://github.com/kubescape/kubescape", "v3-seed",
                        "Kubescape CIS framework (seed)"},
                {"fw-offline", "Kubescape offline control pack", "kubescape-offline", "OFFLINE",
                        "file://kubescape-frameworks.json", "airgap-seed",
                        "Air-gap Kubescape control pack"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("frameworkType", r[3]);
            m.put("frameworkUrl", r[4]);
            m.put("frameworkVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedControls(int limit) {
        Object[][] rows = {
                {"ctrl-c-0001", "C-0001", "workload", "privileged,pod", "CRITICAL",
                        "v3", "Forbidden Container Registries / Privileged container", "fw-nsa"},
                {"ctrl-c-0012", "C-0012", "workload", "hostPID,pod", "HIGH",
                        "v3", "Non-root containers / Host PID", "fw-nsa"},
                {"ctrl-c-0017", "C-0017", "workload", "immutable,rootfs", "MEDIUM",
                        "v3", "Immutable container filesystem", "fw-cis"},
                {"ctrl-c-0034", "C-0034", "rbac", "cluster-admin,rbac", "CRITICAL",
                        "v3", "Cluster-admin binding", "fw-mitre"},
                {"ctrl-c-0041", "C-0041", "workload", "hostNetwork,pod", "HIGH",
                        "v3", "HostNetwork access", "fw-nsa"},
                {"ctrl-c-0050", "C-0050", "workload", "resources,limits", "MEDIUM",
                        "v3", "Resources memory limit and request", "fw-cis"},
                {"ctrl-c-0046", "C-0046", "workload", "hostPath,volume", "HIGH",
                        "v3", "HostPath mount", "fw-offline"},
                {"ctrl-c-0057", "C-0057", "secrets", "secrets,etcd", "MEDIUM",
                        "v3", "List secrets in cluster", "fw-mitre"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("controlId", r[1]);
            m.put("category", r[2]);
            m.put("tags", r[3]);
            m.put("severity", r[4]);
            m.put("version", r[5]);
            m.put("title", r[6]);
            m.put("frameworkRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "kubescape" : name.trim();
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
        app.setOwners("kubescape-sync");
        return applicationRepository.save(app);
    }

    private List<KubescapeFrameworkEntity> frameworksFor(UUID tenantId) {
        if (tenantId == null) return frameworkRepository.findAllByOrderByNameAsc();
        List<KubescapeFrameworkEntity> t = frameworkRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return frameworkRepository.findAllByOrderByNameAsc();
    }

    private List<KubescapeControlEntity> controlsFor(UUID tenantId) {
        if (tenantId == null) return controlRepository.findAllByOrderByControlIdAsc();
        List<KubescapeControlEntity> t = controlRepository.findByTenantIdOrderByControlIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return controlRepository.findAllByOrderByControlIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<KubescapeSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (KubescapeSyncRunEntity r : runs) {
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
        KubescapeSyncRunEntity r = new KubescapeSyncRunEntity();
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

    private Map<String, Object> frameworkView(KubescapeFrameworkEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("frameworkType", e.getFrameworkType());
        m.put("frameworkUrl", e.getFrameworkUrl());
        m.put("frameworkVersion", e.getFrameworkVersion());
        m.put("description", e.getDescription());
        m.put("controlCount", e.getControlCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> controlView(KubescapeControlEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("controlId", e.getControlId());
        m.put("category", e.getCategory());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("version", e.getVersion());
        m.put("title", e.getTitle());
        m.put("frameworkId", e.getFrameworkId() == null ? null : e.getFrameworkId().toString());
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
