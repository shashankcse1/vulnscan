package com.vulnscan.engine.license;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.SpdxLicenseCacheEntity;
import com.vulnscan.core.entity.SpdxLicenseEntity;
import com.vulnscan.core.entity.SpdxLicenseListEntity;
import com.vulnscan.core.entity.SpdxLicenseSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.SpdxLicenseCacheRepository;
import com.vulnscan.core.repository.SpdxLicenseListRepository;
import com.vulnscan.core.repository.SpdxLicenseRepository;
import com.vulnscan.core.repository.SpdxLicenseSyncRunRepository;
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
 * Wave 107 — SPDX License List catalog sync lite.
 * Catalog + bind + pull into local cache — not Mend/FOSSA SaaS.
 */
@Service
public class SpdxLicenseListSyncService {

    private static final String DEFAULT_SPDX_URL =
            "https://raw.githubusercontent.com/spdx/license-list-data/main/json/licenses.json";

    private final SpdxLicenseListRepository listRepository;
    private final SpdxLicenseRepository licenseRepository;
    private final SpdxLicenseCacheRepository cacheRepository;
    private final SpdxLicenseSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SpdxLicenseListSyncService(SpdxLicenseListRepository listRepository,
                                      SpdxLicenseRepository licenseRepository,
                                      SpdxLicenseCacheRepository cacheRepository,
                                      SpdxLicenseSyncRunRepository syncRunRepository,
                                      ApplicationRepository applicationRepository,
                                      VulnScanProperties properties,
                                      AuditService auditService) {
        this.listRepository = listRepository;
        this.licenseRepository = licenseRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listLists(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SpdxLicenseListEntity e : listsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + nullToEmpty(e.getListVersion())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(listView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "SPDX License List catalog — sync/bind/pull-mapped (Wave 107)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listLicenses(UUID tenantId, String q, UUID listId,
                                            Boolean osi, Boolean deprecated, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SpdxLicenseEntity e : licensesFor(tenantId)) {
            if (listId != null && (e.getListId() == null || !listId.equals(e.getListId()))) continue;
            if (osi != null && e.isOsiApproved() != osi) continue;
            if (deprecated != null && e.isDeprecated() != deprecated) continue;
            if (needle != null) {
                String hay = (e.getLicenseId() + " " + e.getName() + " "
                        + nullToEmpty(e.getCategoryCue())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(licenseView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "SPDX license catalog entries (Wave 107)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<SpdxLicenseListEntity> lists = listsFor(tenantId);
        List<SpdxLicenseEntity> licenses = licensesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (SpdxLicenseListEntity e : lists) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("lists", lists.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, lists.size() - bound));
        out.put("pulled", pulled);
        out.put("licenses", licenses.size());
        out.put("osiApproved", licenseRepository.countByOsiApprovedTrue());
        out.put("seedSource", listRepository.countBySource("SEED") + licenseRepository.countBySource("SEED"));
        out.put("liveSource", listRepository.countBySource("LIVE") + licenseRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("localCacheOsi", cacheRepository.countByOsiApprovedTrue());
        out.put("localCacheDeprecated", cacheRepository.countByDeprecatedTrue());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "SPDX License List catalog summary (Wave 107)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncLists(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        boolean liveCue = !forceSeed && !properties.isAirGap();
        List<Map<String, Object>> candidates = seedLists(limit);
        String mode = forceSeed ? "lists-forceSeed"
                : (liveCue ? "lists-live" : "lists-seed(air-gap)");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(listView(upsertList(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("SPDX_LICENSE_LIST_SYNC", actor, "SpdxLicenseList", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "SPDX list sync dry-run — set dryRun:false; forceSeed for lab"
                : "SPDX License Lists synced (not Mend/FOSSA SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncLicenses(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        if (listsFor(tenantId).isEmpty() || forceSeed) {
            syncLists(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && !properties.isAirGap()) {
            mode = "licenses-live";
            try {
                candidates.addAll(fetchSpdxLicenses(limit));
            } catch (Exception ex) {
                mode = "licenses-seed(live-failed)";
                candidates.addAll(seedLicenses(limit));
            }
            if (candidates.isEmpty()) {
                mode = "licenses-seed(live-empty)";
                candidates.addAll(seedLicenses(limit));
            }
        } else {
            mode = forceSeed ? "licenses-forceSeed" : "licenses-seed(air-gap)";
            candidates.addAll(seedLicenses(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(licenseView(upsertLicense(tenantId, c, source)));
            }
            refreshListCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("SPDX_LICENSE_SYNC", actor, "SpdxLicense", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "SPDX license sync dry-run — set dryRun:false; forceSeed for lab"
                : "SPDX licenses synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID listId, Map<String, Object> body, UUID tenantId, String actor) {
        SpdxLicenseListEntity e = listRepository.findById(listId)
                .orElseThrow(() -> new IllegalArgumentException("SPDX license list not found"));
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
            applicationId = findOrCreateApp("spdx-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        listRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("SPDX_LICENSE_LIST_BOUND", actor, "SpdxLicenseList",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = listView(e);
        out.put("bound", true);
        out.put("cue", "SPDX license list bound to local application");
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

        if (listsFor(tenantId).isEmpty() || forceSeed) {
            syncLists(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (licensesFor(tenantId).isEmpty() || forceSeed) {
            syncLicenses(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        Map<String, SpdxLicenseEntity> byId = new LinkedHashMap<>();
        for (SpdxLicenseEntity e : licensesFor(tenantId)) {
            byId.putIfAbsent(e.getLicenseId().toUpperCase(Locale.ROOT), e);
        }

        for (SpdxLicenseEntity e : byId.values()) {
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("licenseId", e.getLicenseId());
            row.put("osiApproved", e.isOsiApproved());
            row.put("deprecated", e.isDeprecated());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            String cacheKey = e.getLicenseId().toUpperCase(Locale.ROOT);
            SpdxLicenseCacheEntity cache = cacheRepository.findByLicenseId(cacheKey)
                    .or(() -> cacheRepository.findByLicenseId(e.getLicenseId()))
                    .orElseGet(SpdxLicenseCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setLicenseId(cacheKey);
            } else {
                cache.setLicenseId(cacheKey);
            }
            cache.setName(e.getName());
            cache.setOsiApproved(e.isOsiApproved());
            cache.setFsfLibre(e.isFsfLibre());
            cache.setDeprecated(e.isDeprecated());
            cache.setCategoryCue(e.getCategoryCue());
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(30)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getListId() != null) {
                listRepository.findById(e.getListId()).ifPresent(list -> {
                    list.setLastPulledAt(now);
                    list.setUpdatedAt(now);
                    listRepository.save(list);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (SpdxLicenseListEntity list : listsFor(tenantId)) {
                if (list.getApplicationId() == null) {
                    list.setApplicationId(findOrCreateApp("spdx-" + list.getSlug(), tenantId).getId());
                    list.setUpdatedAt(now);
                    listRepository.save(list);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("SPDX_LICENSE_PULL_MAPPED", actor, "SpdxLicense", null,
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
                ? "Would pull SPDX licenses into spdx_license_cache for LicenseComplianceOpsService"
                : "Pulled SPDX licenses into local cache (not Mend/FOSSA SaaS)");
        return out;
    }

    private List<Map<String, Object>> fetchSpdxLicenses(int limit) throws Exception {
        String url = env("SPDX_LICENSE_LIST_URL");
        if (url == null) url = env("VULNSCAN_SPDX_URL");
        if (url == null) url = DEFAULT_SPDX_URL;
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(20))
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("SPDX HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        JsonNode licenses = root.path("licenses");
        String version = root.path("licenseListVersion").asText("live");
        // ensure list row exists for live pull
        upsertList(null, Map.of(
                "remoteId", "list-spdx-main",
                "name", "SPDX License List",
                "slug", "spdx-main",
                "listVersion", version,
                "description", "Official SPDX License List (live cue)"
        ), "LIVE");

        List<Map<String, Object>> out = new ArrayList<>();
        if (!licenses.isArray()) return out;
        for (JsonNode lic : licenses) {
            if (out.size() >= limit) break;
            String id = lic.path("licenseId").asText(null);
            if (id == null || id.isBlank()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", "spdx-" + id);
            m.put("licenseId", id);
            m.put("name", lic.path("name").asText(id));
            m.put("reference", lic.path("reference").asText(null));
            m.put("osiApproved", lic.path("isOsiApproved").asBoolean(false));
            m.put("fsfLibre", lic.path("isFsfLibre").asBoolean(false));
            m.put("deprecated", lic.path("isDeprecatedLicenseId").asBoolean(false));
            m.put("listRemoteId", "list-spdx-main");
            m.put("categoryCue", categoryFor(id,
                    lic.path("isOsiApproved").asBoolean(false),
                    lic.path("isDeprecatedLicenseId").asBoolean(false)));
            out.add(m);
        }
        return out;
    }

    private SpdxLicenseListEntity upsertList(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        SpdxLicenseListEntity e = (tenantId == null
                ? listRepository.findByRemoteId(remoteId)
                : listRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(SpdxLicenseListEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setListVersion(c.get("listVersion") == null ? null : String.valueOf(c.get("listVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return listRepository.save(e);
    }

    private SpdxLicenseEntity upsertLicense(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        SpdxLicenseEntity e = (tenantId == null
                ? licenseRepository.findByRemoteId(remoteId)
                : licenseRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(SpdxLicenseEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setLicenseId(String.valueOf(c.get("licenseId")));
        e.setName(String.valueOf(c.getOrDefault("name", e.getLicenseId())));
        e.setReference(c.get("reference") == null ? null : String.valueOf(c.get("reference")));
        e.setOsiApproved(c.get("osiApproved") != null
                && Boolean.parseBoolean(String.valueOf(c.get("osiApproved"))));
        e.setFsfLibre(c.get("fsfLibre") != null
                && Boolean.parseBoolean(String.valueOf(c.get("fsfLibre"))));
        e.setDeprecated(c.get("deprecated") != null
                && Boolean.parseBoolean(String.valueOf(c.get("deprecated"))));
        e.setCategoryCue(c.get("categoryCue") == null ? null : String.valueOf(c.get("categoryCue")));
        String listRemote = c.get("listRemoteId") == null ? "list-spdx-main" : String.valueOf(c.get("listRemoteId"));
        UUID listId = (tenantId == null
                ? listRepository.findByRemoteId(listRemote)
                : listRepository.findByTenantIdAndRemoteId(tenantId, listRemote))
                .map(SpdxLicenseListEntity::getId).orElse(null);
        e.setListId(listId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return licenseRepository.save(e);
    }

    private void refreshListCounts(UUID tenantId) {
        for (SpdxLicenseListEntity list : listsFor(tenantId)) {
            list.setLicenseCount((int) licenseRepository.countByListId(list.getId()));
            list.setUpdatedAt(Instant.now());
            listRepository.save(list);
        }
    }

    private List<Map<String, Object>> seedLists(int limit) {
        Object[][] rows = {
                {"list-spdx-main", "SPDX License List", "spdx-main", "3.25",
                        "Official SPDX License List (seed subset)"},
                {"list-spdx-exceptions", "SPDX License Exceptions", "spdx-exceptions", "3.25",
                        "SPDX license exceptions catalog cue"},
                {"list-spdx-osi-focus", "OSI-approved focus set", "spdx-osi-focus", "subset",
                        "Common OSI-approved licenses for policy evaluation"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("listVersion", r[3]);
            m.put("description", r[4]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedLicenses(int limit) {
        Object[][] rows = {
                {"spdx-MIT", "MIT", "MIT License", true, true, false, "PERMISSIVE", "list-spdx-main"},
                {"spdx-Apache-2.0", "Apache-2.0", "Apache License 2.0", true, true, false, "PERMISSIVE", "list-spdx-main"},
                {"spdx-BSD-3-Clause", "BSD-3-Clause", "BSD 3-Clause", true, true, false, "PERMISSIVE", "list-spdx-main"},
                {"spdx-BSD-2-Clause", "BSD-2-Clause", "BSD 2-Clause", true, true, false, "PERMISSIVE", "list-spdx-main"},
                {"spdx-ISC", "ISC", "ISC License", true, true, false, "PERMISSIVE", "list-spdx-osi-focus"},
                {"spdx-GPL-3.0-only", "GPL-3.0-only", "GNU General Public License v3.0 only", true, true, false, "COPYLEFT", "list-spdx-main"},
                {"spdx-AGPL-3.0-only", "AGPL-3.0-only", "GNU Affero GPL v3.0 only", true, true, false, "COPYLEFT", "list-spdx-main"},
                {"spdx-LGPL-2.1-only", "LGPL-2.1-only", "GNU Lesser GPL v2.1 only", true, true, false, "WEAK_COPYLEFT", "list-spdx-main"},
                {"spdx-MPL-2.0", "MPL-2.0", "Mozilla Public License 2.0", true, true, false, "WEAK_COPYLEFT", "list-spdx-osi-focus"},
                {"spdx-SSPL-1.0", "SSPL-1.0", "Server Side Public License v1", false, false, false, "RESTRICTIVE", "list-spdx-main"},
                {"spdx-GPL-2.0", "GPL-2.0", "GNU General Public License v2.0", true, true, true, "DEPRECATED", "list-spdx-main"},
                {"spdx-CC0-1.0", "CC0-1.0", "Creative Commons Zero v1.0", false, true, false, "PUBLIC_DOMAIN", "list-spdx-exceptions"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("licenseId", r[1]);
            m.put("name", r[2]);
            m.put("osiApproved", r[3]);
            m.put("fsfLibre", r[4]);
            m.put("deprecated", r[5]);
            m.put("categoryCue", r[6]);
            m.put("listRemoteId", r[7]);
            m.put("reference", "https://spdx.org/licenses/" + r[1] + ".html");
            out.add(m);
        }
        return out;
    }

    private static String categoryFor(String id, boolean osi, boolean deprecated) {
        if (deprecated) return "DEPRECATED";
        String u = id.toUpperCase(Locale.ROOT);
        if (u.contains("AGPL") || u.startsWith("GPL-")) return "COPYLEFT";
        if (u.contains("LGPL") || u.startsWith("MPL")) return "WEAK_COPYLEFT";
        if (u.contains("SSPL") || u.contains("BUSL") || u.contains("COMMERCIAL")) return "RESTRICTIVE";
        if (u.contains("CC0") || u.contains("UNLICENSE") || u.contains("0BSD")) return "PUBLIC_DOMAIN";
        if (osi || u.contains("MIT") || u.contains("APACHE") || u.contains("BSD") || u.equals("ISC")) {
            return "PERMISSIVE";
        }
        return "OTHER";
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "spdx-licenses" : name.trim();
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
        app.setOwners("spdx-license-sync");
        return applicationRepository.save(app);
    }

    private List<SpdxLicenseListEntity> listsFor(UUID tenantId) {
        if (tenantId == null) return listRepository.findAllByOrderByNameAsc();
        List<SpdxLicenseListEntity> t = listRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return listRepository.findAllByOrderByNameAsc();
    }

    private List<SpdxLicenseEntity> licensesFor(UUID tenantId) {
        if (tenantId == null) return licenseRepository.findAllByOrderByLicenseIdAsc();
        List<SpdxLicenseEntity> t = licenseRepository.findByTenantIdOrderByLicenseIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return licenseRepository.findAllByOrderByLicenseIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<SpdxLicenseSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (SpdxLicenseSyncRunEntity r : runs) {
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
        SpdxLicenseSyncRunEntity r = new SpdxLicenseSyncRunEntity();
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

    private Map<String, Object> listView(SpdxLicenseListEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("listVersion", e.getListVersion());
        m.put("description", e.getDescription());
        m.put("licenseCount", e.getLicenseCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> licenseView(SpdxLicenseEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("licenseId", e.getLicenseId());
        m.put("name", e.getName());
        m.put("reference", e.getReference());
        m.put("osiApproved", e.isOsiApproved());
        m.put("fsfLibre", e.isFsfLibre());
        m.put("deprecated", e.isDeprecated());
        m.put("categoryCue", e.getCategoryCue());
        m.put("listId", e.getListId() == null ? null : e.getListId().toString());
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
