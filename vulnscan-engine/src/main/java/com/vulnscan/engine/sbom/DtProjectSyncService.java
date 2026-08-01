package com.vulnscan.engine.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.DtProjectCatalogEntity;
import com.vulnscan.core.entity.DtSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.DtProjectCatalogRepository;
import com.vulnscan.core.repository.DtSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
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
import java.util.Optional;
import java.util.UUID;

/**
 * Wave 80 — Dependency-Track project catalog sync lite (catalog + bind + pull-mapped).
 */
@Service
public class DtProjectSyncService {

    private final DtProjectCatalogRepository catalogRepository;
    private final DtSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final BomPullService bomPullService;
    private final BomUploadService bomUploadService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public DtProjectSyncService(DtProjectCatalogRepository catalogRepository,
                                DtSyncRunRepository syncRunRepository,
                                ApplicationRepository applicationRepository,
                                BomPullService bomPullService,
                                BomUploadService bomUploadService,
                                AuditService auditService) {
        this.catalogRepository = catalogRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.bomPullService = bomPullService;
        this.bomUploadService = bomUploadService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        for (DtProjectCatalogEntity e : rowsFor(tenantId)) {
            if (!e.isActive()) continue;
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getVersion()) + " "
                        + e.getDtProjectUuid()).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(view(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "DT project catalog — sync/bind/pull-mapped (Wave 80)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<DtProjectCatalogEntity> rows = rowsFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (DtProjectCatalogEntity e : rows) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastBomPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projects", rows.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, rows.size() - bound));
        out.put("pulled", pulled);
        out.put("seedSource", catalogRepository.countBySource("SEED"));
        out.put("liveSource", catalogRepository.countBySource("LIVE"));
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(5));
        out.put("cue", "DT project catalog summary (Wave 80)");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        String base = env("VULNSCAN_DT_URL");
        String key = env("VULNSCAN_DT_API_KEY");
        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;

        if (!forceSeed && base != null && key != null) {
            mode = "live";
            try {
                candidates.addAll(fetchDtProjects(base, key, limit));
            } catch (Exception ex) {
                mode = "seed(live-failed)";
                candidates.addAll(seedProjects(limit));
            }
        } else {
            mode = forceSeed ? "forceSeed" : "seed(no-dt)";
            candidates.addAll(seedProjects(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(view(upsert(tenantId, c, mode.startsWith("live") ? "LIVE" : "SEED")));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("DT_PROJECT_SYNC", actor, "DtProjectCatalog", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "DT project sync dry-run — set dryRun:false; forceSeed for lab"
                : "DT project catalog synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID catalogId, Map<String, Object> body, UUID tenantId, String actor) {
        DtProjectCatalogEntity e = catalogRepository.findById(catalogId)
                .orElseThrow(() -> new IllegalArgumentException("DT catalog project not found"));
        boolean autoCreate = body == null || body.get("autoCreate") == null
                || Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        UUID applicationId = null;
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(applicationId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
        } else if (autoCreate) {
            ApplicationEntity app = findOrCreateApp(e.getName(), e.getVersion(), tenantId);
            applicationId = app.getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        catalogRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("DT_PROJECT_BOUND", actor, "DtProjectCatalog", e.getId().toString(),
                applicationId.toString(), tenantId);

        Map<String, Object> out = view(e);
        out.put("cue", "DT project bound to local application");
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int would = 0;
        String base = env("VULNSCAN_DT_URL");
        String key = env("VULNSCAN_DT_API_KEY");
        boolean live = !forceSeed && base != null && key != null;

        for (DtProjectCatalogEntity e : rowsFor(tenantId)) {
            if (e.getApplicationId() == null || !e.isActive()) continue;
            if (results.size() >= limit) break;

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("catalogId", e.getId().toString());
            row.put("dtProjectUuid", e.getDtProjectUuid());
            row.put("name", e.getName());
            row.put("applicationId", e.getApplicationId().toString());

            if (dryRun) {
                would++;
                row.put("wouldPull", true);
                row.put("mode", live ? "live" : "seed-bom");
                results.add(row);
                continue;
            }

            try {
                if (live) {
                    Map<String, Object> pullBody = new LinkedHashMap<>();
                    pullBody.put("dryRun", false);
                    pullBody.put("projectUuid", e.getDtProjectUuid());
                    pullBody.put("projectName", e.getName());
                    pullBody.put("projectVersion", e.getVersion() == null ? "latest" : e.getVersion());
                    Map<String, Object> pull = bomPullService.pull(pullBody, tenantId, actor);
                    row.put("pull", pull);
                    if (pull.get("pulled") instanceof Number n && n.intValue() > 0) {
                        pulled++;
                        e.setLastBomPulledAt(Instant.now());
                        catalogRepository.save(e);
                    } else {
                        row.put("fallback", "live-miss → seed BOM");
                        Map<String, Object> seeded = seedBomUpload(e, tenantId, actor);
                        row.put("upload", seeded);
                        pulled++;
                        e.setLastBomPulledAt(Instant.now());
                        catalogRepository.save(e);
                    }
                } else {
                    Map<String, Object> seeded = seedBomUpload(e, tenantId, actor);
                    row.put("upload", seeded);
                    row.put("mode", "seed-bom");
                    pulled++;
                    e.setLastBomPulledAt(Instant.now());
                    catalogRepository.save(e);
                }
            } catch (Exception ex) {
                row.put("error", ex.getMessage());
            }
            results.add(row);
        }

        recordRun(tenantId, live ? "pull-mapped-live" : "pull-mapped-seed", dryRun, 0,
                dryRun ? 0 : pulled, 0, null, actor);
        auditService.record("DT_PULL_MAPPED", actor, "DtProjectCatalog", null,
                "pulled=" + pulled + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("boundConsidered", results.size());
        out.put("pulled", dryRun ? 0 : pulled);
        out.put("wouldPull", dryRun ? would : 0);
        out.put("items", results);
        out.put("cue", dryRun
                ? "Pull-mapped dry-run — set dryRun:false to upload BOMs for bound DT projects"
                : "Pulled BOMs for bound DT projects (Wave 80)");
        return out;
    }

    private Map<String, Object> seedBomUpload(DtProjectCatalogEntity e, UUID tenantId, String actor) {
        String bom = """
                {
                  "bomFormat":"CycloneDX","specVersion":"1.5","version":1,
                  "metadata":{"component":{"type":"application","name":"%s","version":"%s"}},
                  "components":[
                    {"type":"library","name":"demo-lib","version":"1.0.0","purl":"pkg:maven/demo/demo-lib@1.0.0",
                     "licenses":[{"license":{"id":"Apache-2.0"}}]}
                  ]
                }
                """.formatted(e.getName(), e.getVersion() == null ? "1.0.0" : e.getVersion());
        Map<String, Object> uploadBody = new LinkedHashMap<>();
        uploadBody.put("projectName", e.getName());
        uploadBody.put("projectVersion", e.getVersion() == null ? "latest" : e.getVersion());
        uploadBody.put("applicationId", e.getApplicationId().toString());
        uploadBody.put("autoCreate", true);
        uploadBody.put("reeval", false);
        uploadBody.put("bom", bom);
        return bomUploadService.upload(uploadBody, tenantId, actor);
    }

    private ApplicationEntity findOrCreateApp(String name, String version, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "dt-project" : name.trim();
        for (ApplicationEntity a : applicationRepository.findAll()) {
            if (appName.equalsIgnoreCase(a.getName())
                    && (tenantId == null || a.getTenantId() == null || tenantId.equals(a.getTenantId()))) {
                if (version != null && (a.getVersion() == null || a.getVersion().isBlank())) {
                    a.setVersion(version);
                    return applicationRepository.save(a);
                }
                return a;
            }
        }
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName(appName);
        app.setVersion(version == null ? "latest" : version);
        app.setTenantId(tenantId);
        app.setCriticality(3);
        app.setCreatedAt(Instant.now());
        app.setOwners("dt-sync");
        return applicationRepository.save(app);
    }

    private List<DtProjectCatalogEntity> rowsFor(UUID tenantId) {
        if (tenantId == null) return catalogRepository.findAllByOrderByNameAsc();
        List<DtProjectCatalogEntity> t = catalogRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return catalogRepository.findAllByOrderByNameAsc();
    }

    private DtProjectCatalogEntity upsert(UUID tenantId, Map<String, Object> c, String source) {
        String uuid = String.valueOf(c.get("dtProjectUuid"));
        DtProjectCatalogEntity e = (tenantId == null
                ? catalogRepository.findByDtProjectUuid(uuid)
                : catalogRepository.findByTenantIdAndDtProjectUuid(tenantId, uuid))
                .orElseGet(DtProjectCatalogEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setDtProjectUuid(uuid);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", uuid)));
        e.setVersion(c.get("version") == null ? "latest" : String.valueOf(c.get("version")));
        e.setClassifier(c.get("classifier") == null ? "APPLICATION" : String.valueOf(c.get("classifier")));
        e.setActive(c.get("active") == null || Boolean.parseBoolean(String.valueOf(c.get("active"))));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return catalogRepository.save(e);
    }

    private List<Map<String, Object>> seedProjects(int limit) {
        Object[][] rows = {
                {"11111111-1111-1111-1111-111111111111", "acme-frontend", "1.2.0", "APPLICATION"},
                {"22222222-2222-2222-2222-222222222222", "acme-backend", "2.0.1", "APPLICATION"},
                {"33333333-3333-3333-3333-333333333333", "acme-worker", "0.9.0", "APPLICATION"},
                {"44444444-4444-4444-4444-444444444444", "widgets-api", "3.1.0", "APPLICATION"},
                {"55555555-5555-5555-5555-555555555555", "widgets-ui", "3.1.0", "APPLICATION"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("dtProjectUuid", r[0]);
            m.put("name", r[1]);
            m.put("version", r[2]);
            m.put("classifier", r[3]);
            m.put("active", true);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchDtProjects(String base, String key, int limit) throws Exception {
        String url = base.replaceAll("/+$", "") + "/api/v1/project?excludeInactive=true";
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("X-Api-Key", key)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("DT " + resp.statusCode());
        }
        JsonNode arr = mapper.readTree(resp.body());
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("dtProjectUuid", n.path("uuid").asText());
            m.put("name", n.path("name").asText("project"));
            m.put("version", n.path("version").asText("latest"));
            m.put("classifier", n.path("classifier").asText("APPLICATION"));
            m.put("active", n.path("active").asBoolean(true));
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int pulled, int bound, String error, String actor) {
        DtSyncRunEntity r = new DtSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setPulled(pulled);
        r.setBound(bound);
        r.setError(error);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private List<Map<String, Object>> recentRuns(int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (DtSyncRunEntity r : syncRunRepository.findAllByOrderByCreatedAtDesc()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("pulled", r.getPulled());
            m.put("bound", r.getBound());
            m.put("at", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private static Map<String, Object> view(DtProjectCatalogEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("dtProjectUuid", e.getDtProjectUuid());
        m.put("name", e.getName());
        m.put("version", e.getVersion());
        m.put("classifier", e.getClassifier());
        m.put("active", e.isActive());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("lastBomPulledAt", e.getLastBomPulledAt() == null ? null : e.getLastBomPulledAt().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private static String env(String k) {
        String v = System.getenv(k);
        return v == null || v.isBlank() ? null : v.trim();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
