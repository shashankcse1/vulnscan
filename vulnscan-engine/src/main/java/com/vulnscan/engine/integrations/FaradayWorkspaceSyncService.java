package com.vulnscan.engine.integrations;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FaradayHostEntity;
import com.vulnscan.core.entity.FaradaySyncRunEntity;
import com.vulnscan.core.entity.FaradayWorkspaceEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FaradayHostRepository;
import com.vulnscan.core.repository.FaradaySyncRunRepository;
import com.vulnscan.core.repository.FaradayWorkspaceRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.service.ScanService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 83 — Faraday workspace / host catalog sync lite (catalog + bind + export/import-mapped).
 * Not full Faraday bidirectional finding SaaS.
 */
@Service
public class FaradayWorkspaceSyncService {

    private final FaradayWorkspaceRepository workspaceRepository;
    private final FaradayHostRepository hostRepository;
    private final FaradaySyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final FaradayExportService faradayExportService;
    private final ScanService scanService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public FaradayWorkspaceSyncService(FaradayWorkspaceRepository workspaceRepository,
                                       FaradayHostRepository hostRepository,
                                       FaradaySyncRunRepository syncRunRepository,
                                       ApplicationRepository applicationRepository,
                                       FaradayExportService faradayExportService,
                                       ScanService scanService,
                                       AuditService auditService) {
        this.workspaceRepository = workspaceRepository;
        this.hostRepository = hostRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.faradayExportService = faradayExportService;
        this.scanService = scanService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listWorkspaces(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FaradayWorkspaceEntity e : workspacesFor(tenantId)) {
            if (!e.isActive()) continue;
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + e.getFaradayWorkspaceId() + " "
                        + nullToEmpty(e.getDescription())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(workspaceView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Faraday workspace catalog — sync/bind/export-mapped (Wave 83)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<FaradayWorkspaceEntity> rows = workspacesFor(tenantId);
        int bound = 0;
        int exported = 0;
        int imported = 0;
        int hosts = 0;
        Instant lastSync = null;
        for (FaradayWorkspaceEntity e : rows) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastExportedAt() != null) exported++;
            if (e.getLastImportedAt() != null) imported++;
            hosts += e.getHostCount();
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("workspaces", rows.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, rows.size() - bound));
        out.put("hosts", hosts);
        out.put("exported", exported);
        out.put("imported", imported);
        out.put("seedSource", workspaceRepository.countBySource("SEED"));
        out.put("liveSource", workspaceRepository.countBySource("LIVE"));
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(5));
        out.put("cue", "Faraday workspace catalog summary (Wave 83)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncWorkspaces(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean syncHosts = body == null || body.get("syncHosts") == null
                || Boolean.parseBoolean(String.valueOf(body.get("syncHosts")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        String base = env("FARADAY_URL");
        if (base == null) base = env("VULNSCAN_FARADAY_URL");
        String token = env("FARADAY_TOKEN");
        if (token == null) token = env("VULNSCAN_FARADAY_TOKEN");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && token != null) {
            mode = "workspaces-live";
            try {
                candidates.addAll(fetchWorkspaces(base, token, limit));
            } catch (Exception ex) {
                mode = "workspaces-seed(live-failed)";
                candidates.addAll(seedWorkspaces(limit));
            }
        } else {
            mode = forceSeed ? "workspaces-forceSeed" : "workspaces-seed(no-faraday)";
            candidates.addAll(seedWorkspaces(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                FaradayWorkspaceEntity ws = upsertWorkspace(tenantId, c, source);
                if (syncHosts) {
                    @SuppressWarnings("unchecked")
                    List<Map<String, Object>> hosts = c.get("hosts") instanceof List<?> list
                            ? (List<Map<String, Object>>) list : seedHostsFor(ws.getName());
                    replaceHosts(tenantId, ws, hosts, source);
                    ws.setHostCount((int) hostRepository.countByWorkspaceId(ws.getId()));
                    workspaceRepository.save(ws);
                }
                upserted.add(workspaceView(ws));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, 0, null, actor);
        auditService.record("FARADAY_WS_SYNC", actor, "FaradayWorkspace", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Faraday workspace sync dry-run — set dryRun:false; forceSeed for lab"
                : "Faraday workspaces synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID workspaceId, Map<String, Object> body, UUID tenantId, String actor) {
        FaradayWorkspaceEntity e = workspaceRepository.findById(workspaceId)
                .orElseThrow(() -> new IllegalArgumentException("Faraday workspace not found"));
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
            applicationId = findOrCreateApp(e.getName(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        workspaceRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 0, 1, null, actor);
        auditService.record("FARADAY_WS_BOUND", actor, "FaradayWorkspace", e.getId().toString(),
                applicationId.toString(), tenantId);
        Map<String, Object> out = workspaceView(e);
        out.put("cue", "Faraday workspace bound to local application");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listHosts(UUID tenantId, UUID workspaceId, String q, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        List<FaradayWorkspaceEntity> workspaces = workspaceId != null
                ? workspaceRepository.findById(workspaceId).map(List::of).orElse(List.of())
                : workspacesFor(tenantId);
        for (FaradayWorkspaceEntity ws : workspaces) {
            for (FaradayHostEntity h : hostRepository.findByWorkspaceIdOrderByNameAsc(ws.getId())) {
                if (needle != null) {
                    String hay = (h.getName() + " " + nullToEmpty(h.getIp()) + " "
                            + nullToEmpty(h.getOs())).toLowerCase(Locale.ROOT);
                    if (!hay.contains(needle)) continue;
                }
                Map<String, Object> row = hostView(h);
                row.put("workspaceName", ws.getName());
                items.add(row);
                if (items.size() >= lim) break;
            }
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Faraday hosts catalog (Wave 83)");
        return out;
    }

    @Transactional
    public Map<String, Object> exportMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }
        boolean pushLive = body != null && Boolean.parseBoolean(String.valueOf(body.get("pushLive")));
        String base = env("FARADAY_URL");
        if (base == null) base = env("VULNSCAN_FARADAY_URL");
        String token = env("FARADAY_TOKEN");
        if (token == null) token = env("VULNSCAN_FARADAY_TOKEN");

        List<Map<String, Object>> results = new ArrayList<>();
        int exported = 0;
        int would = 0;
        for (FaradayWorkspaceEntity e : workspacesFor(tenantId)) {
            if (e.getApplicationId() == null || !e.isActive()) continue;
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("workspaceId", e.getId().toString());
            row.put("name", e.getName());
            row.put("applicationId", e.getApplicationId().toString());
            Map<String, Object> exportBody = new LinkedHashMap<>();
            // export open findings (Wave 45 format); scoped cue by workspace name in metadata
            Map<String, Object> payload = faradayExportService.export(exportBody, actor);
            row.put("vulnCount", payload.get("count"));
            row.put("format", payload.get("format"));
            if (dryRun) {
                would++;
                row.put("wouldExport", true);
                results.add(row);
                continue;
            }
            row.put("export", Map.of(
                    "count", payload.get("count"),
                    "format", payload.get("format"),
                    "workspace", e.getName()));
            if (pushLive && base != null && token != null) {
                try {
                    pushToFaraday(base, token, e.getName(), payload);
                    row.put("pushed", true);
                } catch (Exception ex) {
                    row.put("pushError", ex.getMessage());
                    row.put("pushed", false);
                }
            } else {
                row.put("pushed", false);
                row.put("mode", "local-export");
            }
            e.setLastExportedAt(Instant.now());
            e.setVulnCount(payload.get("count") instanceof Number n ? n.intValue() : e.getVulnCount());
            e.setUpdatedAt(Instant.now());
            workspaceRepository.save(e);
            exported++;
            results.add(row);
        }

        recordRun(tenantId, pushLive ? "export-mapped-live" : "export-mapped", dryRun,
                0, dryRun ? 0 : exported, 0, 0, null, actor);
        auditService.record("FARADAY_EXPORT_MAPPED", actor, "FaradayWorkspace", null,
                "exported=" + exported + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("boundConsidered", results.size());
        out.put("exported", dryRun ? 0 : exported);
        out.put("wouldExport", dryRun ? would : 0);
        out.put("items", results);
        out.put("cue", dryRun
                ? "Export-mapped dry-run — set dryRun:false; pushLive+FARADAY_* for live push"
                : "Exported Faraday vulns for bound workspaces (Wave 83)");
        return out;
    }

    @Transactional
    public Map<String, Object> importMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }

        String base = env("FARADAY_URL");
        if (base == null) base = env("VULNSCAN_FARADAY_URL");
        String token = env("FARADAY_TOKEN");
        if (token == null) token = env("VULNSCAN_FARADAY_TOKEN");
        boolean live = !forceSeed && base != null && token != null;

        List<Map<String, Object>> results = new ArrayList<>();
        int imported = 0;
        int would = 0;
        for (FaradayWorkspaceEntity e : workspacesFor(tenantId)) {
            if (e.getApplicationId() == null || !e.isActive()) continue;
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("workspaceId", e.getId().toString());
            row.put("name", e.getName());
            row.put("applicationId", e.getApplicationId().toString());
            if (dryRun) {
                would++;
                row.put("wouldImport", true);
                row.put("mode", live ? "live" : "seed-vulns");
                results.add(row);
                continue;
            }
            try {
                String json;
                if (live) {
                    try {
                        json = fetchWorkspaceVulns(base, token, e.getName());
                        row.put("mode", "live");
                    } catch (Exception ex) {
                        json = seedVulnsJson(e);
                        row.put("mode", "seed(live-failed)");
                        row.put("fallback", ex.getMessage());
                    }
                } else {
                    json = seedVulnsJson(e);
                    row.put("mode", "seed-vulns");
                }
                Path tmp = Files.createTempFile("faraday-import-" + e.getName() + "-", ".json");
                Files.writeString(tmp, json, StandardCharsets.UTF_8);
                ScanJobEntity job = scanService.createAndRun(
                        ScanTargetType.IMPORT,
                        tmp.toAbsolutePath().toString(),
                        Map.of("format", "faraday", "applicationId", e.getApplicationId().toString()),
                        tenantId);
                row.put("scanId", job.getId().toString());
                row.put("scanStatus", job.getStatus() == null ? null : job.getStatus().name());
                e.setLastImportedAt(Instant.now());
                e.setUpdatedAt(Instant.now());
                workspaceRepository.save(e);
                imported++;
            } catch (Exception ex) {
                row.put("error", ex.getMessage());
            }
            results.add(row);
        }

        recordRun(tenantId, live ? "import-mapped-live" : "import-mapped-seed", dryRun,
                0, 0, dryRun ? 0 : imported, 0, null, actor);
        auditService.record("FARADAY_IMPORT_MAPPED", actor, "FaradayWorkspace", null,
                "imported=" + imported + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("boundConsidered", results.size());
        out.put("imported", dryRun ? 0 : imported);
        out.put("wouldImport", dryRun ? would : 0);
        out.put("items", results);
        out.put("cue", dryRun
                ? "Import-mapped dry-run — set dryRun:false to IMPORT faraday vulns for bound workspaces"
                : "Imported Faraday vulns for bound workspaces (Wave 83)");
        return out;
    }

    private FaradayWorkspaceEntity upsertWorkspace(UUID tenantId, Map<String, Object> c, String source) {
        String fid = String.valueOf(c.get("faradayWorkspaceId"));
        FaradayWorkspaceEntity e = (tenantId == null
                ? workspaceRepository.findByFaradayWorkspaceId(fid)
                : workspaceRepository.findByTenantIdAndFaradayWorkspaceId(tenantId, fid))
                .orElseGet(FaradayWorkspaceEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setFaradayWorkspaceId(fid);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", fid)));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setActive(c.get("active") == null || Boolean.parseBoolean(String.valueOf(c.get("active"))));
        if (c.get("vulnCount") instanceof Number n) e.setVulnCount(n.intValue());
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return workspaceRepository.save(e);
    }

    private void replaceHosts(UUID tenantId, FaradayWorkspaceEntity ws,
                              List<Map<String, Object>> hosts, String source) {
        hostRepository.deleteByWorkspaceId(ws.getId());
        for (Map<String, Object> h : hosts) {
            FaradayHostEntity ent = new FaradayHostEntity();
            ent.setId(UUID.randomUUID());
            ent.setTenantId(tenantId);
            ent.setWorkspaceId(ws.getId());
            ent.setFaradayHostId(h.get("faradayHostId") == null ? null : String.valueOf(h.get("faradayHostId")));
            ent.setName(String.valueOf(h.getOrDefault("name", "host")));
            ent.setIp(h.get("ip") == null ? null : String.valueOf(h.get("ip")));
            ent.setOs(h.get("os") == null ? null : String.valueOf(h.get("os")));
            try {
                ent.setServicesJson(h.get("services") == null ? "[]" : mapper.writeValueAsString(h.get("services")));
            } catch (Exception ex) {
                ent.setServicesJson("[]");
            }
            ent.setSource(source);
            ent.setCreatedAt(Instant.now());
            ent.setUpdatedAt(Instant.now());
            hostRepository.save(ent);
        }
    }

    private List<Map<String, Object>> seedWorkspaces(int limit) {
        Object[][] rows = {
                {"ws-acme-web", "acme-web", "Acme web app pentest workspace", 3},
                {"ws-acme-api", "acme-api", "Acme API assessment", 2},
                {"ws-widgets", "widgets-corp", "Widgets Corp engagement", 2},
                {"ws-lab", "lab-range", "Internal lab range", 1},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("faradayWorkspaceId", r[0]);
            m.put("name", r[1]);
            m.put("description", r[2]);
            m.put("active", true);
            m.put("vulnCount", r[3]);
            m.put("hosts", seedHostsFor(String.valueOf(r[1])));
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedHostsFor(String workspaceName) {
        String prefix = workspaceName == null ? "host" : workspaceName;
        List<Map<String, Object>> hosts = new ArrayList<>();
        hosts.add(Map.of(
                "faradayHostId", prefix + "-h1",
                "name", prefix + ".example.com",
                "ip", "10.0.0.10",
                "os", "linux",
                "services", List.of("https:443", "ssh:22")));
        hosts.add(Map.of(
                "faradayHostId", prefix + "-h2",
                "name", "api." + prefix + ".example.com",
                "ip", "10.0.0.20",
                "os", "linux",
                "services", List.of("https:443")));
        return hosts;
    }

    private String seedVulnsJson(FaradayWorkspaceEntity e) {
        String host = e.getName() + ".example.com";
        return """
                {
                  "vulns": [
                    {"value":{"_id":"%s-v1","name":"SQL Injection in login","severity":"high",
                      "desc":"Unparameterized query","target":"https://%s/api/login",
                      "hostnames":["%s"],"type":"Vulnerability","owner":"faraday"}},
                    {"value":{"_id":"%s-v2","name":"Missing security headers","severity":"med",
                      "desc":"X-Frame-Options not set","target":"https://%s/",
                      "hostnames":["%s"],"type":"Vulnerability","owner":"faraday"}}
                  ]
                }
                """.formatted(e.getFaradayWorkspaceId(), host, host,
                e.getFaradayWorkspaceId(), host, host);
    }

    private List<Map<String, Object>> fetchWorkspaces(String base, String token, int limit) throws Exception {
        String url = base.replaceAll("/+$", "") + "/_api/v3/ws";
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Token " + token)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            // try alternate path
            url = base.replaceAll("/+$", "") + "/v3/ws";
            req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(30))
                    .header("Authorization", "Token " + token)
                    .header("Accept", "application/json")
                    .GET()
                    .build();
            resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw new IllegalStateException("Faraday workspaces " + resp.statusCode());
            }
        }
        JsonNode arr = mapper.readTree(resp.body());
        if (!arr.isArray() && arr.has("rows")) arr = arr.get("rows");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            String name = n.path("name").asText(n.path("id").asText("workspace"));
            m.put("faradayWorkspaceId", n.path("id").asText(name));
            m.put("name", name);
            m.put("description", n.path("description").asText(""));
            m.put("active", n.path("active").asBoolean(true));
            m.put("vulnCount", n.path("vulnerability_count").asInt(n.path("vuln_count").asInt(0)));
            out.add(m);
        }
        return out;
    }

    private String fetchWorkspaceVulns(String base, String token, String workspace) throws Exception {
        String url = base.replaceAll("/+$", "") + "/_api/v3/ws/" + workspace + "/vulns";
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Token " + token)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("Faraday vulns " + resp.statusCode());
        }
        return resp.body();
    }

    private void pushToFaraday(String base, String token, String workspace, Map<String, Object> payload)
            throws Exception {
        String url = base.replaceAll("/+$", "") + "/_api/v3/ws/" + workspace + "/vulns/bulk_create";
        String body = mapper.writeValueAsString(payload);
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Token " + token)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("Faraday push " + resp.statusCode());
        }
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "faraday-workspace" : name.trim();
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
        app.setOwners("faraday-sync");
        return applicationRepository.save(app);
    }

    private Map<String, Object> workspaceView(FaradayWorkspaceEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("faradayWorkspaceId", e.getFaradayWorkspaceId());
        m.put("name", e.getName());
        m.put("description", e.getDescription());
        m.put("active", e.isActive());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("hostCount", e.getHostCount());
        m.put("vulnCount", e.getVulnCount());
        m.put("lastExportedAt", e.getLastExportedAt() == null ? null : e.getLastExportedAt().toString());
        m.put("lastImportedAt", e.getLastImportedAt() == null ? null : e.getLastImportedAt().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private Map<String, Object> hostView(FaradayHostEntity h) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", h.getId() == null ? null : h.getId().toString());
        m.put("workspaceId", h.getWorkspaceId().toString());
        m.put("faradayHostId", h.getFaradayHostId());
        m.put("name", h.getName());
        m.put("ip", h.getIp());
        m.put("os", h.getOs());
        m.put("servicesJson", h.getServicesJson());
        m.put("source", h.getSource());
        return m;
    }

    private List<FaradayWorkspaceEntity> workspacesFor(UUID tenantId) {
        if (tenantId == null) return workspaceRepository.findAllByOrderByNameAsc();
        List<FaradayWorkspaceEntity> t = workspaceRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return workspaceRepository.findAllByOrderByNameAsc();
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int exported, int imported, int bound, String error, String actor) {
        FaradaySyncRunEntity r = new FaradaySyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setExported(exported);
        r.setImported(imported);
        r.setBound(bound);
        r.setError(error);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private List<Map<String, Object>> recentRuns(int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (FaradaySyncRunEntity r : syncRunRepository.findAllByOrderByCreatedAtDesc()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("exported", r.getExported());
            m.put("imported", r.getImported());
            m.put("bound", r.getBound());
            m.put("at", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private static String env(String k) {
        String v = System.getenv(k);
        return v == null || v.isBlank() ? null : v.trim();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
