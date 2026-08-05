package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.NucleiCloudSyncRunEntity;
import com.vulnscan.core.entity.NucleiCloudTemplateEntity;
import com.vulnscan.core.entity.NucleiCloudTemplatesetEntity;
import com.vulnscan.core.entity.NucleiTemplatesetEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.NucleiCloudSyncRunRepository;
import com.vulnscan.core.repository.NucleiCloudTemplateRepository;
import com.vulnscan.core.repository.NucleiCloudTemplatesetRepository;
import com.vulnscan.core.repository.NucleiTemplatesetRepository;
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
import java.util.UUID;

/**
 * Wave 99 — Nuclei / ProjectDiscovery Cloud templateset sync lite.
 * Catalog + bind + pull into local templatesets — not full PD Cloud / marketplace SaaS.
 */
@Service
public class NucleiCloudSyncService {

    private final NucleiCloudTemplatesetRepository templatesetRepository;
    private final NucleiCloudTemplateRepository templateRepository;
    private final NucleiCloudSyncRunRepository syncRunRepository;
    private final NucleiTemplatesetRepository localTemplatesetRepository;
    private final ApplicationRepository applicationRepository;
    private final NucleiTemplatesetService templatesetService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public NucleiCloudSyncService(NucleiCloudTemplatesetRepository templatesetRepository,
                                  NucleiCloudTemplateRepository templateRepository,
                                  NucleiCloudSyncRunRepository syncRunRepository,
                                  NucleiTemplatesetRepository localTemplatesetRepository,
                                  ApplicationRepository applicationRepository,
                                  NucleiTemplatesetService templatesetService,
                                  AuditService auditService) {
        this.templatesetRepository = templatesetRepository;
        this.templateRepository = templateRepository;
        this.syncRunRepository = syncRunRepository;
        this.localTemplatesetRepository = localTemplatesetRepository;
        this.applicationRepository = applicationRepository;
        this.templatesetService = templatesetService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listTemplatesets(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (NucleiCloudTemplatesetEntity e : templatesetsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + nullToEmpty(e.getDescription())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(templatesetView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Nuclei Cloud templateset catalog — sync/bind/pull-mapped (Wave 99)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listTemplates(UUID tenantId, String q, UUID templatesetId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (NucleiCloudTemplateEntity e : templatesFor(tenantId)) {
            if (templatesetId != null && (e.getCloudTemplatesetId() == null
                    || !templatesetId.equals(e.getCloudTemplatesetId()))) {
                continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + e.getRemoteId() + " "
                        + nullToEmpty(e.getSeverity()) + " " + nullToEmpty(e.getPath()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(templateView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Nuclei Cloud template catalog (Wave 99)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<NucleiCloudTemplatesetEntity> sets = templatesetsFor(tenantId);
        List<NucleiCloudTemplateEntity> tpls = templatesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (NucleiCloudTemplatesetEntity e : sets) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLocalTemplatesetId() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        for (NucleiCloudTemplateEntity t : tpls) {
            if (t.getSyncedAt() != null && (lastSync == null || t.getSyncedAt().isAfter(lastSync))) {
                lastSync = t.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("templatesets", sets.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, sets.size() - bound));
        out.put("pulled", pulled);
        out.put("templates", tpls.size());
        out.put("seedSource", templatesetRepository.countBySource("SEED")
                + templateRepository.countBySource("SEED"));
        out.put("liveSource", templatesetRepository.countBySource("LIVE")
                + templateRepository.countBySource("LIVE"));
        out.put("localCloudSource", localTemplatesetRepository.countBySource("NUCLEI_CLOUD"));
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Nuclei Cloud catalog summary (Wave 99)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncTemplatesets(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        String base = env("PDCP_API_SERVER");
        if (base == null) base = env("VULNSCAN_PDCP_API_SERVER");
        if (base == null) base = env("NUCLEI_CLOUD_URL");
        if (base == null) base = env("VULNSCAN_NUCLEI_CLOUD_URL");
        String token = env("PDCP_API_KEY");
        if (token == null) token = env("VULNSCAN_PDCP_API_KEY");
        if (token == null) token = env("NUCLEI_CLOUD_TOKEN");
        if (token == null) token = env("VULNSCAN_NUCLEI_CLOUD_TOKEN");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && token != null) {
            mode = "templatesets-live";
            try {
                candidates.addAll(fetchTemplatesets(base, token, limit));
            } catch (Exception ex) {
                mode = "templatesets-seed(live-failed)";
                candidates.addAll(seedTemplatesets(limit));
            }
        } else {
            mode = forceSeed ? "templatesets-forceSeed" : "templatesets-seed(no-pdcp)";
            candidates.addAll(seedTemplatesets(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(templatesetView(upsertTemplateset(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("NUCLEI_CLOUD_TEMPLATESET_SYNC", actor, "NucleiCloudTemplateset", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Nuclei Cloud templateset sync dry-run — set dryRun:false; forceSeed for lab"
                : "Nuclei Cloud templatesets synced");
        return out;
    }

    @Transactional
    public Map<String, Object> syncTemplates(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        if (templatesetsFor(tenantId).isEmpty() || forceSeed) {
            syncTemplatesets(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        String base = env("PDCP_API_SERVER");
        if (base == null) base = env("VULNSCAN_PDCP_API_SERVER");
        if (base == null) base = env("NUCLEI_CLOUD_URL");
        if (base == null) base = env("VULNSCAN_NUCLEI_CLOUD_URL");
        String token = env("PDCP_API_KEY");
        if (token == null) token = env("VULNSCAN_PDCP_API_KEY");
        if (token == null) token = env("NUCLEI_CLOUD_TOKEN");
        if (token == null) token = env("VULNSCAN_NUCLEI_CLOUD_TOKEN");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && token != null) {
            mode = "templates-live";
            try {
                candidates.addAll(fetchTemplates(base, token, limit));
            } catch (Exception ex) {
                mode = "templates-seed(live-failed)";
                candidates.addAll(seedTemplates(limit));
            }
        } else {
            mode = forceSeed ? "templates-forceSeed" : "templates-seed(no-pdcp)";
            candidates.addAll(seedTemplates(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(templateView(upsertTemplate(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("NUCLEI_CLOUD_TEMPLATE_SYNC", actor, "NucleiCloudTemplate", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Nuclei Cloud template sync dry-run — set dryRun:false; forceSeed for lab"
                : "Nuclei Cloud templates synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID templatesetId, Map<String, Object> body, UUID tenantId, String actor) {
        NucleiCloudTemplatesetEntity e = templatesetRepository.findById(templatesetId)
                .orElseThrow(() -> new IllegalArgumentException("Nuclei Cloud templateset not found"));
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
            ApplicationEntity app = findOrCreateApp(e.getName(), tenantId);
            applicationId = app.getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        templatesetRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("NUCLEI_CLOUD_TEMPLATESET_BOUND", actor, "NucleiCloudTemplateset",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = templatesetView(e);
        out.put("bound", true);
        out.put("cue", "Nuclei Cloud templateset bound to local application");
        return out;
    }

    /**
     * Pull remote templatesets into local NucleiTemplateset catalog; optionally bind to apps.
     */
    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean bindApps = body == null || body.get("bindApps") == null
                || Boolean.parseBoolean(String.valueOf(body.get("bindApps")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }

        if (templatesetsFor(tenantId).isEmpty() || forceSeed) {
            syncTemplatesets(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (templatesFor(tenantId).isEmpty() || forceSeed) {
            syncTemplates(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        int would = 0;

        for (NucleiCloudTemplatesetEntity cloud : templatesetsFor(tenantId)) {
            if (results.size() >= limit) break;

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("templatesetId", cloud.getId().toString());
            row.put("remoteId", cloud.getRemoteId());
            row.put("name", cloud.getName());
            row.put("tags", parseJsonList(cloud.getTagsJson()));
            row.put("severities", parseJsonList(cloud.getSeveritiesJson()));

            if (dryRun) {
                would++;
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }

            try {
                NucleiTemplatesetEntity local = upsertLocalTemplateset(tenantId, cloud, actor);
                cloud.setLocalTemplatesetId(local.getId());
                cloud.setLastPulledAt(Instant.now());
                cloud.setUpdatedAt(Instant.now());
                templatesetRepository.save(cloud);
                pulled++;
                row.put("localTemplatesetId", local.getId().toString());
                row.put("pulled", true);

                if (bindApps && cloud.getApplicationId() != null) {
                    Map<String, Object> bindBody = new LinkedHashMap<>();
                    bindBody.put("templatesetIds", List.of(local.getId().toString()));
                    bindBody.put("mode", "APPEND");
                    Map<String, Object> bindResult = templatesetService.bind(
                            cloud.getApplicationId(), bindBody, tenantId, actor);
                    row.put("appBind", bindResult.get("cue"));
                    row.put("applicationId", cloud.getApplicationId().toString());
                    bound++;
                }
            } catch (Exception ex) {
                row.put("error", ex.getMessage());
            }
            results.add(row);
        }

        recordRun(tenantId, "pull-mapped", dryRun, 0, dryRun ? 0 : pulled, dryRun ? 0 : bound, null, actor);
        auditService.record("NUCLEI_CLOUD_PULL_MAPPED", actor, "NucleiCloudTemplateset", null,
                "pulled=" + pulled + " bound=" + bound + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("considered", results.size());
        out.put("pulled", dryRun ? 0 : pulled);
        out.put("bound", dryRun ? 0 : bound);
        out.put("wouldPull", dryRun ? would : 0);
        out.put("items", results);
        out.put("cue", dryRun
                ? "Pull-mapped dry-run — set dryRun:false to upsert local Nuclei templatesets"
                : "Pulled Nuclei Cloud templatesets into local catalog (Wave 99)");
        return out;
    }

    private NucleiTemplatesetEntity upsertLocalTemplateset(UUID tenantId,
                                                           NucleiCloudTemplatesetEntity cloud,
                                                           String actor) {
        NucleiTemplatesetEntity e = (tenantId == null
                ? localTemplatesetRepository.findByExternalId(cloud.getRemoteId())
                : localTemplatesetRepository.findByTenantIdAndExternalId(tenantId, cloud.getRemoteId()))
                .orElseGet(NucleiTemplatesetEntity::new);
        boolean created = e.getId() == null;
        if (created) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setCreatedBy(actor == null ? "nuclei-cloud-sync" : actor);
            e.setBundled(false);
        }
        e.setTenantId(tenantId);
        e.setName(cloud.getName());
        e.setDescription(cloud.getDescription() == null
                ? "Pulled from Nuclei Cloud " + cloud.getRemoteId()
                : cloud.getDescription());
        e.setTagsJson(cloud.getTagsJson() == null ? "[]" : cloud.getTagsJson());
        e.setSeveritiesJson(cloud.getSeveritiesJson());
        e.setTemplatesJson(collectTemplatePaths(cloud.getId()));
        e.setEnabled(true);
        e.setExternalId(cloud.getRemoteId());
        e.setSource("NUCLEI_CLOUD");
        e.setUpdatedAt(Instant.now());
        return localTemplatesetRepository.save(e);
    }

    private String collectTemplatePaths(UUID cloudTemplatesetId) {
        List<String> paths = new ArrayList<>();
        for (NucleiCloudTemplateEntity t : templateRepository
                .findByCloudTemplatesetIdOrderByNameAsc(cloudTemplatesetId)) {
            if (t.getPath() != null && !t.getPath().isBlank()) {
                paths.add(t.getPath());
            } else if (t.getRemoteId() != null) {
                paths.add(t.getRemoteId());
            }
        }
        try {
            return mapper.writeValueAsString(paths);
        } catch (Exception ex) {
            return "[]";
        }
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "nuclei-cloud-templateset" : name.trim();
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
        app.setOwners("nuclei-cloud-sync");
        return applicationRepository.save(app);
    }

    private List<NucleiCloudTemplatesetEntity> templatesetsFor(UUID tenantId) {
        if (tenantId == null) return templatesetRepository.findAllByOrderByNameAsc();
        List<NucleiCloudTemplatesetEntity> t = templatesetRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return templatesetRepository.findAllByOrderByNameAsc();
    }

    private List<NucleiCloudTemplateEntity> templatesFor(UUID tenantId) {
        if (tenantId == null) return templateRepository.findAllByOrderByNameAsc();
        List<NucleiCloudTemplateEntity> t = templateRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return templateRepository.findAllByOrderByNameAsc();
    }

    private NucleiCloudTemplatesetEntity upsertTemplateset(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        NucleiCloudTemplatesetEntity e = (tenantId == null
                ? templatesetRepository.findByRemoteId(remoteId)
                : templatesetRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(NucleiCloudTemplatesetEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setTagsJson(toJsonArray(c.get("tags")));
        e.setSeveritiesJson(toJsonArray(c.get("severities")));
        if (c.get("templateCount") instanceof Number n) {
            e.setTemplateCount(n.intValue());
        }
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return templatesetRepository.save(e);
    }

    private NucleiCloudTemplateEntity upsertTemplate(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        NucleiCloudTemplateEntity e = (tenantId == null
                ? templateRepository.findByRemoteId(remoteId)
                : templateRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(NucleiCloudTemplateEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")));
        e.setTagsJson(toJsonArray(c.get("tags")));
        e.setAuthor(c.get("author") == null ? null : String.valueOf(c.get("author")));
        e.setPath(c.get("path") == null ? null : String.valueOf(c.get("path")));
        if (c.get("templatesetRemoteId") != null) {
            String tsRid = String.valueOf(c.get("templatesetRemoteId"));
            NucleiCloudTemplatesetEntity ts = (tenantId == null
                    ? templatesetRepository.findByRemoteId(tsRid)
                    : templatesetRepository.findByTenantIdAndRemoteId(tenantId, tsRid))
                    .orElse(null);
            if (ts != null) e.setCloudTemplatesetId(ts.getId());
        }
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return templateRepository.save(e);
    }

    private List<Map<String, Object>> seedTemplatesets(int limit) {
        Object[][] rows = {
                {"pd-ts-cves", "CVEs", "cves", "ProjectDiscovery CVE templates",
                        List.of("cve", "vuln"), List.of("critical", "high"), 120},
                {"pd-ts-exposures", "Exposures", "exposures", "Misconfig / exposure packs",
                        List.of("exposure", "misconfig"), List.of("medium", "high"), 80},
                {"pd-ts-technologies", "Technologies", "technologies", "Tech fingerprint templates",
                        List.of("tech", "detect"), List.of("info"), 200},
                {"pd-ts-critical", "Critical-High", "critical-high", "Severity-gated pack",
                        List.of("cve", "rce"), List.of("critical", "high"), 60},
                {"pd-ts-network", "Network", "network", "Network protocol checks",
                        List.of("network", "tcp"), List.of("medium", "high"), 40},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("description", r[3]);
            m.put("tags", r[4]);
            m.put("severities", r[5]);
            m.put("templateCount", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedTemplates(int limit) {
        Object[][] rows = {
                {"pd-tpl-cve-2021-44228", "Log4Shell", "critical",
                        List.of("cve", "rce"), "projectdiscovery",
                        "http/cves/2021/CVE-2021-44228.yaml", "pd-ts-cves"},
                {"pd-tpl-spring4shell", "Spring4Shell", "critical",
                        List.of("cve", "rce"), "projectdiscovery",
                        "http/cves/2022/CVE-2022-22965.yaml", "pd-ts-cves"},
                {"pd-tpl-git-config", "Git config exposure", "medium",
                        List.of("exposure", "misconfig"), "projectdiscovery",
                        "http/exposures/configs/git-config.yaml", "pd-ts-exposures"},
                {"pd-tpl-nginx-detect", "Nginx detect", "info",
                        List.of("tech", "detect"), "projectdiscovery",
                        "http/technologies/nginx-detect.yaml", "pd-ts-technologies"},
                {"pd-tpl-redis-unauth", "Redis unauth", "high",
                        List.of("network", "misconfig"), "projectdiscovery",
                        "network/redis-unauth.yaml", "pd-ts-network"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("severity", r[2]);
            m.put("tags", r[3]);
            m.put("author", r[4]);
            m.put("path", r[5]);
            m.put("templatesetRemoteId", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchTemplatesets(String base, String token, int limit) throws Exception {
        String root = base.replaceAll("/+$", "");
        List<String> urls = List.of(
                root + "/v1/templatesets",
                root + "/api/v1/templatesets",
                root + "/v1/templates/packs",
                root + "/api/v1/templates"
        );
        Exception last = null;
        for (String url : urls) {
            try {
                HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                        .timeout(Duration.ofSeconds(30))
                        .header("Authorization", "Bearer " + token)
                        .header("X-API-Key", token)
                        .header("Accept", "application/json")
                        .GET()
                        .build();
                HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
                if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                    throw new IllegalStateException("PD Cloud " + resp.statusCode());
                }
                return parseTemplatesetArray(resp.body(), limit);
            } catch (Exception ex) {
                last = ex;
            }
        }
        throw last == null ? new IllegalStateException("PD Cloud unreachable") : last;
    }

    private List<Map<String, Object>> fetchTemplates(String base, String token, int limit) throws Exception {
        String root = base.replaceAll("/+$", "");
        List<String> urls = List.of(
                root + "/v1/templates",
                root + "/api/v1/templates",
                root + "/v1/nuclei/templates"
        );
        Exception last = null;
        for (String url : urls) {
            try {
                HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                        .timeout(Duration.ofSeconds(30))
                        .header("Authorization", "Bearer " + token)
                        .header("X-API-Key", token)
                        .header("Accept", "application/json")
                        .GET()
                        .build();
                HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
                if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                    throw new IllegalStateException("PD Cloud " + resp.statusCode());
                }
                return parseTemplateArray(resp.body(), limit);
            } catch (Exception ex) {
                last = ex;
            }
        }
        throw last == null ? new IllegalStateException("PD Cloud unreachable") : last;
    }

    private List<Map<String, Object>> parseTemplatesetArray(String body, int limit) throws Exception {
        JsonNode root = mapper.readTree(body);
        JsonNode arr = root.isArray() ? root : root.path("templatesets");
        if (!arr.isArray()) arr = root.path("packs");
        if (!arr.isArray()) arr = root.path("data");
        if (!arr.isArray()) arr = root.path("items");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            String id = text(n, "id", text(n, "slug", text(n, "name", "")));
            if (id == null || id.isBlank()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", id);
            m.put("name", text(n, "name", id));
            m.put("slug", text(n, "slug", id));
            m.put("description", text(n, "description", null));
            m.put("tags", stringList(n.path("tags")));
            m.put("severities", stringList(n.path("severities")));
            m.put("templateCount", n.path("template_count").asInt(n.path("count").asInt(0)));
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> parseTemplateArray(String body, int limit) throws Exception {
        JsonNode root = mapper.readTree(body);
        JsonNode arr = root.isArray() ? root : root.path("templates");
        if (!arr.isArray()) arr = root.path("data");
        if (!arr.isArray()) arr = root.path("items");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            String id = text(n, "id", text(n, "template_id", text(n, "path", "")));
            if (id == null || id.isBlank()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", id);
            m.put("name", text(n, "name", text(n, "info.name", id)));
            m.put("severity", text(n, "severity", text(n, "info.severity", null)));
            m.put("tags", stringList(n.path("tags")));
            m.put("author", text(n, "author", null));
            m.put("path", text(n, "path", text(n, "template", id)));
            String pack = text(n, "templateset_id", text(n, "pack", text(n, "pack_id", null)));
            if (pack != null) m.put("templatesetRemoteId", pack);
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int pulled, int bound, String detail, String actor) {
        NucleiCloudSyncRunEntity r = new NucleiCloudSyncRunEntity();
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

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<NucleiCloudSyncRunEntity> rows = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (NucleiCloudSyncRunEntity r : rows) {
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

    private Map<String, Object> templatesetView(NucleiCloudTemplatesetEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("description", e.getDescription());
        m.put("tags", parseJsonList(e.getTagsJson()));
        m.put("severities", parseJsonList(e.getSeveritiesJson()));
        m.put("templateCount", e.getTemplateCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("localTemplatesetId", e.getLocalTemplatesetId() == null
                ? null : e.getLocalTemplatesetId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("pulled", e.getLocalTemplatesetId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> templateView(NucleiCloudTemplateEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("severity", e.getSeverity());
        m.put("tags", parseJsonList(e.getTagsJson()));
        m.put("author", e.getAuthor());
        m.put("path", e.getPath());
        m.put("cloudTemplatesetId", e.getCloudTemplatesetId() == null
                ? null : e.getCloudTemplatesetId().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private String toJsonArray(Object value) {
        try {
            if (value instanceof List<?> list) {
                return mapper.writeValueAsString(list);
            }
            if (value == null) return "[]";
            return mapper.writeValueAsString(List.of(String.valueOf(value)));
        } catch (Exception ex) {
            return "[]";
        }
    }

    private List<String> parseJsonList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            Object parsed = mapper.readValue(json, Object.class);
            if (parsed instanceof List<?> list) {
                List<String> out = new ArrayList<>();
                for (Object o : list) out.add(String.valueOf(o));
                return out;
            }
        } catch (Exception ignored) {
        }
        return List.of();
    }

    private List<String> stringList(JsonNode node) {
        List<String> out = new ArrayList<>();
        if (node != null && node.isArray()) {
            for (JsonNode n : node) out.add(n.asText());
        }
        return out;
    }

    private static String text(JsonNode n, String field, String fallback) {
        if (n == null) return fallback;
        if (field.contains(".")) {
            JsonNode cur = n;
            for (String part : field.split("\\.")) {
                cur = cur.path(part);
            }
            if (cur.isMissingNode() || cur.isNull()) return fallback;
            String v = cur.asText(null);
            return v == null || v.isBlank() ? fallback : v;
        }
        JsonNode v = n.path(field);
        if (v.isMissingNode() || v.isNull()) return fallback;
        String s = v.asText(null);
        return s == null || s.isBlank() ? fallback : s;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String env(String key) {
        String v = System.getenv(key);
        if (v == null || v.isBlank()) return null;
        return v.trim();
    }
}
