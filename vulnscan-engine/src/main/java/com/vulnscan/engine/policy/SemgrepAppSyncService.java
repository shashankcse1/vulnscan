package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.SemgrepAppPolicyEntity;
import com.vulnscan.core.entity.SemgrepAppProjectEntity;
import com.vulnscan.core.entity.SemgrepAppSyncRunEntity;
import com.vulnscan.core.entity.SemgrepRulesetEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.SemgrepAppPolicyRepository;
import com.vulnscan.core.repository.SemgrepAppProjectRepository;
import com.vulnscan.core.repository.SemgrepAppSyncRunRepository;
import com.vulnscan.core.repository.SemgrepRulesetRepository;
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
 * Wave 86 — Semgrep App deployment / project / policy catalog sync lite.
 * Catalog + bind + pull into local rulesets — not full Semgrep App / Cloud SaaS.
 */
@Service
public class SemgrepAppSyncService {

    private final SemgrepAppProjectRepository projectRepository;
    private final SemgrepAppPolicyRepository policyRepository;
    private final SemgrepAppSyncRunRepository syncRunRepository;
    private final SemgrepRulesetRepository rulesetRepository;
    private final ApplicationRepository applicationRepository;
    private final SemgrepRulesetService rulesetService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SemgrepAppSyncService(SemgrepAppProjectRepository projectRepository,
                                 SemgrepAppPolicyRepository policyRepository,
                                 SemgrepAppSyncRunRepository syncRunRepository,
                                 SemgrepRulesetRepository rulesetRepository,
                                 ApplicationRepository applicationRepository,
                                 SemgrepRulesetService rulesetService,
                                 AuditService auditService) {
        this.projectRepository = projectRepository;
        this.policyRepository = policyRepository;
        this.syncRunRepository = syncRunRepository;
        this.rulesetRepository = rulesetRepository;
        this.applicationRepository = applicationRepository;
        this.rulesetService = rulesetService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listProjects(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SemgrepAppProjectEntity e : projectsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + nullToEmpty(e.getDeployment())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(projectView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Semgrep App project catalog — sync/bind/pull-mapped (Wave 86)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPolicies(UUID tenantId, String q, Boolean pulled, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SemgrepAppPolicyEntity e : policiesFor(tenantId)) {
            if (pulled != null) {
                boolean isPulled = e.getLocalRulesetId() != null;
                if (pulled != isPulled) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId()).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(policyView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Semgrep App policy catalog (Wave 86)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<SemgrepAppProjectEntity> projects = projectsFor(tenantId);
        List<SemgrepAppPolicyEntity> policies = policiesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (SemgrepAppProjectEntity e : projects) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        int policiesPulled = 0;
        for (SemgrepAppPolicyEntity p : policies) {
            if (p.getLocalRulesetId() != null) policiesPulled++;
            if (p.getSyncedAt() != null && (lastSync == null || p.getSyncedAt().isAfter(lastSync))) {
                lastSync = p.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projects", projects.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, projects.size() - bound));
        out.put("projectsPulled", pulled);
        out.put("policies", policies.size());
        out.put("policiesPulled", policiesPulled);
        out.put("seedSource", projectRepository.countBySource("SEED") + policyRepository.countBySource("SEED"));
        out.put("liveSource", projectRepository.countBySource("LIVE") + policyRepository.countBySource("LIVE"));
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(5));
        out.put("cue", "Semgrep App catalog summary (Wave 86)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncProjects(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        String base = env("SEMGREP_APP_URL");
        if (base == null) base = env("VULNSCAN_SEMGREP_APP_URL");
        String token = env("SEMGREP_APP_TOKEN");
        if (token == null) token = env("VULNSCAN_SEMGREP_APP_TOKEN");
        String deployment = env("SEMGREP_APP_DEPLOYMENT");
        if (deployment == null) deployment = env("VULNSCAN_SEMGREP_APP_DEPLOYMENT");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && token != null) {
            mode = "projects-live";
            try {
                candidates.addAll(fetchProjects(base, token, deployment, limit));
            } catch (Exception ex) {
                mode = "projects-seed(live-failed)";
                candidates.addAll(seedProjects(limit));
            }
        } else {
            mode = forceSeed ? "projects-forceSeed" : "projects-seed(no-semgrep)";
            candidates.addAll(seedProjects(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(projectView(upsertProject(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("SEMGREP_APP_PROJECT_SYNC", actor, "SemgrepAppProject", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Semgrep App project sync dry-run — set dryRun:false; forceSeed for lab"
                : "Semgrep App projects synced");
        return out;
    }

    @Transactional
    public Map<String, Object> syncPolicies(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        String base = env("SEMGREP_APP_URL");
        if (base == null) base = env("VULNSCAN_SEMGREP_APP_URL");
        String token = env("SEMGREP_APP_TOKEN");
        if (token == null) token = env("VULNSCAN_SEMGREP_APP_TOKEN");
        String deployment = env("SEMGREP_APP_DEPLOYMENT");
        if (deployment == null) deployment = env("VULNSCAN_SEMGREP_APP_DEPLOYMENT");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && token != null) {
            mode = "policies-live";
            try {
                candidates.addAll(fetchPolicies(base, token, deployment, limit));
            } catch (Exception ex) {
                mode = "policies-seed(live-failed)";
                candidates.addAll(seedPolicies(limit));
            }
        } else {
            mode = forceSeed ? "policies-forceSeed" : "policies-seed(no-semgrep)";
            candidates.addAll(seedPolicies(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(policyView(upsertPolicy(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("SEMGREP_APP_POLICY_SYNC", actor, "SemgrepAppPolicy", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Semgrep App policy sync dry-run — set dryRun:false; forceSeed for lab"
                : "Semgrep App policies synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID projectId, Map<String, Object> body, UUID tenantId, String actor) {
        SemgrepAppProjectEntity e = projectRepository.findById(projectId)
                .orElseThrow(() -> new IllegalArgumentException("Semgrep App project not found"));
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
        projectRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("SEMGREP_APP_PROJECT_BOUND", actor, "SemgrepAppProject", e.getId().toString(),
                applicationId.toString(), tenantId);

        Map<String, Object> out = projectView(e);
        out.put("cue", "Semgrep App project bound to local application");
        return out;
    }

    /**
     * Pull remote policies into local SemgrepRuleset catalog; optionally bind to apps for bound projects.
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

        // Ensure catalog exists for lab (projects before policies so project links resolve)
        if (projectsFor(tenantId).isEmpty() || forceSeed) {
            syncProjects(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (policiesFor(tenantId).isEmpty() || forceSeed) {
            syncPolicies(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        int would = 0;

        for (SemgrepAppPolicyEntity pol : policiesFor(tenantId)) {
            if (!pol.isEnabled()) continue;
            if (results.size() >= limit) break;

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("policyId", pol.getId().toString());
            row.put("remoteId", pol.getRemoteId());
            row.put("name", pol.getName());
            row.put("configs", parseJsonList(pol.getConfigsJson()));

            if (dryRun) {
                would++;
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }

            try {
                SemgrepRulesetEntity rs = upsertLocalRuleset(tenantId, pol, actor);
                pol.setLocalRulesetId(rs.getId());
                pol.setUpdatedAt(Instant.now());
                policyRepository.save(pol);
                pulled++;
                row.put("localRulesetId", rs.getId().toString());
                row.put("pulled", true);

                if (bindApps && pol.getProjectCatalogId() != null) {
                    SemgrepAppProjectEntity proj = projectRepository.findById(pol.getProjectCatalogId()).orElse(null);
                    if (proj != null && proj.getApplicationId() != null) {
                        Map<String, Object> bindBody = new LinkedHashMap<>();
                        bindBody.put("rulesetIds", List.of(rs.getId().toString()));
                        bindBody.put("mode", "APPEND");
                        Map<String, Object> bindResult = rulesetService.bind(
                                proj.getApplicationId(), bindBody, tenantId, actor);
                        row.put("appBind", bindResult.get("cue"));
                        row.put("applicationId", proj.getApplicationId().toString());
                        proj.setLastPulledAt(Instant.now());
                        projectRepository.save(proj);
                        bound++;
                    }
                }
            } catch (Exception ex) {
                row.put("error", ex.getMessage());
            }
            results.add(row);
        }

        recordRun(tenantId, "pull-mapped", dryRun, 0, dryRun ? 0 : pulled, dryRun ? 0 : bound, null, actor);
        auditService.record("SEMGREP_APP_PULL_MAPPED", actor, "SemgrepAppPolicy", null,
                "pulled=" + pulled + " bound=" + bound + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("considered", results.size());
        out.put("pulled", dryRun ? 0 : pulled);
        out.put("bound", dryRun ? 0 : bound);
        out.put("wouldPull", dryRun ? would : 0);
        out.put("items", results);
        out.put("cue", dryRun
                ? "Pull-mapped dry-run — set dryRun:false to upsert local Semgrep rulesets"
                : "Pulled Semgrep App policies into local rulesets (Wave 86)");
        return out;
    }

    private SemgrepRulesetEntity upsertLocalRuleset(UUID tenantId, SemgrepAppPolicyEntity pol, String actor) {
        SemgrepRulesetEntity e = (tenantId == null
                ? rulesetRepository.findByExternalId(pol.getRemoteId())
                : rulesetRepository.findByTenantIdAndExternalId(tenantId, pol.getRemoteId()))
                .orElseGet(SemgrepRulesetEntity::new);
        boolean created = e.getId() == null;
        if (created) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setCreatedBy(actor == null ? "semgrep-app-sync" : actor);
            e.setBundled(false);
        }
        e.setTenantId(tenantId);
        e.setName(pol.getName());
        e.setDescription("Pulled from Semgrep App policy " + pol.getRemoteId());
        e.setKind("SEMGREP");
        e.setConfigsJson(pol.getConfigsJson() == null ? "[]" : pol.getConfigsJson());
        e.setLanguagesJson(pol.getLanguagesJson());
        e.setEnabled(pol.isEnabled());
        e.setExternalId(pol.getRemoteId());
        e.setSource("SEMGREP_APP");
        e.setUpdatedAt(Instant.now());
        return rulesetRepository.save(e);
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "semgrep-app-project" : name.trim();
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
        app.setOwners("semgrep-app-sync");
        return applicationRepository.save(app);
    }

    private List<SemgrepAppProjectEntity> projectsFor(UUID tenantId) {
        if (tenantId == null) return projectRepository.findAllByOrderByNameAsc();
        List<SemgrepAppProjectEntity> t = projectRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return projectRepository.findAllByOrderByNameAsc();
    }

    private List<SemgrepAppPolicyEntity> policiesFor(UUID tenantId) {
        if (tenantId == null) return policyRepository.findAllByOrderByNameAsc();
        List<SemgrepAppPolicyEntity> t = policyRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return policyRepository.findAllByOrderByNameAsc();
    }

    private SemgrepAppProjectEntity upsertProject(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        SemgrepAppProjectEntity e = (tenantId == null
                ? projectRepository.findByRemoteId(remoteId)
                : projectRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(SemgrepAppProjectEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setDeployment(c.get("deployment") == null ? "default" : String.valueOf(c.get("deployment")));
        e.setPrimaryBranch(c.get("primaryBranch") == null ? "main" : String.valueOf(c.get("primaryBranch")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return projectRepository.save(e);
    }

    private SemgrepAppPolicyEntity upsertPolicy(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        SemgrepAppPolicyEntity e = (tenantId == null
                ? policyRepository.findByRemoteId(remoteId)
                : policyRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(SemgrepAppPolicyEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        @SuppressWarnings("unchecked")
        List<String> configs = c.get("configs") instanceof List<?> list
                ? (List<String>) list : List.of("p/ci");
        try {
            e.setConfigsJson(mapper.writeValueAsString(configs));
        } catch (Exception ex) {
            e.setConfigsJson("[\"p/ci\"]");
        }
        if (c.get("languages") instanceof List<?> langs) {
            try {
                e.setLanguagesJson(mapper.writeValueAsString(langs));
            } catch (Exception ignored) {
            }
        }
        if (c.get("projectRemoteId") != null) {
            String prid = String.valueOf(c.get("projectRemoteId"));
            SemgrepAppProjectEntity proj = (tenantId == null
                    ? projectRepository.findByRemoteId(prid)
                    : projectRepository.findByTenantIdAndRemoteId(tenantId, prid))
                    .orElse(null);
            if (proj != null) e.setProjectCatalogId(proj.getId());
        }
        e.setEnabled(c.get("enabled") == null || Boolean.parseBoolean(String.valueOf(c.get("enabled"))));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return policyRepository.save(e);
    }

    private List<Map<String, Object>> seedProjects(int limit) {
        Object[][] rows = {
                {"sg-proj-acme-web", "acme-web", "acme-web", "acme", "main"},
                {"sg-proj-acme-api", "acme-api", "acme-api", "acme", "main"},
                {"sg-proj-widgets-ui", "widgets-ui", "widgets-ui", "widgets", "develop"},
                {"sg-proj-widgets-api", "widgets-api", "widgets-api", "widgets", "main"},
                {"sg-proj-payments", "payments-svc", "payments-svc", "acme", "main"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("deployment", r[3]);
            m.put("primaryBranch", r[4]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedPolicies(int limit) {
        Object[][] rows = {
                {"sg-pol-org-default", "Org default", "org-default",
                        List.of("p/ci", "p/security-audit"), List.of("java", "javascript"), "sg-proj-acme-web"},
                {"sg-pol-secrets", "Secrets strict", "secrets-strict",
                        List.of("p/secrets"), List.of("generic"), "sg-proj-acme-api"},
                {"sg-pol-owasp", "OWASP Top 10", "owasp-top-ten",
                        List.of("p/owasp-top-ten"), List.of("java", "python"), "sg-proj-widgets-ui"},
                {"sg-pol-auto", "Auto pack", "auto",
                        List.of("auto"), List.of(), "sg-proj-payments"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("configs", r[3]);
            m.put("languages", r[4]);
            m.put("projectRemoteId", r[5]);
            m.put("enabled", true);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchProjects(String base, String token, String deployment, int limit)
            throws Exception {
        String root = base.replaceAll("/+$", "");
        List<String> urls = new ArrayList<>();
        if (deployment != null && !deployment.isBlank()) {
            urls.add(root + "/api/v1/deployments/" + deployment + "/projects");
        }
        urls.add(root + "/api/v1/projects");
        Exception last = null;
        for (String url : urls) {
            try {
                HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                        .timeout(Duration.ofSeconds(30))
                        .header("Authorization", "Bearer " + token)
                        .header("Accept", "application/json")
                        .GET()
                        .build();
                HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
                if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                    throw new IllegalStateException("Semgrep App " + resp.statusCode());
                }
                return parseProjectArray(resp.body(), deployment, limit);
            } catch (Exception ex) {
                last = ex;
            }
        }
        throw last == null ? new IllegalStateException("Semgrep App unreachable") : last;
    }

    private List<Map<String, Object>> fetchPolicies(String base, String token, String deployment, int limit)
            throws Exception {
        String root = base.replaceAll("/+$", "");
        List<String> urls = new ArrayList<>();
        if (deployment != null && !deployment.isBlank()) {
            urls.add(root + "/api/v1/deployments/" + deployment + "/policies");
            urls.add(root + "/api/v1/deployments/" + deployment + "/scans/config");
        }
        urls.add(root + "/api/v1/policies");
        Exception last = null;
        for (String url : urls) {
            try {
                HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                        .timeout(Duration.ofSeconds(30))
                        .header("Authorization", "Bearer " + token)
                        .header("Accept", "application/json")
                        .GET()
                        .build();
                HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
                if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                    throw new IllegalStateException("Semgrep App " + resp.statusCode());
                }
                return parsePolicyArray(resp.body(), limit);
            } catch (Exception ex) {
                last = ex;
            }
        }
        throw last == null ? new IllegalStateException("Semgrep App unreachable") : last;
    }

    private List<Map<String, Object>> parseProjectArray(String body, String deployment, int limit) throws Exception {
        JsonNode root = mapper.readTree(body);
        JsonNode arr = root.isArray() ? root : root.path("projects");
        if (!arr.isArray()) arr = root.path("data");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            String id = text(n, "id", text(n, "project_id", text(n, "slug", "")));
            if (id == null || id.isBlank()) continue;
            m.put("remoteId", id);
            m.put("name", text(n, "name", id));
            m.put("slug", text(n, "slug", id));
            m.put("deployment", text(n, "deployment_slug",
                    deployment == null ? "default" : deployment));
            m.put("primaryBranch", text(n, "primary_branch", text(n, "default_branch", "main")));
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> parsePolicyArray(String body, int limit) throws Exception {
        JsonNode root = mapper.readTree(body);
        JsonNode arr = root.isArray() ? root : root.path("policies");
        if (!arr.isArray()) arr = root.path("data");
        if (!arr.isArray()) arr = root.path("configs");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            String id = text(n, "id", text(n, "slug", text(n, "name", "")));
            if (id == null || id.isBlank()) continue;
            m.put("remoteId", id);
            m.put("name", text(n, "name", id));
            m.put("slug", text(n, "slug", id));
            List<String> configs = new ArrayList<>();
            if (n.path("configs").isArray()) {
                for (JsonNode c : n.path("configs")) configs.add(c.asText());
            } else if (n.has("config")) {
                configs.add(n.path("config").asText("p/ci"));
            } else {
                configs.add("p/ci");
            }
            m.put("configs", configs);
            m.put("enabled", n.path("enabled").asBoolean(true));
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int pulled, int bound, String error, String actor) {
        SemgrepAppSyncRunEntity r = new SemgrepAppSyncRunEntity();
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
        for (SemgrepAppSyncRunEntity r : syncRunRepository.findAllByOrderByCreatedAtDesc()) {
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

    private static Map<String, Object> projectView(SemgrepAppProjectEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("deployment", e.getDeployment());
        m.put("primaryBranch", e.getPrimaryBranch());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private static Map<String, Object> policyView(SemgrepAppPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("configs", parseJsonListStatic(e.getConfigsJson()));
        m.put("languages", parseJsonListStatic(e.getLanguagesJson()));
        m.put("projectCatalogId", e.getProjectCatalogId() == null ? null : e.getProjectCatalogId().toString());
        m.put("localRulesetId", e.getLocalRulesetId() == null ? null : e.getLocalRulesetId().toString());
        m.put("pulled", e.getLocalRulesetId() != null);
        m.put("enabled", e.isEnabled());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private List<String> parseJsonList(String json) {
        return parseJsonListStatic(json);
    }

    private static List<String> parseJsonListStatic(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            JsonNode n = new ObjectMapper().readTree(json);
            if (!n.isArray()) return List.of();
            List<String> out = new ArrayList<>();
            for (JsonNode c : n) out.add(c.asText());
            return out;
        } catch (Exception e) {
            return List.of();
        }
    }

    private static String text(JsonNode n, String field, String fallback) {
        JsonNode v = n.path(field);
        if (v.isMissingNode() || v.isNull()) return fallback;
        String s = v.asText();
        return s == null || s.isBlank() ? fallback : s;
    }

    private static String env(String k) {
        String v = System.getenv(k);
        return v == null || v.isBlank() ? null : v.trim();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
