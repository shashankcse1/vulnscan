package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.ZapAfContextEntity;
import com.vulnscan.core.entity.ZapAfPlanEntity;
import com.vulnscan.core.entity.ZapAfSyncRunEntity;
import com.vulnscan.core.entity.ZapPolicyEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.ZapAfContextRepository;
import com.vulnscan.core.repository.ZapAfPlanRepository;
import com.vulnscan.core.repository.ZapAfSyncRunRepository;
import com.vulnscan.core.repository.ZapPolicyRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.DirectoryStream;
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
 * Wave 100 — OWASP ZAP Automation Framework / ZAP Hub plan catalog sync lite.
 * Catalog + bind + pull into local zap_policies — not full ZAP Hub / AF SaaS.
 */
@Service
public class ZapAfHubSyncService {

    private final ZapAfPlanRepository planRepository;
    private final ZapAfContextRepository contextRepository;
    private final ZapAfSyncRunRepository syncRunRepository;
    private final ZapPolicyRepository localPolicyRepository;
    private final ApplicationRepository applicationRepository;
    private final ZapPolicyService zapPolicyService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public ZapAfHubSyncService(ZapAfPlanRepository planRepository,
                               ZapAfContextRepository contextRepository,
                               ZapAfSyncRunRepository syncRunRepository,
                               ZapPolicyRepository localPolicyRepository,
                               ApplicationRepository applicationRepository,
                               ZapPolicyService zapPolicyService,
                               AuditService auditService) {
        this.planRepository = planRepository;
        this.contextRepository = contextRepository;
        this.syncRunRepository = syncRunRepository;
        this.localPolicyRepository = localPolicyRepository;
        this.applicationRepository = applicationRepository;
        this.zapPolicyService = zapPolicyService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPlans(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (ZapAfPlanEntity e : plansFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + nullToEmpty(e.getPlanKind())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(planView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "ZAP AF / Hub plan catalog — sync/bind/pull-mapped (Wave 100)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listContexts(UUID tenantId, String q, UUID planId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (ZapAfContextEntity e : contextsFor(tenantId)) {
            if (planId != null && (e.getPlanId() == null || !planId.equals(e.getPlanId()))) continue;
            if (needle != null) {
                String hay = (e.getName() + " " + e.getRemoteId()).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(contextView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "ZAP AF / Hub context catalog (Wave 100)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<ZapAfPlanEntity> plans = plansFor(tenantId);
        List<ZapAfContextEntity> contexts = contextsFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (ZapAfPlanEntity e : plans) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLocalPolicyId() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        for (ZapAfContextEntity c : contexts) {
            if (c.getSyncedAt() != null && (lastSync == null || c.getSyncedAt().isAfter(lastSync))) {
                lastSync = c.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("plans", plans.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, plans.size() - bound));
        out.put("pulled", pulled);
        out.put("contexts", contexts.size());
        out.put("seedSource", planRepository.countBySource("SEED") + contextRepository.countBySource("SEED"));
        out.put("liveSource", planRepository.countBySource("LIVE") + contextRepository.countBySource("LIVE"));
        out.put("localZapHubSource", localPolicyRepository.countBySource("ZAP_HUB"));
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "ZAP AF / Hub catalog summary (Wave 100)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncPlans(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        String base = env("ZAP_HUB_URL");
        if (base == null) base = env("VULNSCAN_ZAP_HUB_URL");
        String token = env("ZAP_HUB_TOKEN");
        if (token == null) token = env("VULNSCAN_ZAP_HUB_TOKEN");
        String planDir = env("ZAP_AF_PLAN_DIR");
        if (planDir == null) planDir = env("VULNSCAN_ZAP_AF_PLAN_DIR");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && token != null) {
            mode = "plans-live";
            try {
                candidates.addAll(fetchPlans(base, token, limit));
            } catch (Exception ex) {
                mode = "plans-seed(live-failed)";
                candidates.addAll(seedPlans(limit));
            }
        } else if (!forceSeed && planDir != null) {
            mode = "plans-planDir";
            try {
                candidates.addAll(readPlanDir(planDir, limit));
            } catch (Exception ex) {
                mode = "plans-seed(planDir-failed)";
                candidates.addAll(seedPlans(limit));
            }
        } else {
            mode = forceSeed ? "plans-forceSeed" : "plans-seed(no-zap-hub)";
            candidates.addAll(seedPlans(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE"
                    : mode.contains("planDir") && !mode.contains("failed") ? "PLAN_DIR" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(planView(upsertPlan(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("ZAP_AF_PLAN_SYNC", actor, "ZapAfPlan", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "ZAP AF plan sync dry-run — set dryRun:false; forceSeed for lab"
                : "ZAP AF / Hub plans synced");
        return out;
    }

    @Transactional
    public Map<String, Object> syncContexts(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        if (plansFor(tenantId).isEmpty() || forceSeed) {
            syncPlans(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        String base = env("ZAP_HUB_URL");
        if (base == null) base = env("VULNSCAN_ZAP_HUB_URL");
        String token = env("ZAP_HUB_TOKEN");
        if (token == null) token = env("VULNSCAN_ZAP_HUB_TOKEN");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && token != null) {
            mode = "contexts-live";
            try {
                candidates.addAll(fetchContexts(base, token, limit));
            } catch (Exception ex) {
                mode = "contexts-seed(live-failed)";
                candidates.addAll(seedContexts(limit));
            }
        } else {
            mode = forceSeed ? "contexts-forceSeed" : "contexts-seed(no-zap-hub)";
            candidates.addAll(seedContexts(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(contextView(upsertContext(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("ZAP_AF_CONTEXT_SYNC", actor, "ZapAfContext", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "ZAP AF context sync dry-run — set dryRun:false; forceSeed for lab"
                : "ZAP AF / Hub contexts synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID planId, Map<String, Object> body, UUID tenantId, String actor) {
        ZapAfPlanEntity e = planRepository.findById(planId)
                .orElseThrow(() -> new IllegalArgumentException("ZAP AF plan not found"));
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
            applicationId = findOrCreateApp(e.getName(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        planRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("ZAP_AF_PLAN_BOUND", actor, "ZapAfPlan", e.getId().toString(),
                applicationId.toString(), tenantId);

        Map<String, Object> out = planView(e);
        out.put("bound", true);
        out.put("cue", "ZAP AF plan bound to local application");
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
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }

        if (plansFor(tenantId).isEmpty() || forceSeed) {
            syncPlans(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (contextsFor(tenantId).isEmpty() || forceSeed) {
            syncContexts(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        int would = 0;

        for (ZapAfPlanEntity plan : plansFor(tenantId)) {
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("planId", plan.getId().toString());
            row.put("remoteId", plan.getRemoteId());
            row.put("name", plan.getName());
            row.put("scanMode", plan.getScanMode());

            if (dryRun) {
                would++;
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }

            try {
                ZapPolicyEntity local = upsertLocalPolicy(tenantId, plan, actor);
                plan.setLocalPolicyId(local.getId());
                plan.setLastPulledAt(Instant.now());
                plan.setUpdatedAt(Instant.now());
                planRepository.save(plan);
                pulled++;
                row.put("localPolicyId", local.getId().toString());
                row.put("pulled", true);

                if (bindApps && plan.getApplicationId() != null) {
                    Map<String, Object> bindBody = new LinkedHashMap<>();
                    bindBody.put("policyIds", List.of(local.getId().toString()));
                    bindBody.put("mode", "APPEND");
                    Map<String, Object> bindResult = zapPolicyService.bind(
                            plan.getApplicationId(), bindBody, tenantId, actor);
                    row.put("appBind", bindResult.get("cue"));
                    row.put("applicationId", plan.getApplicationId().toString());
                    bound++;
                }
            } catch (Exception ex) {
                row.put("error", ex.getMessage());
            }
            results.add(row);
        }

        recordRun(tenantId, "pull-mapped", dryRun, 0, dryRun ? 0 : pulled, dryRun ? 0 : bound, null, actor);
        auditService.record("ZAP_AF_PULL_MAPPED", actor, "ZapAfPlan", null,
                "pulled=" + pulled + " bound=" + bound + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("considered", results.size());
        out.put("pulled", dryRun ? 0 : pulled);
        out.put("bound", dryRun ? 0 : bound);
        out.put("wouldPull", dryRun ? would : 0);
        out.put("items", results);
        out.put("cue", dryRun
                ? "Pull-mapped dry-run — set dryRun:false to upsert local ZAP policies"
                : "Pulled ZAP AF / Hub plans into local policies (Wave 100)");
        return out;
    }

    private ZapPolicyEntity upsertLocalPolicy(UUID tenantId, ZapAfPlanEntity plan, String actor) {
        ZapPolicyEntity e = (tenantId == null
                ? localPolicyRepository.findByExternalId(plan.getRemoteId())
                : localPolicyRepository.findByTenantIdAndExternalId(tenantId, plan.getRemoteId()))
                .orElseGet(ZapPolicyEntity::new);
        boolean created = e.getId() == null;
        if (created) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setCreatedBy(actor == null ? "zap-af-hub-sync" : actor);
            e.setBundled(false);
        }
        e.setTenantId(tenantId);
        e.setName(plan.getName());
        e.setDescription(plan.getDescription() == null
                ? "Pulled from ZAP AF/Hub " + plan.getRemoteId()
                : plan.getDescription());
        e.setScanMode(plan.getScanMode() == null ? "BASELINE" : plan.getScanMode());
        e.setAjaxSpider(plan.isAjaxSpider());
        e.setAlertThreshold(plan.getAlertThreshold());
        e.setInlineConfig(plan.getPlanYaml());
        applyContextPaths(e, plan.getId());
        e.setEnabled(true);
        e.setExternalId(plan.getRemoteId());
        e.setSource("ZAP_HUB");
        e.setUpdatedAt(Instant.now());
        return localPolicyRepository.save(e);
    }

    private void applyContextPaths(ZapPolicyEntity policy, UUID planId) {
        List<ZapAfContextEntity> contexts = contextRepository.findByPlanIdOrderByNameAsc(planId);
        if (contexts.isEmpty()) return;
        ZapAfContextEntity primary = contexts.get(0);
        if (primary.getIncludePathsJson() != null) policy.setIncludePathsJson(primary.getIncludePathsJson());
        if (primary.getExcludePathsJson() != null) policy.setExcludePathsJson(primary.getExcludePathsJson());
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "zap-af-plan" : name.trim();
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
        app.setOwners("zap-af-hub-sync");
        return applicationRepository.save(app);
    }

    private List<ZapAfPlanEntity> plansFor(UUID tenantId) {
        if (tenantId == null) return planRepository.findAllByOrderByNameAsc();
        List<ZapAfPlanEntity> t = planRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return planRepository.findAllByOrderByNameAsc();
    }

    private List<ZapAfContextEntity> contextsFor(UUID tenantId) {
        if (tenantId == null) return contextRepository.findAllByOrderByNameAsc();
        List<ZapAfContextEntity> t = contextRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return contextRepository.findAllByOrderByNameAsc();
    }

    private ZapAfPlanEntity upsertPlan(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        ZapAfPlanEntity e = (tenantId == null
                ? planRepository.findByRemoteId(remoteId)
                : planRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(ZapAfPlanEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setPlanKind(c.get("planKind") == null ? "AF_YAML" : String.valueOf(c.get("planKind")));
        e.setScanMode(c.get("scanMode") == null ? "BASELINE" : String.valueOf(c.get("scanMode")));
        e.setAjaxSpider(c.get("ajaxSpider") != null
                && Boolean.parseBoolean(String.valueOf(c.get("ajaxSpider"))));
        e.setAlertThreshold(c.get("alertThreshold") == null ? "Medium" : String.valueOf(c.get("alertThreshold")));
        e.setPlanYaml(c.get("planYaml") == null ? null : String.valueOf(c.get("planYaml")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return planRepository.save(e);
    }

    private ZapAfContextEntity upsertContext(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        ZapAfContextEntity e = (tenantId == null
                ? contextRepository.findByRemoteId(remoteId)
                : contextRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(ZapAfContextEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setIncludePathsJson(toJsonArray(c.get("includePaths")));
        e.setExcludePathsJson(toJsonArray(c.get("excludePaths")));
        if (c.get("planRemoteId") != null) {
            String prid = String.valueOf(c.get("planRemoteId"));
            ZapAfPlanEntity plan = (tenantId == null
                    ? planRepository.findByRemoteId(prid)
                    : planRepository.findByTenantIdAndRemoteId(tenantId, prid))
                    .orElse(null);
            if (plan != null) e.setPlanId(plan.getId());
        }
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return contextRepository.save(e);
    }

    private List<Map<String, Object>> seedPlans(int limit) {
        Object[][] rows = {
                {"zap-af-baseline-ci", "Baseline CI", "baseline-ci", "AF_YAML", "BASELINE",
                        false, "Medium", "env:\n  contexts: []\njobs:\n  - type: spider\n  - type: passiveScan-wait\n"},
                {"zap-af-ajax-deep", "Ajax deep", "ajax-deep", "AF_YAML", "BASELINE",
                        true, "Medium", "jobs:\n  - type: spiderAjax\n  - type: passiveScan-wait\n"},
                {"zap-hub-api-openapi", "API OpenAPI", "api-openapi", "HUB_POLICY", "API",
                        false, "Low", "jobs:\n  - type: openapi\n  - type: activeScan\n"},
                {"zap-af-full-active", "Full active", "full-active", "AF_YAML", "FULL",
                        true, "High", "jobs:\n  - type: spider\n  - type: activeScan\n"},
                {"zap-hub-passive-lean", "Passive lean", "passive-lean", "HUB_POLICY", "BASELINE",
                        false, "High", "jobs:\n  - type: passiveScan-wait\n"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("planKind", r[3]);
            m.put("scanMode", r[4]);
            m.put("ajaxSpider", r[5]);
            m.put("alertThreshold", r[6]);
            m.put("planYaml", r[7]);
            m.put("description", "Seed ZAP AF/Hub plan " + r[1]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedContexts(int limit) {
        Object[][] rows = {
                {"zap-ctx-default", "Default web", List.of("https://.*"), List.of(".*/logout.*"), "zap-af-baseline-ci"},
                {"zap-ctx-ajax", "SPA ajax", List.of("https://app\\..*"), List.of(".*/static/.*"), "zap-af-ajax-deep"},
                {"zap-ctx-api", "API only", List.of("https://api\\..*/v1/.*"), List.of(".*/health"), "zap-hub-api-openapi"},
                {"zap-ctx-full", "Full site", List.of("https://.*"), List.of(".*/admin/delete"), "zap-af-full-active"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("includePaths", r[2]);
            m.put("excludePaths", r[3]);
            m.put("planRemoteId", r[4]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> readPlanDir(String dir, int limit) throws Exception {
        Path root = Path.of(dir);
        List<Map<String, Object>> out = new ArrayList<>();
        if (!Files.isDirectory(root)) return out;
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(root, "*.{yaml,yml}")) {
            for (Path p : stream) {
                if (out.size() >= limit) break;
                String name = p.getFileName().toString().replaceAll("\\.(ya?ml)$", "");
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("remoteId", "plan-dir-" + name);
                m.put("name", name);
                m.put("slug", name);
                m.put("planKind", "AF_YAML");
                m.put("scanMode", "BASELINE");
                m.put("ajaxSpider", false);
                m.put("alertThreshold", "Medium");
                m.put("planYaml", Files.readString(p));
                m.put("description", "Loaded from ZAP_AF_PLAN_DIR");
                out.add(m);
            }
        }
        return out;
    }

    private List<Map<String, Object>> fetchPlans(String base, String token, int limit) throws Exception {
        String root = base.replaceAll("/+$", "");
        List<String> urls = List.of(
                root + "/api/v1/plans",
                root + "/v1/plans",
                root + "/api/plans",
                root + "/automation/plans"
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
                    throw new IllegalStateException("ZAP Hub " + resp.statusCode());
                }
                return parsePlanArray(resp.body(), limit);
            } catch (Exception ex) {
                last = ex;
            }
        }
        throw last == null ? new IllegalStateException("ZAP Hub unreachable") : last;
    }

    private List<Map<String, Object>> fetchContexts(String base, String token, int limit) throws Exception {
        String root = base.replaceAll("/+$", "");
        List<String> urls = List.of(
                root + "/api/v1/contexts",
                root + "/v1/contexts",
                root + "/api/contexts"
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
                    throw new IllegalStateException("ZAP Hub " + resp.statusCode());
                }
                return parseContextArray(resp.body(), limit);
            } catch (Exception ex) {
                last = ex;
            }
        }
        throw last == null ? new IllegalStateException("ZAP Hub unreachable") : last;
    }

    private List<Map<String, Object>> parsePlanArray(String body, int limit) throws Exception {
        JsonNode root = mapper.readTree(body);
        JsonNode arr = root.isArray() ? root : root.path("plans");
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
            m.put("planKind", text(n, "kind", text(n, "plan_kind", "HUB_POLICY")));
            m.put("scanMode", text(n, "scan_mode", text(n, "mode", "BASELINE")).toUpperCase(Locale.ROOT));
            m.put("ajaxSpider", n.path("ajax_spider").asBoolean(n.path("ajaxSpider").asBoolean(false)));
            m.put("alertThreshold", text(n, "alert_threshold", text(n, "alertThreshold", "Medium")));
            m.put("planYaml", text(n, "yaml", text(n, "plan", text(n, "plan_yaml", null))));
            m.put("description", text(n, "description", null));
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> parseContextArray(String body, int limit) throws Exception {
        JsonNode root = mapper.readTree(body);
        JsonNode arr = root.isArray() ? root : root.path("contexts");
        if (!arr.isArray()) arr = root.path("data");
        if (!arr.isArray()) arr = root.path("items");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            String id = text(n, "id", text(n, "name", ""));
            if (id == null || id.isBlank()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", id);
            m.put("name", text(n, "name", id));
            m.put("includePaths", stringList(n.path("includePaths").isMissingNode()
                    ? n.path("include") : n.path("includePaths")));
            m.put("excludePaths", stringList(n.path("excludePaths").isMissingNode()
                    ? n.path("exclude") : n.path("excludePaths")));
            String plan = text(n, "plan_id", text(n, "planId", text(n, "plan", null)));
            if (plan != null) m.put("planRemoteId", plan);
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int pulled, int bound, String detail, String actor) {
        ZapAfSyncRunEntity r = new ZapAfSyncRunEntity();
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
        List<ZapAfSyncRunEntity> rows = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (ZapAfSyncRunEntity r : rows) {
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

    private Map<String, Object> planView(ZapAfPlanEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("description", e.getDescription());
        m.put("planKind", e.getPlanKind());
        m.put("scanMode", e.getScanMode());
        m.put("ajaxSpider", e.isAjaxSpider());
        m.put("alertThreshold", e.getAlertThreshold());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("localPolicyId", e.getLocalPolicyId() == null ? null : e.getLocalPolicyId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("pulled", e.getLocalPolicyId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> contextView(ZapAfContextEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("includePaths", parseJsonList(e.getIncludePathsJson()));
        m.put("excludePaths", parseJsonList(e.getExcludePathsJson()));
        m.put("planId", e.getPlanId() == null ? null : e.getPlanId().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private String toJsonArray(Object value) {
        try {
            if (value instanceof List<?> list) return mapper.writeValueAsString(list);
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
