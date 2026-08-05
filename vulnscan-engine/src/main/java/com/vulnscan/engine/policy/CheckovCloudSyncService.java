package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.CheckovCloudPackEntity;
import com.vulnscan.core.entity.CheckovCloudPolicyEntity;
import com.vulnscan.core.entity.CheckovCloudSyncRunEntity;
import com.vulnscan.core.entity.IacRulesetEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.CheckovCloudPackRepository;
import com.vulnscan.core.repository.CheckovCloudPolicyRepository;
import com.vulnscan.core.repository.CheckovCloudSyncRunRepository;
import com.vulnscan.core.repository.IacRulesetRepository;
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
 * Wave 101 — Checkov / Bridgecrew policy pack catalog sync lite.
 * Catalog + bind + pull into local iac_rulesets — not full Bridgecrew / Prisma Cloud SaaS.
 */
@Service
public class CheckovCloudSyncService {

    private final CheckovCloudPackRepository packRepository;
    private final CheckovCloudPolicyRepository policyRepository;
    private final CheckovCloudSyncRunRepository syncRunRepository;
    private final IacRulesetRepository localRulesetRepository;
    private final ApplicationRepository applicationRepository;
    private final IacRulesetService iacRulesetService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public CheckovCloudSyncService(CheckovCloudPackRepository packRepository,
                                   CheckovCloudPolicyRepository policyRepository,
                                   CheckovCloudSyncRunRepository syncRunRepository,
                                   IacRulesetRepository localRulesetRepository,
                                   ApplicationRepository applicationRepository,
                                   IacRulesetService iacRulesetService,
                                   AuditService auditService) {
        this.packRepository = packRepository;
        this.policyRepository = policyRepository;
        this.syncRunRepository = syncRunRepository;
        this.localRulesetRepository = localRulesetRepository;
        this.applicationRepository = applicationRepository;
        this.iacRulesetService = iacRulesetService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPacks(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CheckovCloudPackEntity e : packsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + nullToEmpty(e.getEngine())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(packView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Checkov / Bridgecrew pack catalog — sync/bind/pull-mapped (Wave 101)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPolicies(UUID tenantId, String q, UUID packId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CheckovCloudPolicyEntity e : policiesFor(tenantId)) {
            if (packId != null && (e.getPackId() == null || !packId.equals(e.getPackId()))) continue;
            if (needle != null) {
                String hay = (e.getName() + " " + e.getRemoteId() + " "
                        + nullToEmpty(e.getCheckId()) + " " + nullToEmpty(e.getFramework()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(policyView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Checkov / Bridgecrew policy catalog (Wave 101)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CheckovCloudPackEntity> packs = packsFor(tenantId);
        List<CheckovCloudPolicyEntity> policies = policiesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (CheckovCloudPackEntity e : packs) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLocalRulesetId() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        for (CheckovCloudPolicyEntity p : policies) {
            if (p.getSyncedAt() != null && (lastSync == null || p.getSyncedAt().isAfter(lastSync))) {
                lastSync = p.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packs", packs.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, packs.size() - bound));
        out.put("pulled", pulled);
        out.put("policies", policies.size());
        out.put("seedSource", packRepository.countBySource("SEED") + policyRepository.countBySource("SEED"));
        out.put("liveSource", packRepository.countBySource("LIVE") + policyRepository.countBySource("LIVE"));
        out.put("localBridgecrewSource", localRulesetRepository.countBySource("BRIDGECREW"));
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Checkov / Bridgecrew catalog summary (Wave 101)");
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

        String base = env("BRIDGECREW_API_URL");
        if (base == null) base = env("VULNSCAN_BRIDGECREW_API_URL");
        if (base == null) base = env("PRISMA_CLOUD_URL");
        if (base == null) base = env("VULNSCAN_PRISMA_CLOUD_URL");
        if (base == null) base = env("CHECKOV_PLATFORM_URL");
        String token = env("BRIDGECREW_API_KEY");
        if (token == null) token = env("VULNSCAN_BRIDGECREW_API_KEY");
        if (token == null) token = env("BC_API_KEY");
        if (token == null) token = env("PRISMA_ACCESS_KEY");
        if (token == null) token = env("VULNSCAN_PRISMA_ACCESS_KEY");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && token != null) {
            mode = "packs-live";
            try {
                candidates.addAll(fetchPacks(base, token, limit));
            } catch (Exception ex) {
                mode = "packs-seed(live-failed)";
                candidates.addAll(seedPacks(limit));
            }
        } else {
            mode = forceSeed ? "packs-forceSeed" : "packs-seed(no-bridgecrew)";
            candidates.addAll(seedPacks(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(packView(upsertPack(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("CHECKOV_CLOUD_PACK_SYNC", actor, "CheckovCloudPack", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Checkov pack sync dry-run — set dryRun:false; forceSeed for lab"
                : "Checkov / Bridgecrew packs synced");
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

        if (packsFor(tenantId).isEmpty() || forceSeed) {
            syncPacks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        String base = env("BRIDGECREW_API_URL");
        if (base == null) base = env("VULNSCAN_BRIDGECREW_API_URL");
        if (base == null) base = env("PRISMA_CLOUD_URL");
        if (base == null) base = env("CHECKOV_PLATFORM_URL");
        String token = env("BRIDGECREW_API_KEY");
        if (token == null) token = env("VULNSCAN_BRIDGECREW_API_KEY");
        if (token == null) token = env("BC_API_KEY");
        if (token == null) token = env("PRISMA_ACCESS_KEY");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && token != null) {
            mode = "policies-live";
            try {
                candidates.addAll(fetchPolicies(base, token, limit));
            } catch (Exception ex) {
                mode = "policies-seed(live-failed)";
                candidates.addAll(seedPolicies(limit));
            }
        } else {
            mode = forceSeed ? "policies-forceSeed" : "policies-seed(no-bridgecrew)";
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
        auditService.record("CHECKOV_CLOUD_POLICY_SYNC", actor, "CheckovCloudPolicy", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Checkov policy sync dry-run — set dryRun:false; forceSeed for lab"
                : "Checkov / Bridgecrew policies synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID packId, Map<String, Object> body, UUID tenantId, String actor) {
        CheckovCloudPackEntity e = packRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("Checkov cloud pack not found"));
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
        packRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("CHECKOV_CLOUD_PACK_BOUND", actor, "CheckovCloudPack",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = packView(e);
        out.put("bound", true);
        out.put("cue", "Checkov / Bridgecrew pack bound to local application");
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

        if (packsFor(tenantId).isEmpty() || forceSeed) {
            syncPacks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (policiesFor(tenantId).isEmpty() || forceSeed) {
            syncPolicies(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        int would = 0;

        for (CheckovCloudPackEntity pack : packsFor(tenantId)) {
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("packId", pack.getId().toString());
            row.put("remoteId", pack.getRemoteId());
            row.put("name", pack.getName());
            row.put("frameworks", parseJsonList(pack.getFrameworksJson()));

            if (dryRun) {
                would++;
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }

            try {
                IacRulesetEntity local = upsertLocalRuleset(tenantId, pack, actor);
                pack.setLocalRulesetId(local.getId());
                pack.setLastPulledAt(Instant.now());
                pack.setUpdatedAt(Instant.now());
                packRepository.save(pack);
                pulled++;
                row.put("localRulesetId", local.getId().toString());
                row.put("pulled", true);

                if (bindApps && pack.getApplicationId() != null) {
                    Map<String, Object> bindBody = new LinkedHashMap<>();
                    bindBody.put("rulesetIds", List.of(local.getId().toString()));
                    bindBody.put("mode", "APPEND");
                    Map<String, Object> bindResult = iacRulesetService.bind(
                            pack.getApplicationId(), bindBody, tenantId, actor);
                    row.put("appBind", bindResult.get("cue"));
                    row.put("applicationId", pack.getApplicationId().toString());
                    bound++;
                }
            } catch (Exception ex) {
                row.put("error", ex.getMessage());
            }
            results.add(row);
        }

        recordRun(tenantId, "pull-mapped", dryRun, 0, dryRun ? 0 : pulled, dryRun ? 0 : bound, null, actor);
        auditService.record("CHECKOV_CLOUD_PULL_MAPPED", actor, "CheckovCloudPack", null,
                "pulled=" + pulled + " bound=" + bound + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("considered", results.size());
        out.put("pulled", dryRun ? 0 : pulled);
        out.put("bound", dryRun ? 0 : bound);
        out.put("wouldPull", dryRun ? would : 0);
        out.put("items", results);
        out.put("cue", dryRun
                ? "Pull-mapped dry-run — set dryRun:false to upsert local IaC rulesets"
                : "Pulled Checkov / Bridgecrew packs into local IaC rulesets (Wave 101)");
        return out;
    }

    private IacRulesetEntity upsertLocalRuleset(UUID tenantId, CheckovCloudPackEntity pack, String actor) {
        IacRulesetEntity e = (tenantId == null
                ? localRulesetRepository.findByExternalId(pack.getRemoteId())
                : localRulesetRepository.findByTenantIdAndExternalId(tenantId, pack.getRemoteId()))
                .orElseGet(IacRulesetEntity::new);
        boolean created = e.getId() == null;
        if (created) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setCreatedBy(actor == null ? "checkov-cloud-sync" : actor);
            e.setBundled(false);
        }
        e.setTenantId(tenantId);
        e.setName(pack.getName());
        e.setDescription(pack.getDescription() == null
                ? "Pulled from Bridgecrew/Checkov " + pack.getRemoteId()
                : pack.getDescription());
        e.setEngine(pack.getEngine() == null ? "CHECKOV" : pack.getEngine());
        e.setFrameworksJson(pack.getFrameworksJson() == null ? "[]" : pack.getFrameworksJson());
        e.setSeverity(pack.getSeverity());
        e.setSoftFail(pack.isSoftFail());
        e.setChecksJson(collectCheckIds(pack.getId()));
        e.setEnabled(true);
        e.setExternalId(pack.getRemoteId());
        e.setSource("BRIDGECREW");
        e.setUpdatedAt(Instant.now());
        return localRulesetRepository.save(e);
    }

    private String collectCheckIds(UUID packId) {
        List<String> checks = new ArrayList<>();
        for (CheckovCloudPolicyEntity p : policyRepository.findByPackIdOrderByNameAsc(packId)) {
            if (p.getCheckId() != null && !p.getCheckId().isBlank()) {
                checks.add(p.getCheckId());
            } else if (p.getRemoteId() != null) {
                checks.add(p.getRemoteId());
            }
        }
        try {
            return mapper.writeValueAsString(checks);
        } catch (Exception ex) {
            return "[]";
        }
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "checkov-cloud-pack" : name.trim();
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
        app.setOwners("checkov-cloud-sync");
        return applicationRepository.save(app);
    }

    private List<CheckovCloudPackEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByNameAsc();
        List<CheckovCloudPackEntity> t = packRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByNameAsc();
    }

    private List<CheckovCloudPolicyEntity> policiesFor(UUID tenantId) {
        if (tenantId == null) return policyRepository.findAllByOrderByNameAsc();
        List<CheckovCloudPolicyEntity> t = policyRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return policyRepository.findAllByOrderByNameAsc();
    }

    private CheckovCloudPackEntity upsertPack(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        CheckovCloudPackEntity e = (tenantId == null
                ? packRepository.findByRemoteId(remoteId)
                : packRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(CheckovCloudPackEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setEngine(c.get("engine") == null ? "CHECKOV" : String.valueOf(c.get("engine")));
        e.setFrameworksJson(toJsonArray(c.get("frameworks")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")));
        e.setSoftFail(c.get("softFail") != null && Boolean.parseBoolean(String.valueOf(c.get("softFail"))));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return packRepository.save(e);
    }

    private CheckovCloudPolicyEntity upsertPolicy(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        CheckovCloudPolicyEntity e = (tenantId == null
                ? policyRepository.findByRemoteId(remoteId)
                : policyRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(CheckovCloudPolicyEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setCheckId(c.get("checkId") == null ? remoteId : String.valueOf(c.get("checkId")));
        e.setFramework(c.get("framework") == null ? null : String.valueOf(c.get("framework")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")));
        if (c.get("packRemoteId") != null) {
            String prid = String.valueOf(c.get("packRemoteId"));
            CheckovCloudPackEntity pack = (tenantId == null
                    ? packRepository.findByRemoteId(prid)
                    : packRepository.findByTenantIdAndRemoteId(tenantId, prid))
                    .orElse(null);
            if (pack != null) e.setPackId(pack.getId());
        }
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return policyRepository.save(e);
    }

    private List<Map<String, Object>> seedPacks(int limit) {
        Object[][] rows = {
                {"bc-pack-tf-cis", "Terraform CIS", "terraform-cis", "CHECKOV",
                        List.of("terraform"), "MEDIUM", false},
                {"bc-pack-k8s-cis", "Kubernetes CIS", "kubernetes-cis", "CHECKOV",
                        List.of("kubernetes"), "HIGH", false},
                {"bc-pack-cfn-cis", "CloudFormation CIS", "cloudformation-cis", "CHECKOV",
                        List.of("cloudformation"), "MEDIUM", true},
                {"bc-pack-dockerfile", "Dockerfile CIS", "dockerfile-cis", "BOTH",
                        List.of("dockerfile"), "HIGH", false},
                {"bc-pack-secrets", "Secrets IaC", "secrets-iac", "CHECKOV",
                        List.of("terraform", "cloudformation", "kubernetes"), "CRITICAL", false},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("engine", r[3]);
            m.put("frameworks", r[4]);
            m.put("severity", r[5]);
            m.put("softFail", r[6]);
            m.put("description", "Seed Bridgecrew/Checkov pack " + r[1]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedPolicies(int limit) {
        Object[][] rows = {
                {"CKV_AWS_20", "S3 public ACL", "CKV_AWS_20", "terraform", "HIGH", "bc-pack-tf-cis"},
                {"CKV_AWS_21", "S3 versioning", "CKV_AWS_21", "terraform", "MEDIUM", "bc-pack-tf-cis"},
                {"CKV_K8S_10", "Privileged container", "CKV_K8S_10", "kubernetes", "CRITICAL", "bc-pack-k8s-cis"},
                {"CKV_K8S_11", "Capability NET_RAW", "CKV_K8S_11", "kubernetes", "HIGH", "bc-pack-k8s-cis"},
                {"CKV_AWS_18", "CFN logging", "CKV_AWS_18", "cloudformation", "MEDIUM", "bc-pack-cfn-cis"},
                {"CKV_DOCKER_2", "HEALTHCHECK", "CKV_DOCKER_2", "dockerfile", "LOW", "bc-pack-dockerfile"},
                {"CKV_SECRET_6", "Hardcoded password", "CKV_SECRET_6", "terraform", "CRITICAL", "bc-pack-secrets"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("checkId", r[2]);
            m.put("framework", r[3]);
            m.put("severity", r[4]);
            m.put("packRemoteId", r[5]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchPacks(String base, String token, int limit) throws Exception {
        String root = base.replaceAll("/+$", "");
        List<String> urls = List.of(
                root + "/api/v1/policies/packs",
                root + "/api/v2/policies",
                root + "/v1/policy-packs",
                root + "/bridgecrew/api/v1/policies"
        );
        Exception last = null;
        for (String url : urls) {
            try {
                HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                        .timeout(Duration.ofSeconds(30))
                        .header("Authorization", "Bearer " + token)
                        .header("x-api-key", token)
                        .header("Accept", "application/json")
                        .GET()
                        .build();
                HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
                if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                    throw new IllegalStateException("Bridgecrew " + resp.statusCode());
                }
                return parsePackArray(resp.body(), limit);
            } catch (Exception ex) {
                last = ex;
            }
        }
        throw last == null ? new IllegalStateException("Bridgecrew unreachable") : last;
    }

    private List<Map<String, Object>> fetchPolicies(String base, String token, int limit) throws Exception {
        String root = base.replaceAll("/+$", "");
        List<String> urls = List.of(
                root + "/api/v1/policies",
                root + "/api/v2/checks",
                root + "/v1/checks",
                root + "/bridgecrew/api/v1/checks"
        );
        Exception last = null;
        for (String url : urls) {
            try {
                HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                        .timeout(Duration.ofSeconds(30))
                        .header("Authorization", "Bearer " + token)
                        .header("x-api-key", token)
                        .header("Accept", "application/json")
                        .GET()
                        .build();
                HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
                if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                    throw new IllegalStateException("Bridgecrew " + resp.statusCode());
                }
                return parsePolicyArray(resp.body(), limit);
            } catch (Exception ex) {
                last = ex;
            }
        }
        throw last == null ? new IllegalStateException("Bridgecrew unreachable") : last;
    }

    private List<Map<String, Object>> parsePackArray(String body, int limit) throws Exception {
        JsonNode root = mapper.readTree(body);
        JsonNode arr = root.isArray() ? root : root.path("packs");
        if (!arr.isArray()) arr = root.path("policies");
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
            m.put("engine", text(n, "engine", "CHECKOV"));
            m.put("frameworks", stringList(n.path("frameworks").isMissingNode()
                    ? n.path("framework") : n.path("frameworks")));
            m.put("severity", text(n, "severity", null));
            m.put("softFail", n.path("soft_fail").asBoolean(n.path("softFail").asBoolean(false)));
            m.put("description", text(n, "description", null));
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> parsePolicyArray(String body, int limit) throws Exception {
        JsonNode root = mapper.readTree(body);
        JsonNode arr = root.isArray() ? root : root.path("policies");
        if (!arr.isArray()) arr = root.path("checks");
        if (!arr.isArray()) arr = root.path("data");
        if (!arr.isArray()) arr = root.path("items");
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            String id = text(n, "id", text(n, "check_id", text(n, "checkId", "")));
            if (id == null || id.isBlank()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", id);
            m.put("name", text(n, "name", text(n, "title", id)));
            m.put("checkId", text(n, "check_id", text(n, "checkId", id)));
            m.put("framework", text(n, "framework", text(n, "provider", null)));
            m.put("severity", text(n, "severity", null));
            String pack = text(n, "pack_id", text(n, "packId", text(n, "policy_pack", null)));
            if (pack != null) m.put("packRemoteId", pack);
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int pulled, int bound, String detail, String actor) {
        CheckovCloudSyncRunEntity r = new CheckovCloudSyncRunEntity();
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
        List<CheckovCloudSyncRunEntity> rows = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CheckovCloudSyncRunEntity r : rows) {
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

    private Map<String, Object> packView(CheckovCloudPackEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("description", e.getDescription());
        m.put("engine", e.getEngine());
        m.put("frameworks", parseJsonList(e.getFrameworksJson()));
        m.put("severity", e.getSeverity());
        m.put("softFail", e.isSoftFail());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("localRulesetId", e.getLocalRulesetId() == null ? null : e.getLocalRulesetId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("pulled", e.getLocalRulesetId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> policyView(CheckovCloudPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("checkId", e.getCheckId());
        m.put("framework", e.getFramework());
        m.put("severity", e.getSeverity());
        m.put("packId", e.getPackId() == null ? null : e.getPackId().toString());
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
        } else if (node != null && node.isTextual()) {
            out.add(node.asText());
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
