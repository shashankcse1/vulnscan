package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.KyvernoPolicyEntity;
import com.vulnscan.core.entity.KyvernoPolicyCacheEntity;
import com.vulnscan.core.entity.KyvernoPolicyPackEntity;
import com.vulnscan.core.entity.KyvernoSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.KyvernoPolicyRepository;
import com.vulnscan.core.repository.KyvernoPolicyCacheRepository;
import com.vulnscan.core.repository.KyvernoPolicyPackRepository;
import com.vulnscan.core.repository.KyvernoSyncRunRepository;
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
 * Wave 121 — Kyverno / Gatekeeper policy-pack / policy catalog sync lite.
 * Benchmark + bind + pull into local cache — not Kyverno Enterprise / OPA Gatekeeper SaaS.
 */
@Service
public class KyvernoCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/kyverno/policies/releases/latest";

    private final KyvernoPolicyPackRepository packRepository;
    private final KyvernoPolicyRepository ruleRepository;
    private final KyvernoPolicyCacheRepository cacheRepository;
    private final KyvernoSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public KyvernoCatalogSyncService(KyvernoPolicyPackRepository packRepository,
                                     KyvernoPolicyRepository ruleRepository,
                                     KyvernoPolicyCacheRepository cacheRepository,
                                     KyvernoSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.packRepository = packRepository;
        this.ruleRepository = ruleRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPacks(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (KyvernoPolicyPackEntity e : packsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getPackType() + " "
                        + nullToEmpty(e.getPackUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(packView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Kyverno policy catalog — sync/bind/pull-mapped (Wave 121)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listRules(UUID tenantId, String q, UUID packId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (KyvernoPolicyEntity e : rulesFor(tenantId)) {
            if (packId != null && (e.getPackId() == null || !packId.equals(e.getPackId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getPolicyName() + " " + nullToEmpty(e.getKind()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(ruleView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Kyverno policy catalog entries (Wave 121)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<KyvernoPolicyPackEntity> packs = packsFor(tenantId);
        List<KyvernoPolicyEntity> rules = rulesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (KyvernoPolicyPackEntity e : packs) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packs", packs.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, packs.size() - bound));
        out.put("pulled", pulled);
        out.put("rules", rules.size());
        out.put("seedSource", packRepository.countBySource("SEED") + ruleRepository.countBySource("SEED"));
        out.put("liveSource", packRepository.countBySource("LIVE") + ruleRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Kyverno policy pack summary (Wave 121)");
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

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && !properties.isAirGap()) {
            mode = "packs-live";
            try {
                candidates.addAll(fetchLivePacks(limit));
            } catch (Exception ex) {
                mode = "packs-seed(live-failed)";
                candidates.addAll(seedPacks(limit));
            }
            if (candidates.isEmpty()) {
                mode = "packs-seed(live-empty)";
                candidates.addAll(seedPacks(limit));
            }
        } else {
            mode = forceSeed ? "packs-forceSeed" : "packs-seed(air-gap)";
            candidates.addAll(seedPacks(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(packView(upsertPack(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("KYVERNO_PACK_SYNC", actor, "KyvernoRulePack", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Kyverno policy pack sync dry-run — set dryRun:false; forceSeed for lab"
                : "Kyverno policy packs synced (not Kyverno Enterprise / OPA Gatekeeper SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncRules(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        if (packsFor(tenantId).isEmpty() || forceSeed) {
            syncPacks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedRules(limit);
        String mode = forceSeed ? "rules-forceSeed"
                : (properties.isAirGap() ? "rules-seed(air-gap)" : "rules-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(ruleView(upsertRule(tenantId, c, "SEED")));
            }
            refreshPackCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("KYVERNO_RULE_SYNC", actor, "KyvernoRule", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Kyverno rule sync dry-run — set dryRun:false; forceSeed for lab"
                : "Kyverno rules synced (catalog subset; not Kyverno Enterprise / OPA Gatekeeper SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        KyvernoPolicyPackEntity e = packRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("Kyverno policy pack not found"));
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
            applicationId = findOrCreateApp("kyverno-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        packRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("KYVERNO_PACK_BOUND", actor, "KyvernoRulePack",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = packView(e);
        out.put("bound", true);
        out.put("cue", "Kyverno policy pack bound to local application");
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

        if (packsFor(tenantId).isEmpty() || forceSeed) {
            syncPacks(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (rulesFor(tenantId).isEmpty() || forceSeed) {
            syncRules(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = packsFor(tenantId).stream()
                .map(KyvernoPolicyPackEntity::getPackVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (KyvernoPolicyEntity e : rulesFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getKind() == null ? "" : e.getKind();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("policyName", e.getPolicyName());
            row.put("kind", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            KyvernoPolicyCacheEntity cache = cacheRepository.findByPolicyNameAndKind(e.getPolicyName(), pkg)
                    .orElseGet(KyvernoPolicyCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setPolicyName(e.getPolicyName());
                cache.setKind(pkg);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVersion(e.getVersion());
            cache.setTitle(e.getTitle());
            cache.setPackVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getPackId() != null) {
                packRepository.findById(e.getPackId()).ifPresent(cfg -> {
                    cfg.setLastPulledAt(now);
                    cfg.setUpdatedAt(now);
                    packRepository.save(cfg);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (KyvernoPolicyPackEntity catalog : packsFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("kyverno-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    packRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("KYVERNO_PULL_MAPPED", actor, "KyvernoRule", null,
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
                ? "Would pull Kyverno rules into kyverno_policy_cache"
                : "Pulled Kyverno rules into local cache (not Kyverno Enterprise / OPA Gatekeeper SaaS)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 121). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String policyName, String kind) {
        if (policyName == null || policyName.isBlank()) {
            return Map.of("found", false, "cue", "policyName required");
        }
        String flt = kind == null ? "" : kind;
        List<KyvernoPolicyCacheEntity> rows = flt.isBlank()
                ? cacheRepository.findByPolicyName(policyName)
                : cacheRepository.findByPolicyNameAndKind(policyName, flt)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByPolicyName(policyName);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (KyvernoPolicyCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("policyName", c.getPolicyName());
            m.put("kind", c.getKind() == null || c.getKind().isBlank()
                    ? null : c.getKind());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("version", c.getVersion());
            m.put("title", c.getTitle());
            m.put("packVersion", c.getPackVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "Kyverno rule cache lookup (Wave 121)");
        return out;
    }

    private List<Map<String, Object>> fetchLivePacks(int limit) throws Exception {
        String url = env("KYVERNO_POLICIES_RELEASES_URL");
        if (url == null) url = env("GATEKEEPER_LIBRARY_URL");
        if (url == null) url = env("VULNSCAN_KYVERNO_URL");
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
            throw new IllegalStateException("Kyverno rules releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
                                Object[][] base = {
                {"pack-kyverno-default", "Kyverno pod-security pack", "kyverno-pss", "KYVERNO",
                        "https://github.com/kyverno/policies",
                        "Official kyverno/policies pod security pack"},
                {"pack-gatekeeper-lib", "Gatekeeper constraint library", "gatekeeper-lib", "GATEKEEPER",
                        "https://github.com/open-policy-agent/gatekeeper-library",
                        "OPA Gatekeeper constraint library cue"},
                {"pack-kyverno-best", "Kyverno best-practice pack", "kyverno-best", "KYVERNO",
                        "https://github.com/kyverno/policies",
                        "Kyverno best-practice ClusterPolicy pack cue"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("packType", r[3]);
            m.put("packUrl", r[4]);
            m.put("packVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private KyvernoPolicyPackEntity upsertPack(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        KyvernoPolicyPackEntity e = (tenantId == null
                ? packRepository.findByRemoteId(remoteId)
                : packRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(KyvernoPolicyPackEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setPackType(String.valueOf(c.getOrDefault("packType", "DEFAULT")));
        e.setPackUrl(c.get("packUrl") == null ? null : String.valueOf(c.get("packUrl")));
        e.setPackVersion(c.get("packVersion") == null ? null : String.valueOf(c.get("packVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return packRepository.save(e);
    }

    private KyvernoPolicyEntity upsertRule(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        KyvernoPolicyEntity e = (tenantId == null
                ? ruleRepository.findByRemoteId(remoteId)
                : ruleRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(KyvernoPolicyEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setPolicyName(String.valueOf(c.get("policyName")));
        e.setKind(c.get("kind") == null ? null : String.valueOf(c.get("kind")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String catalogRemote = c.get("packRemoteId") == null
                ? "pack-kyverno-default" : String.valueOf(c.get("packRemoteId"));
        UUID configId = (tenantId == null
                ? packRepository.findByRemoteId(catalogRemote)
                : packRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(KyvernoPolicyPackEntity::getId).orElse(null);
        e.setPackId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return ruleRepository.save(e);
    }

    private void refreshPackCounts(UUID tenantId) {
        for (KyvernoPolicyPackEntity catalog : packsFor(tenantId)) {
            catalog.setRuleCount((int) ruleRepository.countByPackId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            packRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedPacks(int limit) {
        Object[][] rows = {
                {"pack-kyverno-default", "Kyverno pod-security pack", "kyverno-pss", "KYVERNO",
                        "https://github.com/kyverno/policies", "1.x-seed",
                        "Kyverno Pod Security Standards pack (seed)"},
                {"pack-gatekeeper-lib", "Gatekeeper constraint library", "gatekeeper-lib", "GATEKEEPER",
                        "https://github.com/open-policy-agent/gatekeeper-library", "1.x-seed",
                        "Gatekeeper constraint templates pack (seed)"},
                {"pack-kyverno-best", "Kyverno best-practice pack", "kyverno-best", "KYVERNO",
                        "https://github.com/kyverno/policies", "1.x-seed",
                        "Kyverno best-practice ClusterPolicy pack (seed)"},
                {"pack-kyverno-offline", "Kyverno offline air-gap pack", "kyverno-offline", "OFFLINE",
                        "file://kyverno-policies.yaml", "airgap-seed",
                        "Air-gap Kyverno/Gatekeeper policy pack"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("packType", r[3]);
            m.put("packUrl", r[4]);
            m.put("packVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedRules(int limit) {
        Object[][] rows = {
                {"pol-disallow-priv", "disallow-privilege-escalation", "ClusterPolicy",
                        "kyverno,pss,baseline", "CRITICAL", "1.x",
                        "Disallow privilege escalation", "pack-kyverno-default"},
                {"pol-require-nonroot", "require-run-as-nonroot", "ClusterPolicy",
                        "kyverno,pss,restricted", "HIGH", "1.x",
                        "Require runAsNonRoot", "pack-kyverno-default"},
                {"pol-disallow-hostpath", "disallow-host-path", "ClusterPolicy",
                        "kyverno,pss,baseline", "HIGH", "1.x",
                        "Disallow hostPath volumes", "pack-kyverno-default"},
                {"pol-gk-ns-labels", "k8srequiredlabels", "ConstraintTemplate",
                        "gatekeeper,labels", "MEDIUM", "1.x",
                        "Require namespace labels (Gatekeeper)", "pack-gatekeeper-lib"},
                {"pol-gk-priv", "k8spsphostfilesystem", "Constraint",
                        "gatekeeper,psp", "CRITICAL", "1.x",
                        "Restrict host filesystem (Gatekeeper)", "pack-gatekeeper-lib"},
                {"pol-add-ns-quota", "add-network-policy", "ClusterPolicy",
                        "kyverno,best-practice", "MEDIUM", "1.x",
                        "Generate default NetworkPolicy", "pack-kyverno-best"},
                {"pol-block-latest", "disallow-latest-tag", "ClusterPolicy",
                        "kyverno,best-practice", "HIGH", "1.x",
                        "Disallow image tag latest", "pack-kyverno-best"},
                {"pol-offline", "airgap-require-requests", "ClusterPolicy",
                        "offline,lab", "INFO", "airgap",
                        "Air-gap catalog marker policy", "pack-kyverno-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("policyName", r[1]);
            m.put("kind", r[2]);
            m.put("tags", r[3]);
            m.put("severity", r[4]);
            m.put("version", r[5]);
            m.put("title", r[6]);
            m.put("packRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "kyverno" : name.trim();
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
        app.setOwners("kyverno-sync");
        return applicationRepository.save(app);
    }

    private List<KyvernoPolicyPackEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByNameAsc();
        List<KyvernoPolicyPackEntity> t = packRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByNameAsc();
    }

    private List<KyvernoPolicyEntity> rulesFor(UUID tenantId) {
        if (tenantId == null) return ruleRepository.findAllByOrderByPolicyNameAsc();
        List<KyvernoPolicyEntity> t = ruleRepository.findByTenantIdOrderByPolicyNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return ruleRepository.findAllByOrderByPolicyNameAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<KyvernoSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (KyvernoSyncRunEntity r : runs) {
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
        KyvernoSyncRunEntity r = new KyvernoSyncRunEntity();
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

    private Map<String, Object> packView(KyvernoPolicyPackEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("packType", e.getPackType());
        m.put("packUrl", e.getPackUrl());
        m.put("packVersion", e.getPackVersion());
        m.put("description", e.getDescription());
        m.put("ruleCount", e.getRuleCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> ruleView(KyvernoPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("policyName", e.getPolicyName());
        m.put("kind", e.getKind());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("version", e.getVersion());
        m.put("title", e.getTitle());
        m.put("packId", e.getPackId() == null ? null : e.getPackId().toString());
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
