package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.CosignKeyEntity;
import com.vulnscan.core.entity.CosignKeyCacheEntity;
import com.vulnscan.core.entity.CosignTrustPolicyEntity;
import com.vulnscan.core.entity.CosignSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.CosignKeyRepository;
import com.vulnscan.core.repository.CosignKeyCacheRepository;
import com.vulnscan.core.repository.CosignTrustPolicyRepository;
import com.vulnscan.core.repository.CosignSyncRunRepository;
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
 * Wave 115 — Cosign trust-policy / key catalog sync lite.
 * Benchmark + bind + pull into local cache — not Cosign/Sigstore reference verifier (Rekor/Fulcio/TUF).
 */
@Service
public class CosignCatalogSyncService {

    private static final String DEFAULT_RELEASES_URL =
            "https://api.github.com/repos/sigstore/cosign/releases/latest";

    private final CosignTrustPolicyRepository policyRepository;
    private final CosignKeyRepository keyRepository;
    private final CosignKeyCacheRepository cacheRepository;
    private final CosignSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public CosignCatalogSyncService(CosignTrustPolicyRepository policyRepository,
                                     CosignKeyRepository keyRepository,
                                     CosignKeyCacheRepository cacheRepository,
                                     CosignSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.policyRepository = policyRepository;
        this.keyRepository = keyRepository;
        this.cacheRepository = cacheRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPolicies(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CosignTrustPolicyEntity e : policiesFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + e.getPolicyType() + " "
                        + nullToEmpty(e.getPolicyUrl())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(policyView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Cosign key catalog — sync/bind/pull-mapped (Wave 115)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listKeys(UUID tenantId, String q, UUID policyId,
                                              String tags, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String eco = tags == null || tags.isBlank() ? null : tags.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CosignKeyEntity e : keysFor(tenantId)) {
            if (policyId != null && (e.getPolicyId() == null || !policyId.equals(e.getPolicyId()))) continue;
            if (eco != null && (e.getTags() == null
                    || !e.getTags().toLowerCase(Locale.ROOT).contains(eco))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getKeyId() + " " + nullToEmpty(e.getIdentity()) + " "
                        + nullToEmpty(e.getTitle()) + " " + nullToEmpty(e.getTags()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(keyView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Cosign key catalog entries (Wave 115)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CosignTrustPolicyEntity> policies = policiesFor(tenantId);
        List<CosignKeyEntity> keys = keysFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (CosignTrustPolicyEntity e : policies) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policies", policies.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, policies.size() - bound));
        out.put("pulled", pulled);
        out.put("keys", keys.size());
        out.put("seedSource", policyRepository.countBySource("SEED") + keyRepository.countBySource("SEED"));
        out.put("liveSource", policyRepository.countBySource("LIVE") + keyRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Cosign trust policy summary (Wave 115)");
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

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && !properties.isAirGap()) {
            mode = "policies-live";
            try {
                candidates.addAll(fetchLivePolicies(limit));
            } catch (Exception ex) {
                mode = "policies-seed(live-failed)";
                candidates.addAll(seedPolicies(limit));
            }
            if (candidates.isEmpty()) {
                mode = "policies-seed(live-empty)";
                candidates.addAll(seedPolicies(limit));
            }
        } else {
            mode = forceSeed ? "policies-forceSeed" : "policies-seed(air-gap)";
            candidates.addAll(seedPolicies(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(policyView(upsertPolicy(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("COSIGN_POLICY_SYNC", actor, "CosignTrustPolicy", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Cosign trust policy sync dry-run — set dryRun:false; forceSeed for lab"
                : "Cosign trust policys synced (not Cosign/Sigstore reference verifier (Rekor/Fulcio/TUF))");
        return out;
    }

    @Transactional
    public Map<String, Object> syncKeys(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        if (policiesFor(tenantId).isEmpty() || forceSeed) {
            syncPolicies(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedKeys(limit);
        String mode = forceSeed ? "keys-forceSeed"
                : (properties.isAirGap() ? "keys-seed(air-gap)" : "keys-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(keyView(upsertKey(tenantId, c, "SEED")));
            }
            refreshPolicyCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("COSIGN_KEY_SYNC", actor, "CosignKey", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Cosign key sync dry-run — set dryRun:false; forceSeed for lab"
                : "Cosign keys synced (catalog subset; not Cosign/Sigstore reference verifier (Rekor/Fulcio/TUF))");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID mirrorId, Map<String, Object> body, UUID tenantId, String actor) {
        CosignTrustPolicyEntity e = policyRepository.findById(mirrorId)
                .orElseThrow(() -> new IllegalArgumentException("Cosign trust policy not found"));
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
            applicationId = findOrCreateApp("cosign-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        policyRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("COSIGN_POLICY_BOUND", actor, "CosignTrustPolicy",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = policyView(e);
        out.put("bound", true);
        out.put("cue", "Cosign trust policy bound to local application");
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

        if (policiesFor(tenantId).isEmpty() || forceSeed) {
            syncPolicies(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (keysFor(tenantId).isEmpty() || forceSeed) {
            syncKeys(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String dbVersion = policiesFor(tenantId).stream()
                .map(CosignTrustPolicyEntity::getPolicyVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (CosignKeyEntity e : keysFor(tenantId)) {
            if (results.size() >= limit) break;
            String pkg = e.getIdentity() == null ? "" : e.getIdentity();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("keyId", e.getKeyId());
            row.put("identity", pkg.isEmpty() ? null : pkg);
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            CosignKeyCacheEntity cache = cacheRepository.findByKeyIdAndIdentity(e.getKeyId(), pkg)
                    .orElseGet(CosignKeyCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setKeyId(e.getKeyId());
                cache.setIdentity(pkg);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVersion(e.getVersion());
            cache.setTitle(e.getTitle());
            cache.setPolicyVersion(dbVersion);
            cache.setSource(e.getSource());
            cache.setFetchedAt(now);
            cache.setExpiresAt(now.plus(Duration.ofDays(7)));
            cache.setUpdatedAt(now);
            cacheRepository.save(cache);
            pulled++;
            row.put("pulled", true);
            row.put("cacheId", cache.getId().toString());
            results.add(row);

            if (e.getPolicyId() != null) {
                policyRepository.findById(e.getPolicyId()).ifPresent(cfg -> {
                    cfg.setLastPulledAt(now);
                    cfg.setUpdatedAt(now);
                    policyRepository.save(cfg);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (CosignTrustPolicyEntity catalog : policiesFor(tenantId)) {
                if (catalog.getApplicationId() == null) {
                    catalog.setApplicationId(findOrCreateApp("cosign-" + catalog.getSlug(), tenantId).getId());
                    catalog.setUpdatedAt(now);
                    policyRepository.save(catalog);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("COSIGN_PULL_MAPPED", actor, "CosignKey", null,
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
                ? "Would pull Cosign keys into cosign_key_cache"
                : "Pulled Cosign keys into local cache (not Cosign/Sigstore reference verifier (Rekor/Fulcio/TUF))");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 115). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String keyId, String identity) {
        if (keyId == null || keyId.isBlank()) {
            return Map.of("found", false, "cue", "keyId required");
        }
        String flt = identity == null ? "" : identity;
        List<CosignKeyCacheEntity> rows = flt.isBlank()
                ? cacheRepository.findByKeyId(keyId)
                : cacheRepository.findByKeyIdAndIdentity(keyId, flt)
                        .map(List::of).orElseGet(List::of);
        if (rows.isEmpty()) {
            rows = cacheRepository.findByKeyId(keyId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (CosignKeyCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("keyId", c.getKeyId());
            m.put("identity", c.getIdentity() == null || c.getIdentity().isBlank()
                    ? null : c.getIdentity());
            m.put("tags", c.getTags());
            m.put("severity", c.getSeverity());
            m.put("version", c.getVersion());
            m.put("title", c.getTitle());
            m.put("policyVersion", c.getPolicyVersion());
            m.put("source", c.getSource());
            m.put("fetchedAt", c.getFetchedAt() == null ? null : c.getFetchedAt().toString());
            m.put("expiresAt", c.getExpiresAt() == null ? null : c.getExpiresAt().toString());
            items.add(m);
        }
        out.put("items", items);
        out.put("cue", "Cosign key cache lookup (Wave 115)");
        return out;
    }

    private List<Map<String, Object>> fetchLivePolicies(int limit) throws Exception {
        String url = env("COSIGN_RELEASES_URL");
        if (url == null) url = env("VULNSCAN_COSIGN_URL");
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
            throw new IllegalStateException("Cosign releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        String tag = root.path("tag_name").asText("latest");
        String published = root.path("published_at").asText(null);

        List<Map<String, Object>> out = new ArrayList<>();
                                Object[][] base = {
                {"pol-keyless-gha", "Cosign keyless GitHub Actions", "cosign-keyless-gha", "KEYLESS",
                        "https://github.com/sigstore/cosign",
                        "Official sigstore/cosign keyless GHA trust policy"},
                {"pol-pubkey-prod", "Cosign pubkey production", "cosign-pubkey-prod", "PUBKEY",
                        "https://github.com/sigstore/cosign",
                        "Cosign pubkey production trust policy cue"},
                {"pol-keyless-fulcio", "Cosign keyless Fulcio", "cosign-keyless-fulcio", "KEYLESS",
                        "https://github.com/sigstore/cosign",
                        "Cosign keyless Fulcio trust policy cue"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("policyType", r[3]);
            m.put("policyUrl", r[4]);
            m.put("policyVersion", tag);
            m.put("description", r[5] + (published == null ? "" : " · published " + published));
            out.add(m);
        }
        return out;
    }

    private CosignTrustPolicyEntity upsertPolicy(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        CosignTrustPolicyEntity e = (tenantId == null
                ? policyRepository.findByRemoteId(remoteId)
                : policyRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(CosignTrustPolicyEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setPolicyType(String.valueOf(c.getOrDefault("policyType", "DEFAULT")));
        e.setPolicyUrl(c.get("policyUrl") == null ? null : String.valueOf(c.get("policyUrl")));
        e.setPolicyVersion(c.get("policyVersion") == null ? null : String.valueOf(c.get("policyVersion")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return policyRepository.save(e);
    }

    private CosignKeyEntity upsertKey(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        CosignKeyEntity e = (tenantId == null
                ? keyRepository.findByRemoteId(remoteId)
                : keyRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(CosignKeyEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setKeyId(String.valueOf(c.get("keyId")));
        e.setIdentity(c.get("identity") == null ? null : String.valueOf(c.get("identity")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String catalogRemote = c.get("policyRemoteId") == null
                ? "pol-keyless-gha" : String.valueOf(c.get("policyRemoteId"));
        UUID configId = (tenantId == null
                ? policyRepository.findByRemoteId(catalogRemote)
                : policyRepository.findByTenantIdAndRemoteId(tenantId, catalogRemote))
                .map(CosignTrustPolicyEntity::getId).orElse(null);
        e.setPolicyId(configId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return keyRepository.save(e);
    }

    private void refreshPolicyCounts(UUID tenantId) {
        for (CosignTrustPolicyEntity catalog : policiesFor(tenantId)) {
            catalog.setKeyCount((int) keyRepository.countByPolicyId(catalog.getId()));
            catalog.setUpdatedAt(Instant.now());
            policyRepository.save(catalog);
        }
    }

    private List<Map<String, Object>> seedPolicies(int limit) {
        Object[][] rows = {
                {"pol-keyless-gha", "Cosign keyless GitHub Actions", "cosign-keyless-gha", "KEYLESS",
                        "https://github.com/sigstore/cosign", "2.x-seed",
                        "Official sigstore/cosign keyless GHA trust policy (seed)"},
                {"pol-pubkey-prod", "Cosign pubkey production", "cosign-pubkey-prod", "PUBKEY",
                        "https://github.com/sigstore/cosign", "2.x-seed",
                        "Cosign pubkey production trust policy cue (seed)"},
                {"pol-keyless-fulcio", "Cosign keyless Fulcio", "cosign-keyless-fulcio", "KEYLESS",
                        "https://github.com/sigstore/cosign", "2.x-seed",
                        "Cosign keyless Fulcio trust policy cue (seed)"},
                {"pol-offline", "Cosign offline air-gap trust pack", "cosign-offline", "OFFLINE",
                        "file://cosign-trust.json", "airgap-seed",
                        "Air-gap Cosign trust-policy / key pack"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("policyType", r[3]);
            m.put("policyUrl", r[4]);
            m.put("policyVersion", r[5]);
            m.put("description", r[6]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedKeys(int limit) {
        Object[][] rows = {
                {"key-gha-oidc", "gha-oidc-identity", "https://github.com/acme/app/.github/workflows/release.yml@refs/tags/*",
                        "keyless,gha,oidc", "CRITICAL", "2.x",
                        "GitHub Actions OIDC identity for release workflow", "pol-keyless-gha"},
                {"key-gha-issuer", "gha-token-issuer", "https://token.actions.githubusercontent.com",
                        "keyless,gha,issuer", "HIGH", "2.x",
                        "GitHub Actions OIDC issuer URL", "pol-keyless-gha"},
                {"key-prod-pub", "prod-signing-pubkey", "file://cosign.pub",
                        "pubkey,prod", "CRITICAL", "2.x",
                        "Production cosign.pub signing key", "pol-pubkey-prod"},
                {"key-staging-pub", "staging-signing-pubkey", "file://cosign-staging.pub",
                        "pubkey,staging", "HIGH", "2.x",
                        "Staging cosign public key", "pol-pubkey-prod"},
                {"key-fulcio-subj", "fulcio-email-identity", "release@acme.example",
                        "keyless,fulcio,email", "HIGH", "2.x",
                        "Fulcio certificate email identity", "pol-keyless-fulcio"},
                {"key-fulcio-issuer", "fulcio-oidc-issuer", "https://oauth2.sigstore.dev/auth",
                        "keyless,fulcio,issuer", "MEDIUM", "2.x",
                        "Sigstore Fulcio OIDC issuer", "pol-keyless-fulcio"},
                {"key-rekor-cue", "rekor-public-instance", "https://rekor.sigstore.dev",
                        "rekor,transparency", "MEDIUM", "2.x",
                        "Public Rekor instance cue (not inclusion proof)", "pol-keyless-fulcio"},
                {"key-offline-pub", "airgap-signing-pubkey", "file://airgap-cosign.pub",
                        "pubkey,offline", "INFO", "airgap",
                        "Air-gap cosign public key pack", "pol-offline"},
        };
                List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("keyId", r[1]);
            m.put("identity", r[2]);
            m.put("tags", r[3]);
            m.put("severity", r[4]);
            m.put("version", r[5]);
            m.put("title", r[6]);
            m.put("policyRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "cosign" : name.trim();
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
        app.setOwners("cosign-sync");
        return applicationRepository.save(app);
    }

    private List<CosignTrustPolicyEntity> policiesFor(UUID tenantId) {
        if (tenantId == null) return policyRepository.findAllByOrderByNameAsc();
        List<CosignTrustPolicyEntity> t = policyRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return policyRepository.findAllByOrderByNameAsc();
    }

    private List<CosignKeyEntity> keysFor(UUID tenantId) {
        if (tenantId == null) return keyRepository.findAllByOrderByKeyIdAsc();
        List<CosignKeyEntity> t = keyRepository.findByTenantIdOrderByKeyIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return keyRepository.findAllByOrderByKeyIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CosignSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CosignSyncRunEntity r : runs) {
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
        CosignSyncRunEntity r = new CosignSyncRunEntity();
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

    private Map<String, Object> policyView(CosignTrustPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("policyType", e.getPolicyType());
        m.put("policyUrl", e.getPolicyUrl());
        m.put("policyVersion", e.getPolicyVersion());
        m.put("description", e.getDescription());
        m.put("keyCount", e.getKeyCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> keyView(CosignKeyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("keyId", e.getKeyId());
        m.put("identity", e.getIdentity());
        m.put("tags", e.getTags());
        m.put("severity", e.getSeverity());
        m.put("version", e.getVersion());
        m.put("title", e.getTitle());
        m.put("policyId", e.getPolicyId() == null ? null : e.getPolicyId().toString());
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
