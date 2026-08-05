package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.TerrascanPolicyCacheEntity;
import com.vulnscan.core.entity.TerrascanPolicyEntity;
import com.vulnscan.core.entity.TerrascanPolicyPackEntity;
import com.vulnscan.core.entity.TerrascanSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.TerrascanPolicyCacheRepository;
import com.vulnscan.core.repository.TerrascanPolicyPackRepository;
import com.vulnscan.core.repository.TerrascanPolicyRepository;
import com.vulnscan.core.repository.TerrascanSyncRunRepository;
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
 * Wave 124 — Terrascan / tfsec IaC policy catalog sync lite.
 * Catalog + bind + pull into local cache — not Accurics/Tenable Terrascan SaaS / Aqua tfsec Cloud.
 */
@Service
public class TerrascanCatalogSyncService {

    private static final String DEFAULT_TERRASCAN_RELEASES_URL =
            "https://api.github.com/repos/tenable/terrascan/releases/latest";
    private static final String DEFAULT_TFSEC_RELEASES_URL =
            "https://api.github.com/repos/aquasecurity/tfsec/releases/latest";
    private static final Pattern TERRASCAN_POLICY = Pattern.compile(
            "AWS\\.[A-Za-z0-9.]+\\.(?:High|Medium|Low|Info)\\.\\d{4}|K8S\\.[A-Za-z0-9.]+\\.(?:High|Medium|Low|Info)\\.\\d{4}",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern TFSEC_AWS_CODE = Pattern.compile("AWS\\d{3}", Pattern.CASE_INSENSITIVE);
    private static final Pattern TFSEC_SLUG = Pattern.compile("aws-[a-z0-9-]+", Pattern.CASE_INSENSITIVE);

    private final TerrascanPolicyPackRepository packRepository;
    private final TerrascanPolicyRepository policyRepository;
    private final TerrascanPolicyCacheRepository cacheRepository;
    private final TerrascanSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public TerrascanCatalogSyncService(TerrascanPolicyPackRepository packRepository,
                                       TerrascanPolicyRepository policyRepository,
                                       TerrascanPolicyCacheRepository cacheRepository,
                                       TerrascanSyncRunRepository syncRunRepository,
                                       ApplicationRepository applicationRepository,
                                       VulnScanProperties properties,
                                       AuditService auditService) {
        this.packRepository = packRepository;
        this.policyRepository = policyRepository;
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
        for (TerrascanPolicyPackEntity e : packsFor(tenantId)) {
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
        out.put("cue", "Terrascan/tfsec policy pack catalog — sync/bind/pull-mapped (Wave 124)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPolicies(UUID tenantId, String q, UUID packId,
                                           String category, String severity, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String catFilter = category == null || category.isBlank() ? null : category.trim().toLowerCase(Locale.ROOT);
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (TerrascanPolicyEntity e : policiesFor(tenantId)) {
            if (packId != null && (e.getPackId() == null || !packId.equals(e.getPackId()))) continue;
            if (catFilter != null && (e.getCategory() == null
                    || !e.getCategory().toLowerCase(Locale.ROOT).contains(catFilter))) continue;
            if (sev != null && (e.getSeverity() == null
                    || !sev.equals(e.getSeverity().toUpperCase(Locale.ROOT)))) continue;
            if (needle != null) {
                String hay = (e.getPolicyId() + " " + nullToEmpty(e.getTitle()) + " "
                        + nullToEmpty(e.getTags()) + " " + nullToEmpty(e.getCategory())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(policyView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Terrascan/tfsec policy catalog entries (Wave 124)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<TerrascanPolicyPackEntity> packs = packsFor(tenantId);
        List<TerrascanPolicyEntity> policies = policiesFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        for (TerrascanPolicyPackEntity e : packs) {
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
        out.put("policies", policies.size());
        out.put("seedSource", packRepository.countBySource("SEED") + policyRepository.countBySource("SEED"));
        out.put("liveSource", packRepository.countBySource("LIVE") + policyRepository.countBySource("LIVE"));
        out.put("localCache", cacheRepository.count());
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "Terrascan/tfsec catalog summary (Wave 124)");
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
        auditService.record("TERRASCAN_PACK_SYNC", actor, "TerrascanPolicyPack", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Terrascan pack sync dry-run — set dryRun:false; forceSeed for lab"
                : "Terrascan/tfsec packs synced (not Accurics/Tenable Terrascan SaaS / Aqua tfsec Cloud)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncPolicies(Map<String, Object> body, UUID tenantId, String actor) {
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

        List<Map<String, Object>> candidates = seedPolicies(limit);
        String mode = forceSeed ? "policies-forceSeed"
                : (properties.isAirGap() ? "policies-seed(air-gap)" : "policies-seed");

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(policyView(upsertPolicy(tenantId, c, "SEED")));
            }
            refreshPackCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("TERRASCAN_POLICY_SYNC", actor, "TerrascanPolicy", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates.subList(0, Math.min(20, candidates.size())) : upserted);
        out.put("cue", dryRun
                ? "Terrascan policy sync dry-run — set dryRun:false; forceSeed for lab"
                : "Terrascan/tfsec policies synced (catalog subset; not full policy blob)");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID packId, Map<String, Object> body, UUID tenantId, String actor) {
        TerrascanPolicyPackEntity e = packRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("Terrascan policy pack not found"));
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
            applicationId = findOrCreateApp("terrascan-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        packRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("TERRASCAN_PACK_BOUND", actor, "TerrascanPolicyPack",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = packView(e);
        out.put("bound", true);
        out.put("cue", "Terrascan policy pack bound to local application");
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
        if (policiesFor(tenantId).isEmpty() || forceSeed) {
            syncPolicies(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();
        String packVersion = packsFor(tenantId).stream()
                .map(TerrascanPolicyPackEntity::getPackVersion)
                .filter(v -> v != null && !v.isBlank())
                .findFirst().orElse("seed");

        for (TerrascanPolicyEntity e : policiesFor(tenantId)) {
            if (results.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("policyId", e.getPolicyId());
            row.put("category", e.getCategory());
            row.put("severity", e.getSeverity());
            if (dryRun) {
                row.put("wouldPull", true);
                results.add(row);
                continue;
            }
            String cat = e.getCategory() == null ? "" : e.getCategory();
            TerrascanPolicyCacheEntity cache = cacheRepository
                    .findByPolicyIdAndCategory(e.getPolicyId(), cat)
                    .orElseGet(TerrascanPolicyCacheEntity::new);
            if (cache.getId() == null) {
                cache.setId(UUID.randomUUID());
                cache.setCreatedAt(now);
                cache.setPolicyId(e.getPolicyId());
                cache.setCategory(cat);
            }
            cache.setTags(e.getTags());
            cache.setSeverity(e.getSeverity());
            cache.setVersion(e.getVersion());
            cache.setTitle(e.getTitle());
            cache.setPackVersion(packVersion);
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
                packRepository.findById(e.getPackId()).ifPresent(pack -> {
                    pack.setLastPulledAt(now);
                    pack.setUpdatedAt(now);
                    packRepository.save(pack);
                });
            }
        }
        if (!dryRun && bindApps) {
            for (TerrascanPolicyPackEntity pack : packsFor(tenantId)) {
                if (pack.getApplicationId() == null) {
                    pack.setApplicationId(findOrCreateApp("terrascan-" + pack.getSlug(), tenantId).getId());
                    pack.setUpdatedAt(now);
                    packRepository.save(pack);
                    bound++;
                }
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("TERRASCAN_PULL_MAPPED", actor, "TerrascanPolicy", null,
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
                ? "Would pull Terrascan/tfsec policies into terrascan_policy_cache"
                : "Pulled Terrascan/tfsec policies into local cache (not Accurics/Tenable Terrascan SaaS / Aqua tfsec Cloud)");
        return out;
    }

    /** Lookup for scanners / air-gap status (Wave 124). */
    @Transactional(readOnly = true)
    public Map<String, Object> lookup(String policyId, String category) {
        if (policyId == null || policyId.isBlank()) {
            return Map.of("found", false, "cue", "policyId required");
        }
        String normalized = policyId.trim();
        String cat = category == null ? "" : category.trim();
        List<TerrascanPolicyCacheEntity> rows = new ArrayList<>();
        if (!cat.isBlank()) {
            cacheRepository.findByPolicyIdAndCategory(normalized, cat).ifPresent(rows::add);
        }
        if (rows.isEmpty()) {
            rows.addAll(cacheRepository.findByPolicyId(normalized));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !rows.isEmpty());
        out.put("count", rows.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (TerrascanPolicyCacheEntity c : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("policyId", c.getPolicyId());
            m.put("category", c.getCategory());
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
        out.put("cue", "Terrascan/tfsec policy cache lookup (Wave 124)");
        return out;
    }

    /**
     * Resolve a Terrascan / tfsec policy id from Checkov / IaC finding text
     * (CKV_AWS_* map, AWS.S3.* / aws-s3-* patterns).
     */
    public String resolvePolicyId(String text) {
        if (text == null || text.isBlank()) return null;
        String mapped = mapCheckovAws(text.trim());
        if (mapped != null) return mapped;
        Matcher terrascan = TERRASCAN_POLICY.matcher(text);
        if (terrascan.find()) return terrascan.group().toUpperCase(Locale.ROOT);
        Matcher tfsecCode = TFSEC_AWS_CODE.matcher(text);
        if (tfsecCode.find()) return tfsecCode.group().toUpperCase(Locale.ROOT);
        Matcher tfsecSlug = TFSEC_SLUG.matcher(text.toLowerCase(Locale.ROOT));
        if (tfsecSlug.find()) return tfsecSlug.group();
        String lower = text.toLowerCase(Locale.ROOT);
        if (lower.contains("terraform") || lower.contains("aws") || lower.contains("s3")
                || lower.contains("iam") || lower.contains("ckv_aws")) {
            if (lower.contains("s3") && (lower.contains("encrypt") || lower.contains("kms"))) {
                return "AWS.S3.DS.High.1043";
            }
            if (lower.contains("s3") && (lower.contains("public") || lower.contains("acl"))) {
                return "AWS.S3.Network.High.1040";
            }
            if (lower.contains("iam") && (lower.contains("wildcard") || lower.contains("*"))) {
                return "AWS.IAM.High.0041";
            }
            if (lower.contains("versioning")) {
                return "AWS001";
            }
            if (lower.contains("privileged") || lower.contains("container")) {
                return "K8S.PSP.High.0001";
            }
        }
        return null;
    }

    private static String mapCheckovAws(String checkId) {
        if (checkId == null) return null;
        String upper = checkId.toUpperCase(Locale.ROOT);
        return switch (upper) {
            case "CKV_AWS_18" -> "AWS001";
            case "CKV_AWS_19" -> "AWS.S3.DS.High.1043";
            case "CKV_AWS_20" -> "AWS.S3.Network.High.1040";
            case "CKV_AWS_21" -> "AWS.IAM.High.0041";
            case "CKV_AWS_1" -> "AWS088";
            case "CKV_AWS_145" -> "aws-s3-enable-versioning";
            case "CKV_K8S_16" -> "K8S.PSP.High.0001";
            case "CKV_K8S_28" -> "K8S.KubeSystem.High.0007";
            default -> {
                if (upper.startsWith("CKV_AWS_")) yield null;
                yield null;
            }
        };
    }

    private List<Map<String, Object>> fetchLivePacks(int limit) throws Exception {
        String terrascanUrl = env("TERRASCAN_RELEASES_URL");
        if (terrascanUrl == null) terrascanUrl = env("VULNSCAN_TERRASCAN_URL");
        if (terrascanUrl == null) terrascanUrl = DEFAULT_TERRASCAN_RELEASES_URL;
        String tfsecUrl = env("TFSEC_RELEASES_URL");
        if (tfsecUrl == null) tfsecUrl = DEFAULT_TFSEC_RELEASES_URL;

        String terrascanTag = fetchReleaseTag(terrascanUrl);
        String tfsecTag = fetchReleaseTag(tfsecUrl);

        List<Map<String, Object>> out = new ArrayList<>();
        Object[][] base = {
                {"pack-terrascan-aws", "Terrascan AWS policies", "terrascan-aws", "TERRASCAN",
                        "https://github.com/tenable/terrascan",
                        "Official tenable/terrascan AWS IaC policy pack"},
                {"pack-terrascan-k8s", "Terrascan Kubernetes policies", "terrascan-k8s", "TERRASCAN",
                        "https://github.com/tenable/terrascan",
                        "Terrascan Kubernetes / Helm policy pack cue"},
                {"pack-tfsec-aws", "tfsec AWS rules", "tfsec-aws", "TFSEC",
                        "https://github.com/aquasecurity/tfsec",
                        "aquasecurity/tfsec AWS Terraform rules cue"},
                {"pack-terrascan-offline", "Terrascan offline air-gap pack", "terrascan-offline", "OFFLINE",
                        "file://terrascan.toml", "Air-gap Terrascan policy pack for lab"},
        };
        for (Object[] r : base) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("packType", r[3]);
            m.put("packUrl", r[4]);
            String version = "TFSEC".equals(r[3]) ? tfsecTag : terrascanTag;
            m.put("packVersion", version);
            m.put("description", r[5] + " · release " + version);
            out.add(m);
        }
        return out;
    }

    private String fetchReleaseTag(String url) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(15))
                .header("Accept", "application/vnd.github+json")
                .GET();
        String token = env("GITHUB_TOKEN");
        if (token != null) b.header("Authorization", "Bearer " + token);
        HttpResponse<String> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("releases HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        return root.path("tag_name").asText("latest");
    }

    private TerrascanPolicyPackEntity upsertPack(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        TerrascanPolicyPackEntity e = (tenantId == null
                ? packRepository.findByRemoteId(remoteId)
                : packRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(TerrascanPolicyPackEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setPackType(String.valueOf(c.getOrDefault("packType", "TERRASCAN")));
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

    private TerrascanPolicyEntity upsertPolicy(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        TerrascanPolicyEntity e = (tenantId == null
                ? policyRepository.findByRemoteId(remoteId)
                : policyRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(TerrascanPolicyEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setPolicyId(String.valueOf(c.get("policyId")));
        e.setCategory(c.get("category") == null ? null : String.valueOf(c.get("category")));
        e.setTags(c.get("tags") == null ? null : String.valueOf(c.get("tags")));
        e.setSeverity(c.get("severity") == null ? null : String.valueOf(c.get("severity")).toUpperCase(Locale.ROOT));
        e.setVersion(c.get("version") == null ? null : String.valueOf(c.get("version")));
        e.setTitle(c.get("title") == null ? null : String.valueOf(c.get("title")));
        String packRemote = c.get("packRemoteId") == null
                ? "pack-terrascan-aws" : String.valueOf(c.get("packRemoteId"));
        UUID packUuid = (tenantId == null
                ? packRepository.findByRemoteId(packRemote)
                : packRepository.findByTenantIdAndRemoteId(tenantId, packRemote))
                .map(TerrascanPolicyPackEntity::getId).orElse(null);
        e.setPackId(packUuid);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return policyRepository.save(e);
    }

    private void refreshPackCounts(UUID tenantId) {
        for (TerrascanPolicyPackEntity pack : packsFor(tenantId)) {
            pack.setRuleCount((int) policyRepository.countByPackId(pack.getId()));
            pack.setUpdatedAt(Instant.now());
            packRepository.save(pack);
        }
    }

    private List<Map<String, Object>> seedPacks(int limit) {
        Object[][] rows = {
                {"pack-terrascan-aws", "Terrascan AWS policies", "terrascan-aws", "TERRASCAN",
                        "https://github.com/tenable/terrascan", "1.18-seed",
                        "Official Terrascan AWS IaC policy pack (seed)"},
                {"pack-terrascan-k8s", "Terrascan Kubernetes policies", "terrascan-k8s", "TERRASCAN",
                        "https://github.com/tenable/terrascan", "1.18-seed",
                        "Terrascan Kubernetes / Helm policy pack (seed)"},
                {"pack-tfsec-aws", "tfsec AWS rules", "tfsec-aws", "TFSEC",
                        "https://github.com/aquasecurity/tfsec", "1.28-seed",
                        "aquasecurity/tfsec AWS Terraform rules (seed)"},
                {"pack-terrascan-offline", "Terrascan offline air-gap pack", "terrascan-offline", "OFFLINE",
                        "file://terrascan.toml", "airgap-seed",
                        "Air-gap Terrascan policy pack for lab"},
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

    private List<Map<String, Object>> seedPolicies(int limit) {
        Object[][] rows = {
                {"pol-aws-s3-encrypt", "AWS.S3.DS.High.1043", "aws", "HIGH", "1.18",
                        "S3 bucket should have server-side encryption enabled",
                        "terraform,s3,encryption", "pack-terrascan-aws"},
                {"pol-aws-iam-wildcard", "AWS.IAM.High.0041", "aws", "HIGH", "1.18",
                        "IAM policy should not allow wildcard actions on wildcard resources",
                        "terraform,iam,least-privilege", "pack-terrascan-aws"},
                {"pol-aws-s3-public", "AWS.S3.Network.High.1040", "aws", "HIGH", "1.18",
                        "S3 bucket should not have public access",
                        "terraform,s3,network", "pack-terrascan-aws"},
                {"pol-k8s-privileged", "K8S.PSP.High.0001", "kubernetes", "HIGH", "1.18",
                        "Container should not run in privileged mode",
                        "kubernetes,pod-security", "pack-terrascan-k8s"},
                {"pol-k8s-kubesystem", "K8S.KubeSystem.High.0007", "kubernetes", "HIGH", "1.18",
                        "Privileged container should not run in kube-system namespace",
                        "kubernetes,kube-system", "pack-terrascan-k8s"},
                {"pol-tfsec-s3-version", "aws-s3-enable-versioning", "aws", "MEDIUM", "1.28",
                        "S3 buckets should have versioning enabled",
                        "tfsec,terraform,s3", "pack-tfsec-aws"},
                {"pol-tfsec-aws001", "AWS001", "aws", "HIGH", "1.28",
                        "S3 Bucket has versioning disabled (tfsec AWS001)",
                        "tfsec,terraform,s3", "pack-tfsec-aws"},
                {"pol-tfsec-aws088", "AWS088", "aws", "MEDIUM", "1.28",
                        "IAM policy should not use wildcard actions (tfsec AWS088)",
                        "tfsec,terraform,iam", "pack-tfsec-aws"},
                {"pol-aws-vpc-flow", "AWS.VPC.Network.High.0107", "aws", "MEDIUM", "1.18",
                        "VPC should have flow logs enabled",
                        "terraform,vpc,network", "pack-terrascan-offline"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("policyId", r[1]);
            m.put("category", r[2]);
            m.put("severity", r[3]);
            m.put("version", r[4]);
            m.put("title", r[5]);
            m.put("tags", r[6]);
            m.put("packRemoteId", r[7]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "terrascan" : name.trim();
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
        app.setOwners("terrascan-sync");
        return applicationRepository.save(app);
    }

    private List<TerrascanPolicyPackEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByNameAsc();
        List<TerrascanPolicyPackEntity> t = packRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByNameAsc();
    }

    private List<TerrascanPolicyEntity> policiesFor(UUID tenantId) {
        if (tenantId == null) return policyRepository.findAllByOrderByPolicyIdAsc();
        List<TerrascanPolicyEntity> t = policyRepository.findByTenantIdOrderByPolicyIdAsc(tenantId);
        if (!t.isEmpty()) return t;
        return policyRepository.findAllByOrderByPolicyIdAsc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<TerrascanSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (TerrascanSyncRunEntity r : runs) {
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
        TerrascanSyncRunEntity r = new TerrascanSyncRunEntity();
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

    private Map<String, Object> packView(TerrascanPolicyPackEntity e) {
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

    private Map<String, Object> policyView(TerrascanPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("policyId", e.getPolicyId());
        m.put("category", e.getCategory());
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
